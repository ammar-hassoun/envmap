"""One restart without Proxmox's memory balloon, so a running VM can move.

Linux 6.11 and later (and kernels that took the same change, AlmaLinux 10's
6.12 among them) crash when the balloon device is taken down: virtio_pci
files each queue's record under the caller's number and looks it up by the
queue's own, and the balloon skips a queue (free page hints, which Proxmox
never offers) before one it does use (free page reporting, which Proxmox
always offers). CVE-2026-64457. Measured on 9 December 2026 on a Proxmox VE
9.1 VM running AlmaLinux 10.2: removing the device, and the device freeze of
a hibernation alone (/sys/power/pm_test = devices), each crashed the kernel
in vp_del_vqs. A running move must do one or the other, so it would crash the
VM. See vmmove.balloon_trap.

So: Proxmox's "Ballooning Device" is switched off for the VM (`balloon: 0`,
which takes the device away at the next power-on), the guest is shut down
cleanly through Proxmox, and the VM is started again. A guest that does not
shut down within SHUT_WAIT is never forced: the setting is taken back and it
runs on as before. If Proxmox will not start it, the setting is taken back and
it is started as it was. Afterwards the VM runs without memory ballooning;
it comes back when the device is switched on again and the VM restarted.

Runs in a thread, so a closed browser does not leave the VM half-way.
"""
from __future__ import annotations

import secrets
import threading
import time

from . import auth, moveside, virtops
from .virt import VirtError

SHUT_WAIT = 600            # seconds a clean shutdown may take
UP_WAIT = 300              # seconds for the guest agent to answer after the start

_jobs: dict[str, dict] = {}
_busy: dict[str, str] = {}             # "conn|node|vm" -> the job doing it
_lock = threading.Lock()


def public(st: dict) -> dict:
    return {k: st.get(k) for k in ("id", "state", "say", "vm", "t0", "t")}


def get(jid: str) -> dict | None:
    return _jobs.get(jid)


def start(user, conn: dict, node: str, vmid: str, ip: str = "") -> dict:
    if virtops.flavor(conn) != "proxmox":
        raise VirtError("the balloon device is a Proxmox setting")
    side = moveside.Pve(conn, node, vmid)
    name = str(side.config().get("name") or vmid)
    who = f"{conn['id']}|{side.node}|{side.vmid}"
    with _lock:
        if _busy.get(who) and (_jobs.get(_busy[who]) or {}).get("state") not in ("done", "undone", "failed"):
            raise VirtError("this VM is already being restarted without its balloon")
        jid = secrets.token_hex(6)
        st = {"id": jid, "state": "writing", "say": "switching the balloon device off", "vm": name,
              "conn": conn["id"], "t0": time.time(), "t": time.time()}
        _jobs[jid] = st
        _busy[who] = jid
    threading.Thread(target=_run, args=(st, user, side, name, ip), daemon=True, name=f"balloon-{jid}").start()
    return st


def _run(st: dict, user, t: moveside.Pve, name: str, ip: str) -> None:
    where = f"{t.conn.get('name', '')}/{name}"

    def put(state: str, text: str) -> None:
        st.update(state=state, say=text, t=time.time())

    before = None
    wrote = False

    def take_back() -> None:
        # back to exactly what it had: its own value, or no setting at all
        t.set({"balloon": before} if before not in (None, "") else {"delete": "balloon"})

    try:
        # a power-on applies every pending change, not only this one: never someone else's
        other = sorted({str(p.get("key")) for p in (t.api("GET", f"{t.base}/pending") or [])
                        if ("pending" in p or p.get("delete")) and p.get("key") != "balloon"})
        if other:
            raise VirtError("it has changes waiting in Proxmox for its next start (" + ", ".join(other)[:200]
                            + "), which a restart would apply too: apply or revert them first")
        before = str(t.config().get("balloon", ""))
        if before == "0":
            raise VirtError("its balloon device is already off: it is the running system that still has one; "
                            "restart it once from Proxmox and check again")
        t.set({"balloon": 0})
        wrote = True
        auth.audit(user, "virt_vm_balloon_off", where, "the balloon device switched off from the next power-on "
                   f"(it was {before or 'on, by default'})", ip)
        if t.status() == "running":
            put("shutting", f"shutting {name} down cleanly through Proxmox")
            t.api("POST", f"{t.base}/status/shutdown", {"timeout": SHUT_WAIT})
            t0, asked = time.time(), False
            while t.status() != "stopped":
                if not asked and time.time() - t0 > t.ASK_INSIDE_AFTER:
                    asked = True        # F126: a system without D-Bus ignores Proxmox's request
                    if t.poweroff_inside():
                        put("shutting", f"{name} did not act on Proxmox's request: asked the system itself "
                            "(systemctl poweroff)")
                if time.time() - t0 > SHUT_WAIT:
                    take_back()
                    auth.audit(user, "virt_vm_balloon_off_undone", where, "it did not shut down; nothing forced", ip)
                    put("undone", f"{name} did not shut down within {SHUT_WAIT // 60} minutes. Nothing was forced: "
                        "the balloon setting was taken back and it runs on as before")
                    return
                time.sleep(4)
        put("starting", f"starting {name} without its balloon device")
        try:
            t.start()
        except VirtError as e:
            take_back()
            t.start()
            auth.audit(user, "virt_vm_balloon_off_undone", where, f"Proxmox would not start it: {e}"[:300], ip)
            put("undone", f"Proxmox would not start {name} without its balloon ({e}). The setting was taken back "
                "and it was started as it was: move it powered off instead")
            return
        t0 = time.time()
        while time.time() - t0 < UP_WAIT and not t.agent_ok():
            time.sleep(4)
        auth.audit(user, "virt_vm_balloon_off_done", where, "restarted without the balloon device", ip)
        put("done", f"{name} runs again without its balloon device: it can move while it runs. Memory ballooning "
            "stays off for it until Ballooning Device is switched on again in Proxmox and it is restarted")
    except Exception as e:                                      # noqa: BLE001
        msg = str(e)[:300]
        try:
            # a setting left behind would change the VM at a power-on nobody chose: always taken back
            if wrote and t.status() == "stopped":
                take_back()
                t.start()
                put("undone", f"something failed ({msg}); the balloon setting was taken back and {name} was "
                    "started as it was")
            elif wrote:
                take_back()
                put("undone", f"something failed ({msg}); the balloon setting was taken back and {name} runs on "
                    "as before")
            else:
                put("failed", f"it could not be done ({msg}); nothing was changed")
        except Exception as e2:                                 # noqa: BLE001
            put("failed", f"it could not be done ({msg}), and {name} could not be put back "
                f"({str(e2)[:200]}): look at it on its host now, it may be powered off")
        auth.audit(user, "virt_vm_balloon_off_failed", where, msg, ip)
