"""One restart that lets a running VM move to a host with an older processor.

A running system cannot give up processor features it was started with. What
it was never given, it never uses. ESXi takes a per-VM feature mask,
`featMask.vm.cpuid.<feature> = "Max:0"`, that hides a feature from the guest
from the VM's next power-on (vSphere's per-VM EVC is the same thing, set by
vCenter). Measured on a real ESXi 8.0.3 host, 29 November 2026: written while
the VM ran it was accepted, and after one power cycle the guest no longer saw
the feature. The form "Val:0" is NOT a mask: ESXi then refuses to power the VM
on ("Feature 'cpuid.sha' was 1, but must be 0").

So: write the mask for every feature the VM's host has and the new host lacks,
shut the guest down cleanly, power it on. If ESXi will not start it with the
mask, the mask is taken back and the VM is started as it was. A guest that
does not shut down within SHUT_WAIT is never forced: the mask is taken back and
it runs on as before. The mask stays on the VM (and travels with it to the new
VM), so it can move back and forth while it runs.

Only on a host whose API takes changes (a licensed ESXi). Runs in a thread, so
a closed browser does not leave the VM half-way.
"""
from __future__ import annotations

import re
import secrets
import threading
import time

from . import auth, esxiops as E, moveside, virtops
from .virt import VirtError

SHUT_WAIT = 600            # seconds a clean shutdown may take
UP_WAIT = 300              # seconds for VMware Tools to answer after the power-on
KEY = re.compile(r"^featMask\.vm\.cpuid\.[A-Za-z0-9_]{1,48}$")
VAL = re.compile(r"^(Max|Min|Val):[0-9A-Fa-fx]{1,18}$")

_jobs: dict[str, dict] = {}
_busy: dict[str, str] = {}             # "conn|vm" -> the job doing it
_lock = threading.Lock()


def keys_for(src_caps: set, dst_caps: set) -> list[str]:
    """The mask entries that hide what the VM's host has and the new one lacks."""
    return sorted(k for k in (f"featMask.vm.{c}" for c in set(src_caps) - set(dst_caps)) if KEY.match(k))


def current(es, moid: str) -> dict:
    raw = es.raw("VirtualMachine", moid, ["config.extraConfig"])
    out = {}
    for el in list(raw.get("config.extraConfig") or []):
        o = E.obj(el)
        k, v = str(o.get("key") or ""), str(o.get("value") or "")
        if KEY.match(k) and VAL.match(v):
            out[k] = v
    return out


def _opts(pairs: dict) -> str:
    # an empty value takes the setting away
    return "".join(f'<extraConfig><key>{k}</key><value xsi:type="xsd:string">{v}</value></extraConfig>'
                   for k, v in sorted(pairs.items()) if KEY.match(k) and (v == "" or VAL.match(v)))


def public(st: dict) -> dict:
    return {k: st.get(k) for k in ("id", "state", "say", "vm", "keys", "t0", "t")}


def get(jid: str) -> dict | None:
    return _jobs.get(jid)


def start(user, conn: dict, moid: str, name: str, keys: list[str], ip: str = "") -> dict:
    if not keys:
        raise VirtError("this VM's host has no processor feature the other host lacks: there is nothing to hide")
    if virtops.flavor(conn) != "esxi":
        raise VirtError("a processor mask is an ESXi setting")
    who = f"{conn['id']}|{moid}"
    with _lock:
        if _busy.get(who) and (_jobs.get(_busy[who]) or {}).get("state") not in ("done", "undone", "failed"):
            raise VirtError("this VM is already being restarted for its processor features")
        jid = secrets.token_hex(6)
        st = {"id": jid, "state": "writing", "say": "writing the processor mask", "vm": name, "conn": conn["id"],
              "keys": len(keys), "t0": time.time(), "t": time.time()}
        _jobs[jid] = st
        _busy[who] = jid
    threading.Thread(target=_run, args=(st, user, conn, moid, name, keys, ip), daemon=True,
                     name=f"cpumask-{jid}").start()
    return st


def _run(st: dict, user, conn: dict, moid: str, name: str, keys: list[str], ip: str) -> None:
    where = f"{conn.get('name', '')}/{name}"

    def put(state: str, text: str) -> None:
        st.update(state=state, say=text, t=time.time())

    t = moveside.Esxi(conn, moid)
    before: dict = {}
    wrote = False

    def take_back() -> None:
        # back to exactly the mask it had: entries it had keep their value, the new ones go
        t._wait(E._reconfig(t.es, moid, _opts({k: before.get(k, "") for k in keys})))

    try:
        before = current(t.es, moid)
        t._wait(E._reconfig(t.es, moid, _opts({k: "Max:0" for k in keys})))
        wrote = True
        auth.audit(user, "virt_vm_cpu_mask", where, f"{len(keys)} processor features hidden from the next power-on: "
                   + ", ".join(k.rsplit(".", 1)[-1] for k in keys)[:300], ip)
        if t.status() == "running":
            put("shutting", f"shutting {name} down cleanly through VMware Tools")
            E.power(t.es, moid, "shutdown")
            t0 = time.time()
            while t.status() != "stopped":
                if time.time() - t0 > SHUT_WAIT:
                    take_back()
                    auth.audit(user, "virt_vm_cpu_mask_undone", where, "it did not shut down; nothing forced", ip)
                    put("undone", f"{name} did not shut down within {SHUT_WAIT // 60} minutes. Nothing was forced: "
                        "the mask was taken back and it runs on as before")
                    return
                time.sleep(4)
        put("starting", f"powering {name} on with the processor features both hosts have")
        try:
            t.start()
        except VirtError as e:
            take_back()
            t.start()
            auth.audit(user, "virt_vm_cpu_mask_undone", where, f"ESXi would not start it with the mask: {e}"[:300], ip)
            put("undone", f"ESXi would not start {name} with the mask ({e}). The mask was taken back and it was "
                "started as it was: move it powered off instead")
            return
        t0 = time.time()
        while time.time() - t0 < UP_WAIT:
            try:
                if E.vm_detail(t.es, moid).get("tools") == "guestToolsRunning":
                    break
            except VirtError:
                pass
            time.sleep(4)
        auth.audit(user, "virt_vm_cpu_mask_done", where, "restarted with the processor features both hosts have", ip)
        put("done", f"{name} runs again, with only the processor features both hosts have: it can move while it runs")
    except Exception as e:                                      # noqa: BLE001
        msg = str(e)[:300]
        try:
            # a mask left behind would change the processor at some later power-on nobody chose: always taken back
            if wrote and t.status() == "stopped":
                take_back()
                t.start()
                put("undone", f"something failed ({msg}); the mask was taken back and {name} was started as it was")
            elif wrote:
                take_back()
                put("undone", f"something failed ({msg}); the mask was taken back and {name} runs on as before")
            else:
                put("failed", f"it could not be done ({msg}); nothing was changed")
        except Exception as e2:                                 # noqa: BLE001
            put("failed", f"it could not be done ({msg}), and {name} could not be put back "
                f"({str(e2)[:200]}): look at it on its host now, it may be powered off")
        auth.audit(user, "virt_vm_cpu_mask_failed", where, msg, ip)
