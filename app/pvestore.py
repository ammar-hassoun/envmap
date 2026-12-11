"""EnvMap Move on one Proxmox node: the VM's disks onto another storage of the
same node, by Proxmox's own disk move.

D7, closed 11 December 2026. The migration page refused a move whose two sides
showed the same host, so a VM could not be moved to another storage of its own
node from EnvMap at all: the test matrix's "same host, another storage" had no
way.

Proxmox's move_disk copies one disk while the VM runs (QEMU's drive mirror:
nothing is asked of the guest, which carries on) or while it is off, points
the VM at the copy, and with delete=1 removes the old volume. One that fails
or is stopped leaves that disk where it was. So this move is a list of those,
one disk at a time (Proxmox holds the VM's lock for each), and EnvMap decides
nothing half-way: each disk is on the old storage or on the new one, whole,
and the VM runs on whichever it is. There is no old copy and nothing to undo.

    node pve-a   VM 106   scsi0, scsi1 on local-lvm ── one at a time ──► local

Measured on the lab's Proxmox VE 9.3.1 node (11 December 2026): a disk with
snapshots is refused with delete=1 ("you can't move a disk with snapshots and
delete the source"); with delete=0 it moves, the old volume is kept as unusedN
and the snapshots still point at it. A VM with snapshots is therefore moved
with delete=0, and the check says what stays behind.

"Done" for a disk is the VM's configuration naming a volume on the target
storage, read after the task, never the task's word alone.
"""
from __future__ import annotations

import re
import time
import urllib.parse

from . import moveside, pveops as P, virtops, vmmove
from .pvemigrate import DISK_LINE, POLL, QUIET, STAMP, _bytes, reason, rights, rights_problem, where
from .virt import VirtError
from .vmmove import MoveError

# what move_disk takes. A cloud-init drive is listed as a CD and is moved like a disk:
# Proxmox 9.3.1 copied one, running and powered off (11 December 2026)
DISK = re.compile(r"^(ide|sata|scsi|virtio)\d+$|^(efidisk|tpmstate)0$")


def same_node(src_conn: dict, dst_conn: dict, node: str, dst_node: str) -> bool:
    return bool(src_conn and dst_conn and src_conn.get("id") == dst_conn.get("id")
                and virtops.flavor(src_conn) == "proxmox" and node and node == dst_node)


def disks(cfg: dict) -> list[dict]:
    """The VM's volumes that move_disk moves, in the configuration's order."""
    out = []
    for k, v in cfg.items():
        if not DISK.match(k):
            continue
        o = P._opts(str(v))
        vol = str(o.get("_", ""))
        ci = "cloudinit" in vol
        if vol in ("", "none") or ":" not in vol or ("media=cdrom" in str(v) and not ci):
            continue
        out.append({"key": k, "volume": vol, "storage": vol.split(":", 1)[0],
                    "gib": P._size_gib(o.get("size", "")), "cloudinit": ci})
    return out


# ── the check ──────────────────────────────────────────────────
def check(user, form: dict, src_conn: dict, src, facts: dict) -> dict:
    problems, notes = [], []
    node, vmid = src.node, str(src.vmid)
    cfg = facts.get("config") or src.config()
    name = facts.get("name") or cfg.get("name") or f"vm-{vmid}"
    power = facts.get("power", "")
    if power == "paused":
        # Proxmox mirrors a paused VM's disks and leaves it paused (F120)
        notes.append("it is paused: Proxmox moves its disks as it is, and it stays paused until it is resumed")
    elif power not in ("running", "stopped"):
        problems.append(vmmove.halted_why(power))
    if cfg.get("template"):
        problems.append("this is a template: move its disks with Proxmox's own Move disk on the template, after "
                        "checking that no linked clone uses them")
    if cfg.get("lock") and cfg.get("lock") != "suspended":
        problems.append(f"Proxmox has the VM locked ({cfg['lock']}): wait for that to finish")
    store = str(form.get("storage", "")).strip()
    try:
        storages = src.choices()["storages"]
    except VirtError as e:
        storages = []
        problems.append(f"{node} did not list its storages: {e}")
    st = next((s for s in storages if s["name"] == store), None)
    vols = disks(cfg)
    if not store:
        problems.append("choose the storage its disks go to")
    elif not st:
        problems.append(f"{store} is not a storage of {node} that holds VM disks")
    online = power in ("running", "paused")
    held = [d for d in vols if online and d["key"] == "tpmstate0" and d["storage"] != store]
    # the cloud-init drive last: Proxmox can make it again, the VM's own disks it cannot
    moving = sorted((d for d in vols if d["storage"] != store and d not in held), key=lambda d: d["cloudinit"])
    staying = [d for d in vols if d["storage"] == store]
    if store and held and not moving:
        problems.append(f"only its TPM state (tpmstate0) is left on {held[0]['storage']}, and Proxmox moves a TPM "
                        f"state only while the VM is powered off: power it off, then move it to {store} again")
    elif store and not moving and vols:
        problems.append(f"its disks are on {store} already: choose another storage of {node}")
    if not vols:
        problems.append("the VM has no disk to move")
    need = round(sum(d["gib"] for d in moving), 1)
    if st and st.get("free_gib") is not None and moving and float(st["free_gib"]) < need:
        problems.append(f"{store} has {float(st['free_gib']):.1f} GiB free; the disks need {need} GiB")
    snaps = []
    try:
        snaps = [s for s in (src.api("GET", f"{src.base}/snapshot") or []) if s.get("name") != "current"]
    except VirtError as e:
        notes.append(f"whether the VM has snapshots could not be read: {e}")
    wants = [(f"/vms/{vmid}", ("VM.Config.Disk",), "move the VM's disks")]
    if store:
        wants.append((f"/storage/{store}", ("Datastore.AllocateSpace",), f"make disks on {store}"))
    if not snaps:
        for s in sorted({d["storage"] for d in moving}):
            wants.append((f"/storage/{s}", ("Datastore.AllocateSpace",), f"remove the old disks from {s}"))
    missing = rights(src, wants)
    if missing:
        problems.append(rights_problem(src_conn, missing))
    elif missing is None:
        notes.append("Proxmox would not say which rights EnvMap's token holds: a refusal, if any, comes from "
                     "Proxmox itself when the move starts")
    keys = ", ".join(d["key"] for d in moving)
    if not moving:
        pass                                        # nothing to move: the problem above says why
    elif online:
        notes.append(f"on the same node, while it runs: Proxmox mirrors each disk ({keys}) to {store} and switches the "
                     "VM to the copy, one disk at a time. Nothing is asked of the guest, it does not pause, and it "
                     f"keeps its id ({vmid}), its MAC addresses and its settings")
    elif power == "stopped":
        notes.append(f"on the same node, powered off: Proxmox copies each disk ({keys}) to {store}, one at a time. It "
                     "is not started")
    if snaps:
        old = ", ".join(sorted({d["storage"] for d in moving}))
        notes.append(f"it has snapshots ({', '.join(s.get('name', '') for s in snaps[:5])}): Proxmox moves each disk "
                     f"as it is now and keeps the old one on {old} as an unused disk, because the snapshots still use "
                     "it. Remove the snapshots, then the unused disks, when they are no longer needed")
    if held and moving:
        notes.append(f"its TPM state (tpmstate0) stays on {held[0]['storage']}: Proxmox moves a TPM state only while "
                     f"the VM is powered off. When it is next powered off, move it to {store} again: only the TPM "
                     "state is moved then")
    for d in staying:
        notes.append(f"{d['key']} is on {store} already and stays where it is")
    for d in moving:
        if d["cloudinit"]:
            notes.append(f"its cloud-init drive ({d['key']}) is moved last, after its disks")
    unused = sorted(k for k in cfg if re.match(r"^unused\d+$", k))
    if unused:
        notes.append(f"{', '.join(unused)}: not attached to the VM, so not moved; each stays where it is")
    plan_src = {"conn": src_conn["id"], "conn_name": src_conn.get("name", ""), "flavor": "proxmox",
                "iso_storage": "", "helper_store": "", "node": node, "vm": vmid, "name": name,
                "power": power, "cpus": facts.get("cpus"), "memory_mb": facts.get("memory_mb"),
                "firmware": facts.get("firmware", ""),
                "disks": [{"key": d["key"], "gib": d["gib"], "storage": d["storage"]} for d in vols],
                "nics": [{"key": str(n["key"]), "mac": n["mac"], "network": n["network"]}
                         for n in facts.get("nics") or []],
                "os": "", "kernel": "", "road": "", "guest_at": "", "signin": "", "signin_refused": False,
                "production": bool(src_conn.get("production"))}
    plan_dst = {"conn": src_conn["id"], "conn_name": src_conn.get("name", ""), "flavor": "proxmox",
                "node": node, "storage": store, "iso_storage": "", "road": "",
                "nets": [{"network": n["network"], "vlan": n.get("vlan", "")} for n in facts.get("nics") or []],
                "production": bool(src_conn.get("production"))}
    return {"ok": not problems, "problems": problems, "notes": notes, "mode": "storage", "ways": {},
            "src": plan_src, "dst": plan_dst, "transfer": {}, "cross": False, "facts": facts,
            "cluster": {"online": online, "keys": [d["key"] for d in moving], "held": [d["key"] for d in held],
                        "delete": not snaps, "local_gib": need, "vmid": vmid}}


# ── the move ───────────────────────────────────────────────────
def _src(job: dict) -> moveside.Pve:
    conn = virtops.find_conn(job["src"]["conn"])
    if not conn:
        raise MoveError("the connection of this move was deleted")
    return moveside.Pve(conn, job["src"]["node"], job["src"]["vm"])


def _keep(job: dict) -> None:
    vmmove.update(job, lambda c: None)


def _stopped_by(jid: str) -> str:
    return str((vmmove.load(jid) or {}).get("cancel") or "")


def _on(src, key: str) -> str:
    """The storage the VM's configuration names for this disk now."""
    vol = str(P._opts(str((src.config() or {}).get(key, ""))).get("_", ""))
    return vol.split(":", 1)[0] if ":" in vol else ""


def run(job: dict) -> None:
    src = _src(job)
    c, b = job.get("cluster") or {}, job.setdefault("built", {})
    name, node, store = job["src"]["name"], job["src"]["node"], job["dst"]["storage"]
    vmmove.phase(job, "preparing", f"preparing: {name}'s disks on {node} → {store}, by Proxmox's own disk move")
    at = where(src, src.vmid)
    if at != node:
        raise MoveError(f"the VM is no longer on {node}" + (f": it is on {at}" if at else ""))
    b["vm"] = str(src.vmid)
    b["online"] = bool(c.get("online"))
    b["qmp_before"] = str((src.api("GET", f"{src.base}/status/current") or {}).get("qmpstatus") or "")
    b.setdefault("moved", [])
    _keep(job)
    follow(job)


def follow(job: dict) -> None:
    """Each disk not yet on the target: one move_disk, followed to its end.
    A task already started (EnvMap restarted meanwhile) is followed first."""
    src = _src(job)
    c, b = job.get("cluster") or {}, job["built"]
    store = job["dst"]["storage"]
    keys = list(c.get("keys") or [])
    g = dict(job.get("progress") or {})
    g.setdefault("total", int(float(c.get("local_gib") or 0) * 1024 ** 3))
    g.setdefault("vols", len(keys) or 1)
    for key in keys:
        if key in b["moved"]:
            continue
        if b.get("upid") and b.get("key") == key:
            pass                                    # started before EnvMap restarted: followed, not asked again
        else:
            who = _stopped_by(job["id"])
            if who:
                raise MoveError(f"stopped by {who}")
            if _on(src, key) == store:
                b["moved"].append(key)              # it is there already (a person moved it meanwhile)
                _keep(job)
                continue
            upid = src.api("POST", f"{src.base}/move_disk",
                           {"disk": key, "storage": P.id_ok(store, "storage"), "delete": 1 if c.get("delete") else 0})
            if not (isinstance(upid, str) and upid.startswith("UPID:")):
                raise MoveError(f"Proxmox did not start moving {key}")
            b.update(upid=upid, key=key, task_node=upid.split(":")[1] or job["src"]["node"])
            job["logpos"] = 0
            _keep(job)
            vmmove.phase(job, "copying", f"Proxmox is moving {key} to {store}"
                                         + (" while the VM runs" if c.get("online") else ""))
        _task(job, src, g)
        if _on(src, key) != store:
            raise MoveError(f"Proxmox said {key} was moved, and the VM's configuration still names "
                            f"{_on(src, key) or 'no storage'} for it")
        b["moved"].append(key)
        b.pop("upid", None)
        g["vols_done"] = len(b["moved"])
        g["before"] = g.get("before", 0) + int(g.pop("now", 0))
        vmmove.update(job, lambda cur: cur.update(progress=dict(g)))
        vmmove.say(job, f"{key} is on {store}")
    finish(job)


def _task(job: dict, src, g: dict) -> None:
    b = job["built"]
    q = urllib.parse.quote(b["upid"], safe="")
    base = f"/nodes/{b.get('task_node') or job['src']['node']}/tasks/{q}"
    asked, quiet, told = False, None, False
    while True:
        who = _stopped_by(job["id"])
        try:
            st = src.api("GET", f"{base}/status") or {}
            lines = src.api("GET", f"{base}/log", params={"start": int(job.get("logpos") or 0), "limit": 500}) or []
            quiet = None
        except VirtError as e:
            quiet = quiet or time.time()
            if time.time() - quiet > QUIET and not told:
                told = True
                vmmove.say(job, f"Proxmox has not answered for {QUIET // 60} minutes ({e}). The disk move goes on "
                                "there whatever EnvMap hears; EnvMap keeps asking", "error")
            time.sleep(POLL * 2)
            continue
        if len(lines) == 1 and str(lines[0].get("t") or "") == "no content":
            lines = []
        for ln in lines:
            n = int(ln.get("n") or 0)
            if n <= int(job.get("logpos") or 0):
                continue
            job["logpos"] = n
            _hear(job, g, str(ln.get("t") or ""))
        vmmove.update(job, lambda cur: cur.update(progress=dict(g)))
        if who and not asked and st.get("status") != "stopped":
            asked = True
            try:
                src.api("DELETE", base)
                vmmove.say(job, f"{who} stopped the move: Proxmox was asked to stop moving {b.get('key')}, "
                                "which stays where it was")
            except VirtError as e:
                vmmove.say(job, f"Proxmox would not stop moving {b.get('key')}: {e}", "error")
        if st.get("status") != "stopped":
            time.sleep(POLL)
            continue
        if len(lines) >= 500:
            continue
        if st.get("exitstatus") == "OK":
            return
        raise MoveError(f"Proxmox: {reason(b.get('errors') or [], st.get('exitstatus'))}")


def _hear(job: dict, g: dict, text: str) -> None:
    t = STAMP.sub("", text.replace("\r\n", "\n").split("\r")[-1].strip())
    if not t or t == "no content" or t.startswith("TASK OK"):
        return
    m = DISK_LINE.match(t)
    if m:
        was = g.get("pct", -1)
        pct = float(m.group(6))
        g.update(step="disks", now=_bytes(m.group(2), m.group(3)), pct=pct)
        g["done"] = g.get("before", 0) + g["now"]
        if was < 0 or int(pct // 25) != int(was // 25):
            vmmove.say(job, t, "proxmox")
        return
    if re.search(r"\b(ERROR|error|failed|aborted|interrupted)\b|can't move", t):
        b = job.setdefault("built", {})
        b["errors"] = (b.get("errors") or [])[-7:] + [t[:300]]
        vmmove.say(job, t, "error")
        return
    vmmove.say(job, t, "proxmox")


def finish(job: dict) -> None:
    src = _src(job)
    name, store = job["src"]["name"], job["dst"]["storage"]
    vmmove.phase(job, "finishing", f"every disk moved: checking {name} on {job['src']['node']}")
    cur = src.api("GET", f"{src.base}/status/current") or {}
    power, qmp = cur.get("status", ""), cur.get("qmpstatus", "")
    warn = ""
    before = (job.get("built") or {}).get("qmp_before")
    if (job.get("cluster") or {}).get("online") and (power != "running" or (qmp not in ("", "running")
                                                                           and qmp != before)):
        # a VM paused before the move stays paused: that is what was asked, not a fault
        warn = f"it is {qmp or power or 'not running'} now, and it was {before or 'running'}"
    lock = (src.config() or {}).get("lock")
    if lock:
        warn = (warn + "; " if warn else "") + f"Proxmox left it locked ({lock})"
    if warn:
        vmmove.say(job, warn, "error")
        vmmove.update(job, lambda c: c.update(why=warn[:900]))
    left = "" if (job.get("cluster") or {}).get("delete") else \
        "; the old disks are kept as unused disks, which its snapshots use"
    if "tpmstate0" in ((job.get("cluster") or {}).get("held") or []):
        left += "; its TPM state stays where it was until the VM is powered off, when the same move takes it"
    vmmove.phase(job, "done", f"moved: {name}'s disks are on {store}" + left + (f". {warn}" if warn else ""))


def after_failure(job: dict, why: str) -> None:
    """A disk move failed or was stopped. Proxmox leaves that disk where it
    was; the ones moved before it are on the new storage, whole."""
    job = vmmove.load(job["id"]) or job
    if job.get("state") in vmmove.DONE:
        return
    b = job.get("built") or {}
    moved = list(b.get("moved") or [])
    try:
        src = _src(job)
        if b.get("upid"):
            st = src.api("GET", f"/nodes/{b.get('task_node') or job['src']['node']}/tasks/"
                                f"{urllib.parse.quote(b['upid'], safe='')}/status") or {}
            if st.get("status") == "running" and int(b.get("refollowed") or 0) < 3:
                # something here failed while Proxmox may still be moving the disk: its task decides
                b["refollowed"] = int(b.get("refollowed") or 0) + 1
                _keep(job)
                vmmove.say(job, f"{why}; Proxmox is still moving {b.get('key')}, so it is followed again", "error")
                try:
                    follow(job)
                    return
                except Exception as e:                         # noqa: BLE001
                    return after_failure(job, str(e))
        where_now = {d["key"]: _on(src, d["key"]) for d in job["src"].get("disks") or []}
    except VirtError as e:
        where_now = {}
        vmmove.say(job, f"where the VM's disks are now could not be read: {e}", "error")
    who = str(job.get("cancel") or "")
    text = f"stopped by {who}" if who else why
    vmmove.update(job, lambda c: c.update(why=text[:900]))
    if where_now:
        placed = "; ".join(f"{k} on {v or 'no storage'}" for k, v in where_now.items())
        tail = f"Each disk is whole where it is: {placed}"
    else:
        tail = (f"{', '.join(moved)} moved before it; the others stay where they were" if moved
                else "Its disks stay where they were")
    # a powered-off VM does not "carry on": it is as it was, powered off
    still = (f"The VM carries on on {job['src']['node']}" if (job.get("cluster") or {}).get("online")
             else f"The VM is powered off on {job['src']['node']}, as it was")
    vmmove.phase(job, "undone" if not moved else "failed",
                 f"not moved{' completely' if moved else ''}: {text}. {still}. {tail}")


def cancel(user, jid: str) -> dict:
    job = vmmove.load(jid)
    if not job or job.get("mode") != "storage":
        raise MoveError("unknown move")
    sc = virtops.find_conn(job["src"]["conn"])
    why = vmmove.may_move(user, sc, sc) if sc else "the connection of this move was deleted"
    if why:
        raise MoveError(why)
    if job.get("state") not in ("starting", "preparing", "copying"):
        raise MoveError("this move is past the point where stopping it means anything")
    who = vmmove.job_by(user)
    vmmove.update(job, lambda c: c.update(cancel=who))
    vmmove.say(job, f"{who} asked to stop the move")
    return job


def again(jid: str) -> None:
    job = vmmove.load(jid)
    try:
        follow(job)
    except Exception as e:                                     # noqa: BLE001
        job = vmmove.load(jid) or job
        vmmove.say(job, f"stopped: {e}", "error")
        after_failure(job, str(e))
    finally:
        with vmmove._lock:
            vmmove._running.pop(jid, None)


def resume(job: dict) -> None:
    import threading
    with vmmove._lock:
        if job["id"] in vmmove._running:
            return
        t = threading.Thread(target=again, args=(job["id"],), daemon=True, name=f"move-{job['id']}")
        vmmove._running[job["id"]] = t
    t.start()
