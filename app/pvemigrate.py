"""EnvMap Move inside one Proxmox cluster: Proxmox's own live migration.

Two nodes of one cluster run the same KVM, so the VM does not have to carry
itself across (vmmove, the design's Mode 2) and nothing is asked of the
guest. QEMU copies the disks and the memory while the VM runs and switches
over in a pause of milliseconds: the design's Mode 1. It needs no guest
agent, moves every operating system (Windows and Talos included) and keeps
the VM's id, MAC addresses and settings.

    proxmox02   VM 108 runs ── its disks (drive mirror), then its memory ──►  proxmox01

Reported 30 November 2026, on the real preprod cluster: a node-to-node move
was refused with "the guest agent is not answering". Every Proxmox move went
through the guest, as a move between hypervisors must, and that VM had no
agent. Inside one cluster the guest is not needed at all.

WHAT IS PROXMOX'S AND WHAT IS OURS
    Proxmox does the copying and the switch, and a migration that fails or is
    stopped leaves the VM running where it was (Proxmox removes what it made
    on the new node). So there is no "waiting for you" here, and no old copy
    kept: EnvMap decides nothing half-way. EnvMap's part is around it:

    - the check says everything Proxmox would refuse BEFORE the click, the
      token's missing rights by name with the command that grants them;
    - a CD drive holding an ISO from the node's own storage is emptied for
      the move (Proxmox will not move a VM with one) and gets the same ISO
      back on the new node when that node has it;
    - the progress is read from the migration task's own log.

    "Done" is the VM found on the new node afterwards, never the task's word
    alone: a task can fail after the switch (removing the old disks) with the
    VM already moved, and one that says OK is checked the same way.
"""
from __future__ import annotations

import re
import time
import urllib.parse

from . import moveside, pveops as P, virtops, vmmove
from .virt import VirtError
from .vmmove import MoveError

POLL = 2.5
QUIET = 10 * 60          # Proxmox has not answered for this long: said once, and still asked
VOL_KEY = re.compile(r"^(ide|sata|scsi|virtio)\d+$|^(efidisk|tpmstate)0$|^unused\d+$")
DEV_KEY = re.compile(r"^(hostpci|usb|parallel|serial)\d+$")
STAMP = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\s+")
UNIT = {"B": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40,
        "KB": 1000, "MB": 1000 ** 2, "GB": 1000 ** 3, "TB": 1000 ** 4}
SIZE = r"([\d.]+) ([KMGT]?i?B)"
# drive-scsi0: transferred 1.1 GiB of 32.0 GiB (3.44%) in 1s           (a running VM's disks)
# transferred 1.0 GiB of 32.0 GiB (3.12%)                               (a powered-off VM's)
DISK_LINE = re.compile(r"^(?:(\S+): )?transferred " + SIZE + " of " + SIZE + r" \(([\d.]+)%\)")
# migration active, transferred 351.4 MiB of 4.0 GiB VM-state, 112.5 MiB/s
MEM_LINE = re.compile(r"migration active, transferred " + SIZE + " of " + SIZE + " VM-state")
# average migration speed: 1.3 GiB/s - downtime 51 ms
DOWN_LINE = re.compile(r"downtime (\d+) ms")
# 34359738368 bytes (34 GB, 32 GiB) copied, 31 s, 1.1 GB/s   (a powered-off VM's disk, dd status=progress)
DD_LINE = re.compile(r"^(\d+) bytes \(.*?\) copied")
# volume 'local-lvm:vm-108-disk-0' is 'local-lvm:vm-108-disk-0' on the target   (a volume copied, offline)
VOL_LINE = re.compile(r"^volume '[^']+' is '[^']+' on the target")
# what Proxmox refuses with, as a warning line rather than an ERROR one (AbstractMigrate msg2text)
REFUSED = re.compile(r"\b(ERROR|error|failed|aborted|interrupted)\b|can't migrate|cannot migrate|Cannot live-migrate")
HA_WAIT = 30 * 60        # HA's own task could not be read: how long the VM's place is watched instead


def same_cluster(src_conn: dict, dst_conn: dict, node: str, dst_node: str) -> bool:
    """Two nodes of one Proxmox connection are two nodes of one cluster: the
    connection's API speaks for every node in it."""
    return bool(src_conn and dst_conn and src_conn.get("id") == dst_conn.get("id")
                and virtops.flavor(src_conn) == "proxmox" and node and dst_node and node != dst_node)


# ── what Proxmox's rights allow ─────────────────────────────────
def rights(side, wants: list) -> list | None:
    """`wants`: [(path, (privilege, any other that does as well), what it is for)].
    The ones this connection's user or token does not hold; None when Proxmox
    would not say (which is not a no)."""
    seen, out = {}, []
    for path, privs, what in wants:
        if path not in seen:
            try:
                got = side.api("GET", "/access/permissions", params={"path": path}) or {}
            except VirtError:
                return None
            seen[path] = got.get(path) or {}
        # the value is the propagate flag, 0 for a right that comes from a pool: present is what counts
        if not any(p in seen[path] for p in privs):
            out.append((path, privs[0], what))
    return out


def grant_lines(conn: dict, missing: list) -> list[str]:
    """The pveum lines that grant what is missing, for a node's shell."""
    who = str(conn.get("username") or "")
    flag = "--tokens" if "!" in who else "--users"
    out = []
    for path, priv, _ in missing:
        if priv.startswith("VM."):
            line = f"pveum acl modify /vms {flag} '{who}' --roles PVEVMAdmin"
        elif priv.startswith("Sys."):
            line = f"pveum acl modify {path} {flag} '{who}' --roles PVEAuditor"
        elif priv == "Datastore.AllocateTemplate":
            line = f"pveum acl modify {path} {flag} '{who}' --roles PVEDatastoreAdmin"
        else:
            line = f"pveum acl modify {path} {flag} '{who}' --roles PVEDatastoreUser"
        if line not in out:
            out.append(line)
    return out


def rights_problem(conn: dict, missing: list) -> str:
    who = str(conn.get("username") or "EnvMap's Proxmox user")
    whats = []
    for _, _, what in missing:
        if what not in whats:
            whats.append(what)
    text = (f"EnvMap's Proxmox token ({who}) may not {' or '.join(whats)}: it lacks "
            + ", ".join(f"{priv} on {path}" for path, priv, _ in missing)
            + ". Grant it on any node's shell: " + "; ".join(grant_lines(conn, missing)))
    user = who.split("!", 1)[0]
    if "!" in who and user != "root@pam":
        text += f". A token never has more than its user, so {user} needs the same"
    return text


# ── what is local to the node ──────────────────────────────────
def _local_device(key: str, val: str) -> bool:
    """Proxmox's own rule for a device that ties a VM to its node: a PCI or
    USB device of the host unless it is a cluster-wide mapping, a parallel
    port, a serial port that is a host device (a socket moves)."""
    v = str(val)
    if key.startswith("hostpci"):
        return "mapping=" not in v
    if key.startswith("usb"):
        return "host=" in v and "mapping=" not in v
    if key.startswith("serial"):
        return v.startswith("/dev/")
    return True


def layout(side, cfg: dict) -> dict:
    """Which volumes are on the node's own storage, which CD drives hold
    something of the node's, and which devices are the node's."""
    try:
        shared = {s.get("storage"): bool(s.get("shared"))
                  for s in side.api("GET", f"/nodes/{side.node}/storage") or []}
    except VirtError:
        shared = {}                     # not known: treated as the node's own, which only costs a copy
    local, cds, devices = [], [], []
    for k, v in sorted(cfg.items()):
        if DEV_KEY.match(k) and _local_device(k, v):
            devices.append(f"{k} ({str(v)[:60]})")
            continue
        if not VOL_KEY.match(k):
            continue
        o = P._opts(v)
        vol = o.get("_", "")
        if o.get("media") == "cdrom":
            if vol in ("", "none") or "cloudinit" in vol:
                continue                # empty, or made again by Proxmox on the new node
            sid = vol.split(":", 1)[0] if ":" in vol else ""
            if vol == "cdrom" or not sid or not shared.get(sid):
                cds.append({"key": k, "value": str(v), "volid": "" if vol == "cdrom" else vol})
            continue
        if ":" not in vol:
            devices.append(f"{k} (the host's own {vol[:50]})")
            continue
        if not shared.get(vol.split(":", 1)[0]):
            local.append({"key": k, "volume": vol, "gib": P._size_gib(o.get("size", ""))})
    return {"local": local, "cds": cds, "devices": devices}


def where(side, vmid) -> str:
    """The node the cluster says this VM is on now, "" when none lists it."""
    for r in side.api("GET", "/cluster/resources", params={"type": "vm"}) or []:
        if str(r.get("vmid")) == str(vmid) and r.get("type") == "qemu":
            return str(r.get("node") or "")
    return ""


def has_iso(side, volid: str) -> bool:
    sid = volid.split(":", 1)[0]
    try:
        return any(c.get("volid") == volid for c in
                   side.api("GET", f"/nodes/{side.node}/storage/{urllib.parse.quote(sid)}/content",
                            params={"content": "iso"}) or [])
    except VirtError:
        return False


def _cpu_flags(side, node: str) -> tuple[str, set] | None:
    try:
        ci = (side.api("GET", f"/nodes/{node}/status") or {}).get("cpuinfo") or {}
    except VirtError:
        return None
    return str(ci.get("model") or ""), set(str(ci.get("flags") or "").split())


# ── the check ──────────────────────────────────────────────────
def check(user, form: dict, src_conn: dict, src, facts: dict) -> dict:
    """Everything Proxmox would refuse, said before anything is touched.
    The plan has the shape vmmove.check returns, mode "cluster"."""
    problems, notes = [], []
    cfg = facts.get("config") or {}
    vmid, node, name = src.vmid, src.node, facts["name"]
    dst_node = P.node_ok(str(form.get("dst_node", "")))
    power = facts["power"]
    # a paused VM is migrated as it is, and stays paused on the other node (F120)
    online = power in ("running", "paused")
    if power == "paused":
        notes.append(f"it is paused: Proxmox moves it as it is, and it stays paused on {dst_node} until it is resumed")
    elif power not in ("running", "stopped"):
        problems.append(f"the VM is {power or 'in a state that could not be read'}: resume it, or power it off, "
                        "and it can be moved")
    if cfg.get("template"):
        problems.append("this is a template, not a VM")
    if cfg.get("lock"):
        problems.append(f"Proxmox has the VM locked ({cfg['lock']}): wait for that to finish")
    lay = layout(src, cfg)
    if lay["devices"]:
        problems.append(f"it uses devices of {node} that cannot move with it: {', '.join(lay['devices'])}")
    # snapshots: Proxmox cannot mirror a running VM's local disks that have them
    # (QemuMigrate: "online storage migration not possible if non-replicated
    # snapshot exists"), and a snapshot holding a local ISO cannot move at all
    try:
        snaps = [x.get("name") for x in src.api("GET", f"{src.base}/snapshot") or [] if x.get("name") != "current"]
    except VirtError:
        snaps = []
    if snaps and online and lay["local"]:
        problems.append(f"it has snapshots ({', '.join(snaps[:6])}), and Proxmox cannot copy a running VM's disks from "
                        f"{node}'s own storage while it has them: delete them, or power it off and move it")
    elif snaps and lay["local"]:
        notes.append(f"it has snapshots ({', '.join(snaps[:6])}): Proxmox copies a powered-off VM's disks with their "
                     "snapshots only where the storage can (ZFS, Ceph, qcow2 files); elsewhere it refuses, and the move "
                     "says why")
    for sn in snaps[:20]:
        try:
            scfg = src.api("GET", f"{src.base}/snapshot/{urllib.parse.quote(str(sn))}/config") or {}
        except VirtError:
            continue
        for cd in layout(src, scfg)["cds"]:
            problems.append(f"its snapshot {sn} holds {cd['volid'] or 'the host’s own drive'} in its CD drive "
                            f"({cd['key']}), from {node}'s own storage. A snapshot cannot be changed and Proxmox cannot "
                            "move that: delete the snapshot")
    # the new node
    try:
        members = {x.get("name"): x for x in src.api("GET", "/cluster/status") or [] if x.get("type") == "node"}
    except VirtError as e:
        members = {}
        notes.append(f"the cluster's nodes could not be read: {e}")
    if members and dst_node not in members:
        problems.append(f"{dst_node} is not a node of this cluster")
    elif members and not members[dst_node].get("online"):
        problems.append(f"{dst_node} is offline")
    dst = moveside.Pve(src_conn, dst_node)
    ch = dst.choices()
    try:
        vnets = [v.get("vnet") for v in src.api("GET", "/cluster/sdn/vnets") or []]
    except VirtError:
        vnets = []
    wanted = sorted({n["network"] for n in facts["nics"] if n["network"]})
    if not ch["networks"]:
        # Proxmox lists a bridge only to whoever may see it (SDN.Audit), and an
        # unreadable list is not a node without bridges
        if wanted:
            notes.append(f"{dst_node}'s bridges could not be read (EnvMap's token may need SDN.Audit): Proxmox keeps a "
                         f"VM's cards as they are, so {dst_node} needs {', '.join(wanted)}")
    else:
        try:
            here = src.choices()["networks"]
        except VirtError:
            here = []
        unseen = []
        for n in facts["nics"]:
            if not n["network"] or n["network"] in ch["networks"] or n["network"] in vnets:
                continue
            if n["network"] in here:
                problems.append(f"{n['key']} is on {n['network']}, which {dst_node} does not have. Proxmox keeps a "
                                f"VM's cards as they are, so {dst_node} needs a bridge of that name")
            else:
                unseen.append(n["network"])         # hidden from this token on both nodes: not known missing
        if unseen:
            notes.append(f"EnvMap's token cannot see {', '.join(sorted(set(unseen)))} on either node (it may need "
                         f"SDN.Audit): Proxmox keeps a VM's cards as they are, so {dst_node} needs "
                         + ("it" if len(set(unseen)) == 1 else "them"))
    store = str(form.get("storage", "")).strip()
    if lay["local"]:
        st = next((s for s in ch["storages"] if s["name"] == store), None)
        if not st:
            problems.append(f"choose the storage on {dst_node} its disks go to")
        else:
            need = sum(d["gib"] for d in lay["local"])
            if st.get("free_gib") is not None and st["free_gib"] < need + 1:
                problems.append(f"{store} on {dst_node} has {st['free_gib']} GiB free; the disks need {need:.1f} GiB")
    else:
        store = ""
    # a storage map is sent only when the disks go somewhere else than the storage
    # of the same name, which is also what asks for VM.Config.Disk (Qemu.pm)
    remap = bool(store) and any(d["volume"].split(":", 1)[0] != store for d in lay["local"])
    if online:
        try:
            room = dst.room()
            if room["free_mb"] and room["free_mb"] < facts["memory_mb"] + 512:
                problems.append(f"{dst_node} has {room['free_mb']} MB of memory free; the VM needs {facts['memory_mb']} MB")
        except VirtError as e:
            notes.append(f"{dst_node}'s free memory could not be read: {e}")
        # cpu: host hands the guest the node's processor as it is, and a running
        # system cannot give up a feature it found at start
        if str(cfg.get("cpu") or "").split(",")[0].replace("cputype=", "") == "host":
            a, b = _cpu_flags(src, node), _cpu_flags(src, dst_node)
            if a and b and a[1] and b[1]:
                lack = sorted(a[1] - b[1])
                if lack:
                    problems.append(
                        f"the VM runs with the processor type host, and {dst_node}'s processor ({b[0]}) does not have "
                        f"features of {node}'s ({a[0]}) that it may use: {', '.join(lack[:12])}"
                        + (f" and {len(lack) - 12} more" if len(lack) > 12 else "")
                        + ". A running system cannot give up processor features: power it off and move it, or give "
                        "it a processor type both nodes have (Hardware → Processors)")
            elif a is None or b is None:
                notes.append("the VM runs with the processor type host, and the two nodes' processors could not be "
                             "compared: a live move needs the same processor on both")
    try:
        ha = src.ha_managed()
    except VirtError:
        ha = False
    if ha and remap:
        problems.append("Proxmox HA manages this VM, and HA does not pass a storage choice on: choose "
                        + " or ".join(sorted({d["volume"].split(":", 1)[0] for d in lay["local"]}))
                        + ", where its disks are now, or take it out of HA for the move (Datacenter → HA)")
    if online:
        # a replicated running VM moves only to a node it is replicated to (Qemu.pm migrate_vm)
        try:
            jobs = [j for j in src.api("GET", "/cluster/replication") or [] if str(j.get("guest")) == str(vmid)]
        except VirtError:
            jobs = []
        if jobs and not any(j.get("target") == dst_node for j in jobs):
            problems.append(f"it is replicated to {', '.join(sorted({str(j.get('target')) for j in jobs}))}, and "
                            f"Proxmox moves a replicated running VM only to a node it is replicated to")
    # Proxmox's own answer, where the token may ask it
    try:
        pre = src.api("GET", f"{src.base}/migrate", params={"target": dst_node}) or {}
    except VirtError as e:
        pre = {}
        if "permission" not in str(e).lower():
            notes.append(f"Proxmox's own check could not be read: {e}")
    if pre:
        lr = [str(x) for x in pre.get("local_resources") or []]
        if lr and not lay["devices"]:
            problems.append(f"Proxmox says it uses devices of {node} that cannot move with it: {', '.join(lr)}")
        na = (pre.get("not_allowed_nodes") or {}).get(dst_node) or {}
        ours = {d["volume"].split(":", 1)[0] for d in lay["local"]} | {
            cd["volid"].split(":", 1)[0] for cd in lay["cds"] if cd["volid"]}
        gone = [s for s in na.get("unavailable_storages") or [] if s not in ours]
        if gone:
            problems.append(f"{dst_node} does not have the shared storage {', '.join(gone)} the VM's disks are on")
        if na.get("blocking-ha-resources"):
            problems.append(f"Proxmox HA rules keep it off {dst_node}: "
                            + ", ".join(str(r.get("sid", r)) if isinstance(r, dict) else str(r)
                                        for r in na["blocking-ha-resources"]))
    # the rights it takes
    wants = [(f"/vms/{vmid}", ("VM.Migrate",), "migrate it")]
    if lay["cds"]:
        wants.append((f"/vms/{vmid}", ("VM.Config.CDROM",), "empty its CD drive for the move"))
        for sid in sorted({cd["volid"].split(":", 1)[0] for cd in lay["cds"] if ":" in cd["volid"]}):
            # an ISO in a drive is checked against the storage it is on (Storage.pm check_volume_access)
            wants.append((f"/storage/{sid}", ("Datastore.Audit", "Datastore.AllocateSpace", "Datastore.Allocate"),
                          "put its ISO back in its CD drive"))
    if remap:
        wants.append((f"/vms/{vmid}", ("VM.Config.Disk",), f"put its disks on another storage ({store})"))
        wants.append((f"/storage/{store}", ("Datastore.AllocateSpace",), f"put its disks on {store}"))
    if ha:
        # HA runs the migration as a task of its own, which only Sys.Audit may read
        wants.append((f"/nodes/{node}", ("Sys.Audit",), "follow HA's migration task"))
    missing = rights(src, wants)
    if missing:
        problems.append(rights_problem(src_conn, missing))
    # what will happen, in words
    if online:
        notes.append(f"inside one Proxmox cluster: Proxmox's own live migration moves it while it runs. Its disks and "
                     f"memory are copied to {dst_node} and it switches over in a pause of milliseconds. Nothing runs "
                     f"inside the VM, so no guest agent is needed. It keeps its id ({vmid}), its MAC addresses and its "
                     "settings, and nothing of it is left on " + node)
    else:
        notes.append(f"powered off, inside one Proxmox cluster: Proxmox copies its disks to {dst_node} and moves it "
                     "there. It is not started, and it keeps its id ({}) and its settings".format(vmid))
    if lay["local"]:
        notes.append(f"its disks are on {node}'s own storage "
                     f"({', '.join(sorted({d['volume'].split(':', 1)[0] for d in lay['local']}))}): they are copied "
                     f"to {store or 'the storage you choose'} on {dst_node}")
    for cd in lay["cds"]:
        if cd["volid"]:
            back = has_iso(dst, cd["volid"])
            notes.append(f"its CD drive ({cd['key']}) holds {cd['volid']} from {node}'s own storage, which Proxmox "
                         "cannot move: EnvMap empties the drive for the move and "
                         + (f"puts the same ISO back in on {dst_node}, which has it" if back else
                            f"leaves it empty, as {dst_node} does not have that ISO"))
        else:
            notes.append(f"its CD drive ({cd['key']}) uses {node}'s own drive: it is emptied for the move")
    if ha:
        notes.append("Proxmox HA manages this VM: HA carries the migration out. Stopping HA's task needs Sys.Modify on "
                     f"/nodes/{node}")
    plan_src = {"conn": src_conn["id"], "conn_name": src_conn.get("name", ""), "flavor": "proxmox",
                "iso_storage": "", "helper_store": "", "node": node, "vm": str(vmid), "name": name,
                "power": power, "cpus": facts["cpus"], "memory_mb": facts["memory_mb"], "firmware": facts["firmware"],
                "disks": [{"key": str(d["key"]), "gib": d["gib"]} for d in facts["disks"]],
                "nics": [{"key": str(n["key"]), "mac": n["mac"], "network": n["network"]} for n in facts["nics"]],
                "os": "", "kernel": "", "road": "", "guest_at": "", "signin": "", "signin_refused": False,
                "production": bool(src_conn.get("production"))}
    plan_dst = {"conn": src_conn["id"], "conn_name": src_conn.get("name", ""), "flavor": "proxmox",
                "node": dst_node, "storage": store, "iso_storage": "", "road": "",
                "nets": [{"network": n["network"], "vlan": n.get("vlan", "")} for n in facts["nics"]],
                "production": bool(src_conn.get("production"))}
    return {"ok": not problems, "problems": problems, "notes": notes, "mode": "cluster", "ways": {},
            "src": plan_src, "dst": plan_dst, "transfer": {}, "cross": False, "facts": facts,
            "cluster": {"online": online, "local": [d["key"] for d in lay["local"]], "remap": remap,
                        "local_gib": round(sum(d["gib"] for d in lay["local"]), 1),
                        "cds": lay["cds"], "ha": ha, "vmid": str(vmid)}}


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


def run(job: dict) -> None:
    src = _src(job)
    c, b = job.get("cluster") or {}, job.setdefault("built", {})
    name, node, dst_node = job["src"]["name"], job["src"]["node"], job["dst"]["node"]
    vmmove.phase(job, "preparing", f"preparing: {name} on {node} → {dst_node}, by Proxmox's own migration")
    at = where(src, src.vmid)
    if at != node:
        raise MoveError(f"the VM is no longer on {node}" + (f": it is on {at}" if at else ""))
    cur = src.api("GET", f"{src.base}/status/current") or {}
    power = cur.get("status", "")
    if power not in ("running", "stopped"):
        raise MoveError(f"the VM is {power or 'in a state that could not be read'}")
    b["qmp_before"] = str(cur.get("qmpstatus") or "")
    online = power == "running"
    if online != bool(c.get("online")):
        vmmove.say(job, f"it is {power} now, so it is moved {'while it runs' if online else 'powered off'}")
    b["vm"] = str(src.vmid)
    b["online"] = online
    b.setdefault("cds_out", [])
    _keep(job)
    for cd in c.get("cds") or []:
        if _stopped_by(job["id"]):
            break
        src.set({cd["key"]: "none,media=cdrom"})
        b["cds_out"].append(cd)
        _keep(job)
        vmmove.say(job, f"CD drive {cd['key']} emptied for the move (it held {cd['volid'] or 'the node’s own drive'})")
    who = _stopped_by(job["id"])
    if who:
        raise MoveError(f"stopped by {who} before Proxmox started")
    data = {"target": dst_node}
    if online:
        data["online"] = 1
    if c.get("local"):
        data["with-local-disks"] = 1
        if c.get("remap"):
            data["targetstorage"] = job["dst"]["storage"]
    upid = src.api("POST", f"{src.base}/migrate", data)
    if not (isinstance(upid, str) and upid.startswith("UPID:")):
        raise MoveError("Proxmox did not start the migration")
    b["upid"], b["task_node"] = upid, upid.split(":")[1] or node
    _keep(job)
    vmmove.phase(job, "copying", f"Proxmox started the migration to {dst_node}"
                                 + (" while it runs" if online else ", powered off"))
    watch(job)


def _bytes(n: str, unit: str) -> int:
    try:
        return int(float(n) * UNIT.get(unit, 1))
    except ValueError:
        return 0


def _hear(job: dict, g: dict, text: str) -> None:
    """One line of the migration task's log: progress into `g`, and the lines
    worth keeping into the move's log. `g` is the watcher's own: a line said
    reloads the job from disk, which would drop progress kept on it."""
    # dd and the mirror write progress over itself with \r: the last state is the one that counts
    t = STAMP.sub("", text.replace("\r\n", "\n").split("\r")[-1].strip())
    if not t or t == "no content":
        return
    m = DD_LINE.match(t)
    if m:
        # a powered-off VM's disks, one after another, each counted from 0 again
        n = int(m.group(1))
        if n < g.get("dd_now", 0):
            g["dd_before"] = g.get("dd_before", 0) + g.get("dd_now", 0)
        g["dd_now"] = n
        total = g.get("total") or 0
        was = g.get("done", 0)
        g.update(step="disks", done=g.get("dd_before", 0) + n)
        if total and int(4 * g["done"] / total) != int(4 * was / total):
            vmmove.say(job, f"disks: {g['done'] / 1024 ** 3:.1f} GiB of {total / 1024 ** 3:.1f} GiB copied", "proxmox")
        return
    m = DISK_LINE.match(t)
    if m:
        key = m.group(1) or "disk"
        disks = g.setdefault("disks", {})
        was = disks.get(key, {}).get("pct", -1)
        pct = float(m.group(6))
        disks[key] = {"done": _bytes(m.group(2), m.group(3)), "total": _bytes(m.group(4), m.group(5)), "pct": pct}
        g.update(step="disks", done=sum(d["done"] for d in disks.values()),
                 total=sum(d["total"] for d in disks.values()))
        if was < 0 or int(pct // 25) != int(was // 25):         # every quarter, not every second
            vmmove.say(job, t, "proxmox")
        return
    m = MEM_LINE.search(t)
    if m:
        first = g.get("step") != "memory"
        g.update(step="memory", mem_done=_bytes(m.group(1), m.group(2)), mem_total=_bytes(m.group(3), m.group(4)))
        if first:
            vmmove.say(job, t, "proxmox")
        return
    if VOL_LINE.match(t) and g.get("offline"):
        # a powered-off VM: once its last volume is on the new node, the config moves next
        g["vols_done"] = g.get("vols_done", 0) + 1
        if g["vols_done"] >= int(g.get("vols") or 1):
            g["step"] = "switched"
    m = DOWN_LINE.search(t)
    if m:
        g["downtime_ms"] = int(m.group(1))
    if "migration status: completed" in t or "migration finished successfully" in t:
        g["step"] = "switched"
    if t.startswith("TASK OK"):
        return
    if REFUSED.search(t):
        b = job.setdefault("built", {})
        b["errors"] = (b.get("errors") or [])[-7:] + [t[:300]]
        vmmove.say(job, t, "error")
        return
    vmmove.say(job, t, "proxmox")


def _kind(upid: str) -> str:
    parts = str(upid).split(":")
    return parts[5] if len(parts) > 5 else ""


def _ha_task(src, job: dict, since: float, limit: float = 120) -> str:
    """HA carries a migration out as a task of its own, started on the node
    the VM is on once HA's manager takes the request: that task, or ""."""
    t0 = time.time()
    while time.time() - t0 < limit:
        try:
            for t in src.api("GET", f"/nodes/{job['src']['node']}/tasks",
                             params={"vmid": src.vmid, "typefilter": "qmigrate", "source": "all",
                                     "since": int(since) - 5}) or []:
                if t.get("type") == "qmigrate" and str(t.get("id")) == str(src.vmid):
                    return str(t.get("upid") or "")
        except VirtError:
            pass
        if where(src, src.vmid) == job["dst"]["node"]:
            return ""
        time.sleep(POLL * 2)
    return ""


def watch(job: dict) -> None:
    src = _src(job)
    g = dict(job.get("progress") or {})
    c = job.get("cluster") or {}
    if not (job.get("built") or {}).get("online"):
        g.setdefault("total", int(float(c.get("local_gib") or 0) * 1024 ** 3))   # dd says how much, not of how much
        g.update(offline=True, vols=len(c.get("local") or []) or 1)
    asked, quiet, told = False, None, False
    while True:
        b = job["built"]
        q = urllib.parse.quote(b["upid"], safe="")
        base = f"/nodes/{b.get('task_node') or job['src']['node']}/tasks/{q}"
        who = _stopped_by(job["id"])
        try:
            # the status first: a task that ended before its log is read has its whole log there
            st = src.api("GET", f"{base}/status") or {}
            lines = src.api("GET", f"{base}/log", params={"start": int(job.get("logpos") or 0), "limit": 500}) or []
            quiet = None
        except VirtError as e:
            quiet = quiet or time.time()
            if time.time() - quiet > QUIET and who:
                # nobody can tell what Proxmox is doing, and somebody asked to stop
                b["lost"] = True
                _keep(job)
                raise MoveError(f"Proxmox has not answered for {QUIET // 60} minutes ({e})") from None
            if time.time() - quiet > QUIET and not told:
                told = True
                vmmove.say(job, f"Proxmox has not answered for {QUIET // 60} minutes ({e}). The migration goes on "
                                "there whatever EnvMap hears; EnvMap keeps asking. Stop ends the move here", "error")
            time.sleep(POLL * 2)
            continue
        if len(lines) == 1 and str(lines[0].get("t") or "") == "no content":
            lines = []                      # an empty log's placeholder is not its first line
        for ln in lines:
            n = int(ln.get("n") or 0)
            if n <= int(job.get("logpos") or 0):
                continue
            job["logpos"] = n
            _hear(job, g, str(ln.get("t") or ""))
        vmmove.update(job, lambda cur: cur.update(progress=dict(g)))
        if who and not asked:
            asked = True
            if st.get("status") == "stopped":
                pass                            # it ended meanwhile: its own end is the answer
            elif g.get("step") in ("memory", "switched"):
                # from the memory copy on, a stop can reach Proxmox as it moves the VM's configuration and
                # resumes it on the new node, and leave it paused there: too late to stop it safely
                vmmove.say(job, f"{who} asked to stop, but Proxmox is already "
                                + ("switching it over" if g.get("step") == "switched" else "copying its memory")
                                + ": it is not stopped, and the move goes on")
            else:
                try:
                    src.api("DELETE", base)
                    vmmove.say(job, f"{who} stopped the move: Proxmox was asked to stop the migration")
                except VirtError as e:
                    vmmove.say(job, f"Proxmox would not stop the migration: {e}", "error")
        if st.get("status") != "stopped":
            time.sleep(POLL)
            continue
        if len(lines) >= 500:
            continue                        # the log has more than one read in it: the rest first
        if st.get("exitstatus") == "OK" and _kind(b["upid"]) == "hamigrate":
            # HA took the request; the migration itself is HA's own task
            vmmove.say(job, "Proxmox HA took the request; following its migration")
            ha = _ha_task(src, job, float(st.get("starttime") or time.time()))
            if ha:
                b.update(upid=ha, task_node=ha.split(":")[1] or job["src"]["node"])
                job["logpos"] = 0
                _keep(job)
                continue
            # its task could not be read: where the VM is says whether HA moved it
            t0 = time.time()
            while time.time() - t0 < HA_WAIT and where(src, src.vmid) != job["dst"]["node"]:
                time.sleep(POLL * 4)
            if where(src, src.vmid) != job["dst"]["node"]:
                b["lost"] = True
                _keep(job)
                raise MoveError(f"HA's migration task could not be read, and after {HA_WAIT // 60} minutes the VM is "
                                f"not on {job['dst']['node']}")
        if st.get("exitstatus") == "OK":
            finish(job)
            return
        raise MoveError(f"Proxmox: {reason(b.get('errors') or [], st.get('exitstatus'))}")


GENERIC = re.compile(r"^TASK ERROR|finished with problems|^aborting phase|^migrate_cancel")


def reason(errors: list, exitstatus=None) -> str:
    """The line that says what went wrong. Proxmox ends a failed migration on
    "TASK ERROR: migration problems", which names nothing; the cause is the
    first ERROR line before it."""
    for e in errors:
        e = e.strip()
        if not GENERIC.search(e.removeprefix("ERROR: ")):
            return e.removeprefix("ERROR: ")
    return str(exitstatus or "the migration failed")


def _cds_back(job: dict, side, on: str) -> None:
    b = job.get("built") or {}
    for cd in list(b.get("cds_out") or []):
        if on == job["dst"]["node"] and cd["volid"] and not has_iso(side, cd["volid"]):
            vmmove.say(job, f"CD drive {cd['key']} stays empty: {on} does not have {cd['volid']}")
        elif on == job["dst"]["node"] and not cd["volid"]:
            vmmove.say(job, f"CD drive {cd['key']} stays empty: it used {job['src']['node']}'s own drive")
        else:
            try:
                side.set({cd["key"]: cd["value"]})
                vmmove.say(job, f"CD drive {cd['key']} has {cd['volid'] or 'the node’s own drive'} in it again")
            except VirtError as e:
                vmmove.say(job, f"CD drive {cd['key']} could not be given {cd['volid']} again: {e}", "error")
        b["cds_out"].remove(cd)
        _keep(job)


def finish(job: dict, fault: str = "") -> None:
    conn = virtops.find_conn(job["src"]["conn"])
    name, dst_node = job["src"]["name"], job["dst"]["node"]
    vmmove.phase(job, "finishing", f"Proxmox has switched it over: checking {name} on {dst_node}")
    dst = moveside.Pve(conn, dst_node, job["src"]["vm"])
    at = where(dst, dst.vmid)
    if at != dst_node:
        raise MoveError(f"Proxmox said the migration ended, and the VM is on {at or 'no node'}, not on {dst_node}")
    cur = dst.api("GET", f"{dst.base}/status/current") or {}
    power, qmp = cur.get("status", ""), cur.get("qmpstatus", "")
    warn = ""
    if (job.get("built") or {}).get("online") and power != "running":
        warn = f"it is {power or 'not running'} on {dst_node}, and it was running"
    elif power == "running" and qmp and qmp != "running" and (job.get("built") or {}).get("qmp_before") in ("", "running", None):
        # "running" is the process; a VM Proxmox did not resume is paused inside it
        warn = f"it is {qmp} on {dst_node}: Proxmox did not resume it. Resume it there (Resume, or qm resume)"
    lock = (dst.config() or {}).get("lock")
    if lock:
        warn = (warn + "; " if warn else "") + f"Proxmox left it locked ({lock}) on {dst_node}"
    if warn:
        vmmove.say(job, warn, "error")
        fault = (fault + "; " if fault else "") + warn
    _cds_back(job, dst, dst_node)
    g = job.get("progress") or {}
    down = g.get("downtime_ms")
    text = (f"moved: {name} {'runs' if power == 'running' and qmp in ('', 'running') else 'is'} on {dst_node}"
            + (f", paused {down} ms at the switch" if down is not None and not warn else ""))
    if fault:
        vmmove.update(job, lambda c: c.update(why=fault[:900]))
        text += (f". {fault}" if fault == warn else f". Proxmox reported a fault after the switch ({fault}): look on "
                 f"{job['src']['node']} for what it could not remove")
    vmmove.phase(job, "done", text)


def after_failure(job: dict, why: str) -> None:
    """The migration did not happen, or ended in a fault. Proxmox leaves a VM
    it could not move running where it was; this finds out where it is."""
    job = vmmove.load(job["id"]) or job
    if job.get("state") in vmmove.DONE:
        return
    b = job.get("built") or {}
    if b.get("lost"):
        # nobody can tell what Proxmox did: nothing is touched, and nothing is claimed
        vmmove.update(job, lambda c: c.update(why=why[:900]))
        vmmove.phase(job, "failed", f"no longer followed: {why}. EnvMap did not stop it and changed nothing; look at "
                                    f"{job['src']['name']} in Proxmox, on {job['src']['node']} and {job['dst']['node']}")
        return
    try:
        src = _src(job)
        if b.get("upid") and int(b.get("refollowed") or 0) < 3:
            # something here failed while Proxmox may still be migrating: its task decides, not this
            st = src.api("GET", f"/nodes/{b.get('task_node') or job['src']['node']}/tasks/"
                                f"{urllib.parse.quote(b['upid'], safe='')}/status") or {}
            if st.get("status") == "running":
                b["refollowed"] = int(b.get("refollowed") or 0) + 1
                _keep(job)
                vmmove.say(job, f"{why}; Proxmox is still migrating it, so it is followed again", "error")
                try:
                    watch(job)
                    return
                except Exception as e:                         # noqa: BLE001
                    return after_failure(job, str(e))
        at = where(src, src.vmid)
    except VirtError as e:
        vmmove.say(job, f"where the VM is now could not be read: {e}", "error")
        vmmove.update(job, lambda c: c.update(why=why[:900]))
        vmmove.phase(job, "failed", f"not moved, as far as can be told: {why}. Where it is now could not be read")
        return
    if at == job["dst"]["node"]:
        # the switch happened; what failed came after it (removing the old disks)
        try:
            finish(job, fault=why)
        except VirtError as e:
            vmmove.phase(job, "failed", f"{why}; then: {e}")
        return
    if at == job["src"]["node"]:
        _cds_back(job, src, at)
    who = str(job.get("cancel") or "")
    started = bool((job.get("built") or {}).get("upid"))
    reason = f"stopped by {who}" if who else why
    vmmove.update(job, lambda c: c.update(why=reason[:900]))
    vmmove.phase(job, "undone" if started and at == job["src"]["node"] else "failed",
                 f"not moved: {reason}. " + (f"It carries on on {at}" if at else "No node lists it now: look in Proxmox"))


def cancel(user, jid: str) -> dict:
    """Stop a migration under way: Proxmox stops it and the VM carries on
    where it was."""
    job = vmmove.load(jid)
    if not job or job.get("mode") != "cluster":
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
    """After EnvMap restarted: Proxmox went on with it meanwhile, so it is
    followed again from where its log was read to."""
    job = vmmove.load(jid)
    try:
        if not (job.get("built") or {}).get("upid"):
            raise MoveError("EnvMap restarted before Proxmox was asked to migrate it")
        if job.get("state") == "finishing":
            finish(job)
        else:
            watch(job)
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
