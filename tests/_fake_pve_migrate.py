"""A fake Proxmox cluster that migrates VMs between its nodes the way a real
one does, for tests/test_pvemigrate.py.

What it holds to, from Proxmox VE 8 and 9 (qemu-server's migrate API and
QemuMigrate, and the logs of real migrations):

  - POST .../migrate answers with a task at once; the work is the task's.
    Its log grows while it runs: the disks mirrored with "transferred … of …
    (n%)" lines, then the memory in "migration active" lines, then the
    downtime, then "migration finished successfully", then TASK OK.
  - rights: VM.Migrate on the VM, Datastore.AllocateSpace on the target
    storage; refused with "Permission check failed (path, privilege)".
  - a disk on the node's own storage needs with-local-disks; a CD drive
    holding an ISO of the node's own storage is refused outright.
  - a failed or stopped migration leaves the VM running where it was; a
    fault after the switch (removing the old disks) leaves it moved, with the
    task in error.
  - an HA-managed VM: the API's task (hamigrate) only hands the request to
    HA; the migration is a second task, by root@pam, on the VM's node.
"""
from __future__ import annotations

import time
import urllib.parse

from _fake_pve import FakePve

GiB = 1024 ** 3
VM_PRIVS = {"VM.Migrate", "VM.Config.CDROM", "VM.Audit"}
DS_PRIVS = {"Datastore.AllocateSpace", "Datastore.Audit"}


class MigrateMixin:
    """The cluster's routes and its migrations, on top of any stand-in Proxmox
    (the plain one, or the one whose guests answer an agent)."""

    def __init__(self, *a, step: float = 0.04, **k):
        super().__init__(*a, **k)
        self.step = step                     # seconds between two lines of a migration's log
        self.read_only = False               # the token holds *.Audit only, as the dev token did
        self.no_space = False                # it may not allocate on the target storage
        self.fault = ""                      # "", "mid" (fails while copying), "after" (after the switch)
        self.slow = 1                        # more progress lines, for a stop to land in
        self.ha: list = []
        self.flags = {"pve-01": "fpu sse sse2 avx avx2 avx512f", "pve-02": "fpu sse sse2 avx avx2 avx512f"}
        self.bridges = {"pve-01": ["vmbr0"], "pve-02": ["vmbr0"]}
        self.storage["ceph-vm"] = {"type": "rbd", "content": "images", "total": 9000 * GiB,
                                   "used": 3000 * GiB, "shared": 1}
        self.migrations: dict = {}           # upid -> its timeline
        self.posts: list = []                # every migrate request, as sent
        self.no_disk_cfg = False             # it lacks VM.Config.Disk (a storage map asks for it)
        self.no_sys_audit = False            # it may not read other users' tasks on a node
        self.pool_rights = False             # its rights come from a pool: Proxmox flags them 0
        self.memfree_low = False             # MemFree near zero, as page cache makes it; MemAvailable large
        self.replication: list = []          # /cluster/replication jobs
        self.down = False                    # nothing answers
        self.lag = 0.0                       # a migration's first line comes this long after its task
        self.log_after_status = False        # the log shows no more than the last status call saw
        self.linger = 0                      # lines after "migration status: completed", before the end
        self.left_paused = False             # the resume on the new node did not happen
        self.mem_lines = 0                   # more "migration active" lines: a longer memory copy
        self.no_iso_read = False             # it may not read the ISO storage

    # ── rights ──────────────────────────────────────────────
    def privs(self, path: str) -> dict:
        if self.read_only:
            return {"Datastore.Audit": 1, "SDN.Audit": 1, "VM.GuestAgent.Audit": 1}
        got = set(VM_PRIVS) | ({"Datastore.Audit"} if self.no_space else set(DS_PRIVS)) | {"VM.Config.Disk"}
        if self.no_disk_cfg:
            got.discard("VM.Config.Disk")
        if not self.no_sys_audit:
            got |= {"Sys.Audit"}
        if self.no_iso_read and path == "/storage/local":
            got -= {"Datastore.Audit", "Datastore.AllocateSpace"}
        # the value is the propagate flag (AccessControl.pm); a right from a pool always reads 0
        return {p: 0 if self.pool_rights else 1 for p in got}

    def may(self, path: str, priv: str) -> bool:
        return priv in self.privs(path)

    # ── a migration's log, as Proxmox writes it ─────────────────
    def timeline(self, vmid: int, src: str, dst: str, online: bool, local: list, ha: bool) -> list:
        g = self.guests[vmid]
        stamp = "2026-11-30 10:12:{:02d} "
        out = [stamp.format(0) + f"starting migration of VM {vmid} to node '{dst}' (10.20.0.12)"]
        for v in local:
            out.append(stamp.format(0) + f"found local disk '{v}' (attached)")
        if online:
            out += [stamp.format(1) + f"starting VM {vmid} on remote node '{dst}'",
                    stamp.format(1) + "starting storage migration"]
            for i, v in enumerate(local):
                size = 64.0 if "disk-0" in v else 0.004
                out.append(f"drive mirror is starting for drive-scsi{i}")
                n = 4 * self.slow
                for k in range(n + 1):
                    done = size * k / n
                    out.append(f"drive-scsi{i}: transferred {done:.1f} GiB of {size:.1f} GiB ({100 * k / n:.2f}%) in {k}s")
            out += ["all 'mirror' jobs are ready", stamp.format(3) + "starting online/live migration on "
                    f"unix:/run/qemu-server/{vmid}.migrate", stamp.format(3) + "migration downtime limit: 100 ms"]
            mem = g["config"]["memory"] / 1024
            for k in range(1, 4 + self.mem_lines):
                out.append(stamp.format(4) + f"migration active, transferred {mem * min(k, 3) / 4:.1f} GiB of {mem:.1f} GiB "
                                             "VM-state, 1.1 GiB/s")
            out.append(stamp.format(5) + "average migration speed: 2.1 GiB/s - downtime 48 ms")
            out += [stamp.format(5) + "migration status: completed"] + ["drive-scsi0: Completing block job..."] * (
                1 + self.linger) + ["drive-scsi0: Completed successfully."]
        else:
            # a powered-off VM's disks are copied with dd status=progress, one volume after another
            for v in local:
                size = (64 if "disk-0" in v else 1) * GiB
                out.append(stamp.format(1) + f"copying local disk '{v}' to '{dst}'")
                for k in range(1, 5):
                    n = size * k // 4
                    out.append(f"{n} bytes ({n / 1e9:.1f} GB, {n / GiB:.1f} GiB) copied, {k} s, 1.1 GB/s")
                out.append(stamp.format(2) + f"volume '{v}' is '{v}' on the target")
            out += ["moving the configuration"] * self.linger
        out.append("SWITCH")                                   # the VM is on the new node from here
        if self.fault == "after":
            out += [stamp.format(6) + f"ERROR: removing local copy of '{local[0]}' failed - lvremove: "
                    "Logical volume is used", "TASK ERROR: migration problems"]
        else:
            out += [stamp.format(6) + "migration finished successfully (duration 00:00:06)", "TASK OK"]
        if self.fault == "mid":
            cut = next(i for i, x in enumerate(out) if "50.00%" in x or "(50.00%)" in x)
            out = out[:cut] + [stamp.format(2) + "drive-scsi0: Cancelling block job",
                               stamp.format(2) + "ERROR: online migrate failure - block job (mirror) error: "
                                                 "drive-scsi0: 'mirror' has been cancelled",
                               stamp.format(2) + "aborting phase 2 - cleanup resources",
                               stamp.format(2) + "ERROR: migration finished with problems (duration 00:00:02)",
                               "TASK ERROR: migration problems"]
        return out

    def _state(self, upid: str) -> dict:
        m = self.migrations[upid]
        if m.get("ended"):
            return m
        shown = max(0, int((time.time() - m["t0"] - self.lag) / self.step))
        if m.get("killed"):
            m.update(ended=True, ok=False, lines=m["lines"][:m["at"]] + [
                "migrate_cancel", "ERROR: online migrate failure - interrupted by signal",
                "aborting phase 2 - cleanup resources", "TASK ERROR: interrupted by signal"])
            return m
        m["at"] = min(shown, len(m["lines"]))
        if m.get("burst") is not None and shown < len(m["lines"]):
            # a failed migration's cause and cleanup are written in one go, as it ends
            m["at"] = min(m["at"], m["burst"])
        if "SWITCH" in m["lines"][:m["at"]] and not m.get("switched"):
            m["switched"] = True
            g = self.guests[m["vmid"]]
            g["node"] = m["dst"]
            if self.left_paused:
                g["qmp"] = "paused"
            for k, v in list(g["config"].items()):
                vol = str(v).split(",")[0]
                if vol in m["local"] and m.get("target"):
                    g["config"][k] = str(v).replace(vol.split(":")[0] + ":", m["target"] + ":", 1)
        if m["at"] >= len(m["lines"]):
            m.update(ended=True, ok=m["lines"][-1] == "TASK OK")
        return m

    # ── routes ──────────────────────────────────────────────
    def route(self, m, path, p, raw, headers):
        parts = [x for x in path.split("/") if x]
        if self.down:
            return 595, {"data": None, "message": "Connection refused"}
        if path == "/cluster/replication":
            return 200, list(self.replication)
        if path == "/access/permissions":
            return 200, {p.get("path", "/"): self.privs(p.get("path", "/"))}
        if path == "/cluster/status":
            return 200, [{"type": "cluster", "name": "lab", "nodes": len(self.nodes)}] + [
                {"type": "node", "name": n, "online": 1, "ip": f"10.20.0.{11 + i}"} for i, n in enumerate(self.nodes)]
        if path == "/cluster/resources":
            return 200, [{"vmid": i, "node": g["node"], "type": g["kind"], "status": g["status"],
                          "name": g["config"].get("name") or g["config"].get("hostname")} for i, g in self.guests.items()]
        if path == "/cluster/sdn/vnets":
            return 200, []
        if path == "/cluster/ha/resources":
            return 200, [{"sid": f"vm:{v}", "state": "started"} for v in self.ha]
        if len(parts) >= 3 and parts[0] == "nodes":
            node, rest = parts[1], parts[2:]
            if rest == ["storage"]:
                return 200, [{"storage": s, "type": v["type"], "content": v["content"], "total": v["total"],
                              "used": v["used"], "avail": v["total"] - v["used"], "active": 1, "enabled": 1,
                              "shared": v.get("shared", 0)} for s, v in self.storage.items()]
            if rest == ["network"]:
                return 200, [{"iface": b, "type": "bridge", "active": 1} for b in self.bridges.get(node, [])]
            if rest == ["status"] and m == "GET":
                code, st = super().route(m, path, p, raw, headers)
                st["cpuinfo"]["model"] = "Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz"
                st["cpuinfo"]["flags"] = self.flags.get(node, "")
                st["memory"]["available"] = st["memory"]["free"]
                if self.memfree_low:
                    st["memory"]["free"] = 96 * 1024 * 1024
                return code, st
            if rest == ["tasks"] and m == "GET":
                out = []
                for u, t in list(self.tasks.items())[::-1]:
                    if t["node"] != node or (p.get("typefilter") and t["type"] != p["typefilter"]):
                        continue
                    if p.get("vmid") and str(t["id"]) != str(p["vmid"]):
                        continue
                    if self.no_sys_audit and t.get("user") == "root@pam":
                        continue                            # another user's task: listed only with Sys.Audit
                    out.append({"upid": u, "type": t["type"], "id": t["id"], "user": t.get("user", "root@pam!envmap"),
                                "starttime": t["time"]})
                return 200, out
            if len(rest) >= 2 and rest[0] == "tasks":
                upid = urllib.parse.unquote(rest[1])
                if upid in self.migrations:
                    mig = self._state(upid)
                    if self.no_sys_audit and self.tasks.get(upid, {}).get("user") == "root@pam":
                        return 403, {"data": None, "message": f"Permission check failed (/nodes/{node}, Sys.Audit)"}
                    if len(rest) == 2 and m == "DELETE":
                        mig["killed"] = True
                        return 200, None
                    if rest[2:] == ["status"]:
                        mig["seen"] = mig["at"] if not mig.get("ended") else len(mig["lines"])
                        return 200, {"status": "stopped" if mig.get("ended") else "running",
                                     "exitstatus": ("OK" if mig.get("ok") else "migration problems")
                                     if mig.get("ended") else None, "type": "qmigrate",
                                     "id": str(mig["vmid"]), "starttime": int(mig["t0"])}
                    if rest[2:] == ["log"]:
                        upto = mig["at"] if not mig.get("ended") else len(mig["lines"])
                        if self.log_after_status:
                            upto = min(upto, mig.get("seen", 0))
                        lines = [x for x in mig["lines"][:upto] if x != "SWITCH"]
                        start, limit = int(p.get("start", 0)), int(p.get("limit", 50))
                        if not lines:
                            return 200, [{"n": 1, "t": "no content"}]          # Tools.pm dump_logfile
                        return 200, [{"n": i + 1, "t": t} for i, t in enumerate(lines)][start:start + limit]
                if len(rest) == 3 and rest[2] == "log" and upid in self.tasks:
                    return 200, [{"n": 1, "t": "TASK OK"}]
        return super().route(m, path, p, raw, headers)

    def guest(self, m, node, kind, vmid, rest, p):
        g = self._g(vmid)
        if rest == ["status", "current"] and g.get("qmp"):
            code, cur = super().guest(m, node, kind, vmid, rest, p)
            return code, {**cur, "qmpstatus": g["qmp"]}
        if len(rest) == 3 and rest[0] == "snapshot" and rest[2] == "config":
            snap = next((x for x in g["snapshots"] if x["name"] == rest[1]), None)
            if snap is None:
                raise KeyError(f"snapshot {rest[1]}")
            return 200, snap.get("config") or {}
        if rest == ["migrate"]:
            if not self.may(f"/vms/{vmid}", "VM.Migrate"):
                return 403, {"data": None, "message": f"Permission check failed (/vms/{vmid}, VM.Migrate)"}
            local = [str(v).split(",")[0] for k, v in sorted(g["config"].items())
                     if (k[:4] in ("scsi", "sata", "virt") or k.startswith(("ide", "efidisk", "unused")))
                     and "media=cdrom" not in str(v) and ":" in str(v)
                     and not self.storage.get(str(v).split(":")[0], {}).get("shared")]
            cds = [k for k, v in g["config"].items() if "media=cdrom" in str(v) and str(v).split(",")[0] not in ("none", "")
                   and not self.storage.get(str(v).split(":")[0], {}).get("shared")]
            if m == "GET":
                return 200, {"running": g["status"] == "running",
                             "allowed_nodes": [n for n in self.nodes if n != node], "not_allowed_nodes": {},
                             "local_disks": [{"volid": v, "drivename": "scsi0"} for v in local],
                             "local_resources": [k for k in g["config"] if k.startswith("hostpci")]}
            self.posts.append(dict(p))
            target = p.get("targetstorage", "")
            if target and not self.may(f"/vms/{vmid}", "VM.Config.Disk"):
                return 403, {"data": None, "message": f"Permission check failed (/vms/{vmid}, VM.Config.Disk)"}
            if target and not self.may(f"/storage/{target}", "Datastore.AllocateSpace"):
                return 403, {"data": None, "message": f"Permission check failed (/storage/{target}, Datastore.AllocateSpace)"}
            if vmid in self.ha:
                # HA takes the request; its own task does the migration, a moment later
                u = self.upid(node, "hamigrate", vmid)
                self.tasks[u]["user"] = "root@pam!envmap"
                real = self.upid(node, "qmigrate", vmid)
                self.tasks[real]["user"] = "root@pam"
                self._begin(real, vmid, node, p, local, cds)
                return 200, u
            u = self.upid(node, "qmigrate", vmid)
            self._begin(u, vmid, node, p, local, cds)
            return 200, u
        return super().guest(m, node, kind, vmid, rest, p)

    def _begin(self, u, vmid, node, p, local, cds):
        g = self.guests[vmid]
        online = str(p.get("online", "0")) == "1"
        refused = ""
        if online and g["status"] != "running":
            online = False                      # Proxmox warns and migrates it offline
        if cds:
            refused = "can't migrate local cdrom drive (referencing local storage)"
        elif local and str(p.get("with-local-disks", "0")) != "1":
            refused = f"can't migrate local disk '{local[0]}': use --with-local-disks"
        lines = (["ERROR: migration aborted (duration 00:00:00): " + refused, "TASK ERROR: migration aborted"]
                 if refused else self.timeline(vmid, node, p["target"], online, local, False))
        burst = next((i for i, x in enumerate(lines) if "Cancelling block job" in x), None)
        self.migrations[u] = {"vmid": vmid, "src": node, "dst": p["target"], "t0": time.time(), "burst": burst,
                              "lines": lines, "at": 0, "local": local, "target": p.get("targetstorage", "")}


class MigratePve(MigrateMixin, FakePve):
    pass
