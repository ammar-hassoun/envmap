"""A fake Proxmox node that moves a VM's disks to another of its storages the
way a real one does, for tests/test_pvestore.py.

What it holds to, measured on a real Proxmox VE 9.1 node on 11 December 2026
(the lab's nested node, a Debian 12 VM with two disks and an openSUSE VM with
a snapshot, local-lvm ↔ local, running and powered off, and stopped halfway):

  - POST .../move_disk answers with a task at once; the work is the task's.
    Running, its log reads "drive mirror is starting for drive-scsi1", then
    "mirror-scsi1: transferred 0.0 B of 2.0 GiB (0.00%) in 0s" lines, then
    "all 'mirror' jobs are ready", "Completing block job...", "Completed
    successfully.", "mirror-job finished". Powered off, "transferred 0.0 B of
    16.0 GiB (0.00%)" lines with no drive name.
  - then "removing source volume '…' after successful copy" when delete=1,
    or "adding source volume '…' as 'unused0' to config" when not; with
    snapshots, "moving disk with snapshots, snapshots will not be moved!".
  - stopped (the task deleted): running, "mirror-scsi0: Cancelling block job",
    "WARN: mirror-scsi0: Operation canceled (io-status: ok)", "mirror-scsi0:
    Done.", "TASK ERROR: storage migration failed: block job (mirror) error:
    interrupted by signal"; powered off, the half-made copy removed, then
    "TASK ERROR: storage migration failed: copy failed: command
    '/usr/bin/qemu-img convert …' failed: interrupted by signal". Either
    way the disk stays where it was, whole, and the VM's configuration names it.
  - rights: VM.Config.Disk on the VM, Datastore.AllocateSpace on the target
    storage (and on the old one, to remove the old disk).
  - a TPM state is refused while the VM runs: "TASK ERROR: storage migration
    failed: cannot move TPM state while VM is running"; powered off it is
    copied like a disk. A cloud-init drive (listed "media=cdrom") is copied,
    running or not, with no progress lines; a CD holding an ISO is not a disk.

The "no room" fault (move_fault = "full") is modelled, not measured: the
check refuses a storage without room before Proxmox is asked, so what
qemu-img says then is written here as qemu-img words it.
"""
from __future__ import annotations

import time
import urllib.parse

from _fake_pve import FakePve
from _fake_pve_migrate import MigrateMixin

GiB = 1024 ** 3


class StoreMixin(MigrateMixin):

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.storage["fast-nvme"] = {"type": "lvmthin", "content": "images,rootdir", "total": 2000 * GiB,
                                     "used": 200 * GiB}
        self.storage["small-nfs"] = {"type": "nfs", "content": "images", "total": 50 * GiB, "used": 45 * GiB}
        self.move_posts: list = []
        self.move_fault = ""                 # "", "full" (the target fills halfway)

    def _vol_size(self, cfg_value: str) -> float:
        for part in str(cfg_value).split(","):
            if part.startswith("size="):
                s = part[5:]
                return float(s[:-1]) * (1024 if s.endswith("T") else 1 if s.endswith("G") else 1 / 1024)
        return 1.0

    def _move_lines(self, vmid: int, key: str, store: str, online: bool, delete: bool) -> tuple[list, list]:
        g = self.guests[vmid]
        old = str(g["config"][key]).split(",")[0]
        src_store = old.split(":", 1)[0]
        gib = self._vol_size(g["config"][key])
        target = f"{store}:vm-{vmid}-disk-{len([k for k in g['config'] if k[:4] in ('scsi', 'sata', 'virt')]) + 7}"
        out = [f"copying volume '{old}' from current storage '{src_store}' to target storage '{store}'"]
        if g["snapshots"]:
            out.append("moving disk with snapshots, snapshots will not be moved!")
        out += [f"create full clone of drive {key} ({old})", f"allocated target volume '{target}'"]
        steps = 4 * self.slow
        if key == "tpmstate0" and online:
            return out[:1] + ["TASK ERROR: storage migration failed: cannot move TPM state while VM is running"], []
        if "cloudinit" in old:
            steps = -1                                # a cloud-init drive is copied without progress lines
            cancel = []
        if online and steps >= 0:
            out.append(f"drive mirror is starting for drive-{key}")
            for i in range(steps + 1):
                done = gib * i / steps
                out.append(f"mirror-{key}: transferred {done:.1f} GiB of {gib:.1f} GiB ({100 * i / steps:.2f}%) in {i}s"
                           + (", ready" if i == steps else ""))
            out += ["all 'mirror' jobs are ready", f"mirror-{key}: Completing block job...",
                    f"mirror-{key}: Completed successfully.", f"mirror-{key}: mirror-job finished"]
            cancel = [f"mirror-{key}: Cancelling block job", f"WARN: mirror-{key}: Operation canceled (io-status: ok)",
                      f"mirror-{key}: Done.",
                      "TASK ERROR: storage migration failed: block job (mirror) error: interrupted by signal"]
        elif steps >= 0:
            for i in range(steps + 1):
                out.append(f"transferred {gib * i / steps:.1f} GiB of {gib:.1f} GiB ({100 * i / steps:.2f}%)")
            cancel = [f'Logical volume "{target.split(":")[1]}" successfully removed.',
                      "TASK ERROR: storage migration failed: copy failed: command '/usr/bin/qemu-img convert -p -n "
                      f"-f raw -O raw -- {old} {target}' failed: interrupted by signal"]
        if self.move_fault == "full":
            cut = next(i for i, x in enumerate(out) if "(50.00%)" in x)
            out = out[:cut + 1] + [f"qemu-img: error while writing at byte {int(gib * GiB / 2)}: No space left on device",
                                   "TASK ERROR: storage migration failed: copy failed: command '/usr/bin/qemu-img "
                                   "convert' failed: exit code 1"]
            return out, cancel
        out.append("SWITCH")
        out.append(f"removing source volume '{old}' after successful copy" if delete and not g["snapshots"]
                   else f"adding source volume '{old}' as 'unused0' to config")
        out.append("TASK OK")
        return out, cancel

    def _state(self, upid: str) -> dict:
        m = self.migrations[upid]
        if m.get("kind") != "move":
            return super()._state(upid)
        if m.get("ended"):
            return m
        shown = max(0, int((time.time() - m["t0"] - self.lag) / self.step))
        if m.get("killed"):
            m.update(ended=True, ok=False, lines=m["lines"][:m["at"]] + m["cancel"])
            return m
        m["at"] = min(shown, len(m["lines"]))
        if "SWITCH" in m["lines"][:m["at"]] and not m.get("switched"):
            m["switched"] = True
            cfg = self.guests[m["vmid"]]["config"]
            old = str(cfg[m["key"]]).split(",")[0]
            cfg[m["key"]] = str(cfg[m["key"]]).replace(old, m["target"], 1)
            if not m["delete"] or self.guests[m["vmid"]]["snapshots"]:
                n = next(i for i in range(256) if f"unused{i}" not in cfg)
                cfg[f"unused{n}"] = old
        if m["at"] >= len(m["lines"]):
            m.update(ended=True, ok=m["lines"][-1] == "TASK OK")
        return m

    def route(self, m, path, p, raw, headers):
        code, body = super().route(m, path, p, raw, headers)
        parts = [x for x in path.split("/") if x]
        if len(parts) == 5 and parts[2] == "tasks" and parts[4] == "status" and isinstance(body, dict):
            mv = self.migrations.get(urllib.parse.unquote(parts[3])) or {}
            if mv.get("kind") == "move" and mv.get("ended") and not mv.get("ok"):
                # a failed task's exit status is its error, as Proxmox writes it
                last = next((x for x in reversed(mv["lines"]) if x.startswith("TASK ERROR: ")), "")
                body = {**body, "exitstatus": last[len("TASK ERROR: "):] or "unexpected status"}
        return code, body

    def guest(self, m, node, kind, vmid, rest, p):
        if rest == ["move_disk"] and m == "POST":
            g = self._g(vmid)
            self.move_posts.append(dict(p))
            key, store = p.get("disk", ""), p.get("storage", "")
            if not self.may(f"/vms/{vmid}", "VM.Config.Disk"):
                return 403, {"data": None, "message": f"Permission check failed (/vms/{vmid}, VM.Config.Disk)"}
            if not self.may(f"/storage/{store}", "Datastore.AllocateSpace"):
                return 403, {"data": None, "message": f"Permission check failed (/storage/{store}, Datastore.AllocateSpace)"}
            if g["config"].get("lock"):
                return 500, {"data": None, "message": f"VM is locked ({g['config']['lock']})"}
            if key not in g["config"]:
                return 500, {"data": None, "message": f"disk '{key}' does not exist"}
            if "media=cdrom" in str(g["config"][key]) and "cloudinit" not in str(g["config"][key]):
                return 500, {"data": None, "message": "you can't move a cdrom"}
            if str(g["config"][key]).split(":", 1)[0] == store:
                return 500, {"data": None, "message": "you can't move to the same storage with same format"}
            lines, cancel = self._move_lines(vmid, key, store, g["status"] == "running", str(p.get("delete", "0")) == "1")
            u = self.upid(node, "qmmove", vmid)
            # a refused disk (a running VM's TPM state) has no target: its task fails at once, as a real one does
            target = next((x.split("'")[1] for x in lines if x.startswith("allocated target volume")), "")
            self.migrations[u] = {"kind": "move", "vmid": vmid, "key": key, "target": target, "t0": time.time(),
                                  "lines": lines, "cancel": cancel, "at": 0, "delete": str(p.get("delete", "0")) == "1"}
            return 200, u
        return super().guest(m, node, kind, vmid, rest, p)


class StorePve(StoreMixin, FakePve):
    pass
