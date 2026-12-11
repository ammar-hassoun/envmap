#!/usr/bin/env python3
"""EnvMap Move: the receiver CD, the new VM's configuration, the checks, and a
whole move through EnvMap's own routes against a fake Proxmox whose guests
answer a guest agent and run a simulated engine.

Asked for on 26 November 2026 ("in one click I should be able to transfer the
VM"). The engine itself is tested in the lab (reports/vm-move); this holds
what EnvMap does around it:

  1. the ISO 9660 writer reads back: files, El Torito catalog, ISOLINUX's
     boot information table; the cpio archive reads back
  2. the receiver CD carries the engine, the drivers in order and the move's
     settings; envmove-core is the binary built from core.c (hashes recorded)
  3. the new VM's configuration, Proxmox and ESXi, from either kind of source:
     same disks and cards with their own addresses, a transfer card, the CD
     first, Secure Boot off, nothing secret copied
  4. what the guest must offer, and the transfer addresses
  5. a move from start to end: refused without Administer on both sides,
     checked, started, followed through the freeze to the arrival, finished
     (CD out, transfer cards out, names, the old VM kept from starting), audited
  6. a move the guest calls off (thawed): everything built for it removed
  7. the pages

    ./.venv/bin/python tests/test_vmmove.py
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import subprocess
import io
import json
import os
import pathlib
import re
import struct
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

import _sandbox                                                # noqa: E402
os.environ["PORTAL_DATA_DIR"] = _sandbox.data_dir("vmmove-test-")
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
PARTS = pathlib.Path(tempfile.mkdtemp(prefix="vmmove-parts-"))
os.environ["PORTAL_ENVMOVE_DIR"] = str(PARTS)

from fastapi.testclient import TestClient                      # noqa: E402

from _fake_pve_agent import AgentPve                           # noqa: E402
from app import auth, db, moveiso, moveside, rbac, store, virt, vmmove   # noqa: E402
from app import main as portal                                # noqa: E402

bad = 0
PW = "Moves-Are-Checked-Twice-42"
ENGINE = b"\x7fELF" + b"fake envmove engine " * 4000
CORE_C = "c0d8c1b6c3e5c0f0"         # replaced below by the real hashes


def check(what: str, cond) -> None:
    global bad
    if not cond:
        bad += 1
        print(f"  FAIL {what}")


# ── a reader for what the writer wrote ─────────────────────────
def iso_files(img: bytes) -> dict:
    S = 2048
    pvd = img[16 * S:17 * S]
    assert pvd[1:6] == b"CD001"
    root = pvd[156:156 + 34]

    def rec(b):
        lba, size, flags, nl = struct.unpack_from("<I", b, 2)[0], struct.unpack_from("<I", b, 10)[0], b[25], b[32]
        return lba, size, flags, b[33:33 + nl]

    out = {}

    def walk(lba, size, prefix):
        data = img[lba * S:lba * S + size]
        pos = 0
        while pos < len(data):
            ln = data[pos]
            if ln == 0:
                pos = (pos // S + 1) * S
                continue
            l2, sz, flags, name = rec(data[pos:pos + ln])
            pos += ln
            if name in (b"\x00", b"\x01"):
                continue
            n = name.decode().split(";")[0].rstrip(".")
            if flags & 2:
                walk(l2, sz, prefix + n + "/")
            else:
                out[prefix + n] = img[l2 * S:l2 * S + sz]
    l0, s0, _, _ = rec(root)
    walk(l0, s0, "")
    return out


def cpio_files(data: bytes) -> list:
    out, pos = [], 0
    while pos < len(data):
        h = data[pos:pos + 110]
        if h[:6] != b"070701":
            break
        f = [int(h[6 + 8 * i:14 + 8 * i], 16) for i in range(13)]
        mode, size, nlen = f[1], f[6], f[11]
        pos += 110
        name = data[pos:pos + nlen - 1].decode()
        pos += nlen
        pos += (-pos) % 4
        body = data[pos:pos + size]
        pos += size
        pos += (-pos) % 4
        if name == "TRAILER!!!":
            break
        out.append((name, mode, body))
    return out


def test_iso() -> None:
    files = {"BOOT/A.BIN": b"isolinux" + bytes(4000), "BOOT/EFI.IMG": b"\xeb\x3c" + bytes(9000),
             "X/Y/Z.TXT": b"deep" * 900, "TOP.JSN": b'{"a":1}'}
    img = moveiso.build(files, bios="BOOT/A.BIN", efi="BOOT/EFI.IMG", label="TESTLBL")
    check("whole sectors", len(img) % 2048 == 0)
    got = iso_files(img)
    for k, v in files.items():
        g = got.get(k, b"")
        # ISOLINUX's boot information table is written over bytes 8 to 24
        check(f"{k} reads back", (g[:8] == v[:8] and g[24:] == v[24:]) if k == "BOOT/A.BIN" else g == v)
    br = img[17 * 2048:18 * 2048]
    check("El Torito boot record", br[7:30] == b"EL TORITO SPECIFICATION")
    cat_lba = struct.unpack_from("<I", br, 71)[0]
    cat = img[cat_lba * 2048:cat_lba * 2048 + 2048]
    check("validation entry sums to zero", sum(struct.unpack("<16H", cat[:32])) & 0xFFFF == 0)
    check("BIOS entry bootable", cat[32] == 0x88)
    check("UEFI section header", cat[64] == 0x91 and cat[65] == 0xEF)
    a = got["BOOT/A.BIN"]
    pvd_lba, file_lba, ln, csum = struct.unpack_from("<IIII", a, 8)
    check("boot information table: the volume descriptor", pvd_lba == 16)
    body = a[64:] + bytes((-len(a[64:])) % 4)
    check("boot information table: checksum", csum == sum(w for (w,) in struct.iter_unpack("<I", body)) & 0xFFFFFFFF)
    check("boot information table: length", ln == len(files["BOOT/A.BIN"]))
    c = moveiso.cpio([("d", 0o040755, b""), ("d/f", 0o100644, b"hello"), ("e", 0o100755, b"x" * 7)])
    back = cpio_files(c)
    check("cpio reads back", [(n, b) for n, _, b in back] == [("d", b""), ("d/f", b"hello"), ("e", b"x" * 7)])
    check("cpio modes", back[2][1] == 0o100755)


def make_parts() -> None:
    (PARTS / "rx" / "mods").mkdir(parents=True, exist_ok=True)
    (PARTS / "envmove").write_bytes(ENGINE)
    for n, d in (("vmlinuz", b"MZ kernel" * 300), ("initrd", b"initrd" * 500), ("isolinux.bin", bytes(2048)),
                 ("ldlinux.c32", b"ld" * 100), ("efi.img", bytes(2880 * 512)), ("bootx64.efi", b"MZ efi" * 50)):
        (PARTS / "rx" / n).write_bytes(d)
    for n in ("failover.ko", "virtio_net.ko", "vmxnet3.ko"):
        (PARTS / "rx" / "mods" / n).write_bytes(b"\x7fELF" + n.encode())
    (PARTS / "rx" / "mods" / "order").write_text("failover.ko\nvirtio_net.ko\nvmxnet3.ko\n")


def test_receiver() -> None:
    ok, why = moveiso.parts()
    check(f"parts found ({why})", ok)
    settings = {"ip": "169.254.9.2/30", "mac": "02:11:22:33:44:55", "port": 8100, "token": "t" * 30,
                "verdict": "169.254.9.1:47001", "vtoken": "v" * 30, "gw": ""}
    got = iso_files(moveiso.receiver_iso(settings))
    check("settings on the CD", json.loads(got["ENVMOVE.JSN"]) == settings)
    check("the kernel", got["BOOT/VMLINUZ"] == (PARTS / "rx" / "vmlinuz").read_bytes())
    check("both boot menus", b"rdinit=/envmove envmove.role=boot" in got["BOOT/SYSLINUX/SYSLINUX.CFG"]
          and b"envboot.img" in got["BOOT/GRUB/GRUB.CFG"])
    names = [n for n, _, _ in cpio_files(got["BOOT/ENVBOOT.IMG"])]
    check("engine first in the boot initramfs", names[0] == "envmove")
    check("drivers in their order", names[2:5] == ["envmove-mods/failover.ko", "envmove-mods/virtio_net.ko",
                                                   "envmove-mods/vmxnet3.ko"])
    body = dict((n, b) for n, _, b in cpio_files(got["BOOT/ENVBOOT.IMG"]))
    check("the engine is the engine", body["envmove"] == ENGINE)
    # the frozen part is the binary built from core.c: change one, rebuild the other
    core_c = hashlib.sha256((ROOT / "envmove" / "core" / "core.c").read_bytes()).hexdigest()
    core_b = hashlib.sha256((ROOT / "envmove" / "coreimg" / "envmove-core").read_bytes()).hexdigest()
    rec = json.loads((ROOT / "envmove" / "coreimg" / "BUILT-FROM.json").read_text())
    check("envmove-core was built from this core.c (envmove/core/build.sh, then record both hashes)",
          rec == {"core.c": core_c, "envmove-core": core_b})


# ── the new VM's configuration ─────────────────────────────────
TR = {"dst_mac": "02:aa:bb:cc:dd:ee", "dst_net": "vmbr1", "dst_vlan": "3999"}


def test_specs() -> None:
    cfg = {"name": "app-01", "cores": 4, "sockets": 1, "memory": 8192, "ostype": "l26", "bios": "ovmf",
           "machine": "q35", "scsihw": "virtio-scsi-single", "agent": "1", "onboot": 1,
           "cipassword": "**********", "affinity": "0-3", "hookscript": "local:snippets/x.pl",
           "efidisk0": "local-lvm:vm-100-disk-1,efitype=4m,pre-enrolled-keys=1,size=4M",
           "scsi0": "local-lvm:vm-100-disk-0,iothread=1,discard=on,serial=disk0,size=64G",
           "scsi1": "local-lvm:vm-100-disk-2,size=10752M",
           "net0": "virtio=BC:24:11:0A:00:01,bridge=vmbr0,tag=20,firewall=1",
           "net1": "e1000=BC:24:11:0A:00:02,bridge=vmbr0", "ide2": "local-lvm:vm-100-cloudinit,media=cdrom",
           "boot": "order=scsi0;ide2"}
    facts = {"flavor": "proxmox", "config": cfg, "cpus": 4, "cores": 4, "memory_mb": 8192, "firmware": "efi",
             "disks": [], "nics": [], "cdroms": [{"key": "ide2", "volume": "local-lvm:vm-100-cloudinit"}]}
    o = moveside.P._opts
    for k in ("scsi0", "scsi1"):
        x = o(cfg[k])
        facts["disks"].append({"key": k, "bytes": int(moveside.P._size_gib(x["size"]) * 1024 ** 3),
                               "opts": {a: x[a] for a in moveside.DISK_OPTS if a in x}})
    for k in ("net0", "net1"):
        x = o(cfg[k])
        m = next(mm for mm in moveside.PVE_MODELS if mm in x)
        facts["nics"].append({"key": k, "mac": x[m].lower(), "model": m, "network": "vmbr0",
                              "opts": {a: x[a] for a in moveside.NIC_OPTS if a in x}})
    nets = [{"network": "vmbr2", "vlan": "30"}, {"network": "vmbr2", "vlan": ""}]
    spec, where = moveside.pve_spec(facts, "proxmox", name="app-01-moving", storage="fast",
                                    nets=nets, transfer=TR, iso="local:iso/envmove-x.iso")
    check("disks on the chosen storage, options kept", spec["scsi0"] == "fast:64,iothread=1,discard=on,serial=disk0")
    check("a size that is not whole gibibytes", spec["scsi1"] == "fast:10.5")
    check("the card keeps its own address on the new network",
          spec["net0"] == "virtio=BC:24:11:0A:00:01,bridge=vmbr2,tag=30,firewall=1")
    check("the second card, its own model", spec["net1"].startswith("e1000=BC:24:11:0A:00:02,bridge=vmbr2"))
    check("the transfer card", spec[where["transfer"]] == "virtio=02:AA:BB:CC:DD:EE,bridge=vmbr1,tag=3999")
    check("the receiver CD on a free slot of its own", where["cd"] == "ide0" and spec["ide0"] == "local:iso/envmove-x.iso,media=cdrom")
    check("the cloud-init drive made again where it was", spec["ide2"] == "fast:cloudinit")
    check("a drive added for the receiver is said so (taken out on arrival)", where.get("cd_added") is True)
    # F133 (FI2, 11 December 2026): SeaBIOS keeps memory at the top for each CD
    # drive, so one drive more than the VM the system started in ends memory a
    # page lower, and the move was refused. The receiver goes into a drive the
    # VM has; a VM's cloud-init drive is not one it may have.
    for drives, want in (({"ide2": "none,media=cdrom"}, "ide2"),
                         ({"ide0": "local-lvm:vm-100-cloudinit,media=cdrom", "sata1": "local:iso/x.iso,media=cdrom"}, "sata1")):
        f2 = {**facts, "config": {**{k: v for k, v in cfg.items() if k != "ide2"}, **drives},
              "cdroms": [{"key": k, "volume": v.split(",")[0]} for k, v in drives.items()]}
        sp2, wh2 = moveside.pve_spec(f2, "proxmox", name="app-01-moving", storage="fast",
                                     nets=nets, transfer=TR, iso="local:iso/envmove-x.iso")
        cds = sorted(k for k, v in sp2.items() if "media=cdrom" in str(v) or str(v).endswith(":cloudinit"))
        check(f"F133: the receiver in the VM's own drive {want}, no drive more ({cds})",
              wh2["cd"] == want and sp2[want] == "local:iso/envmove-x.iso,media=cdrom"
              and cds == sorted(drives) and "cd_added" not in wh2)
    # F56: a restart from inside the arrived system is a reset, which keeps the
    # order the VM started with; with the CD alone, nothing was left to start
    check(f"starts from the CD, then what the VM starts from after the move ({spec['boot']})",
          spec["boot"] == "order=ide0;scsi0;ide2")
    check("the old boot order kept for after", where["boot"] == "order=scsi0;ide2")
    check("an order in Proxmox's old form: the CD, then the disks",
          moveside.receiver_boot("ide2", "cdn", ["scsi0", "scsi1"]) == "order=ide2;scsi0;scsi1")
    check("the CD named once", moveside.receiver_boot("ide2", "order=ide2;scsi0", ["scsi0"]) == "order=ide2;scsi0")
    check("does not start with its host until done", spec["onboot"] == 0 and where["onboot"] == 1)
    check("Secure Boot off (the CD's loader is not signed)", "pre-enrolled-keys=0" in spec["efidisk0"])
    # F121 (11 December 2026): a VM moved powered off never starts from that CD,
    # and keeps Secure Boot as it was, each direction
    cold, _ = moveside.pve_spec(facts, "proxmox", name="app-01", storage="fast", nets=nets, transfer=None, iso=None)
    check(f"powered off, Proxmox to Proxmox: Secure Boot kept ({cold['efidisk0']})",
          "pre-enrolled-keys=1" in cold["efidisk0"])
    esx = {"flavor": "esxi", "cpus": 2, "cores": 2, "memory_mb": 2048, "firmware": "efi", "secure_boot": True,
           "disks": [{"bytes": 8 * 1024 ** 3}], "nics": [], "cdroms": [], "guest_id": "rhel8_64Guest"}
    cold, _ = moveside.pve_spec(esx, "esxi", name="sb-01", storage="fast", nets=[], transfer=None, iso=None)
    hot, _ = moveside.pve_spec(esx, "esxi", name="sb-01", storage="fast", nets=[], transfer=TR, iso="local:iso/x.iso")
    check(f"ESXi to Proxmox: kept powered off, off for the receiver CD ({cold['efidisk0']} / {hot['efidisk0']})",
          "pre-enrolled-keys=1" in cold["efidisk0"] and "pre-enrolled-keys=0" in hot["efidisk0"])
    pfacts = {**facts, "secure_boot": True, "guest_id": ""}
    cold = moveside.esxi_spec(pfacts, name="app-01", datastore="ds1", nets=[{"network": "VM Network"}] * 2,
                              transfer=None, iso=None)
    hot = moveside.esxi_spec(pfacts, name="app-01", datastore="ds1", nets=[{"network": "VM Network"}] * 2,
                             transfer={"dst_net": "VM Network", "dst_mac": "02:aa:bb:cc:dd:ee"}, iso="[ds1] envmove/x.iso")
    check("Proxmox to ESXi: kept powered off, off for the receiver CD",
          "<efiSecureBootEnabled>true</efiSecureBootEnabled>" in cold
          and "<efiSecureBootEnabled>false</efiSecureBootEnabled>" in hot)
    cold = moveside.esxi_spec({**pfacts, "secure_boot": False}, name="app-01", datastore="ds1",
                              nets=[{"network": "VM Network"}] * 2, transfer=None, iso=None)
    check("and a VM without it gets none", "<efiSecureBootEnabled>false</efiSecureBootEnabled>" in cold)
    # F123 (11 December 2026): the SMBIOS UUID the system reads is its identity
    # (Kubernetes' systemUUID, licences, EnvMap's own VM-to-node chain). Measured:
    # Proxmox shows smbios1's UUID as it is; ESXi shows config.uuid with its first
    # three groups byte-swapped
    check("vSphere's form of a UUID, both ways",
          moveside.vmware_uuid("564db4e0-ad6b-e113-9bd4-8061e22b2d39") == "e0b44d56-6bad-13e1-9bd4-8061e22b2d39"
          and moveside.vmware_uuid("e0b44d56-6bad-13e1-9bd4-8061e22b2d39") == "564db4e0-ad6b-e113-9bd4-8061e22b2d39"
          and moveside.vmware_uuid("") == "" and moveside.uuid_ok("00000000-0000-0000-0000-000000000000") == "")
    uf = {**facts, "uuid": "9f1e2d3c-4b5a-4978-8695-a4b3c2d1e0f9",
          "config": {**cfg, "smbios1": "uuid=6f1d9c2e-4b7a-4e3d-9a51-2c8e7f40b113,manufacturer=QWNtZQ==,base64=1"}}
    sp, _ = moveside.pve_spec(uf, "proxmox", name="app-01", storage="fast", nets=nets, transfer=TR, iso="local:iso/x.iso")
    check(f"Proxmox to Proxmox: the UUID the system reads, the rest of smbios1 kept ({sp.get('smbios1')})",
          sp.get("smbios1") == "uuid=9f1e2d3c-4b5a-4978-8695-a4b3c2d1e0f9,manufacturer=QWNtZQ==,base64=1")
    sp, _ = moveside.pve_spec({**esx, "uuid": "e0b44d56-6bad-13e1-9bd4-8061e22b2d39"}, "esxi", name="sb-01",
                              storage="fast", nets=[], transfer=TR, iso="local:iso/x.iso")
    check(f"ESXi to Proxmox: the UUID the guest read there ({sp.get('smbios1')})",
          sp.get("smbios1") == "uuid=e0b44d56-6bad-13e1-9bd4-8061e22b2d39")
    x = moveside.esxi_spec({**pfacts, "uuid": "e0b44d56-6bad-13e1-9bd4-8061e22b2d39"}, name="app-01", datastore="ds1",
                           nets=[{"network": "VM Network"}] * 2, transfer=None, iso=None)
    check("Proxmox to ESXi: in vSphere's form, where its schema has it (after the version, before the guest type)",
          "<uuid>564db4e0-ad6b-e113-9bd4-8061e22b2d39</uuid><guestId>" in x)
    x = moveside.esxi_spec({**pfacts, "uuid": ""}, name="app-01", datastore="ds1",
                           nets=[{"network": "VM Network"}] * 2, transfer=None, iso=None)
    check("no UUID read: the host makes one", "<uuid>" not in x)
    for k in ("cipassword", "affinity", "hookscript"):
        check(f"{k} not copied", k not in spec)
    check("same machine", spec["machine"] == "q35" and spec["bios"] == "ovmf" and spec["memory"] == 8192)
    check("Proxmox to Proxmox: the memory as it is, nothing to set back", "memory" not in where)
    # M020a (10 December 2026): Proxmox lets only root@pam itself set these, and
    # EnvMap signs in with a token, so every move between two clusters stopped
    rooty = {**cfg, "vmgenid": "3f4c8e1a-9b2d-4c6e-8a7f-1d2e3f4a5b6c", "spice_enhancements": "foldersharing=1",
             "serial0": "socket", "serial1": "/dev/ttyS1"}
    tok, _ = moveside.pve_spec({**facts, "config": rooty}, "proxmox", name="app-01-moving", storage="fast",
                               nets=nets, transfer=TR, iso="local:iso/envmove-x.iso")
    check(f"a token: what only root may set is left out ({sorted(k for k in rooty if k in tok)})",
          not {"vmgenid", "spice_enhancements", "serial1"} & set(tok) and tok.get("serial0") == "socket")
    asroot, _ = moveside.pve_spec({**facts, "config": rooty}, "proxmox", name="app-01-moving", storage="fast",
                                  nets=nets, transfer=TR, iso="local:iso/envmove-x.iso", root=True)
    check("root@pam with its password: kept", all(asroot.get(k) == rooty[k] for k in
                                                  ("vmgenid", "spice_enhancements", "serial0", "serial1")))
    check("root@pam is root; its token and another user are not",
          moveside.pve_root({"username": "root@pam"}) and not moveside.pve_root({"username": "root@pam!envmap"})
          and not moveside.pve_root({"username": "envmap@pve"}))
    note = moveside.pve_left_out_note(rooty, False, "root@pam!envmap")
    check(f"the note names each one and why ({note[:80]}…)",
          all(w in note for w in ("vmgenid", "spice_enhancements", "serial1", "root@pam!envmap", "generation ID"))
          and "serial0" not in note)
    # M020b (10 December 2026): a system that came to Proxmox from ESXi keeps
    # ESXi's memory map, up to 2 GiB; moved on to another Proxmox cluster, the
    # new VM's OVMF block lay under its memory as on its first move
    born_esxi = {**facts, "lowtop_mb": 2048, "memory_mb": 2048, "config": {**cfg, "memory": 2048}}
    sp, wh = moveside.pve_spec(born_esxi, "proxmox", name="x", storage="fast", nets=nets, transfer=TR,
                               iso="local:iso/envmove-x.iso")
    check(f"Proxmox to Proxmox, a system started on ESXi: the firmware's block more ({sp['memory']}), set back after",
          sp["memory"] == 2048 + moveside.PVE_OVMF_SMM_MB and wh.get("memory") == 2048)
    native = {**born_esxi, "lowtop_mb": 1970}
    sp, wh = moveside.pve_spec(native, "proxmox", name="x", storage="fast", nets=nets, transfer=TR,
                               iso="local:iso/envmove-x.iso")
    check(f"a system started by Proxmox's OVMF: no room ({sp['memory']})", sp["memory"] == 2048 and "memory" not in wh)
    sp, wh = moveside.pve_spec(born_esxi, "proxmox", name="x", storage="fast", nets=nets, transfer=None, iso=None)
    check("powered off: no room (the system starts afresh there)", sp["memory"] == 2048 and "memory" not in wh)
    check("the pc machine splits at 3.5 GiB, q35 at 2.75 GiB",
          moveside.pve_firmware_room({"firmware": "efi", "lowtop_mb": 3000, "memory_mb": 3000}, "pc") == 64
          and moveside.pve_firmware_room({"firmware": "efi", "lowtop_mb": 3000, "memory_mb": 3000}, "q35") is None)
    check("nothing to say for root, or for a VM without them",
          not moveside.pve_left_out_note(rooty, True, "root@pam") and not moveside.pve_left_out_note(cfg, False, "x"))
    # ESXi to Proxmox: exactly the VM's memory. Room for OVMF's own block (1 to 9
    # December 2026) lay where the arrived kernel gave a controller its
    # registers, and it crashed (F31, moveside.py)
    esx = {"flavor": "esxi", "cpus": 2, "cores": 2, "memory_mb": 2048, "firmware": "efi",
           "disks": [{"key": "2000", "bytes": 16 * 1024 ** 3}], "nics": [{"key": "4000", "mac": "00:0c:29:dd:1d:55"}]}
    spec, where = moveside.pve_spec(esx, "esxi", name="vm-moving", storage="local-lvm",
                                    nets=[{"network": "vmbr1", "vlan": ""}], transfer=TR, iso="local:iso/envmove-x.iso")
    check(f"ESXi to Proxmox, running, top of its memory unknown: exactly the VM's memory ({spec['memory']}, {where})",
          spec["memory"] == 2048 and "memory" not in where)
    check(f"ESXi to Proxmox: the CD, then the disk ({spec['boot']})", spec["boot"] == "order=ide2;scsi0")
    # a receiver is started only with its CD in the drive: its disk is next in its order
    side = moveside.Pve({"name": "lab-pve"}, "pve-01", 100)
    drive, asked = {"ide2": "local:iso/envmove-x.iso,media=cdrom"}, []
    side.api = lambda m, path, *a, **k: (asked.append((m, path)), dict(drive) if m == "GET" else None)[1]
    side.wait = lambda *a, **k: None
    side.cd, side.iso = "ide2", "local:iso/envmove-x.iso"
    side.start()
    check("a receiver with its CD is started", asked[-1] == ("POST", "/nodes/pve-01/qemu/100/status/start"))
    for v in ("none,media=cdrom", "local:iso/envmove-other.iso,media=cdrom", ""):
        drive["ide2"], asked[:] = v, []
        try:
            side.start()
            refused = ""
        except virt.VirtError as e:
            refused = str(e)
        check(f"a receiver whose drive holds {v or 'nothing'} is not started ({refused[:60]})",
              "no longer holds the receiver's CD" in refused and ("POST", "/nodes/pve-01/qemu/100/status/start") not in asked)
    side.cd, asked[:] = "", []
    side.start()
    check("a VM that is no receiver is started without looking", asked == [("POST", "/nodes/pve-01/qemu/100/status/start")])
    src_vm = (ROOT / "app" / "vmmove.py").read_text()
    check("the move tells the Proxmox side its CD while the VM is a receiver",
          re.search(r'elif dst\.flavor == "proxmox" and job\.get\("state"\) not in \("finishing", \*DONE\):\s+'
                    r'(#[^\n]*\s+)?dst\.cd, dst\.iso = str\(job\["built"\]\.get\("cd"\)', src_vm) is not None)
    # F39: a system started on Proxmox (its memory ends where OVMF's SMM block begins) gets
    # exactly its memory; one started on ESXi (memory to its size) gets the block on top,
    # so the block lies above it, and the VM's own size is set back on arrival
    def e2p(top, firmware="efi", mem=2048, iso="local:iso/envmove-x.iso"):
        return moveside.pve_spec({**esx, "lowtop_mb": top, "firmware": firmware, "memory_mb": mem}, "esxi",
                                 name="vm", storage="local-lvm", nets=[{"network": "vmbr1", "vlan": ""}],
                                 transfer=TR if iso else None, iso=iso)
    spec, where = e2p(1984)
    check(f"started on Proxmox: exactly its memory ({spec['memory']}, {where})", spec["memory"] == 2048 and "memory" not in where)
    spec, where = e2p(2048)
    check(f"started on ESXi: 64 MB more, the VM's own size set back on arrival ({spec['memory']}, {where})",
          spec["memory"] == 2112 and where.get("memory") == 2048)
    spec, where = e2p(2048, iso=None)
    check("started on ESXi, powered off: exactly its memory (it starts afresh)", spec["memory"] == 2048 and "memory" not in where)
    spec, where = e2p(2048, firmware="bios")
    check("started by BIOS: exactly its memory (SeaBIOS keeps no SMM block there)", spec["memory"] == 2048 and "memory" not in where)
    for mem, top, want in ((2048, 2048, 64), (2700, 2700, 64), (2752, 2752, None), (4096, 3072, None),
                           (4096, 1984, 0), (4096, 2048, None), (1024, 1024, 64), (1024, 900, 0)):
        got = moveside.pve_firmware_room({"firmware": "efi", "memory_mb": mem, "lowtop_mb": top})
        check(f"{mem} MB reaching {top} MB below 4 GiB: room {got}, wanted {want}", got == want)
    # ESXi target from a Proxmox source
    xml = moveside.esxi_spec(facts, name="app-01-moving", datastore="datastore1",
                             nets=[{"network": "VM Network"}, {"network": "VM Network"}],
                             transfer={"dst_mac": "00:50:56:12:34:56", "dst_net": "Transfer"},
                             iso="[datastore1] envmove/envmove-x.iso")
    root = ET.fromstring('<c xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
                         'xmlns:xsd="http://www.w3.org/2001/XMLSchema">' + xml + "</c>")
    check("ESXi spec is well-formed", root is not None)
    check(f"ESXi spec in VMware's order ({config_order(xml)})", config_order(xml) == [])
    check("ESXi: the source's addresses, by hand", xml.count("<addressType>manual</addressType>") == 3
          and "bc:24:11:0a:00:01" in xml)
    check("ESXi: other hypervisors' addresses allowed card by card", "ethernet0.checkMACAddress" in xml
          and "ethernet1.checkMACAddress" in xml)
    check("ESXi: the CD carries the receiver", "[datastore1] envmove/envmove-x.iso" in xml)
    check("ESXi: starts from the CD", "VirtualMachineBootOptionsBootableCdromDevice" in xml)
    check("ESXi: UEFI kept", xml.endswith("<firmware>efi</firmware>"))
    check("ESXi: disks of the sizes", "<capacityInKB>67108864</capacityInKB>" in xml
          and "<capacityInKB>11010048</capacityInKB>" in xml)
    # ESXi to ESXi: the same slots and hardware version
    efacts = {"flavor": "esxi", "cpus": 4, "cores": 2, "memory_mb": 4096, "firmware": "bios", "hw_version": "vmx-19",
              "guest_id": "rhel9_64Guest",
              "controllers": [{"key": 1000, "type": "ParaVirtualSCSIController", "bus": 0, "slot": 160, "shared": "noSharing"}],
              "disks": [{"key": 2000, "bytes": 40 * 1024 ** 3, "ctrl_key": 1000, "unit": 0}],
              "nics": [{"key": 4000, "mac": "00:50:56:aa:bb:cc", "model": "VirtualVmxnet3", "slot": 192}]}
    xml2 = moveside.esxi_spec(efacts, name="db-01", datastore="ds2", nets=[{"network": "VM Network"}],
                              transfer={"dst_mac": "00:50:56:12:34:57", "dst_net": "VM Network"},
                              iso="[ds2] envmove/envmove-y.iso")
    check(f"ESXi→ESXi spec in VMware's order ({config_order(xml2)})", config_order(xml2) == [])
    check("ESXi→ESXi: controller in its slot", "<pciSlotNumber>160</pciSlotNumber>" in xml2)
    check("ESXi→ESXi: card in its slot", "<pciSlotNumber>192</pciSlotNumber>" in xml2)
    check("ESXi→ESXi: the hardware version", "<version>vmx-19</version>" in xml2)
    check("ESXi→ESXi: a VMware address needs no exception", "checkMACAddress" not in xml2)
    # F129: a disk on IDE (a VM that came from Proxmox that way) goes on the
    # new VM's own IDE controller, at its place, with nothing built for it
    ide = {**efacts, "controllers": [{"key": 15003, "type": "VirtualAHCIController", "bus": 3, "slot": 35,
                                      "shared": "noSharing"}],
           "disks": [{"key": 3000, "bytes": 16 * 1024 ** 3, "ctrl": "VirtualIDEController", "bus": 0,
                      "ctrl_key": 200, "unit": 0},
                     {"key": 3001, "bytes": 4 * 1024 ** 3, "ctrl": "VirtualIDEController", "bus": 1,
                      "ctrl_key": 201, "unit": 1}]}
    for iso_ in ("[ds2] envmove/envmove-y.iso", None):
        try:
            x3 = moveside.esxi_spec(ide, name="suse-01", datastore="ds2", nets=[{"network": "VM Network"}],
                                    transfer={"dst_mac": "00:50:56:12:34:57", "dst_net": "VM Network"} if iso_ else None,
                                    iso=iso_)
        except Exception as e:                                   # noqa: BLE001
            x3 = f"refused: {e}"
        disks3 = [x3[i:x3.index("</device>", i)] for i in range(len(x3)) if x3.startswith('<device xsi:type="VirtualDisk">', i)]
        check(f"ESXi→ESXi, disks on IDE ({'running' if iso_ else 'powered off'}): on the VM's own IDE controllers, "
              f"at their places, none built",
              len(disks3) == 2 and "<controllerKey>200</controllerKey><unitNumber>0</unitNumber>" in disks3[0]
              and "<controllerKey>201</controllerKey><unitNumber>1</unitNumber>" in disks3[1]
              and "VirtualIDEController" not in x3 and config_order(x3) == [])
    nic = xml2[xml2.index('<device xsi:type="VirtualVmxnet3">'):]
    check("ESXi: a card's slot comes after its connection (schema order)",
          nic.index("<connectable>") < nic.index("<slotInfo") < nic.index("<addressType>"))


def test_checks() -> None:
    good = {"arch": "x86_64", "uid": "0", "snapshot": "1", "lockdown": "[none] integrity confidentiality",
            "kernelfile": "1", "mkrx": "/usr/bin/dracut", "iptool": "/usr/sbin/ip", "gzip": "/usr/bin/gzip",
            "root": "/dev/sda2", "mount": ["plain /dev/sda2"], "busy": "0"}
    check("a plain guest passes", vmmove.guest_problems(good, cross=False) == [])
    check("across hypervisors a plain root does not", any("LVM" in w for w in vmmove.guest_problems(good, cross=True)))
    lv = {**good, "root": "/dev/mapper/rl-root", "mount": ["dm /dev/mapper/rl-root", "plain /dev/sda1"]}
    check("an LVM root with a plain /boot passes across", vmmove.guest_problems(lv, cross=True) == [])
    check("locked down", any("locked down" in w for w in vmmove.guest_problems({**good, "lockdown": "none [integrity] confidentiality"}, False)))
    sb = vmmove.guest_problems({**good, "lockdown": "none [integrity] confidentiality"}, False, secure_boot=True)
    check(f"locked down by Secure Boot: said, with the way that keeps it ({sb})",
          any("Secure Boot is on for the VM, which is what locks it" in w and "keeps Secure Boot" in w for w in sb))
    check("no snapshot device", any("snapshot" in w for w in vmmove.guest_problems({**good, "snapshot": "0"}, False)))
    conf = vmmove.guest_problems({**good, "iptool": "", "selinux": "system_u:system_r:virt_qemu_ga_t:s0"}, False)
    check("SELinux confining the agent is said alone, with the step that works (9 December 2026)",
          len(conf) == 1 and moveside.QGA_STEP in conf[0] and moveside.QGA_HELPER in conf[0]
          and moveside.QGA_UNDO in conf[0] and "ip command" not in conf[0])
    check("through the unconfined helper the guest passes",
          vmmove.guest_problems({**good, "selinux": "system_u:system_r:virt_qemu_ga_unconfined_t:s0"}, False) == [])
    check("not root", any("root" in w for w in vmmove.guest_problems({**good, "uid": "1000"}, False)))
    # the top of the memory below 4 GiB, read from the firmware map the kernel started with,
    # by the guest check's own lines run by sh over a map like ESXi's (F39)
    import subprocess
    import tempfile
    lines = [l for l in vmmove.GUEST_CHECK.splitlines() if "memmap" in l or 'echo "lowtop=' in l]
    with tempfile.TemporaryDirectory() as mm:
        for i, (a0, a1, kind) in enumerate([(0x0, 0x9ffff, "System RAM"), (0x100000, 0xe9fffff, "System RAM"),
                                            (0xfbff000, 0x7fffffff, "System RAM"), (0xfec00000, 0xfec0ffff, "Reserved"),
                                            (0x100000000, 0x17fffffff, "System RAM")]):
            os.makedirs(f"{mm}/{i}")
            for k, v in (("start", hex(a0)), ("end", hex(a1)), ("type", kind)):
                open(f"{mm}/{i}/{k}", "w").write(v + "\n")
        out = subprocess.run(["sh", "-c", "\n".join(lines).replace("/sys/firmware/memmap", mm)],
                             capture_output=True, text=True).stdout
    check(f"the guest check names the top of the memory below 4 GiB, not the memory above it ({out.strip()})",
          out.strip() == "lowtop=2147483648")
    pw = vmmove.guest_problems({**good, "panicwarn": "1"}, False)
    check("a kernel set to stop at its first warning is refused before anything is made, with the way out "
          "(EL10's snapshot interface warns at every freeze, 9 December 2026)",
          any("panic_on_warn = 1" in w and "sysctl -w kernel.panic_on_warn=0" in w and "powered off" in w for w in pw))
    check("panic_on_warn at 0 passes", vmmove.guest_problems({**good, "panicwarn": "0"}, False) == [])
    check("the guest check reads panic_on_warn and VMware Tools",
          'echo "panicwarn=$(cat /proc/sys/kernel/panic_on_warn' in vmmove.GUEST_CHECK
          and '"System RAM" ] || continue' in vmmove.GUEST_CHECK and 'echo "lowtop=$t"' in vmmove.GUEST_CHECK
          and 'echo "vmtools=$(command -v vmtoolsd)"' in vmmove.GUEST_CHECK)
    kv = vmmove.parse_kv("arch=x86_64\nmount=dm /dev/mapper/a\nmount=plain /dev/sda1\nos=Alma Linux 9.4\n")
    check("key=value lines", kv["arch"] == "x86_64" and kv["mount"] == ["dm /dev/mapper/a", "plain /dev/sda1"]
          and kv["os"] == "Alma Linux 9.4")
    import ipaddress
    for _ in range(200):
        t = vmmove.transfer_addresses({})
        a, b = ipaddress.IPv4Address(t["src_ip"]), ipaddress.IPv4Address(t["dst_ip"])
        net = ipaddress.IPv4Network(f"{t['src_ip']}/30", strict=False)
        if not (a in ipaddress.IPv4Network("169.254.0.0/16") and b in net and a != b
                and t["src_ip"].split(".")[2] != "169" and a != net.network_address and b != net.broadcast_address):
            check(f"link-local /30 pair {t}", False)
            break
    try:
        vmmove.transfer_addresses({"transfer_mode": "routed", "src_cidr": "10.0.0.5", "dst_cidr": "x"})
        check("a routed address needs IP/BITS", False)
    except vmmove.MoveError:
        pass
    r = vmmove.transfer_addresses({"transfer_mode": "routed", "src_cidr": "10.1.0.5/24", "src_gw": "10.1.0.1",
                                   "dst_cidr": "10.2.0.7/23", "dst_gw": ""})
    check("routed addresses", r["src_ip"] == "10.1.0.5" and r["dst_prefix"] == 23 and r["src_gw"] == "10.1.0.1")
    check("transfer card addresses: VMware's manual range on ESXi",
          moveside.new_mac("esxi").startswith("00:50:56:") and int(moveside.new_mac("esxi")[9:11], 16) <= 0x3F)
    check("transfer card addresses: locally administered on Proxmox", moveside.new_mac("proxmox").startswith("02:"))


def _user(email: str, areas: list[str]) -> None:
    uid = auth.create_user(email, "Move Tester", PW, role="user")
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret=? WHERE id=?", ("TESTSECRET", uid))
    rbac.set_for_user(uid, [rbac.save("", f"role-{email}", "", areas, [], [])])


def _client(email: str) -> TestClient:
    c = TestClient(portal.app, raise_server_exceptions=False)
    c.__enter__()
    c.post("/login", data={"email": email, "password": PW}, follow_redirects=False)
    auth.forget_totp_use(auth.by_email(email)["id"])
    c.post("/mfa", data={"code": auth._totp_at("TESTSECRET", int(time.time() // auth.TOTP_STEP))},
           follow_redirects=False)
    return c


def audits(action: str) -> list:
    return db.q("SELECT * FROM audit WHERE action=?", (action,))


def wait_end(c: TestClient, jid: str, limit: float = 90) -> dict:
    t0, j = time.time(), {}
    while time.time() - t0 < limit:
        r = c.get(f"/virt/moves/state?id={jid}").json()
        j = r.get("job") or {}
        if j.get("state") in ("done", "undone", "failed", "stuck") and not j.get("running"):
            return j
        time.sleep(0.3)
    return j


def test_move() -> None:
    pve = AgentPve().start()
    try:
        pve.guests[100]["config"].pop("efidisk0", None)
        conn = {"name": "lab-pve", "type": "proxmox", "base_url": pve.url, "username": "root@pam!envmap",
                "token": "pve-token-secret", "skip_tls": "1", "manage": "1"}
        cid = store.add_virt("", dict(conn))
        ro = store.add_virt("", {**conn, "name": "lab-pve-readonly", "manage": ""})
        # another Proxmox cluster, which the stand-in also serves: between two
        # nodes of ONE cluster Proxmox migrates the VM itself (test_pvemigrate),
        # so the engine's move is followed from one cluster to another
        other = store.add_virt("", {**conn, "name": "lab-pve-other"})
        _user("mover@example.com", ["virt", "virt_admin"])
        _user("looker@example.com", ["virt"])
        admin, looker = _client("mover@example.com"), _client("looker@example.com")
        form = {"c": cid, "vm": "100", "node": "pve-01", "to": other, "dst_node": "pve-02",
                "storage": "local-lvm", "iso_storage": "local", "net0": "vmbr0", "vlan0": "20"}

        r = looker.post("/virt/move/check", json=form).json()
        check("a reader may not move", not r["ok"] and "administer" in r["error"].lower())
        check("the refusal is audited", audits("virt_vm_move_check_refused"))
        r = admin.post("/virt/move/check", json={**form, "to": ro}).json()
        check("a target that does not allow management refuses", not r["ok"] and "read-only" in r["error"])
        r = admin.post("/virt/move/check", data="c=x", headers={"Content-Type": "application/x-www-form-urlencoded"})
        check("only a JSON body", r.status_code == 415)

        r = admin.post("/virt/move/check", json=form).json()
        check(f"the check passes ({r.get('error') or r.get('plan', {}).get('problems')})", r["ok"] and r["plan"]["ok"])
        if not (r["ok"] and r["plan"]["ok"]):
            return
        plan = r["plan"]
        check("the plan names the guest", "AlmaLinux" in plan["src"]["os"])
        check("Proxmox to Proxmox keeps the controllers", plan["cross"] is False)
        check("the check says the token cannot copy the VM generation ID",
              any("vmgenid" in n and "root@pam" in n for n in plan["notes"]))
        check("no token or sign-in in the plan", "token" not in json.dumps(plan).lower())
        check("the check is audited", audits("virt_vm_move_check"))

        # every guest command, with how many API calls had been made by then
        seen, run0 = [], pve.run_script

        def spy(vmid, script, confined=False):
            seen.append((len(pve.calls), vmid, script))
            return run0(vmid, script, confined)
        pve.run_script = spy
        # F123: the system started on an earlier VM and reads that one's UUID
        pve.check_extra = "dmiuuid=9F1E2D3C-4B5A-4978-8695-A4B3C2D1E0F9\n"
        pve.cd_line_after = 2.0      # F131: the system lets go of the receiver's disc 2 s after the arrival
        r = admin.post("/virt/move/start", json=form).json()
        pve.check_extra = ""
        check(f"started ({r.get('error')})", r.get("ok"))
        jid = r.get("id", "")
        job = wait_end(admin, jid)
        check(f"moved (ended {job.get('state')}: {[e['text'] for e in job.get('log', [])][-4:]})", job.get("state") == "done")
        ncu = pve.guests.get(pve.move["dst"] if pve.move else 0, {}).get("config", {}).get("smbios1", "")
        check(f"the new VM has the UUID the running system reads, not its old VM's ({ncu})",
              ncu.startswith("uuid=9f1e2d3c-4b5a-4978-8695-a4b3c2d1e0f9"))
        states = [e["text"] for e in job.get("log", [])]
        check("the arrival was seen by the new VM's agent", any("guest agent answers" in s for s in states))
        check("an ordinary arrival does not start the new VM again", not any("started from its disk" in s for s in states)
              and (vmmove.load(jid) or {}).get("built", {}).get("booted"))
        new = pve.move["dst"] if pve.move else 0
        nc = pve.guests.get(new, {}).get("config", {})
        check("the new VM carries the name", nc.get("name") == "app-01")
        check("its CD is out and its disk starts it", nc.get("ide2") == "none,media=cdrom" and nc.get("boot") == "order=scsi0")
        check(f"F133: the new VM has the CD drives the VM had, no more ({sorted(k for k in nc if k[:3] in ('ide', 'sat'))})",
              sorted(k for k in nc if k[:3] in ("ide", "sat")) == ["ide2"])
        arr = (pve.move or {}).get("arrived_at") or 0
        check(f"the receiver CD came out only once the system had let go of it "
              f"({pve.cd_out_at - arr if arr and pve.cd_out_at else None} s after the arrival, it said so at 2 s)",
              arr and pve.cd_out_at and pve.cd_out_at - arr >= 2.0)
        pve.cd_line_after = 0.0
        check("its transfer card is gone", not any(k.startswith("net3") for k in nc))
        check("its cards keep their addresses", nc.get("net0", "").startswith("virtio=BC:24:11:0A:00:01,bridge=vmbr0,tag=20"))
        check("it starts with its host again, as the old one did", nc.get("onboot") == 1)
        check("its VM generation ID is not the old one's (only root@pam may set that)",
              nc.get("vmgenid") != pve.guests[100]["config"].get("vmgenid"))
        oc = pve.guests[100]["config"]
        check("the old VM is kept, renamed", oc.get("name", "").startswith("app-01-left-"))
        check("the old VM no longer starts with its host", oc.get("onboot") == 0)
        check("the old VM's transfer card is gone", not any(k.startswith("net3") for k in oc))
        check("the receiver CD is deleted", not any("envmove-" in c["volid"] for c in pve.content.get("local", [])))
        sent = pve.sent[0] if pve.sent else ""
        check("same hypervisor: controllers kept", "'-keep' 'auto'" in sent and "-repoint" not in sent)
        check("the move goes over the transfer card", "'-via'" in sent and "'-after'" in sent and "'-copy'" in sent)
        check("no token in the job page's data", "verdict" not in json.dumps(job.get("tokens") or {}) and "tokens" not in job)
        check("the start and the end are audited", audits("virt_vm_move") and audits("virt_vm_move_done"))
        check("the tokens are not on the guest's command line", "'-boottoken'" not in sent and "'-verdicttoken'" not in sent
              and "ENVMOVE_BOOTTOKEN=" in sent and "ENVMOVE_VERDICTTOKEN=" in sent)
        # SEC-41: the script was `sh -c <script>`, and every user of the guest reads a
        # command line in /proc -- the start carries both tokens
        check(f"no command line the guest agent was given carries the script or its tokens ({len(pve.argv_seen)} commands)",
              pve.argv_seen and not any("ENVMOVE_" in str(a) or "'send'" in str(a) for a in pve.argv_seen)
              and all(str(a) == moveside.Pve.STDIN_RUN for a in pve.argv_seen))
        check("the engine's process id is kept in a file", f"> {vmmove.PIDFILE}" in sent)
        check("nothing asks pgrep, which matches its own shell", not any("pgrep" in sc for sc in pve.scripts))
        check("the transfer card is let through the guest's firewall",
              any("firewall-cmd --zone=trusted" in sc and "ipa -i $x -j ACCEPT" in sc and "ipa -s " in sc
                  and vmmove.FW_UNDO in sc for sc in pve.scripts))
        check("the verdict port is below the range of outgoing ports", vmmove.VERDICT_PORT < 32768)
        # F46: the guest's own network settings leave the move's cards alone, from before the card exists
        tr = (vmmove.load(jid) or {}).get("transfer") or {}
        smac, dmac = str(tr.get("src_mac", "")).lower(), str(tr.get("dst_mac", "")).lower()
        leave = [(n, sc) for n, vm, sc in seen if vm == 100 and vmmove.LEAVE_RULES[0] in sc
                 and "/sys/class/net/*/address" not in sc]
        added = next((i for i, c in enumerate(pve.calls) if c[0] == "POST" and c[1].endswith("/qemu/100/config")
                      and smac and smac in json.dumps(c[2]).lower()), None)
        check(f"the guest's network settings are told to leave both transfer cards alone before the card is added "
              f"({leave[0][0] if leave else None} ≤ {added})",
              leave and added is not None and leave[0][0] <= added and smac in leave[0][1] and dmac in leave[0][1]
              and "Unmanaged=yes" in leave[0][1] and "unmanaged-devices+=" in leave[0][1])
        card = next((sc for _, vm, sc in seen if vm == 100 and "/sys/class/net/*/address" in sc), "")
        check("what the guest's settings gave the card is taken off before the move's address goes on",
              "ip -4 addr flush dev $x" in card and "ip -4 route flush dev $x" in card
              and card.index("ip -4 addr flush dev $x") < card.index("ip addr replace")
              and card.index(vmmove.LEAVE_RULES[0]) < card.index("ip -4 addr flush dev $x"))
        new_vm = pve.move["dst"] if pve.move else -1
        check("the rules are taken away on the new VM once the move is done",
              any(vm == new_vm and sc == vmmove.FORGET_CARDS for _, vm, sc in seen))
        check("the old VM's cards are disconnected", "link_down=1" in oc.get("net0", ""))
        disk = json.loads((vmmove.MOVES / f"{jid}.json").read_text())
        check("the job file is the owner's alone", oct((vmmove.MOVES / f"{jid}.json").stat().st_mode & 0o777) == "0o600")
        check("no password in the job file", "password" not in json.dumps(disk).lower())

        # the guest calls it off: everything built for it goes
        pve.mode, pve.move, pve.sent = "thaw", None, []
        pve.guests[101].update(status="running")
        pve.guests[101]["config"].update(agent="1")
        before = set(pve.guests)
        f2 = {**form, "vm": "101", "dst_node": "pve-01"}
        r = admin.post("/virt/move/start", json=f2).json()
        check(f"second move started ({r.get('error')})", r.get("ok"))
        job = wait_end(admin, r.get("id", ""))
        check(f"undone ({job.get('state')})", job.get("state") == "undone")
        check("the new VM was removed", set(pve.guests) == before)
        check("the VM still runs where it was", pve.guests[101]["status"] == "running")
        check("its transfer card was taken out", not any(k.startswith("net3") for k in pve.guests[101]["config"]))
        check("the CD was deleted", not any("envmove-" in c["volid"] for c in pve.content.get("local", [])))
        check("the undo is audited", audits("virt_vm_move_undone"))
        check("and the rules that leave the transfer cards alone are taken away in the VM",
              any(vm == 101 and sc == vmmove.FORGET_CARDS for _, vm, sc in seen))
        check("a system that runs its ACPI program has its hot-plug event left as it is (F127)",
              not any(sc.startswith("printf 'clear") for sc in pve.scripts))

        # F127: the same, from a system an earlier move left without its ACPI program
        pve.mode, pve.move, pve.sent, pve.acpi_off = "thaw", None, [], True
        pve.guests[101].update(status="running")
        mark = len(pve.scripts)
        try:
            r = admin.post("/virt/move/start", json=f2).json()
            job = wait_end(admin, r.get("id", ""))
        finally:
            pve.acpi_off = False
        asked = [i for i, sc in enumerate(pve.scripts) if i >= mark and sc == vmmove.quiet_gpe()]
        back = [i for i, sc in enumerate(pve.scripts) if i >= mark and sc == vmmove.loud_gpe("masked")]
        log = " ".join(e["text"] for e in (vmmove.load(r.get("id", "")) or {}).get("log") or [])
        check(f"undone ({job.get('state')}), and the system's hot-plug event was masked before its card "
              f"and given back after ({asked}, {back})",
              job.get("state") == "undone" and len(asked) == 1 and len(back) == 1 and asked[0] < back[0]
              and "runs no ACPI program" in log and "given back to its kernel" in log)
        added = [i for i, c in enumerate(pve.calls) if c[0] == "POST" and c[1].endswith("/qemu/101/config")
                 and "net3" in json.dumps(c[2])]
        check("  masked before the card was added", added and (vmmove.load(r.get("id", "")) or {})
              .get("built", {}).get("src_gpe") == "masked")

        # the VM restarts during the move (its kernel crashed and kdump started it
        # again, 9 December 2026): another boot id, no engine, no log. Seen
        # frozen first, then before any freeze; either way undone, never stuck.
        limit = vmmove.FROZEN_LIMIT
        vmmove.FROZEN_LIMIT = 8               # without the fix: stuck after this, not undone
        for freeze_at, how in ((1.5, "after it stopped answering"), (99.0, "while it kept answering")):
            pve.mode, pve.move, pve.sent, pve.freeze_at = "restart", None, [], freeze_at
            pve.boot = "11111111-1111-4111-8111-111111111111"
            pve.guests[101].update(status="running")
            before = set(pve.guests)
            r = admin.post("/virt/move/start", json=f2).json()
            job = wait_end(admin, r.get("id", ""), 60)
            check(f"a VM restarted {how}: undone ({job.get('state')}, {job.get('why', '')[:60]})",
                  job.get("state") == "undone" and "restarted" in (job.get("why") or ""))
            check(f"  its new VM removed, the VM running where it was",
                  set(pve.guests) == before and pve.guests[101]["status"] == "running")
            check("  the boot id was taken before the engine started",
                  (vmmove.load(r.get("id", "")) or {}).get("src_boot") == "11111111-1111-4111-8111-111111111111")
        vmmove.FROZEN_LIMIT, pve.freeze_at, pve.mode, pve.move = limit, 1.5, "thaw", None

        # The system arrives, tells the old copy to power off, and the new VM
        # then restarts into its receiver (a kernel fault on a real host, 9
        # December 2026, F25). The page must say what is true (the new VM's
        # disks are the newest copy), and Keep it there must start the new VM
        # from its disk, once.
        shows, vmmove.SHOWS_LIMIT = vmmove.SHOWS_LIMIT, 3
        pve.mode, pve.move, pve.sent, pve.end_at = "lost", None, [], 9.0
        pve.guests[101].update(status="running")
        pve.guests[101]["config"].update(name="test-vm-07")
        r = admin.post("/virt/move/start", json=f2).json()
        lid = r.get("id", "")
        job = wait_end(admin, lid, 60)
        why = [e["text"] for e in job.get("log", [])][-1:]
        check(f"a new VM that started again after the arrival is said so ({job.get('state')}: {why})",
              job.get("state") == "stuck" and any("started again at" in w and "newer than the old copy" in w for w in why))
        new = pve.move["dst"] if pve.move else 0
        started = pve.guests.get(new, {}).get("started", 0)
        r = admin.post("/virt/moves/decide", json={"id": lid, "what": "back"}).json()
        check(f"…bring it back is refused: the old copy is off ({r.get('error')})", not r["ok"] and "is off" in r["error"])
        r = admin.post("/virt/moves/decide", json={"id": lid, "what": "keep"}).json()
        check(f"…keep it there is taken ({r.get('error')})", r.get("ok"))
        job = wait_end(admin, lid, 60)
        said = [e["text"] for e in job.get("log", [])]
        nc = pve.guests.get(new, {})
        check(f"…the new VM is started from its disk, its CD out ({job.get('state')}: {said[-3:]})",
              job.get("state") == "done" and any("started from its disk" in w for w in said)
              and nc.get("started", 0) > started and nc.get("config", {}).get("boot") == "order=scsi0"
              and nc.get("config", {}).get("ide2") == "none,media=cdrom")
        once = nc.get("started", 0)
        vmmove._arrived(vmmove.load(lid) or {}, *vmmove._sides(vmmove.load(lid) or {}))
        check("…and never a second time", pve.guests.get(new, {}).get("started", 0) == once)
        vmmove.SHOWS_LIMIT = shows
        pve.mode, pve.move, pve.end_at = "thaw", None, 4.0
        if new in pve.guests:
            del pve.guests[new]
        pve.guests[101].update(status="running")
        pve.guests[101]["config"].update(name="test-vm-07")

        # The kernel answered the memory image as if the system had been restored
        # (9 December 2026, F28): the engine thaws where it was and says why. The
        # page carries that reason, even when the freeze was over before the
        # watcher saw it (the job still reading "copying").
        before = set(pve.guests)
        pve.mode, pve.move, pve.sent, fz = "noimage", None, [], pve.freeze_at
        for at, how in ((fz, "after the watcher saw the freeze"), (99.0, "before the watcher saw a freeze")):
            pve.freeze_at, pve.move = at, None
            r = admin.post("/virt/move/start", json=f2).json()
            job = wait_end(admin, r.get("id", ""), 60)
            check(f"no memory image, thawed {how}: undone with the kernel's answer as the reason "
                  f"({job.get('state')}: {(job.get('why') or '')[:90]})",
                  job.get("state") == "undone" and "did not take the memory image" in (job.get("why") or ""))
            errs = [e.get("text", "") for e in (vmmove.load(r.get("id", "")) or {}).get("log") or []
                    if e.get("kind") == "error"]
            check(f"  the line on the page is whole sentences ({errs[-1:]})",
                  any(t.endswith("which it was not. The VM carries on where it was.") for t in errs))
            check("  its new VM removed, the VM running where it was",
                  set(pve.guests) == before and pve.guests[101]["status"] == "running")
            pve.guests[101]["config"].update(name="test-vm-07")

        # EnvMap restarted just after reading that THAWED line, before acting on
        # it (F30): the watcher started again must act on it, not read the log on
        # from its end, find nothing new and say "copying" for ever.
        jid2 = r.get("id", "")
        vmmove.update(vmmove.load(jid2), lambda c: (c.update(state="copying"), c.pop("why", None)))
        th = threading.Thread(target=vmmove._watch_again, args=(jid2,), daemon=True)
        th.start()
        th.join(30)
        j = vmmove.load(jid2) or {}
        check(f"a watcher started again acts on what the engine said before the restart "
              f"({j.get('state')}: {(j.get('why') or '')[:60]})",
              not th.is_alive() and j.get("state") == "undone" and "did not take the memory image" in (j.get("why") or ""))
        if th.is_alive():
            vmmove.update(vmmove.load(jid2), lambda c: c.update(state="undone"))
            th.join(15)
        pve.mode, pve.move, pve.freeze_at = "thaw", None, fz

        # Proxmox HA would start the old copy again: refused before anything is made
        pve.ha = [{"sid": "vm:101", "state": "started"}]
        r = admin.post("/virt/move/check", json=f2).json()
        check("an HA-managed VM is refused", r.get("ok") and any("HA" in w for w in r["plan"]["problems"]))
        pve.ha = []

        # once the engine runs, a failure never takes the new VM away
        pve.mode, pve.move = "arrive", None
        pve.guests[300] = {"node": "pve-01", "kind": "qemu", "status": "running", "snapshots": [],
                           "config": {"name": "test-vm-07-moving", "cores": 2, "memory": 4096, "agent": "1"}}
        fake = {"id": "a1b2c3d4e5f6", "created": time.time(), "state": "copying",
                "by": {"id": "", "email": "mover@example.com", "name": "Mover"},
                "src": {"conn": cid, "conn_name": "lab-pve", "flavor": "proxmox", "node": "pve-01", "vm": "101",
                        "name": "test-vm-07", "production": False},
                "dst": {"conn": cid, "conn_name": "lab-pve", "flavor": "proxmox", "node": "pve-01",
                        "production": False},
                "transfer": {}, "cross": False, "built": {"vm": "300", "iso": "local:iso/x.iso", "scard": "net31"},
                "times": {}, "log": [], "tokens": {"boot": "b" * 32, "verdict": "v" * 32}}
        vmmove.save(dict(fake))
        vmmove._after_failure(dict(fake), "a call timed out")
        j = vmmove.load(fake["id"])
        check(f"a failure while copying leaves it for a person ({j.get('state')})", j.get("state") == "stuck")
        check("…and the new VM is still there", 300 in pve.guests)
        # the decisions refuse what would lose the system
        r = admin.post("/virt/moves/decide", json={"id": fake["id"], "what": "keep"}).json()
        check(f"keep is refused while the old copy answers ({r.get('error')})", not r["ok"] and "answers" in r["error"])
        r = admin.post("/virt/moves/decide", json={"id": fake["id"], "what": "back"}).json()
        check(f"back is refused while the system answers on the new VM ({r.get('error')})",
              not r["ok"] and "runs there" in r["error"])
        r = looker.post("/virt/moves/decide", json={"id": fake["id"], "what": "keep"}).json()
        check("a reader may not decide", not r.get("ok"))
        vmmove.update(dict(fake), lambda c: c.update(state="undone"))
        del pve.guests[300]

        # a move tidied a second time (EnvMap stopped during the first): the
        # new VM is gone already, and that is no reason to keep its receiver CD
        pve.content.setdefault("local", []).append({"volid": "local:iso/envmove-0a0b0c0d0e0f.iso", "content": "iso",
                                                     "size": 1, "format": "iso", "ctime": 1762500000})
        again = {**fake, "id": "0a0b0c0d0e0f", "state": "preparing",
                 "built": {"vm": "999", "iso": "local:iso/envmove-0a0b0c0d0e0f.iso"}}
        vmmove.save(dict(again))
        vmmove._after_failure(dict(again), "EnvMap restarted")
        j = vmmove.load(again["id"]) or {}
        said = [e["text"] for e in j.get("log", [])]
        check(f"a new VM that is already gone does not keep its receiver CD ({j.get('state')}: {said})",
              j.get("state") == "failed" and "the new VM was already gone" in said
              and not any("envmove-0a0b0c0d0e0f" in c["volid"] for c in pve.content.get("local", [])))
        # the page shows `why` beside "not moved": a failure's reason must be there,
        # not only in the log, whose last line says nothing changed
        check(f"a failed move keeps its reason for the page ({j.get('why')!r})", j.get("why") == "EnvMap restarted")
        mj = portal._migrate_job(j)
        check(f"…and the migration page is handed it ({mj.get('why')!r}, last {mj.get('last')!r})",
              mj.get("why") == "EnvMap restarted" and "EnvMap restarted" not in mj.get("last", ""))

        # pages
        for path in ("/virt/moves", f"/virt/moves/job?id={jid}", "/virt/move?c=" + cid + "&vm=100&node=pve-01"):
            g = admin.get(path)
            check(f"{path} renders ({g.status_code})", g.status_code == 200)
        g = admin.get(f"/virt/vm?c={cid}&vm=101&node=pve-01&kind=qemu").text
        check("the VM page offers the move", "/virt/move?c=" in g and "Move while running" in g)
        g = looker.get(f"/virt/vm?c={cid}&vm=101&node=pve-01&kind=qemu").text
        check("…greyed for a reader", "Move while running</button>" in g)
        g = looker.get("/virt/move?c=" + cid + "&vm=101&node=pve-01").text
        check("the move page tells a reader why not", "Administer" in g or "not include" in g)
    finally:
        pve.stop()


def test_started_at() -> None:
    """When a VM was last started, as each hypervisor says it: what tells a
    new VM that restarted after the arrival from the start the move made."""
    from _fake_esxi import FakeEsxi
    h = FakeEsxi().start()
    try:
        conn = {"id": "x", "type": "vsphere", "base_url": h.url, "username": "root", "token": "lab-password",
                "skip_tls": "1"}
        vm = next(k for k, v in h.vms.items() if v["power"] == "poweredOff")
        side = moveside.Esxi(conn, moid=vm)
        check("ESXi: a VM that is off has no start time", side.started_at() is None)
        side.start()
        t = side.started_at()
        check(f"ESXi: a VM's start time is its bootTime ({t and round(time.time() - t, 1)} s ago)",
              t is not None and abs(time.time() - t) < 5)
    finally:
        h.stop()


def test_host_log() -> None:
    """M022a: a system that came from Proxmox gives EnvMap no sign-in in the
    guest on ESXi, so the engine copies its arrival lines into the VM's own
    log (vmware.log) and EnvMap reads them through the host's file service."""
    from _fake_esxi import FakeEsxi
    log = {"text": ""}

    class Host(FakeEsxi):
        def read_file(self, ds, path):
            return log["text"].encode() if path.endswith("/vmware.log") else None
    h = Host().start()
    try:
        conn = {"id": "x", "type": "vsphere", "base_url": h.url, "username": "root", "token": "lab-password",
                "skip_tls": "1"}
        vm = next(iter(h.vms))
        side = moveside.Esxi(conn, moid=vm)
        check("no sign-in in the guest", not side.user)
        log["text"] = ("2026-12-10T11:46:51.127Z In(05) vcpu-0 - CDROM: Connecting sata3:29\n"
                       "2026-12-10T11:51:56.372Z In(05) vcpu-0 - Guest: envmove: ARRIVED: thawed and running here\n"
                       "2026-12-10T11:51:56.380Z In(05) vcpu-0 - Guest: envmove: NOTE network: ens18 is still "
                       "without 10.0.0.5/24 after the move\n")
        got = side.host_log()
        check(f"the engine's lines out of the VM's log, nothing else ({got})",
              got == ["ARRIVED: thawed and running here", "NOTE network: ens18 is still without 10.0.0.5/24 after the move"])
        got = vmmove.arrival_lines(side, wait=0)
        check(f"arrival_lines reads them there without a sign-in ({got})",
              ("NOTE network: ens18 is still without 10.0.0.5/24 after the move", "guest") in got
              and not any(k == "step" for _, k in got))
        log["text"] = "2026-12-10T11:46:51.127Z In(05) vcpu-0 - CDROM: Connecting sata3:29\n"
        got = vmmove.arrival_lines(side, wait=0)
        check(f"none there: one sentence saying where they are ({got})",
              len(got) == 1 and got[0][1] == "step" and vmmove.LOG in got[0][0])
    finally:
        h.stop()

    # what could not be read is said in the move's log, never dropped
    class Silent:
        flavor, via, user = "esxi", "", ""

        def __init__(self, ok):
            self.ok = ok

        def agent_ok(self):
            return self.ok

        def exec(self, script, timeout=0):
            raise virt.VirtError("the guest's own sign-in is needed to reach into an ESXi guest")
    for ok in (True, False):
        # an ended state: a job left "finishing" is one EnvMap's restart takes up again
        job = {"id": f"arrivalrep{int(ok)}x", "state": "done", "log": [], "times": {}}
        vmmove.save(dict(job))
        vmmove._arrival_report(dict(job), Silent(ok), True)
        said = [e["text"] for e in vmmove.load(job["id"])["log"]]
        check(f"tools {'answering' if ok else 'silent'}: the log says the lines were not read and where they are ({said})",
              any(vmmove.LOG in x and ("could not be read" in x if ok else "did not answer" in x) for x in said))
        check(f"…and that the network rules stay in /run until the next restart ({said})",
              any(x.startswith("the rules that kept") and "sign-in" in x for x in said))
        os.remove(vmmove._path(job["id"]))     # a bare record: no page or restart is meant to read it


def test_stalled() -> None:
    """M025d (10 December 2026, ESXi 8.0.3, CentOS 7): a step between VMware
    Tools being stopped and the freeze never returned. EnvMap read the quiet
    tools as a frozen VM and, after 15 minutes, offered to keep it on the new
    VM, which powers off the only copy that ran. The engine now says so
    (envmove/stall.go), in its log and in the VM's own log on the host, and
    EnvMap reads that line in both places."""
    import inspect
    from _fake_esxi import FakeEsxi
    job = {"transfer": {"dst_ip": "169.254.75.186"}}
    why = ("the move stopped before anything was frozen: switching VMware's screen off did not return in 5m0s, "
           "so VMware Tools run again and the system carries on where it was.")
    line = f"STALLED (to 169.254.75.186:{vmmove.RX_PORT}): {why}"
    check("the engine's line is read", vmmove.stalled("VMCI: tools stopped\n" + line + "\n", job) == why)
    check("an older move's line, to another receiver, is not",
          vmmove.stalled(f"STALLED (to 169.254.9.9:{vmmove.RX_PORT}): {why}\n", job) == "")
    check("no line, no reason", vmmove.stalled("VMCI: tools stopped\n", job) == "")

    log = {"text": ""}

    class Host(FakeEsxi):
        def read_file(self, ds, path):
            return log["text"].encode() if path.endswith("/vmware.log") else None
    h = Host().start()
    try:
        conn = {"id": "x", "type": "vsphere", "base_url": h.url, "username": "root", "token": "lab-password",
                "skip_tls": "1"}
        side = moveside.Esxi(conn, moid=next(iter(h.vms)))
        log["text"] = "2026-12-10T11:46:51.127Z In(05) vcpu-0 - CDROM: Connecting sata3:29\n"
        check("a host log without the line: nothing", vmmove._host_stalled(side, job) == "")
        log["text"] += f"2026-12-10T12:51:56.372Z In(05) vcpu-0 - Guest: envmove: {line}\n"
        got = vmmove._host_stalled(side, job)
        check(f"the line out of the VM's own log, with no sign-in in the guest ({got[:60]})", got == why)
        h.stop()
        check("a host that cannot be read is not a stall", vmmove._host_stalled(side, job) == "")
    finally:
        h.stop()

    # where the watcher and the two decisions read it
    w = inspect.getsource(vmmove.watch)
    check("copying: the engine's line ends the move as undone, the VM where it was",
          re.search(r'if "THAWED" in text or stalled\(text, job\) or .*?why = \(?stalled\(text, job\) or refusal\(text\)',
                    w, re.S) is not None)
    check("frozen, tools answering again: the same",
          re.search(r'if "THAWED" in text or stalled\(text, job\) or \("envmove:" in text and _engine_running\(src\) is False\):'
                    r'\s+why = stalled\(text, job\) or came_back\(text\)', w) is not None)
    check("frozen, tools silent: the VM's own log is read before the 15 minutes are counted",
          re.search(r'why = _host_stalled\(src, job\)\s+if why:.*?_after_failure\(job, why, thawed=True\)\s+return'
                    r'\s+if state == "frozen" and time\.time\(\) - job\["times"\]', w, re.S) is not None)
    for fn, before in ((vmmove.keep_new, "src.stop()"), (vmmove.bring_back, "dst.stop()")):
        src_ = inspect.getsource(fn)
        i, j = src_.find("_host_stalled(src, job)"), src_.find(before)
        check(f"{fn.__name__} refuses a VM that never froze, before it powers anything off", 0 < i < j)


def test_tools_settle() -> None:
    """M025b (10 December 2026, ESXi 8.0.3, CentOS 7): VMware Tools started a
    minute earlier read as running with a gray heartbeat for about 30 s, and
    the check said "VMware Tools are not running ... install open-vm-tools"."""
    import threading
    from _fake_esxi import FakeEsxi
    h = FakeEsxi().start()
    was = vmmove.TOOLS_SETTLE
    try:
        conn = {"id": "x", "type": "vsphere", "base_url": h.url, "username": "root", "token": "lab-password",
                "skip_tls": "1"}
        moid = next(k for k, v in h.vms.items() if v.get("power") == "poweredOn")
        vm = h.vms[moid]
        side = moveside.Esxi(conn, moid=moid)
        vmmove.TOOLS_SETTLE = 8
        vm["tools"], vm["heartbeat"] = "guestToolsRunning", "gray"
        check(f"running, gray: tools_state says so ({side.tools_state()})",
              side.tools_state() == {"running": True, "heartbeat": "gray"} and not side.agent_ok())

        def beat():
            time.sleep(2)
            vm["heartbeat"] = "green"
        threading.Thread(target=beat, daemon=True).start()
        t0 = time.time()
        check("a heartbeat that turns green is waited for", vmmove._tools_settle(side) and time.time() - t0 < 8)
        vm["heartbeat"] = "gray"
        t0 = time.time()
        check("one that stays gray is not taken for an answer", not vmmove._tools_settle(side)
              and time.time() - t0 >= 8)
        vm["tools"], vm["heartbeat"] = "guestToolsNotRunning", "gray"
        t0 = time.time()
        check("tools the host does not see running: no wait", not vmmove._tools_settle(side) and time.time() - t0 < 2)
    finally:
        vmmove.TOOLS_SETTLE = was
        h.stop()
    src = open(vmmove.__file__).read()
    check("the check waits the heartbeat out before refusing",
          "elif not src.agent_ok() and not _tools_settle(src):" in src)
    check("…and says what it saw when the tools run without a heartbeat",
          re.search(r'elif \(src\.tools_state\(\) if hasattr\(src, "tools_state"\) else \{\}\)\.get\("running"\):'
                    r'\s+problems\.append\(f"VMware Tools run in the guest, but the host has had no heartbeat', src) is not None)


def test_stand_in() -> None:
    """M015d (10 December 2026, AlmaLinux 8.9, ESXi to Proxmox): a system
    with no QEMU guest agent arrived and ran, and the move ended "stuck",
    because Proxmox shows a system only through that agent. The engine now
    answers the agent's port in its place while the move ends; EnvMap waits
    for the engine to end, reads its log through the stand-in, and asks it
    to run nothing."""
    import threading
    pve = AgentPve().start()
    try:
        conn = {"name": "lab-pve-si", "type": "proxmox", "base_url": pve.url, "username": "root@pam!envmap",
                "token": "pve-token-secret", "skip_tls": "1"}
        side = moveside.Pve(conn, "pve-01", 100)
        check("a real agent is not taken for the stand-in", side.stand_in() is None)
        early = ("memory: 2048 MiB sent\ntools: this system has no QEMU guest agent: EnvMap Move answers its port\n"
                 "ARRIVED: thawed and running here\n")
        pve.stand_in = {"engine": "running", "log": early}

        def ends():
            time.sleep(1.5)
            pve.stand_in = {"engine": "ended", "log": early + "network: ens192 back with 192.168.250.42/24\n"}
        threading.Thread(target=ends, daemon=True).start()
        n = len(pve.scripts)
        got = vmmove.arrival_lines(side, wait=20)
        check(f"the lines come through the stand-in, once the engine has ended ({got})",
              ("network: ens192 back with 192.168.250.42/24", "guest") in got
              and ("ARRIVED: thawed and running here", "guest") in got)
        check(f"…only the arrival's kinds of line ({got})", not any(x.startswith("tools:") for x, _ in got))
        check(f"…and nothing was asked to run ({pve.scripts[n:]})", pve.scripts[n:] == [])
        job = {"id": "standinrep1x", "state": "done", "log": [], "times": {}}
        vmmove.save(dict(job))
        vmmove._arrival_report(dict(job), side, True)
        said = [e["text"] for e in vmmove.load(job["id"])["log"]]
        check(f"the report carries the lines and says the network rules stay ({said})",
              "ARRIVED: thawed and running here" in said and any(x.startswith("the rules that kept") for x in said))
        os.remove(vmmove._path(job["id"]))
        check("the check asks whether an installed agent is switched off", "qgaunit=" in vmmove.GUEST_CHECK)
    finally:
        pve.stop()


def test_selinux_agent() -> None:
    """A Proxmox guest whose agent SELinux confines (RHEL, Alma, Rocky): measured
    on AlmaLinux 10.2 on 9 December 2026, the boolean alone left every command
    confined, and the check's other answers were false."""
    pve = AgentPve().start()
    try:
        pve.guests[100]["config"].pop("efidisk0", None)
        conn = {"name": "lab-pve-se", "type": "proxmox", "base_url": pve.url, "username": "root@pam!envmap",
                "token": "pve-token-secret", "skip_tls": "1", "manage": "1"}
        cid = store.add_virt("", dict(conn))
        other = store.add_virt("", {**conn, "name": "lab-pve-se-other"})
        _user("se-mover@example.com", ["virt", "virt_admin"])
        admin = _client("se-mover@example.com")
        form = {"c": cid, "vm": "100", "node": "pve-01", "to": other, "dst_node": "pve-02",
                "storage": "local-lvm", "iso_storage": "local", "net0": "vmbr0", "vlan0": "20"}
        pve.confined = True
        plan = admin.post("/virt/move/check", json=form).json().get("plan") or {}
        probs = plan.get("problems") or []
        check(f"confined: refused with the one step that works ({probs})",
              not plan.get("ok") and len(probs) == 1 and moveside.QGA_STEP in probs[0])
        check("confined: no false refusal from inside the domain", not any("ip command" in w for w in probs))
        pve.helper = True
        n = len(pve.progs)
        plan = admin.post("/virt/move/check", json=form).json().get("plan") or {}
        check(f"with the helper in place the check passes ({plan.get('problems')})", plan.get("ok") is True)
        check("and says what it runs through, and how to undo it",
              any(moveside.QGA_HELPER in x and moveside.QGA_UNDO in x for x in plan.get("notes") or []))
        check("the plan keeps the helper for the move", (plan.get("src") or {}).get("via") == moveside.QGA_HELPER)
        # F133: this VM has no CD drive; the one the receiver comes in goes again
        pve.guests[100]["config"].pop("ide2", None)
        r = admin.post("/virt/move/start", json=form).json()
        check(f"started ({r.get('error')})", r.get("ok"))
        job = wait_end(admin, r.get("id", ""))
        check(f"moved through the helper (ended {job.get('state')}: "
              f"{[e['text'] for e in job.get('log', [])][-3:]})", job.get("state") == "done")
        nc = pve.guests.get(pve.move["dst"] if pve.move else 0, {}).get("config", {})
        check(f"F133: the drive added for the receiver is taken out again ({sorted(k for k in nc if k[:3] in ('ide', 'sat'))})",
              not any(k[:3] in ("ide", "sat") for k in nc) and nc.get("boot") == "order=scsi0"
              and any("receiver's CD drive (ide2) taken out" in e["text"] for e in job.get("log", [])))
        # the two checks (the page's and the start's) each ask once as the agent is,
        # then go through the helper; every command after that, the arrived
        # system's included (it is the same guest), runs through it
        check(f"every command of the move ran through the helper ({pve.progs[n:]})",
              pve.progs[n:].count("/bin/sh") == 2 and pve.progs[-1] == moveside.QGA_HELPER)
        check("the start reached the guest's engine", bool(pve.sent))
    finally:
        pve.stop()


def test_busy_agent() -> None:
    """A guest whose agent is silent for a while because its disk is busy
    (10 December 2026: 10 to 37 s on a nested Proxmox while another VM
    installed). Proxmox then answers "QEMU guest agent is not running" without
    passing the command on. The move waits that out while nothing is frozen,
    and never while it watches for a freeze."""
    pve = AgentPve().start()
    try:
        pve.guests[100]["config"].pop("efidisk0", None)
        conn = {"name": "lab-pve-busy", "type": "proxmox", "base_url": pve.url, "username": "root@pam!envmap",
                "token": "pve-token-secret", "skip_tls": "1", "manage": "1"}
        side = moveside.Pve(conn, "pve-01", 100)
        pve.busy_until = time.time() + 1.5
        try:
            side.exec("true", 10)
            raised = ""
        except virt.VirtError as e:
            raised = str(e)
        check(f"no patience: the refusal comes back at once ({raised})", moveside.AGENT_GONE in raised)
        pve.busy_until = time.time() + 1.5
        side.patience = 6
        t0 = time.time()
        code, _ = side.exec("true", 10)
        check(f"with patience: answered after the silence ({time.time() - t0:.1f} s)",
              code == 0 and time.time() - t0 >= 1.4)
        # silent once the command has started: its status is asked again too
        pve.busy_until, pve.execs, pve.stall_on_exec, pve.stall_for = 0.0, 0, 1, 1.5
        t0 = time.time()
        code, _ = side.exec("true", 10)
        check(f"a command's status is waited for through the silence ({time.time() - t0:.1f} s)",
              code == 0 and time.time() - t0 >= 1.4)
        pve.stall_on_exec = 0
        # silent between two parts of a file: the next part is written once it answers
        pve.busy_until, pve.writes, pve.stall_on_write, pve.stall_for = 0.0, 0, 1, 1.5
        blob = os.urandom(moveside.CHUNK * 2 + 10)
        t0 = time.time()
        try:
            side.put("/tmp/envmap-busy-probe", blob)
            put_err = ""
        except virt.VirtError as e:
            put_err = str(e)
        check(f"a file's next part waits through the silence ({time.time() - t0:.1f} s, {pve.writes} parts, "
              f"{put_err})", not put_err and time.time() - t0 >= 1.4 and pve.writes == 3
              and pve.files.get("/tmp/envmap-busy-probe") == blob)
        pve.stall_on_write = 0
        # anything else Proxmox refuses is not asked again
        calls = []

        def refuse(*a, **k):
            calls.append(a)
            raise virt.VirtError("Proxmox refused: Permission check failed (/vms/100, VM.Monitor)")
        side.api = refuse
        try:
            side.exec("true", 10)
        except virt.VirtError:
            pass
        check(f"another refusal is raised at once ({len(calls)} call)", len(calls) == 1)
        del side.api

        cid = store.add_virt("", dict(conn))
        other = store.add_virt("", {**conn, "name": "lab-pve-busy-other"})
        _user("busy-mover@example.com", ["virt", "virt_admin"])
        admin = _client("busy-mover@example.com")
        form = {"c": cid, "vm": "100", "node": "pve-01", "to": other, "dst_node": "pve-02",
                "storage": "local-lvm", "iso_storage": "local", "net0": "vmbr0", "vlan0": "20"}
        pve.busy_until, pve.writes, pve.stall_on_write, pve.stall_for = 0.0, 0, 1, 4.0
        seen = []
        real = vmmove.watch

        def spy(job, src, dst):
            seen.append((src.patience, dst.patience))
            return real(job, src, dst)
        vmmove.watch = spy
        try:
            r = admin.post("/virt/move/start", json=form).json()
            check(f"started ({r.get('error')})", r.get("ok"))
            job = wait_end(admin, r.get("id", ""), 120)
        finally:
            vmmove.watch = real
        check("the agent was silent during the engine's copy", pve.writes >= 1 and pve.busy_until > 0)
        check(f"moved all the same (ended {job.get('state')}: {[e['text'] for e in job.get('log', [])][-3:]})",
              job.get("state") == "done")
        check(f"the watch for a freeze takes silence as an answer ({seen})", seen == [(0, 0)])
    finally:
        pve.stop()


def test_arrival_lines() -> None:
    """The engine's lines read on the new VM after an arrival. From an ESXi
    source the Proxmox side has no helper set (10 December 2026): an SELinux
    guest's agent could not read /run, and grep's "Permission denied" went
    into the move's log as the guest's own words."""
    pve = AgentPve().start()
    try:
        conn = {"name": "lab-pve-al", "type": "proxmox", "base_url": pve.url, "username": "root@pam!envmap",
                "token": "pve-token-secret", "skip_tls": "1"}
        pve.confined, pve.helper = True, True
        got = vmmove.arrival_lines(moveside.Pve(conn, "pve-01", 100), wait=0)
        check(f"confined, helper there: the lines come back through it ({got})",
              ("ARRIVED: thawed and running here", "guest") in got and pve.progs[-1] == moveside.QGA_HELPER)
        pve.helper = False
        got = vmmove.arrival_lines(moveside.Pve(conn, "pve-01", 100), wait=0)
        check(f"confined, no helper: one line saying where the log is, nothing the command printed ({got})",
              len(got) == 1 and got[0][1] == "step" and vmmove.LOG in got[0][0]
              and not any("Permission denied" in x for x, _ in got))
        pve.confined = False
        got = vmmove.arrival_lines(moveside.Pve(conn, "pve-01", 100), wait=0)
        check(f"not confined: the lines as they are ({got})",
              [k for _, k in got] == ["guest", "guest"] and pve.progs[-1] == "/bin/sh")
    finally:
        pve.stop()

    # the command itself, under a real shell: the stand-in answers by pattern
    # and cannot tell a failed grep piped into tail from a good one
    class Local:
        flavor, via = "esxi", ""

        def __init__(self, path):
            self.path = path

        def exec(self, script, timeout=0):
            r = subprocess.run(["/bin/sh", "-c", script.replace(vmmove.LOG, self.path)],
                               capture_output=True, text=True)
            return r.returncode, r.stdout + r.stderr
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "envmove.log")
        with open(f, "w") as fh:
            fh.write("kdump: rebuilt\nARRIVED: thawed and running here\n")
        got = vmmove.arrival_lines(Local(f))
        check(f"a real shell: the matching lines only ({got})", got == [("ARRIVED: thawed and running here", "guest")])
        got = vmmove.arrival_lines(Local(os.path.join(d, "gone.log")))
        check(f"a real shell, a log it cannot read: the one sentence ({got})",
              len(got) == 1 and got[0][1] == "step" and "No such file" not in got[0][0])

    # M021d: the engine's last lines on arrival (the cards handed back) come
    # after EnvMap's tidying; the log is read once the engine has ended
    class Late:
        flavor, via = "esxi", ""

        def __init__(self):
            self.asked = 0

        def exec(self, script, timeout=0):
            if "kill -0" in script:
                self.asked += 1
                return (0 if self.asked < 3 else 1), ""
            done = "network: ens18 announced to the system again\n" if self.asked >= 3 else ""
            return 0, "ARRIVED: thawed and running here\n" + done
    poll = vmmove.ARRIVAL_POLL
    vmmove.ARRIVAL_POLL = 0.01
    try:
        late = Late()
        got = vmmove.arrival_lines(late)
        check(f"the lines are read once the engine has ended ({got})",
              ("network: ens18 announced to the system again", "guest") in got and late.asked == 3)
        late = Late()
        got = vmmove.arrival_lines(late, wait=0)
        check(f"and not waited for past the time it gets ({got})", late.asked == 1 and len(got) == 1)
    finally:
        vmmove.ARRIVAL_POLL = poll


def test_balloon() -> None:
    """Proxmox's memory balloon on a kernel that crashes when it is taken down
    (Linux 6.11 and later, CVE-2026-64457; measured on AlmaLinux 10.2 on 9
    December 2026): the check says so before anything is made and offers one
    restart without the device, which never applies anybody else's change and
    is taken back when it cannot finish."""
    from app import balloonoff
    REPORTS = "0100010000000000000000000000110010000000100000000000000000000000"    # stats + reporting
    HINTS = "0101010000000000000000000000110010000000100000000000000000000000"      # + free page hints
    check("the gap: reporting without hints", vmmove.balloon_trap({"kernel": "6.12.0-211.el10.x86_64",
                                                                   "balloon": [REPORTS]}))
    check("no gap with hints", not vmmove.balloon_trap({"kernel": "6.12.0", "balloon": [HINTS]}))
    check("a kernel before 6.11 files and looks up alike",
          not vmmove.balloon_trap({"kernel": "6.8.0-49-generic", "balloon": [REPORTS]}))
    check("no balloon, no trap", not vmmove.balloon_trap({"kernel": "6.12.0"}))
    # M021a: Debian 13.8's 6.12.117 carries the fix (6.12.96); a distribution's
    # own numbering, or a series that ended without it, is still refused
    for k, trap in (("6.12.117+deb13-amd64", False), ("6.12.96", False), ("6.12.95", True),
                    ("6.18.39-200.fc43.x86_64", False), ("6.18.38", True), ("6.17.7-300.fc43.x86_64", True),
                    ("7.0.12-arch1-1", True), ("7.1.4", False), ("7.1.3", True), ("7.2.1", False),
                    ("6.12.0-211.7.3.el10_2.x86_64", True), ("6.14.0-37-generic", True), ("6.11.11", True)):
        check(f"balloon, kernel {k}: {'refused' if trap else 'moves'}",
              vmmove.balloon_trap({"kernel": k, "balloon": [REPORTS]}) == trap)
    pve = AgentPve().start()
    old_wait = balloonoff.SHUT_WAIT
    try:
        pve.guests[100]["config"].pop("efidisk0", None)
        conn = {"name": "lab-pve-bl", "type": "proxmox", "base_url": pve.url, "username": "root@pam!envmap",
                "token": "pve-token-secret", "skip_tls": "1", "manage": "1"}
        cid = store.add_virt("", dict(conn))
        other = store.add_virt("", {**conn, "name": "lab-pve-bl-other"})
        _user("bl-mover@example.com", ["virt", "virt_admin"])
        admin = _client("bl-mover@example.com")
        form = {"c": cid, "vm": "100", "node": "pve-01", "to": other, "dst_node": "pve-02",
                "storage": "local-lvm", "iso_storage": "local", "net0": "vmbr0", "vlan0": "20"}
        pve.kernel, pve.balloon_features = "6.12.0-211.7.3.el10_2.x86_64", REPORTS
        r = admin.post("/virt/move/check", json=form).json()
        plan = r.get("plan") or {}
        check(f"refused before anything is made ({plan.get('problems')})",
              not plan.get("ok") and any("CVE-2026-64457" in w for w in plan.get("problems") or []))
        check(f"with the restart and the powered-off move as ways ({plan.get('ways')})",
              (plan.get("ways") or {}).get("balloon") and (plan.get("ways") or {}).get("off"))
        n_vms = len(pve.guests)
        go = {"c": cid, "vm": "100", "node": "pve-01", "to": other, "dst_node": "pve-02"}

        def run(expect: str) -> dict:
            r = admin.post("/virt/migrate/balloon", json=go).json()
            if not r.get("ok"):
                return {"state": "refused", "say": r.get("error", "")}
            st = r["job"]
            for _ in range(100):
                if st.get("state") in ("done", "undone", "failed"):
                    break
                time.sleep(0.2)
                st = admin.get(f"/virt/migrate/balloon?id={st['id']}").json().get("job") or st
            return st

        # someone else's change waiting for the next start: never applied by this restart
        pve.pending = [{"key": "cores", "value": 2, "pending": 4}]
        st = run("refused")
        check(f"a pending change of somebody else's refuses it ({st.get('say')})",
              st.get("state") in ("failed", "refused") and "cores" in st.get("say", "")
              and "balloon" not in pve.guests[100]["config"])
        pve.pending = []
        # a guest that will not shut down: nothing forced, the setting taken back
        old_ask = moveside.Pve.ASK_INSIDE_AFTER
        pve.ignore_shutdown, pve.ignore_poweroff, balloonoff.SHUT_WAIT = True, True, 1
        moveside.Pve.ASK_INSIDE_AFTER = 0
        st = run("undone")
        check(f"a guest that does not shut down: undone, nothing forced ({st.get('say')})",
              st.get("state") == "undone" and pve.guests[100]["status"] == "running")
        check("  and its balloon setting is as it was (no setting at all)", "balloon" not in pve.guests[100]["config"])
        check("  and its own system was asked once, cleanly (F126)", pve.scripts.count("systemctl poweroff") == 1)
        # F126: a guest that ignores Proxmox's request (no D-Bus) but not its own systemd
        pve.ignore_poweroff, balloonoff.SHUT_WAIT = False, 30
        st = run("done")
        check(f"a system that ignores Proxmox's shutdown is asked itself, and restarts without the balloon "
              f"({st.get('state')}: {st.get('say')})",
              st.get("state") == "done" and str(pve.guests[100]["config"].get("balloon")) == "0"
              and pve.scripts.count("systemctl poweroff") == 2)
        pve.guests[100]["config"].pop("balloon", None)
        pve.booted.pop(100, None)
        moveside.Pve.ASK_INSIDE_AFTER = old_ask
        pve.ignore_shutdown, balloonoff.SHUT_WAIT = False, old_wait
        st = run("done")
        check(f"restarted without the balloon ({st.get('state')}: {st.get('say')})",
              st.get("state") == "done" and str(pve.guests[100]["config"].get("balloon")) == "0"
              and pve.guests[100]["status"] == "running")
        check("audited", audits("virt_vm_balloon_off_done"))
        plan = admin.post("/virt/move/check", json=form).json().get("plan") or {}
        check(f"then the check passes ({plan.get('problems')})", plan.get("ok") is True)
        check("nothing was made on the target by any of it", len(pve.guests) == n_vms)
    finally:
        balloonoff.SHUT_WAIT = old_wait
        pve.stop()


def test_cd_lock() -> None:
    # the question a real ESXi 8.0.3 host asked when the moved system had the
    # receiver CD's door locked (29 November 2026)
    txt = ("The guest operating system has locked the CD-ROM door and is probably using the CD-ROM, which can prevent "
           "the guest from recognizing media changes. If possible, eject the CD-ROM from inside the guest before "
           "disconnecting. Disconnect anyway and override the lock?")
    q = {"_type": "VirtualMachineQuestionInfo", "id": "71579553", "text": txt,
         "choice": {"choiceInfo": [{"label": "button.yes", "summary": "Yes", "key": "0"},
                                   {"label": "button.no", "summary": "No", "key": "1"}], "defaultIndex": "1"},
         "message": {"id": "msg.cdromdisconnect.locked", "text": txt}}
    check("the CD-lock question is answered yes", moveside.cd_lock_yes(q) == ("71579553", "0"))
    other = dict(q, text="The virtual machine might have been moved or copied.",
                 message={"id": "msg.uuid.altered", "text": "moved or copied?"})
    check("any other question is left alone", moveside.cd_lock_yes(other) is None)
    check("no question, nothing to answer", moveside.cd_lock_yes(None) is None and moveside.cd_lock_yes({}) is None)


def test_cd_let_go() -> None:
    # F131: the receiver CD comes out of a Proxmox VM only once the system has let go of it
    class Side:
        flavor, via = "proxmox", ""

        def __init__(self, code=1, si=None):
            self.code, self.si, self.ran = code, si, []

        def stand_in(self):
            return self.si

        def unconfine(self):
            return False

        def exec(self, script, timeout):
            self.ran.append(script)
            return self.code, ""
    s, t0 = Side(code=0), time.time()
    check("a system that said it let go of the disc is not waited for",
          vmmove._cd_let_go(s, wait=5) == "" and time.time() - t0 < 1 and s.ran and vmmove.LOG in s.ran[0])
    s, t0 = Side(code=1), time.time()
    late = vmmove._cd_let_go(s, wait=0.6)
    check(f"one that never says so is waited for, then the step says why ({late})",
          "had not said within 0.6 s" in late and time.time() - t0 >= 0.6)
    # the stand-in for a missing agent: its log is never read here (reading it
    # through lets the stand-in go); the engine's end is waited for
    s = Side(si={"engine": "running"})
    check("a stand-in's running engine is waited for", vmmove._cd_let_go(s, wait=0.6) != "" and not s.ran)
    s = Side(si={"engine": "ended"})
    check("a stand-in's ended engine has let go of the disc", vmmove._cd_let_go(s, wait=5) == "" and not s.ran)
    # the line the engine prints is the line looked for (envmove/cdeject.go)
    src = (ROOT / "envmove" / "cdeject_linux.go").read_text()
    said = [m.replace("%s", "/dev/sr0").replace("%v", "x") for m in re.findall(r'fmt\.Print(?:f|ln)\("(devices: [^"]*)', src)]
    check(f"each of the engine's CD lines is one EnvMap waits for ({len(said)})",
          len(said) >= 5 and all(re.search(vmmove.CD_LET_GO, x) for x in said))
    check("and the move's log carries them", all(re.search(vmmove.ARRIVAL_LINES, x) for x in said))


def test_came_back() -> None:
    # the old copy's line when the new VM found a processor silent once the
    # system had arrived (the engine's "thaw <why>", 0.7.82)
    log = ("WAITING: this system stays frozen. Type die when it runs on the other side, or thaw to carry on here.\n"
           "THAWED: carrying on here: processor 1 of the new VM did not answer once the system had arrived; "
           "nothing of the system ran there\n")
    why = vmmove.came_back(log)
    check("the old copy's reason reaches the page", "processor 1 of the new VM did not answer" in why
          and why.startswith("The system came back where it was"))
    check("a plain thaw gives no reason", vmmove.came_back("THAWED: carrying on here\n") == "")
    check("no thaw, no reason", vmmove.came_back("ARRIVED: thawed and running here\n") == "")
    # the old copy's own failure after the image (core.c thawfail), seen on
    # real ESXi hosts on 10 December 2026 with an undone move and no reason
    log = ("clock: the kernel moved this system's clock on by 700058 ms while it made the image\n"
           "image taken; bringing the network card back to carry it out\n"
           "THAWED: cannot reach the receiver to send the image\n")
    why = vmmove.came_back(log)
    check("a thaw after the image gives its reason", why == "The system came back where it was, before anything "
          "of it ran on the new VM: cannot reach the receiver to send the image.")
    why = vmmove.came_back("THAWED: sending: ECONNRESET\n")
    check("a thaw with an error names it", why.endswith(": sending: ECONNRESET."))
    # the engine's helper that brings the devices back when the engine ended
    # before the freeze (F130, comeback.go) says why in the words the page
    # takes a reason from: read out of the Go source, not copied here
    call = re.search(r'say\(("THAWED: .*?")\)\n', (ROOT / "envmove" / "comeback.go").read_text(), re.S)
    line = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', call.group(1))) if call else ""
    why = vmmove.came_back(line + "\n")
    check("the comeback helper's line gives the page its reason", "ended before the system froze" in why
          and why.startswith("The system came back where it was"))


# vim.vm.ConfigSpec's own order (the vSphere API's schema). A host refuses a
# field out of it with "Unexpected element tag": a powered-off move's helper
# put annotation after numCPUs and every such move from a licensed ESXi host
# stopped there (real ESXi 8.0.3, 1 December 2026); the nested Proxmox test VM
# had nestedHVEnabled before deviceChange.
VIM_CONFIG_ORDER = (
    "changeVersion name version createDate uuid instanceUuid locationId guestId alternateGuestName annotation "
    "files tools flags consolePreferences powerOpInfo rebootPowerOff numCPUs vcpuConfig numCoresPerSocket memoryMB "
    "memoryHotAddEnabled cpuHotAddEnabled cpuHotRemoveEnabled virtualICH7MPresent virtualSMCPresent deviceChange "
    "cpuAllocation memoryAllocation latencySensitivity cpuAffinity memoryAffinity networkShaper cpuFeatureMask "
    "extraConfig swapPlacement bootOptions vAppConfig ftInfo repConfig vAppConfigRemoved vAssertsEnabled "
    "changeTrackingEnabled firmware maxMksConnections guestAutoLockEnabled managedBy memoryReservationLockedToMax "
    "nestedHVEnabled vPMCEnabled scheduledHardwareUpgradeInfo vmProfile messageBusTunnelEnabled crypto "
    "migrateEncryption sgxInfo ftEncryptionMode guestMonitoringModeInfo sevEnabled virtualNuma motherboardLayout").split()


def config_order(xml: str) -> list[str]:
    """The top-level fields of a ConfigSpec body that are out of VMware's order
    (or unknown to this list): [] when the host will read it."""
    root = ET.fromstring('<c xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
                         'xmlns:xsd="http://www.w3.org/2001/XMLSchema">' + xml + "</c>")
    wrong, at = [], -1
    for el in root:
        tag = el.tag.split("}")[-1]
        if tag not in VIM_CONFIG_ORDER:
            wrong.append(f"{tag} (not in the list)")
            continue
        i = VIM_CONFIG_ORDER.index(tag)
        if i < at:
            wrong.append(f"{tag} after {VIM_CONFIG_ORDER[at]}")
        at = max(at, i)
    return wrong


def test_config_order() -> None:
    from app import coldside
    helper = coldside._esxi_helper_spec("envmap-helper-x-give", "datastore1", iso="[datastore1] envmove/h.iso",
                                        net="VM Network", mac="00:50:56:00:00:01",
                                        disks=[("[datastore1] vm/vm.vmdk", 16 * 1048576)], places=[{"t": 0}],
                                        serial="[datastore1] envmove/h.log")
    check(f"a powered-off move's ESXi helper is in VMware's order ({config_order(helper)})", config_order(helper) == [])
    pf = {"flavor": "proxmox", "name": "x", "cpus": 2, "cores": 2, "sockets": 1, "memory_mb": 2048, "firmware": "efi",
          "disks": [{"key": "scsi0", "gib": 16, "bytes": 16 << 30}], "nics": [], "nested": True}
    nested = moveside.esxi_spec(pf, name="x", datastore="datastore1", nets=[], transfer=None, iso=None, target="8.0.3")
    check(f"a VM shown hardware virtualization, from Proxmox, in VMware's order ({config_order(nested)})",
          config_order(nested) == [] and "<nestedHVEnabled>true</nestedHVEnabled>" in nested
          and nested.endswith("<motherboardLayout>i440bxHostBridge</motherboardLayout>"))


class _Side:
    """A side of a move that records what is asked of it, in order (F63)."""

    def __init__(self, role: str, calls: list, flavor: str = "esxi", road: str = "api", clock: dict | None = None):
        self.role, self.calls, self.flavor, self.road, self.clock = role, calls, flavor, road, dict(clock or {})

    def tools_clock(self):
        self.calls.append((self.role, "tools_clock"))
        return dict(self.clock)

    def tools_clock_hold(self):
        self.calls.append((self.role, "tools_clock_hold"))
        self.clock = {k: "FALSE" for k in moveside.TOOLS_CLOCK}
        return "held"

    def tools_clock_back(self, values, whose="the new VM"):
        self.calls.append((self.role, "tools_clock_back", dict(values), whose))
        self.clock = dict(values)
        return f"back on {whose}"

    def exec(self, script, timeout=0):
        self.calls.append((self.role, "exec"))
        return 0, ""

    def __getattr__(self, n):
        if n.startswith("__"):
            raise AttributeError(n)

        def f(*a, **k):
            self.calls.append((self.role, n))
            return {} if n == "build" else None
        return f


def test_tools_clock() -> None:
    """F63: VMware Tools set the clock from the host when they start, and at
    every device change of a running VM while continue or resume.disk is on
    (both are, unless a VM says otherwise). A running move's new VM is built
    with the three off and has the VM's own values back after its last device
    change; the source has them off from before its transfer card is added
    until the card is out, then its own again."""
    from _fake_esxi import FakeEsxi
    from app import esxshell
    keys = moveside.TOOLS_CLOCK
    check("the three settings that set the clock: a start of the tools, and a device change (either of two)",
          set(keys) == {"time.synchronize.tools.startup", "time.synchronize.continue", "time.synchronize.resume.disk"})
    off = [f"<extraConfig><key>{k}</key><value xsi:type=\"xsd:string\">FALSE</value></extraConfig>" for k in keys]
    pf = {"flavor": "proxmox", "name": "x", "cpus": 2, "cores": 2, "sockets": 1, "memory_mb": 2048, "firmware": "efi",
          "disks": [{"key": "scsi0", "gib": 16, "bytes": 16 << 30}], "nics": [{"key": "net0", "mac": "bc:24:11:0a:00:01"}]}
    run = moveside.esxi_spec(pf, name="x-moving", datastore="datastore1", nets=[{"network": "VM Network"}],
                             transfer={"dst_mac": "00:50:56:12:34:56", "dst_net": "Transfer"},
                             iso="[datastore1] envmove/envmove-x.iso", target="8.0.3")
    cold = moveside.esxi_spec(pf, name="x", datastore="datastore1", nets=[{"network": "VM Network"}], transfer=None,
                              iso=None, target="8.0.3")
    check("a running move's new VM starts with all three off", all(o in run for o in off))
    check(f"and stays in VMware's order ({config_order(run)})", config_order(run) == [])
    check("a powered-off move's new VM is not touched: the system starts there afresh",
          not any(k in cold for k in keys))
    vmx, _ = esxshell.vmx_text({**pf, "guest_id": ""}, name="x", stem="x", nets=[{"network": "VM Network"}],
                                transfer={"dst_mac": "00:50:56:12:34:56", "dst_net": "Transfer"},
                                iso_file="/vmfs/volumes/ds/envmove/x.iso", hw=19)
    vmx_cold, _ = esxshell.vmx_text({**pf, "guest_id": ""}, name="x", stem="x", nets=[{"network": "VM Network"}],
                                     transfer=None, iso_file=None, hw=19)
    check("the shell road writes the same three lines for a running move, and none for a powered-off one",
          all(f'{k} = "FALSE"' in vmx for k in keys) and not any(k in vmx_cold for k in keys))

    h = FakeEsxi().start()
    try:
        conn = {"id": "x", "type": "vsphere", "base_url": h.url, "username": "root", "token": "lab-password",
                "skip_tls": "1"}
        vm = next(iter(h.vms))
        side = moveside.Esxi(conn, moid=vm)
        ex = h.vms[vm].setdefault("extra", {})
        ex["guestinfo.other"] = "kept"
        check("a VM with none of them reads as none", side.tools_clock() == {})
        ex[keys[1]] = "TRUE"
        check("a VM's own value is read, and only for these keys", side.tools_clock() == {keys[1]: "TRUE"})
        check("and travels with the facts, to be put back", side.facts().get("tools_clock") == {keys[1]: "TRUE"})
        said = side.tools_clock_hold()
        check(f"held: all three off ({said[:60]}…)", all(ex.get(k) == "FALSE" for k in keys))
        said = side.tools_clock_back({keys[1]: "TRUE"}, "the old VM")
        check(f"back: the VM's own value, and the ones it did not have taken away ({said})",
              ex.get(keys[1]) == "TRUE" and keys[0] not in ex and keys[2] not in ex and "the old VM" in said
              and ex.get("guestinfo.other") == "kept")
        side.tools_clock_hold()
        said = side.tools_clock_back({})
        check(f"back to none: every one taken away, as the VM had none ({said[:70]}…)",
              not any(k in ex for k in keys) and "kept its own time" in said and "device change" in said)
        # the host may spell a value its own way (VM 125 read "0" while off,
        # "FALSE" while running): a value put back is compared by what it means
        class Spells(dict):
            def __setitem__(self, k, v):
                super().__setitem__(k, {"0": "FALSE", "1": "TRUE"}.get(v, v))
        h.vms[vm]["extra"] = ex = Spells(ex)
        try:
            said = side.tools_clock_back({keys[2]: "0"}, "the old VM")
            check(f"a value the host spells its own way is the same value ({said})", ex.get(keys[2]) == "FALSE")
        except moveside.VirtError as e:
            check(f"a value the host spells its own way is the same value ({e})", False)
        side.tools_clock_hold()
        check("…and a VM is held whatever its own spelling", all(ex.get(k) == "FALSE" for k in keys))

        class NoChange(moveside.Esxi):
            """A host that answers the change and does not make it."""
            @property
            def es(self):
                real = moveside.Esxi.es.fget(self)
                return type("W", (), {"task": lambda _s, body: "task-1", "raw": real.raw})()

            def _wait(self, t):
                return None
        ex[keys[0]] = "TRUE"
        try:
            NoChange(conn, moid=vm).tools_clock_hold()
            check("a change the host did not make is refused", False)
        except moveside.VirtError as e:
            check(f"a change the host did not make is refused ({e})", keys[0] in str(e))
    finally:
        h.stop()

    shell = esxshell.EsxiShell.__new__(esxshell.EsxiShell)
    said = shell.tools_clock_back({})
    check(f"the shell road says the lines stay, and how they are taken out ({said[:80]}…)",
          "cannot change a running VM's settings" in said and "Configuration parameters" in said
          and all(k in said for k in keys))
    said = shell.tools_clock_back({k: "FALSE" for k in keys})
    check("…and that a VM which had them off has its own", "VM's own" in said)

    # ── the move: what is asked of each side, in order ──
    src_code = open(os.path.join(ROOT, "app", "vmmove.py")).read()
    for f in ("moveside.py", "esxshell.py"):
        body = open(os.path.join(ROOT, "app", f)).read()
        check(f"{f}: build() records the VM's own values", '"tools_clock": dict(src.get("tools_clock") or {})' in body)
    prep = src_code[src_code.index("def _prepare("):src_code.index("def _engine_running(")]
    hold, rec, add = (prep.find("say(job, src.tools_clock_hold())"), prep.find('job["built"]["src_clock"] = src.tools_clock()'),
                      prep.find('job["built"]["scard"] = src.add_card('))
    check("the source's values are written down, then held, before its transfer card is added",
          -1 < rec < hold < add and 'src.flavor == "esxi" and getattr(src, "road", "") != "shell"' in prep[:hold])

    own = {keys[1]: "TRUE"}
    # a failure after the card was added: the card out first, then the VM's own values
    calls: list = []
    src, dst = _Side("src", calls, clock={k: "FALSE" for k in keys}), _Side("dst", calls)
    job = {"id": "c10c0c10c0c1", "created": time.time(), "state": "preparing", "by": {"email": "x@example.com"},
           "src": {"conn": "x", "conn_name": "a", "flavor": "esxi", "node": "", "vm": "5", "name": "t"},
           "dst": {"conn": "y", "conn_name": "b", "flavor": "esxi", "node": "", "production": False},
           "transfer": {}, "built": {"scard": "4001", "src_clock": own}, "times": {}, "log": []}
    vmmove.save(dict(job))
    real_sides = vmmove._sides
    vmmove._sides = lambda j: (src, dst)
    try:
        vmmove._after_failure(dict(job), "a test failure", thawed=True)
        names = [c[1] for c in calls if c[0] == "src"]
        back = [c for c in calls if c[1] == "tools_clock_back"]
        check(f"undone: the card out, then the VM's own values back ({names})",
              "remove_card" in names and "tools_clock_back" in names
              and names.index("remove_card") < names.index("tools_clock_back")
              and back and back[0][0] == "src" and back[0][2] == own)
        # a move from before this change has no record: nothing is put back
        calls.clear()
        vmmove.save({**job, "id": "c10c0c10c0c2", "built": {"scard": "4001"}})
        vmmove._after_failure({**job, "id": "c10c0c10c0c2", "built": {"scard": "4001"}}, "again", thawed=True)
        check("a move with no record of them puts nothing back", not any(c[1] == "tools_clock_back" for c in calls))
        # arrived: the new VM's values back after its CD and card, the old VM's after its own changes
        calls.clear()
        arr = {**job, "id": "c10c0c10c0c3", "state": "finishing",
               "built": {"scard": "4001", "src_clock": own, "tcard": "4002", "cd": "3002", "iso": "[ds] x.iso",
                         "tools_clock": {}}}
        vmmove.save(dict(arr))
        vmmove._arrived(dict(arr), src, dst)
        d = [c[1] for c in calls if c[0] == "dst"]
        s_ = [c[1] for c in calls if c[0] == "src"]
        backs = {c[0]: c for c in calls if c[1] == "tools_clock_back"}
        check(f"arrived: the new VM's back after its CD and card ({d})",
              "tools_clock_back" in d and d.index("cd_out") < d.index("tools_clock_back")
              and d.index("remove_card") < d.index("tools_clock_back") and backs["dst"][2] == {})
        check(f"…and the old VM's own values back after its card and cards ({s_})",
              "tools_clock_back" in s_ and s_.index("remove_card") < s_.index("tools_clock_back")
              and s_.index("disconnect_cards") < s_.index("tools_clock_back")
              and backs["src"][2] == own and backs["src"][3] == "the old VM")
    finally:
        vmmove._sides = real_sides

    # the shell road's source cannot be held: its check says so, only when the guest is behind
    check("the guest check measures the guest's clock against its host's",
          'vmware-toolbox-cmd stat hosttime' in vmmove.GUEST_CHECK and "hostlag=" in vmmove.GUEST_CHECK)
    line = next(l for l in vmmove.GUEST_CHECK.split("\n") if "hostlag" in l)
    with tempfile.TemporaryDirectory() as bin_:
        # a guest 5 s behind its host: the host's time read and parsed, the guest's own
        for n, body in (("vmware-toolbox-cmd", 'echo "10 Dec 2026 06:15:51"'),
                        ("date", '[ "$1" = -d ] && echo 1005 || echo 1000')):
            with open(os.path.join(bin_, n), "w") as f:
                f.write("#!/bin/sh\n" + body + "\n")
            os.chmod(os.path.join(bin_, n), 0o755)
        out = subprocess.run(["/bin/sh", "-c", line], capture_output=True, text=True,
                             env={**os.environ, "PATH": bin_ + os.pathsep + os.environ.get("PATH", "")}).stdout
        check(f"…and prints how far behind it is ({out.strip()})", out.strip() == "hostlag=-5")
        os.remove(os.path.join(bin_, "vmware-toolbox-cmd"))
        out = subprocess.run(["/bin/sh", "-c", line], capture_output=True, text=True,
                             env={**os.environ, "PATH": bin_}).stdout
        check(f"…and nothing without VMware Tools ({out.strip()!r})", out.strip() == "")
    note = src_code[src_code.index('lag = g.get("hostlag") or ""'):src_code.index("except VirtError as e:", src_code.index('lag = g.get("hostlag")'))]
    check("the note is for the shell road, a guest behind by CLOCK_BEHIND_S or more",
          'getattr(src, "road", "") == "shell"' in note and "int(lag) <= -CLOCK_BEHIND_S" in note
          and "Configuration parameters" in note)


def test_esxi_script_private() -> None:
    """A licensed ESXi guest's script is uploaded for root to read only (SEC-41):
    it carries the move's tokens, and /tmp is everybody's."""
    side = moveside.Esxi({"id": "x", "base_url": "https://esx.example.internal", "username": "root",
                          "token": "pw"}, "1", "root", "guest-pw")
    sent: list = []

    class FakeEs:
        def returnval(self, body):
            sent.append(body)
            return "https://esx.example.internal/guestFile?id=1"

    class Answer:
        status_code = 200
    side._es, side._gom = FakeEs(), {"file": "gfm", "proc": "gpm"}
    real = moveside.httpx.put
    moveside.httpx.put = lambda *a, **kw: Answer()
    try:
        side.put("/tmp/envmove-x.sh", b"ENVMOVE_BOOTTOKEN='secret' ...")
    finally:
        moveside.httpx.put = real
    check(f"a script is uploaded to an ESXi guest readable by its owner only ({sent[-1:]})",
          sent and "<permissions>384</permissions>" in sent[-1])


def test_log_in_memory() -> None:
    # the frozen engine writes each line to its log; a file on a disk the move
    # holds (between ESXi and Proxmox) blocks it for ever (1 December 2026)
    check(f"the engine's log is in memory ({vmmove.LOG})", vmmove.LOG.startswith(("/run/", "/dev/shm/")))
    job = {"transfer": {"dst_mac": "02:00:00:00:00:02", "dst_ip": "169.254.10.2", "prefix": 30, "src_mac": "02:00:00:00:00:01"},
           "tokens": {"boot": "b" * 32, "verdict": "v" * 32}, "cross": True}
    cmd = vmmove._send_command(job)
    check(f"a move between ESXi and Proxmox sends the engine's output to that file ({cmd[:80]}…)",
          f">> {vmmove.LOG} 2>&1" in cmd and "-repoint" in cmd and "/var/log" not in cmd)


def test_refusal() -> None:
    # the receiver's processor lines (envmove/cpuflags.go), as the page says them
    head = "envmove: the receiver refuses this system; nothing was frozen\n"
    isa = vmmove.refusal(head + "receiver: processor: the sender uses features this machine does not offer: avx512f\n")
    check("a missing instruction set is named", "(avx512f)" in isa and "newer processor" in isa)
    rate = vmmove.refusal(head + "receiver: processor: the time-stamp counter runs at 2294.608 MHz on the sender and "
                                 "3000.000 MHz here (307391 ppm apart): the running system measured that rate once, "
                                 "at boot, so its clock and timers would run wrong here\n")
    check(f"a different counter rate is named with both rates ({rate})",
          "3000.000 MHz" in rate and "2294.608 MHz" in rate and "same rate" in rate and "power it off" in rate)
    unread = vmmove.refusal(head + "receiver: processor: the time-stamp counter's rate could not be read on both "
                                   "sides, and this machine does not offer nonstop_tsc: the running system's clock "
                                   "and timers could run at the wrong rate here\n")
    check("an unreadable counter rate is said", "could not both be read" in unread)
    # the receiver's device-window line (envmove/pciwin.go, F31), word for word as judge() says it
    dev = vmmove.refusal(head + "receiver: devices: the moving system's kernel gives devices addresses in 80000000-8fffffff "
                                "(a window of the machine it started on), and that is memory here: a device given an "
                                "address there after the move would read and write this machine's memory instead "
                                "(256 MiB of it)\n")
    check(f"device windows on the new VM's memory are named, with what to do ({dev[:90]}…)",
          "80000000-8fffffff" in dev and "no more memory than the VM has" in dev and "powered off" in dev)
    check("no refusal, no sentence", vmmove.refusal("receiver: processor: every feature the sender uses is offered here") == "")
    # F45: the receiver says what passed too, and none of it is a reason (10 December 2026, word for word)
    net = vmmove.refusal(head + "receiver: memory: every range the sender uses is memory here\n"
                                "receiver: devices: the moving system's 7 device window(s) cover no memory here\n"
                                "receiver: network: this receiver cannot reach the moving system's verdict port "
                                "192.168.250.33:7470 (dial tcp4 192.168.250.33:7470: connect: network is unreachable): "
                                "a firewall there? Once frozen, the system could not be told anything\n"
                                "receiver: disks: the 1 controller(s) kept through the move are the same here\n")
    check(f"only what failed is given as the reason ({net})",
          "192.168.250.33:7470" in net and "cover no memory" not in net and "no more memory" not in net
          and "are the same here" not in net)
    check("a disk controller that differs is still a reason",
          "differs" in vmmove.refusal(head + "receiver: disks: the controller 0000:03:00.0 differs here\n"))
    # the sender's own reasons for stopping first (envmove/memroom_linux.go), as the page says them
    mem = vmmove.stopped_first("memory: 1900 MiB to copy while frozen, 120 MiB free to copy it into\n"
                               "envmove: this system uses 1900 MiB of its 2048 MiB, and a move between ESXi and Proxmox "
                               "copies all of it into free memory while its disks are held: 900 MiB more must be free "
                               "first (stop some of what runs in it, or give it swap), or move it powered off; nothing was frozen\n")
    check(f"the sender's reason reaches the page ({mem[:60]}…)",
          mem.startswith("The move stopped before anything was frozen: this system uses 1900 MiB") and mem.endswith("powered off."))
    check("a receiver's refusal is not taken for the sender's",
          vmmove.stopped_first(head) == "")
    check("no reason, no sentence", vmmove.stopped_first("envmove: freeze: device busy\n") == "")
    # F125: the receiver's card never answered (two real ESXi hosts, 11 December 2026)
    noarp = ("receiver: waiting for the target after 159 s: its card has not answered on the transfer network yet\n"
             "envmove: the receiver's card never answered on the transfer network in 180 s (no ARP reply from "
             "169.254.152.142): the two VMs are not on one network, or a switch between them drops one side's frames "
             "(a port group carrying a nested hypervisor's guests needs promiscuous mode and forged transmits)\n")
    job = {"transfer": {"src_net": "envmap-test-move", "src_vlan": "", "dst_net": "lab-b", "dst_vlan": "77"}}
    un = vmmove.unreached(noarp, job)
    check(f"the networks that do not reach each other are named, with the way ({un[:90]}…)",
          un.startswith("The move stopped before anything was frozen: the new VM's transfer card on lab-b (VLAN 77) "
                        "never answered the VM's on envmap-test-move in 180 s")
          and "promiscuous mode and forged transmits" in un and un.endswith("Open Transfer network, choose on each "
                                                                              "host a network that reaches the other, and move again."))
    check("no such line, no sentence", vmmove.unreached(head, job) == "" and vmmove.unreached("", {}) == "")
    src = open(vmmove.__file__).read()
    check("the page reads it when the move stops",
          "why = (stalled(text, job) or refusal(text) or unreached(text, job) or stopped_first(text)" in src)


def test_cluster_upload() -> None:
    """F60, a real cluster on 10 December 2026: the receiver CD sent to node C
    through the address of node B is received and copied by B, and its task is
    B's (UPID:<B>:…:imgcopy). Asked about on C, Proxmox answered "no such
    task", and the move stopped before anything was made."""
    pve = AgentPve().start()
    try:
        pve.nodes["pve-02"] = dict(pve.nodes["pve-01"])
        pve.api_node = "pve-02"
        conn = {"name": "lab-cluster", "type": "proxmox", "base_url": pve.url, "username": "root@pam!envmap",
                "token": "pve-token-secret", "skip_tls": "1", "manage": "1"}
        side = moveside.Pve(conn, "pve-01", 100)
        try:
            vol, said = side.upload_iso("local", "envmove-cluster.iso", b"\0" * 4096), ""
        except virt.VirtError as e:
            vol, said = "", str(e)
        check(f"a CD sent through another node of the cluster is waited for on the node that copies it ({said or vol})",
              vol == "local:iso/envmove-cluster.iso" and not said)
        asked = [c[1] for c in pve.calls if len(c) == 3 and "/tasks/" in c[1]]
        check(f"its task was asked of that node ({asked})", asked and all(a.startswith("/api2/json/nodes/pve-02/") for a in asked))
        try:
            side.delete_iso(vol)
            said = ""
        except virt.VirtError as e:
            said = str(e)
        check(f"and a task the asked node runs itself is still asked of it ({said or 'deleted'})", not said)
    finally:
        pve.stop()


def test_log_kept_whole() -> None:
    # F70 (10 December 2026): the engine's new lines and the place they were
    # read to are saved together. Saved apart, a save that failed between them
    # lost "THAWED" for good: the next read started after it.
    class Src:
        flavor = "proxmox"
        log = "memory: pass 1 sent 613 MiB\nWAITING: this system stays frozen\nTHAWED: carrying on here\n"

        def exec(self, cmd, timeout):
            pos = int(re.search(r"tail -c \+(\d+)", cmd).group(1)) - 1
            return 0, self.log[pos:]

    job = {"id": "f70f70f70f70", "state": "frozen", "log": [], "times": {}}
    vmmove.save(job)
    real, calls = vmmove.save, [0]

    def flaky(j):
        calls[0] += 1
        if calls[0] == 2:
            raise OSError(28, "No space left on device")
        real(j)
    vmmove.save = flaky
    try:
        try:
            vmmove._read_log(Src(), job)
        except OSError:
            pass
    finally:
        vmmove.save = real
    job = vmmove.load("f70f70f70f70") or job
    seen = "".join(e["text"] + "\n" for e in job.get("log", []) if e.get("kind") == "guest")
    got = vmmove._read_log(Src(), job) or ""
    check(f"a save that failed while the engine's lines were kept loses none of them (read again: {got!r:.60})",
          "THAWED" in seen + got and seen.count("THAWED") + got.count("THAWED") == 1)
    job = vmmove.load("f70f70f70f70")
    check("every line is in the job once", [e["text"] for e in job["log"] if e["kind"] == "guest"] ==
          ["memory: pass 1 sent 613 MiB", "WAITING: this system stays frozen", "THAWED: carrying on here"])
    # two writers of one job, each with its own temporary file
    errs = []

    def writer():
        for _ in range(200):
            try:
                vmmove.save(dict(job))
            except OSError as e:
                errs.append(e)
    ts = [threading.Thread(target=writer) for _ in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    check(f"writers of one job do not rename each other's file away ({errs[:1]})", not errs)
    vmmove._path("f70f70f70f70").unlink()   # not a move: the app's start would try to resume it
    check("no temporary file is left beside the jobs", not list(vmmove.MOVES.glob("*.tmp")))


def test_qga_step() -> None:
    """F97, M025g: the SELinux step a person runs works where the policy has
    no boolean (CentOS 7) without an error, and sets it where it has one."""
    import shutil
    import stat
    import subprocess
    import tempfile
    d = tempfile.mkdtemp()
    try:
        helper = os.path.join(d, "envmap-move")
        bins = os.path.join(d, "bin")
        os.mkdir(bins)
        said = os.path.join(d, "said")
        for has in (False, True):
            for n, body in (("getsebool", f"exit {0 if has else 1}"),
                            ("setsebool", f'{"echo \"$@\" >> " + said if has else "echo Could not change active booleans: Invalid boolean >&2; exit 1"}')):
                with open(os.path.join(bins, n), "w") as f:
                    f.write("#!/bin/sh\n" + body + "\n")
                os.chmod(os.path.join(bins, n), 0o755)
            step = moveside.QGA_STEP.replace(moveside.QGA_HELPER, helper)
            r = subprocess.run(["/bin/sh", "-c", step], capture_output=True, text=True,
                               env={"PATH": bins + ":/usr/bin:/bin"})
            mode = stat.S_IMODE(os.stat(helper).st_mode) if os.path.exists(helper) else 0
            out = subprocess.run(["/bin/sh", helper, "-c", "echo ran"], capture_output=True, text=True).stdout
            set_ = open(said).read() if os.path.exists(said) else ""
            check(f"the SELinux step, policy {'with' if has else 'without'} the boolean: no error, the program made "
                  f"(rc {r.returncode}, {r.stderr.strip()!r}, mode {oct(mode)}, set {set_.strip()!r})",
                  r.returncode == 0 and not r.stderr and mode == 0o700 and out == "ran\n"
                  and (set_.strip() == f"{moveside.QGA_BOOL} on") == has)
            undo = moveside.QGA_UNDO.replace(moveside.QGA_HELPER, helper)
            r = subprocess.run(["/bin/sh", "-c", undo], capture_output=True, text=True, env={"PATH": bins + ":/usr/bin:/bin"})
            set_ = open(said).read() if os.path.exists(said) else ""
            check(f"and its undo ({r.returncode}, {r.stderr.strip()!r})", r.returncode == 0 and not r.stderr
                  and not os.path.exists(helper) and (set_.strip().endswith(f"{moveside.QGA_BOOL} off") == has))
    finally:
        shutil.rmtree(d)


def test_let_through() -> None:
    """F98, F99, F100 (CentOS 7 and AlmaLinux 8, 10 December 2026): the
    transfer card is let through the guest's firewall without waiting on a
    firewalld that does not answer the agent's commands, by its name and by
    the move's two addresses, and what was added is taken away again, rule by
    rule, leaving a rule the guest had already."""
    import shutil
    import subprocess
    import tempfile
    d = tempfile.mkdtemp()
    old = vmmove.FIREWALLD_WAIT
    vmmove.FIREWALLD_WAIT = 1
    try:
        bins, st = os.path.join(d, "bin"), os.path.join(d, "state")
        os.mkdir(bins)
        undo = os.path.join(d, "envmove.fw")
        back = vmmove.FW_BACK.replace(vmmove.FW_UNDO, undo)

        def tool(n, body):
            with open(os.path.join(bins, n), "w") as f:
                f.write("#!/bin/sh\n" + body.replace("STATE", st) + "\n")
            os.chmod(os.path.join(bins, n), 0o755)

        tool("timeout", 'exec perl -e \'alarm shift; exec @ARGV\' "$@"')     # GNU's, as far as this needs
        tool("systemctl", "exit 0")                                         # firewalld runs
        # iptables: INPUT's rules, one per line, in order
        tool("iptables", "\n".join([
            "r=$(echo \"$*\" | sed 's/^-[CID] INPUT //'); f=STATE/ipt; touch $f",
            "case \"$1\" in",
            "-C) grep -qxF -- \"$r\" $f;;",
            "-I) { echo \"$r\"; cat $f; } > $f.n; mv $f.n $f;;",
            "-D) n=$(grep -nxF -- \"$r\" $f | head -1 | cut -d: -f1); [ -n \"$n\" ] || exit 1; "
            "sed \"${n}d\" $f > $f.n; mv $f.n $f;;",
            "esac"]))
        # nft: only firewalld's chain is there; rules with handles, listed as nft does (names quoted)
        tool("nft", "\n".join([
            "a=\"$*\"; f=STATE/nft; touch $f; h=STATE/nfth; [ -f $h ] || echo 300 > $h",
            "case \"$*\" in",
            "\"list chain inet filter input\") exit 1;;",
            "\"list chain inet firewalld filter_INPUT\") exit 0;;",
            "\"-a list chain inet firewalld filter_INPUT\") cat $f;;",
            "\"insert rule inet firewalld filter_INPUT \"*) r=${a#insert rule inet firewalld filter_INPUT }; "
            "n=$(cat $h); echo $((n+1)) > $h; r=$(echo \"$r\" | sed -E 's/iifname ([^ ]+)/iifname \"\\1\"/'); "
            "{ echo \"$r # handle $n\"; cat $f; } > $f.n; mv $f.n $f;;",
            "\"delete rule inet firewalld filter_INPUT handle \"*) grep -v \" # handle ${a##* }$\" $f > $f.n; mv $f.n $f;;",
            "*) exit 1;;",
            "esac"]))
        for case, fw in (("silent", "sleep 1000"), ("zone", 'echo "$*" >> STATE/fwc'), ("none", None)):
            shutil.rmtree(st, ignore_errors=True)
            os.mkdir(st)
            # the guest's own rules: in one case identical to one of ours
            own = "-s 169.254.9.2/32 -d 169.254.9.1/32 -j ACCEPT\n" if case == "zone" else "-i lo -j ACCEPT\n"
            with open(os.path.join(st, "ipt"), "w") as f:
                f.write(own)
            with open(os.path.join(st, "nft"), "w") as f:
                f.write('iifname "eth9" accept # handle 7\n')               # and in nftables
            fwc = os.path.join(bins, "firewall-cmd")
            if fw is None:
                if os.path.exists(fwc):
                    os.remove(fwc)
            else:
                tool("firewall-cmd", fw)
            env = {"PATH": bins + ":/usr/bin:/bin"}
            script = vmmove.let_through("eth9", "169.254.9.2", "169.254.9.1").replace(vmmove.FW_UNDO, undo)
            t0 = time.time()
            try:
                r = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, env=env, timeout=8)
                out, rc = r.stdout, r.returncode
            except subprocess.TimeoutExpired:
                out, rc = "", "waited for ever"
            took = time.time() - t0

            def rd(n):
                p_ = os.path.join(st, n)
                return open(p_).read() if os.path.exists(p_) else ""
            ipt, nft, fwcs = rd("ipt"), rd("nft"), rd("fwc")
            want = {"silent": "firewalld=silent\n", "zone": "firewalld=zone\n", "none": ""}[case]
            check(f"firewall, {case}: let through in {took:.1f} s without waiting on firewalld (rc {rc}, {out.strip()!r})",
                  rc == 0 and out == want and took < 2 + 3 * vmmove.FIREWALLD_WAIT)
            check(f"firewall, {case}: by the card's name and by the move's two addresses ({ipt!r}, {nft!r})",
                  # ours go before the guest's own; one identical to the guest's is not added twice
                  ipt.endswith(own) and set(ipt[:-len(own)].splitlines() + own.splitlines()[:1]) >= {
                      "-i eth9 -j ACCEPT", "-s 169.254.9.2/32 -d 169.254.9.1/32 -j ACCEPT"}
                  and ipt.count("-s 169.254.9.2/32") == 1
                  and 'iifname "eth9" accept # handle 300' in nft
                  and "ip saddr 169.254.9.2 ip daddr 169.254.9.1 accept # handle 301" in nft)
            check(f"firewall, {case}: firewalld's trusted zone only when it answers ({fwcs!r})",
                  ("--zone=trusted --change-interface=eth9" in fwcs and "--zone=trusted --add-source=169.254.9.2/32" in fwcs)
                  if case == "zone" else fwcs == "")
            subprocess.run(["/bin/sh", "-c", back], capture_output=True, text=True, env=env, timeout=8)
            ipt, nft, fwcs = rd("ipt"), rd("nft"), rd("fwc")
            check(f"firewall, {case}: what the move added is taken away, the guest's own rules stay "
                  f"({ipt!r}, {nft!r}, {fwcs!r})",
                  ipt == own and nft == 'iifname "eth9" accept # handle 7\n'
                  and not os.path.exists(undo)
                  and (("--zone=trusted --remove-interface=eth9" in fwcs and "--zone=trusted --remove-source=169.254.9.2/32" in fwcs)
                       if case == "zone" else fwcs == ""))
        check("EnvMap's clean-up of the guest's rules takes the firewall's away too",
              vmmove.FW_BACK in vmmove.FORGET_CARDS and vmmove.FORGET_WAIT >= 4 * vmmove.FIREWALLD_WAIT)
    finally:
        vmmove.FIREWALLD_WAIT = old
        shutil.rmtree(d)


def test_quiet_gpe() -> None:
    """F127: the hot-plug event is masked only in a kernel that runs no ACPI
    program and has no answerer keeping it, and given back as it was."""
    import shutil
    import subprocess
    import tempfile
    d = tempfile.mkdtemp()
    try:
        devs, gpe, pid = os.path.join(d, "devices"), os.path.join(d, "gpe01"), os.path.join(d, "pcihp.pid")
        for n in ("LNXCPU:00", "PNP0303:00", "device:05"):
            os.makedirs(os.path.join(devs, n))
            with open(os.path.join(devs, n, "status"), "w") as f:
                f.write("15\n")
        bins = os.path.join(d, "bin")
        os.makedirs(bins)
        with open(os.path.join(bins, "cat"), "w") as f:
            # a status read fails as the kernel without its ACPI program fails it (EIO); others read
            f.write('#!/bin/sh\ncase "$1" in */status) [ -e "' + d + '/off" ] && exit 1;; esac\nexec /bin/cat "$@"\n')
        os.chmod(os.path.join(bins, "cat"), 0o755)

        def run(state: str, off: bool, answerer: bool = False, script: str = ""):
            with open(gpe, "w") as f:
                f.write(state)
            for p, on in ((os.path.join(d, "off"), off), (pid, answerer)):
                if on:
                    with open(p, "w") as f:
                        f.write("4242\n")
                elif os.path.exists(p):
                    os.unlink(p)
            r = subprocess.run(["/bin/sh", "-c", script or vmmove.quiet_gpe(gpe, devs, pid)], capture_output=True,
                               text=True, env={"PATH": bins + ":/usr/bin:/bin"}, timeout=15)
            return r.returncode, r.stdout.strip(), open(gpe).read()

        rc, out, now = run("      12  EN     enabled      unmasked\n", True)
        check(f"a kernel with no ACPI program and nobody keeping the event: masked ({out!r}, {now!r})",
              rc == 0 and out == "gpe=masked" and now == "mask\n")
        rc, out, now = run("      12  EN     enabled      unmasked\n", False)
        check(f"a kernel that runs its ACPI program: left alone ({out!r})", rc == 0 and out == "" and "unmasked" in now)
        rc, out, now = run("      12  EN     enabled      unmasked\n", True, answerer=True)
        check(f"an answerer keeps the event: left alone ({out!r})", rc == 0 and out == "" and "unmasked" in now)
        rc, out, now = run("      12         enabled      masked  \n", True)
        check(f"already masked: left alone, never masked twice (the kernel refuses that) ({out!r})",
              rc == 0 and out == "" and "masked" in now)
        rc, out, now = run("      12         disabled\n", True)
        check(f"an old kernel's disabled event: left alone ({out!r})", rc == 0 and out == "")
        rc, out, now = run("x", True, script=vmmove.loud_gpe("masked", gpe))
        check(f"given back: cleared, then unmasked ({now!r})", rc == 0 and now == "unmask\n")
        rc, out, now = run("x", True, script=vmmove.loud_gpe("disabled", gpe))
        check(f"an old kernel's given back with enable ({now!r})", rc == 0 and now == "enable\n")
        loud = vmmove.loud_gpe("masked")
        check("the bit set meanwhile is cleared before the event is taken again",
              loud.index("'clear") < loud.index("'unmask"))
        check("and only a Proxmox source is asked: on ESXi event 1 is not Proxmox's hot-plug",
              'if src.flavor == "proxmox":\n        # F127' in open(vmmove.__file__).read())
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_leave_rules_bounded() -> None:
    """F101, M026c: a network manager that never answers the move's command
    (nmcli and networkctl through the guest agent's SELinux step) does not
    stop the move; NetworkManager is then reloaded through systemd."""
    import shutil
    import subprocess
    import tempfile
    d = tempfile.mkdtemp()
    old = vmmove.NM_WAIT
    vmmove.NM_WAIT = 1
    try:
        bins, root = os.path.join(d, "bin"), os.path.join(d, "root")
        os.makedirs(bins)
        os.makedirs(os.path.join(root, "run/systemd/system"))
        os.makedirs(os.path.join(root, "etc/NetworkManager"))
        said = os.path.join(d, "said")

        def tool(n, body):
            with open(os.path.join(bins, n), "w") as f:
                f.write("#!/bin/sh\n" + body + "\n")
            os.chmod(os.path.join(bins, n), 0o755)

        tool("timeout", 'exec perl -e \'alarm shift; exec @ARGV\' "$@"')
        tool("systemctl", f'echo "systemctl $*" >> {said}')        # every unit is active, every reload works
        tool("nmcli", "exec sleep 1000")                             # never answers
        tool("networkctl", "exec sleep 1000")
        script = (vmmove.leave_cards(["02:00:00:00:00:01"])
                  .replace("/run/", root + "/run/").replace("/etc/NetworkManager", root + "/etc/NetworkManager"))
        t0 = time.time()
        try:
            r = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True,
                               env={"PATH": bins + ":/usr/bin:/bin"}, timeout=15)
            rc = r.returncode
        except subprocess.TimeoutExpired:
            rc = "waited for ever"
        took = time.time() - t0
        did = open(said).read() if os.path.exists(said) else ""
        check(f"a network manager that does not answer costs {took:.1f} s, not the move (rc {rc}, {did.strip()!r})",
              rc == 0 and took < 3 * vmmove.NM_WAIT + 2
              and "systemctl reload NetworkManager" in did
              and os.path.exists(os.path.join(root, "run/NetworkManager/conf.d/00-envmap-move.conf"))
              and os.path.exists(os.path.join(root, "run/systemd/network/00-envmap-move.network")))
        src = open(vmmove.__file__).read()
        check("the transfer card's own nmcli call is bounded too, and every nmcli and networkctl the move runs",
              "timeout {NM_WAIT} nmcli dev set $x managed no" in src
              and not any(re.search(r"(?<!NM_WAIT\} )(?<!timeout )\b(nmcli|networkctl) (dev|general|reload)", ln)
                          for ln in src.splitlines() if not ln.lstrip().startswith("#")))
    finally:
        vmmove.NM_WAIT = old
        shutil.rmtree(d)


def main() -> int:
    make_parts()
    for t in (test_iso, test_receiver, test_specs, test_checks, test_cd_lock, test_cd_let_go, test_came_back, test_log_kept_whole, test_log_in_memory, test_refusal, test_config_order, test_tools_clock, test_esxi_script_private, test_started_at, test_host_log, test_stand_in, test_tools_settle, test_stalled, test_move, test_selinux_agent, test_qga_step, test_let_through, test_quiet_gpe, test_leave_rules_bounded, test_busy_agent, test_arrival_lines, test_balloon, test_cluster_upload):
        try:
            t()
        except Exception as e:                                # noqa: BLE001
            import traceback
            traceback.print_exc()
            check(f"{t.__name__} raised {e!r}", False)
    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(main())
