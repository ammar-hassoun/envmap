"""The two kinds of hypervisor as EnvMap Move sees them (vmmove drives them).

A side is one VM's place: a Proxmox node or a standalone ESXi host.

For the VM that moves (the source) a side reads what the VM is, reaches into
the guest, and adds and removes the transfer card. Into the guest means the
QEMU guest agent on Proxmox, and VMware Tools on ESXi with the guest's own
sign-in, typed for this move and kept in memory only for as long as it runs.

For the new VM (the target) it uploads this move's receiver CD, creates the VM
in the source's image (the same processors, memory, firmware, disk sizes and
network cards with their own addresses, plus a transfer card and the CD), starts
it, and once the system has arrived makes it an ordinary VM again: CD out,
transfer card out, its own disk first to start from.

THE SAME HYPERVISOR ON BOTH SIDES
    The target is laid out like the source device for device (Proxmox: the same
    configuration keys, so the same PCI addresses; ESXi: the same controllers in
    the same PCI slots and the same hardware version). The disk controllers can
    then stay attached through the move (`-keep auto`), whatever the root
    filesystem sits on. The engine's own pre-flight checks each kept
    controller is the same device at the same address before anything freezes.

ACROSS HYPERVISORS
    The controllers change type, so the engine holds the storage mappings and
    re-points them (`-repoint`): every mounted filesystem must then sit on
    device-mapper (LVM). vmmove checks that in the guest before it starts.
"""
from __future__ import annotations

import base64
import datetime
import gzip
import hashlib
import math
import re
import secrets
import time
import urllib.parse
from xml.sax.saxutils import escape as _x

import httpx

from . import esxiops, pveops, urlguard, virt
from .virt import VirtError, _kid, _moref, _text

E = esxiops
P = pveops
CHUNK = 45 * 1024          # the guest agent writes at most 60 KiB of base64 per call
DISK_KEY = re.compile(r"^(scsi|virtio|sata|ide)\d+$")
NET_KEY = re.compile(r"^net\d+$")
PVE_MODELS = ("virtio", "e1000", "e1000e", "vmxnet3", "rtl8139")
# what a Proxmox target copies from a Proxmox source as it is
PVE_COPY = ("cores", "sockets", "cpu", "memory", "balloon", "shares", "numa", "vcpus",
            "cpulimit", "cpuunits", "bios", "machine", "ostype", "scsihw",
            "vga", "serial0", "serial1", "serial2", "serial3", "agent", "tablet", "acpi",
            "kvm", "localtime", "smbios1", "vmgenid", "hotplug", "rng0", "watchdog",
            "keyboard", "tags", "startup", "onboot", "ciuser", "citype",
            "cicustom", "sshkeys", "nameserver", "searchdomain", "ipconfig0", "ipconfig1",
            "ipconfig2", "ipconfig3", "audio0", "spice_enhancements")
# not copied: cipassword (Proxmox shows it as asterisks), affinity and
# hugepages (they name what one host has), hookscript and args (host files)
#
# Proxmox lets only root@pam itself set these: an API token, root's own
# included, is refused with "only root can set 'vmgenid' config"
# (qemu-server's check_vm_modify_config_perm: a key in none of its lists is
# root's; a serial port is a HWType matter only as a socket). Every Proxmox
# VM carries a vmgenid, so every move between two Proxmox clusters stopped at
# its first step (M020a, 10 December 2026). Without root they are left out:
# Proxmox gives the new VM a vmgenid of its own.
PVE_ROOT_ONLY = ("vmgenid", "spice_enhancements")


def pve_root(conn: dict) -> bool:
    """True when EnvMap signs in to this Proxmox as root@pam itself, with its
    password: the one sign-in Proxmox lets set every key."""
    return str((conn or {}).get("username") or "").strip() == "root@pam"


def pve_left_out(cfg: dict, root: bool) -> list[str]:
    """The keys of a Proxmox VM's configuration a sign-in that is not root@pam
    cannot copy, in PVE_COPY's order."""
    if root:
        return []
    return [k for k in PVE_COPY if k in (cfg or {})
            and (k in PVE_ROOT_ONLY or (k.startswith("serial") and str(cfg[k]).strip() != "socket"))]


def pve_left_out_note(cfg: dict, root: bool, user: str) -> str:
    """What a move to Proxmox leaves out for want of root@pam, in words."""
    left = pve_left_out(cfg, root)
    if not left:
        return ""
    what = []
    if "vmgenid" in left:
        what.append("its VM generation ID (Proxmox gives the new VM its own; Windows reads a new one as a "
                    "sign the VM was copied, and a domain controller then takes a new RID pool and copies "
                    "SYSVOL again)")
    if "spice_enhancements" in left:
        what.append(f"its SPICE settings ({cfg['spice_enhancements']})")
    ser = [k for k in left if k.startswith("serial")]
    if ser:
        what.append("its serial port" + ("s " if len(ser) > 1 else " ") + ", ".join(f"{k} ({cfg[k]})" for k in ser)
                    + ", which use a device of the old host")
    return (f"Proxmox lets only root@pam, signed in with its password, set {', '.join(left)}; EnvMap signs in to "
            f"the target as {user or 'another user'}, so the new VM is made without "
            + "; ".join(what) + ". Set them on the new VM as root@pam once it has moved, if they matter")
DISK_OPTS = ("iothread", "discard", "ssd", "cache", "aio", "backup", "replicate",
             "serial", "wwn", "ro", "shared", "snapshot", "detect_zeroes", "queues",
             "product", "vendor", "rotational")
NIC_OPTS = ("queues", "mtu", "rate", "link_down", "firewall")
ESXI_NICS = ("VirtualVmxnet3", "VirtualE1000e", "VirtualE1000", "VirtualVmxnet2",
             "VirtualVmxnet", "VirtualPCNet32")
ESXI_CTRLS = ("ParaVirtualSCSIController", "VirtualLsiLogicSASController",
              "VirtualLsiLogicController", "VirtualBusLogicController",
              "VirtualAHCIController", "VirtualNVMEController")


def mac_ok(mac: str) -> str:
    m = (mac or "").strip().lower()
    if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", m):
        raise VirtError(f"not a network card address: {mac!r}")
    return m


def new_mac(flavor: str) -> str:
    """An address for a transfer card. ESXi accepts a manual address only in
    VMware's own range (00:50:56:00-3F); Proxmox takes a locally administered
    one."""
    b = secrets.token_bytes(3)
    if flavor == "esxi":
        return "00:50:56:%02x:%02x:%02x" % (b[0] & 0x3F, b[1], b[2])
    return "02:%02x:%02x:%02x:%02x:%02x" % tuple(secrets.token_bytes(2) + b)


def sh_quote(s: str) -> str:
    return "'" + str(s).replace("'", "'\\''") + "'"


# the transfer card on Proxmox (add_card, remove_card)
CARD_NAMES = 3          # free netN names a hot-add tries
CARD_TRIES = 4          # times a removal Proxmox gave up on is asked for
CARD_WAIT = 5.0         # seconds between them, on top of Proxmox's own wait

# ── Proxmox ────────────────────────────────────────────────────
# A Proxmox guest with SELinux (RHEL, Alma, Rocky, Fedora) confines what its
# QEMU guest agent runs (virt_qemu_ga_t): it may not read /usr/sbin/ip nor run
# a program under /usr/local, so every answer of the check was wrong and no move
# could start. The boolean virt_qemu_ga_run_unconfined alone changes nothing
# for guest-exec: it lets the agent run unconfined only the programs in
# /etc/qemu-ga/fsfreeze-hook.d (labelled virt_qemu_ga_unconfined_exec_t), and
# the agent may not write there itself. Measured on AlmaLinux 10.2,
# selinux-policy 42.1.18, 9 December 2026: the advice EnvMap gave until then
# (the boolean) left the agent confined. So a person puts this small program
# there, once, as root; EnvMap then runs every guest command through it. A
# backup's file-system freeze calls it with "freeze" or "thaw", and it does
# nothing then.
#
# CentOS 7's policy (selinux-policy-targeted 3.13.1-268) has no such boolean:
# setsebool answered "Could not change active booleans: Invalid boolean" at
# the step's first command, and the program in the folder then ran
# unconfined without it (virt_qemu_ga_unconfined_t, measured 10 December
# 2026, M025g). So the boolean is set only where the policy has it.
QGA_HELPER = "/etc/qemu-ga/fsfreeze-hook.d/envmap-move"
QGA_BOOL = "virt_qemu_ga_run_unconfined"
QGA_STEP = (f"if getsebool {QGA_BOOL} >/dev/null 2>&1; then setsebool {QGA_BOOL} on; fi; "
            "printf '#!/bin/sh\\ncase \"$1\" in freeze|thaw) exit 0;; esac\\nexec /bin/sh \"$@\"\\n' "
            f"> {QGA_HELPER}; chmod 700 {QGA_HELPER}")
QGA_UNDO = f"rm -f {QGA_HELPER}; if getsebool {QGA_BOOL} >/dev/null 2>&1; then setsebool {QGA_BOOL} off; fi"


# What a VM's own settings say it runs, when that is not Linux (F44). A person
# chose it when the VM was made, so it is a statement, not a measurement; only
# these names decide anything: a running move is made inside a Linux system.
ESXI_NOT_LINUX = (("win", "Windows"), ("solaris", "Solaris"), ("freebsd", "FreeBSD"), ("darwin", "macOS"),
                  ("vmkernel", "VMware ESXi"), ("netware", "NetWare"), ("os2", "OS/2"), ("ecomstation", "eComStation"),
                  ("dos", "MS-DOS"), ("openserver", "SCO OpenServer"), ("unixware", "UnixWare"))
PVE_NOT_LINUX = (("win", "Windows"), ("w2k", "Windows"), ("wxp", "Windows"), ("wvista", "Windows"),
                 ("solaris", "Solaris"))


# A system from Proxmox on ESXi, by the type its VM settings name (ostype).
# ESXi has no VirtIO devices, so the new VM gets devices the system drives
# with its own drivers. Linux carries VMware's paravirtual SCSI and VMXNET3
# drivers; Windows carries neither (they come with VMware Tools), so a
# Windows gets SATA (its storahci driver; Windows XP and 2003 have none and
# get IDE) and an E1000e card (an E1000 before Windows 8 and Server 2012).
# The guest type is VMware's: ESXi 6.7 knows every one of these.
PVE_ESXI_GUEST = {"win11": "windows2019srv_64Guest", "win10": "windows2019srv_64Guest",
                  "win8": "windows8Server64Guest", "win7": "windows7Server64Guest",
                  "w2k8": "winLonghorn64Guest", "wvista": "winLonghorn64Guest", "w2k3": "winNetEnterprise64Guest",
                  "wxp": "winXPPro64Guest", "w2k": "win2000ServGuest", "solaris": "solaris11_64Guest",
                  "other": "otherGuest64"}
WIN_OLD = ("win7", "w2k8", "wvista", "w2k3", "wxp", "w2k")
WIN_NO_AHCI = ("w2k3", "wxp", "w2k")
IDE_PLACES = [(0, 0), (0, 1), (1, 0), (1, 1)]


def esxi_from_pve(src: dict) -> dict:
    """What a Proxmox VM becomes on ESXi: {"guest", "disk": pvscsi | sata | ide,
    "nic": the card's ESXi type, "places": [(bus, unit)] per disk}.

    A Linux system's disks go on VMware's paravirtual SCSI unless the move
    chose otherwise (`src["disk_bus"]`, F115): a powered-off system whose
    start-up image nobody could read goes on the controller its old machine
    had, whose driver that image carries (pve_safe_bus)."""
    os_ = str((src.get("config") or {}).get("ostype") or "").lower()
    guest = PVE_ESXI_GUEST.get(os_, "otherLinux64Guest")
    n = len(src.get("disks") or [])
    if not_linux(src) != "Windows":
        bus = src.get("disk_bus") or "pvscsi"
        if bus == "ide":
            if n > len(IDE_PLACES):
                raise VirtError(f"{n} disks: ESXi's IDE holds 4. Choose SATA for its disks")
            return {"guest": guest, "disk": "ide", "nic": "VirtualVmxnet3", "places": IDE_PLACES[:n]}
        if bus == "sata":
            if n > 29:
                raise VirtError("more disks than one SATA controller holds (29 beside its CD)")
            return {"guest": guest, "disk": "sata", "nic": "VirtualVmxnet3", "places": [(0, i) for i in range(n)]}
        units = [u for u in range(16) if u != 7]
        if n > len(units):
            raise VirtError("more disks than one controller holds")
        return {"guest": guest, "disk": "pvscsi", "nic": "VirtualVmxnet3", "places": [(0, units[i]) for i in range(n)]}
    nic = "VirtualE1000" if os_ in WIN_OLD else "VirtualE1000e"
    if os_ in WIN_NO_AHCI:
        if n > len(IDE_PLACES):
            raise VirtError(f"{n} disks: Windows XP and Server 2003 start on IDE on ESXi, which holds 4. "
                            "Move the data disks' contents to fewer disks, or move it running nowhere: shut it down and "
                            "detach the extra disks for this move, then attach copies of them on the new host")
        return {"guest": guest, "disk": "ide", "nic": nic, "places": IDE_PLACES[:n]}
    if n > 29:
        raise VirtError("more disks than one SATA controller holds (29 beside its CD)")
    return {"guest": guest, "disk": "sata", "nic": nic, "places": [(0, i) for i in range(n)]}


def pve_safe_bus(facts: dict) -> str:
    """The ESXi controller for a Linux VM that leaves Proxmox powered off and
    whose start-up image could not be read: the kind its old machine had for
    its CD, whose driver an image built there carries (dracut keeps the
    drivers loaded at the time, initramfs-tools most of them). A q35 machine
    has an AHCI controller (ahci), the default i440fx an IDE one (ata_piix);
    ESXi has both. VMware's paravirtual SCSI is faster, and a system started
    on SATA or IDE can be given it afterwards (F115)."""
    cfg = facts.get("config") or {}
    keys = [k for k in cfg if re.fullmatch(r"(ide|sata|scsi|virtio)\d+", k)]
    if "q35" in str(cfg.get("machine") or "") or any(k.startswith("sata") for k in keys):
        return "sata"
    return "ide" if len(facts.get("disks") or []) <= len(IDE_PLACES) else "sata"


def not_linux(facts: dict) -> str:
    """The system's name when the VM's settings say it is not Linux, else "".
    ESXi: the guest OS id (windows2022srvNext_64Guest, freebsd13_64Guest…);
    Proxmox: the OS type (win11, w2k8, solaris…). "other" says nothing."""
    if facts.get("flavor") == "esxi":
        said, table = str(facts.get("guest_id") or "").lower(), ESXI_NOT_LINUX
    else:
        said, table = str((facts.get("config") or {}).get("ostype") or "").lower(), PVE_NOT_LINUX
    return next((name for start, name in table if said.startswith(start)), "")


# Proxmox pings the guest agent before it passes a command on, and answers
# this when the ping is not answered in time: the command was never sent.
AGENT_GONE = "QEMU guest agent is not running"


class Pve:
    flavor = "proxmox"
    via = ""            # QGA_HELPER once guest commands run through it (unconfine)
    # the receiver CD's drive and image while the new VM is a receiver (vmmove._sides)
    cd = ""
    iso = ""
    # seconds a guest command waits out an agent that does not answer (_agent);
    # 0 while a frozen guest is being watched for, where silence is the answer
    patience = 0.0

    def __init__(self, conn: dict, node: str, vmid=None):
        self.conn, self.node = conn, P.node_ok(node)
        self.vmid = P.vmid_ok(vmid) if vmid not in (None, "") else None

    def api(self, method: str, path: str, data: dict | None = None,
            params: dict | None = None, timeout: float | None = None):
        with P.client(self.conn) as px:
            return P.call(px, method, path, data, params, timeout)

    @property
    def base(self) -> str:
        return f"/nodes/{self.node}/qemu/{self.vmid}"

    def wait(self, upid, limit: float = 1800) -> None:
        if not (isinstance(upid, str) and upid.startswith("UPID:")):
            return
        t0 = time.time()
        while time.time() - t0 < limit:
            st = self.api("GET", f"/nodes/{P.upid_node(upid, self.node)}/tasks/"
                                 f"{urllib.parse.quote(upid, safe='')}/status") or {}
            if st.get("status") == "stopped":
                if st.get("exitstatus") != "OK":
                    raise VirtError(f"Proxmox: {st.get('exitstatus') or 'the task failed'}")
                return
            time.sleep(1.5)
        raise VirtError("Proxmox did not finish the task in time")

    # what the VM is
    def config(self) -> dict:
        return self.api("GET", f"{self.base}/config") or {}

    def status(self) -> str:
        return (self.api("GET", f"{self.base}/status/current") or {}).get("status", "")

    def exists(self) -> bool:
        """Whether the node still has this VM, from the node's own list. A
        node that does not answer raises: that is not a no."""
        if self.vmid in (None, ""):
            return False
        return any(str(v.get("vmid")) == str(self.vmid) for v in self.api("GET", f"/nodes/{self.node}/qemu") or [])

    def facts(self) -> dict:
        cfg = self.config()
        st = self.api("GET", f"{self.base}/status/current") or {}
        disks, cds, nics, why = [], [], [], []
        off, off_notes = [], []                 # the same for a VM that is powered off
        for k, v in sorted(cfg.items()):
            if DISK_KEY.match(k):
                o = P._opts(v)
                if o.get("media") == "cdrom":
                    cds.append({"key": k, "volume": o.get("_", "")})
                    continue
                gib = P._size_gib(o.get("size", ""))
                disks.append({"key": k, "bytes": int(round(gib * 1024 ** 3)), "gib": gib,
                              "volume": o.get("_", ""),
                              "opts": {x: o[x] for x in DISK_OPTS if x in o}})
            elif NET_KEY.match(k):
                o = P._opts(v)
                model = next((m for m in PVE_MODELS if m in o), "")
                up = str(o.get("link_down", "0")) != "1"        # Proxmox has one state per card (F137)
                nics.append({"key": k, "mac": (o.get(model) or "").lower(), "model": model,
                             "network": o.get("bridge", ""), "vlan": o.get("tag", ""),
                             "connected": up, "at_start": up,
                             "opts": {x: o[x] for x in NIC_OPTS if x in o}})
            elif re.match(r"^(hostpci|usb|parallel)\d+$", k):
                why.append(f"{k} ({v[:60]}) is a device of this host that cannot move with it")
                off_notes.append(f"{k} ({v[:60]}) is a device of this host: the new VM is built without it")
        if cfg.get("template"):
            why.append("this is a template, not a running VM")
            off.append("this is a template, not a VM")
        if cfg.get("lock") and cfg.get("lock") != "suspended":
            # "suspended" is not a task to wait for: the VM is hibernated (its power, below)
            why.append(f"Proxmox has the VM locked ({cfg['lock']}): wait for that to finish")
            off.append(why[-1])
        if "tpmstate0" in cfg:
            why.append("its TPM holds keys that cannot be copied (a disk sealed to it would not open on the new VM)")
            off.append(why[-1])
        hot = (cfg.get("hotplug") or "network,disk,usb").split(",")
        if "network" not in hot and cfg.get("hotplug") != "1":
            why.append("network hot-plug is off for this VM (Options → Hotplug), so a transfer card cannot be added while it runs")
        sockets, cores = int(cfg.get("sockets") or 1), int(cfg.get("cores") or 1)
        power, qmp = st.get("status", ""), str(st.get("qmpstatus") or "")
        if power == "running" and qmp not in ("", "running"):
            # Proxmox says "running" whenever QEMU is up: paused, suspended to
            # memory, stopped on a disk error. qmpstatus is QEMU's own state. A
            # paused VM on a real node was taken for a running one, and the
            # check, asking its stopped guest agent, said to install one (F113,
            # 10 December 2026)
            power = qmp
        elif power == "stopped" and cfg.get("lock") == "suspended":
            power = "suspended to disk"          # hibernated: its memory is in a state file, a start resumes it
        return {"flavor": "proxmox", "name": cfg.get("name") or f"vm-{self.vmid}",
                "power": power, "agent_on": str(cfg.get("agent", "0")).split(",")[0] in ("1", "enabled=1"),
                "cpus": int(cfg.get("vcpus") or sockets * cores), "sockets": sockets, "cores": cores,
                "memory_mb": pveops.mem_mb(cfg.get("memory"), 512),
                "firmware": "efi" if cfg.get("bios") == "ovmf" else "bios",
                # Proxmox's word for Secure Boot on: the EFI store made with the
                # standard keys in it (F121)
                # the SMBIOS UUID the guest reads (F123)
                "uuid": uuid_ok(P._opts(cfg.get("smbios1", "")).get("uuid", "")),
                "secure_boot": cfg.get("bios") == "ovmf"
                and str(P._opts(cfg.get("efidisk0", "")).get("pre-enrolled-keys", "0")) == "1",
                "disks": disks, "cdroms": cds, "nics": nics, "blockers": why,
                "blockers_off": off, "notes_off": off_notes, "config": cfg}

    # into the guest: the QEMU guest agent
    def _agent(self, method: str, path: str, data: dict | None = None,
               params: dict | None = None, timeout: float | None = None):
        """A call to the guest agent, made again while `patience` lasts when
        Proxmox says AGENT_GONE. qemu-ga does one thing at a time, and a file
        write it is in waits for the guest's disk: under a busy disk it left
        Proxmox's ping unanswered for 10 to 37 s (10 December 2026, a nested
        Proxmox while another VM installed), and a move stopped at its first
        step. Nothing was sent then, so asking again cannot run anything twice;
        any other refusal is raised at once."""
        end = time.time() + self.patience
        while True:
            try:
                return self.api(method, path, data, params, timeout)
            except VirtError as e:
                if AGENT_GONE not in str(e) or time.time() >= end:
                    raise
            time.sleep(min(2.0, max(0.1, end - time.time())))

    def agent_ok(self) -> bool:
        try:
            self._agent("POST", f"{self.base}/agent/ping", timeout=8)
            return True
        except VirtError:
            return False

    STAND_IN = "envmove-standin"

    def stand_in(self) -> dict | None:
        """{"engine": "running" | "ended"} when what answers as the guest
        agent is the engine's stand-in, in a system that has no agent
        (envmove/qgastand.go: a ping, what it is, and the engine's log, and
        nothing else); None for a real agent or none."""
        try:
            r = self._agent("GET", f"{self.base}/agent/info", timeout=10) or {}
        except VirtError:
            return None
        r = r.get("result", r) if isinstance(r, dict) else {}
        if str(r.get("version", "")) != self.STAND_IN:
            return None
        return {"engine": str(r.get("envmove-engine", ""))}

    def guest_kernel(self) -> str:
        """The guest's kernel release as its agent says it (guest-get-osinfo),
        "" when it says none. Talos's agent gives only the kernel, the
        machine and nothing of the system (6.18.65-talos, measured 11 December
        2026), so the kernel is what tells it (F122)."""
        try:
            r = self._agent("GET", f"{self.base}/agent/get-osinfo", timeout=10) or {}
        except VirtError:
            return ""
        r = r.get("result", r) if isinstance(r, dict) else {}
        return str(r.get("kernel-release", "") if isinstance(r, dict) else "").strip()

    def no_shell(self) -> bool:
        """True when the guest agent answers but the system has no /bin/sh for
        it to start (Talos, F122). Asked only after a command failed. The
        agent's own refusal says so ("Failed to execute child process “/bin/sh”
        (No such file or directory)"), but Proxmox VE 9's API cannot pass on
        words with those quotes and answers "Broken pipe" instead (measured on
        a real node, 11 December 2026). The agent's file read says it plainly:
        "failed to open file '/bin/sh' (mode: 'r'): No such file or directory"."""
        try:
            self._agent("GET", f"{self.base}/agent/file-read", params={"file": "/bin/sh"}, timeout=30)
        except VirtError as e:
            return "No such file or directory" in str(e)
        return False

    # F126 (Debian 12 installed without D-Bus, a real Proxmox node, 11 December
    # 2026): Proxmox's shutdown reached the guest agent, which ran its
    # "shutdown -h -P +0", and that answered "Failed to connect to bus" and did
    # nothing; the power button is systemd-logind's, which does not run
    # without D-Bus either. The VM ran on, and "Shut it down, then move it
    # powered off" ended in "did not shut down". `systemctl poweroff` asks
    # systemd itself, over its own socket, and shut it down cleanly at once.
    ASK_INSIDE_AFTER = 45       # seconds Proxmox's own request is given first

    def poweroff_inside(self) -> bool:
        """Ask the system itself to power off cleanly, through its guest agent:
        for a guest that left Proxmox's shutdown unanswered (F126). True when
        the agent took the command; the caller still waits until it is off."""
        try:
            self._agent("POST", f"{self.base}/agent/exec", {"command": ["systemctl", "poweroff"]}, timeout=30)
            return True
        except VirtError:
            return False

    def agent_read(self, path: str) -> str:
        """A file of the guest's, through the agent's own read (the stand-in
        opens only the engine's log)."""
        r = self._agent("GET", f"{self.base}/agent/file-read", params={"file": path}, timeout=30) or {}
        return str(r.get("content", "")) if isinstance(r, dict) else ""

    # A GUEST'S SCRIPT IS ON NO COMMAND LINE. It was `sh -c <script>`, and a
    # process's arguments are readable by every user of the guest in
    # /proc/<pid>/cmdline -- the move's start carries its boot and verdict
    # tokens, and with the boot token anybody on the guest could hand the new
    # VM a kernel of their own before the engine did (SEC-41, 6 December 2026).
    # The script goes in on standard input instead, and this fixed line keeps
    # it in a file only root can read while it runs; a command in the script
    # that reads its input finds it at its end, as it did under `sh -c`.
    STDIN_RUN = 'umask 077; f=$(mktemp) || exit 125; cat > "$f"; sh "$f"; rc=$?; rm -f "$f"; exit $rc'

    def exec(self, script: str, timeout: float = 300) -> tuple[int, str]:
        r = self._agent("POST", f"{self.base}/agent/exec",
                     {"command": [self.via or "/bin/sh", "-c", self.STDIN_RUN], "input-data": script},
                     timeout=30) or {}
        pid = r.get("pid")
        if pid is None:
            raise VirtError("the guest agent did not start the command")
        t0 = time.time()
        while time.time() - t0 < timeout:
            st = self._agent("GET", f"{self.base}/agent/exec-status", params={"pid": pid}, timeout=20) or {}
            if st.get("exited"):
                out = (st.get("out-data") or "") + (st.get("err-data") or "")
                if st.get("signal"):                  # killed: never a success
                    return 128 + int(st.get("signal") or 9), out
                return int(st.get("exitcode") or 0), out
            time.sleep(0.7)
        raise VirtError("the guest command did not finish in time")

    def unconfine(self) -> bool:
        """True once guest commands run outside the agent's SELinux domain,
        through QGA_HELPER; False, and nothing changed, when that program is
        not there or the boolean is off."""
        was, self.via = self.via, QGA_HELPER
        try:
            code, out = self.exec("id -Z", 30)
        except VirtError:
            code, out = 1, ""
        if code == 0 and ":virt_qemu_ga_t:" not in out and out.strip():
            return True
        self.via = was
        return False

    def put(self, path: str, data: bytes) -> None:
        # pieces of an earlier, broken copy would be joined into this one
        self.exec(f"rm -f {path}.part*", 60)
        for i in range(0, len(data), CHUNK):
            self._agent("POST", f"{self.base}/agent/file-write",
                     {"file": f"{path}.part{i // CHUNK:05d}",
                      "content": base64.b64encode(data[i:i + CHUNK]).decode(), "encode": 0}, timeout=60)
        code, out = self.exec(f"cat {path}.part* > {path} && rm -f {path}.part*", 120)
        if code:
            raise VirtError(f"could not put {path} in the guest: {out[-200:]}")

    # the transfer card on a running source
    def add_card(self, mac: str, network: str, vlan: str = "", model: str = "virtio") -> str:
        """The card is hot-plugged under the highest free netN. A name the VM's
        configuration no longer has can still be taken inside QEMU: Proxmox
        drops a card's network end only when its own removal completes, and a
        removal it retried after the guest let go late leaves that end until
        the VM stops (seen 9 December 2026: "netdev_add failed - Duplicate ID
        'net31'"). So a hot-add that does not take is taken back and the next
        free name is tried.

        A name is free only if the VM has it nowhere: not as it will be, not
        as it runs, not pending. A removal Proxmox gave up on stays pending
        with the card still in the running configuration; the view as it
        will be does not show it, so that name was taken again, the hot-add
        failed on QEMU's leftover network end, and the card that still stood
        in the running configuration was read as the new one (M018e, 10
        December 2026). So the card counts as added only when the running
        configuration holds it with this card's own address."""
        cfg = self.config()
        cur = self.api("GET", f"{self.base}/config", params={"current": 1}) or {}
        pend = {str(p.get("key")) for p in (self.api("GET", f"{self.base}/pending") or [])}
        mac = mac_ok(mac).upper()
        val = f"{model}={mac},bridge={P.id_ok(network, 'bridge')}"
        if str(vlan or "").strip():
            val += f",tag={int(vlan)}"
        why = ""
        free = [k for k in (f"net{i}" for i in range(31, 0, -1)) if k not in cfg and k not in cur and k not in pend]
        for key in free[:CARD_NAMES]:
            try:
                self.wait(self.api("POST", f"{self.base}/config", {key: val}))
            except VirtError as e:
                why = str(e)
            now = self.api("GET", f"{self.base}/config", params={"current": 1}) or {}
            if mac in str(now.get(key, "")).upper():
                return key
            # left pending (not hot-plugged): take it back rather than leave a
            # change waiting for the VM's next start
            try:
                self.api("POST", f"{self.base}/config", {"revert": key})
            except VirtError:
                pass
        raise VirtError("Proxmox could not add the transfer card while the VM runs (hot-plug)"
                        + (f": {why}" if why else ""))

    def remove_card(self, key: str) -> str | None:
        """Proxmox waits about five seconds for the guest to let go of a card,
        then gives up and keeps the removal pending ("still busy in guest?").
        A system that let go later is asked again: what Proxmox has pending
        and what the running VM still has are read, never its words. A card
        still there after CARD_TRIES is left pending: it goes when the VM
        next stops."""
        if not NET_KEY.match(key or ""):
            return None
        why = ""
        for n in range(1, CARD_TRIES + 1):
            try:
                self.wait(self.api("POST", f"{self.base}/config", {"delete": key}))
            except VirtError as e:
                why = str(e)
            now = self.api("GET", f"{self.base}/config", params={"current": 1}) or {}
            if key not in now:
                if n == 1:
                    return None
                return (f"the transfer card {key} removed on request {n} of {CARD_TRIES}: the system let go of it after "
                        f"Proxmox had stopped waiting; Proxmox may keep the card's network end in the running VM "
                        f"until it next stops, and a card added before then takes another name")
            waiting = any(str(c.get("key")) == key and c.get("delete")
                          for c in (self.api("GET", f"{self.base}/pending") or []))
            if not waiting:
                raise VirtError(why or f"Proxmox kept {key}")
            time.sleep(CARD_WAIT)
        raise VirtError(f"{why or 'Proxmox kept the card'}; asked {CARD_TRIES} times, the system did not let go "
                        f"of {key}: Proxmox keeps its removal pending and takes it out when the VM next stops")

    def ha_managed(self) -> bool:
        for r in self.api("GET", "/cluster/ha/resources") or []:
            if str(r.get("sid", "")) in (f"vm:{self.vmid}", str(self.vmid)):
                return True
        return False

    def disconnect_cards(self) -> None:
        """Every network card's link down, so whatever starts this VM again
        finds it off the network."""
        cfg = self.api("GET", f"{self.base}/config", params={"current": 1}) or {}
        upd = {}
        for k, v in cfg.items():
            if NET_KEY.match(k) and "link_down=1" not in str(v):
                upd[k] = f"{v},link_down=1"
        if upd:
            self.wait(self.api("POST", f"{self.base}/config", upd))

    def cards_at_start(self, cards: list[dict]) -> str:
        """F137: Proxmox has one state per card, which is also its state at
        the next start. The new VM's card is as the system had it at the move;
        where the old host would have connected it otherwise at a power-on,
        that is said, and not decided here."""
        return "; ".join(
            f"{_card_word(c)} is {'connected' if c['connected'] else 'not connected'}, as it was when the system "
            f"moved, and stays so at the VM's next start: on the old host it was set "
            f"{'to' if c['at_start'] else 'not to'} connect at power-on, and Proxmox keeps one state per card. "
            f"Change it in the new VM's Hardware → Network Device (Disconnect) if it should" for c in cards)

    def set(self, values: dict) -> None:
        self.wait(self.api("POST", f"{self.base}/config", values))

    def started_at(self) -> float | None:
        """When the VM was last started, in this machine's time, from the
        node's uptime; None when it is not running or the node does not say."""
        st = self.api("GET", f"{self.base}/status/current") or {}
        up = st.get("uptime")
        # 0 is a VM started less than a second ago, not a missing answer
        if st.get("status") != "running" or not isinstance(up, (int, float)) or isinstance(up, bool) or up < 0:
            return None
        return time.time() - up

    def restart_from_disk(self) -> None:
        """Power off and on: the VM starts from its disk (its CD is out)."""
        if self.status() == "running":
            self.stop()
        self.cd = ""        # no receiver any more: the system arrived, and its CD was taken out
        self.start()

    def stop(self) -> None:
        self.wait(self.api("POST", f"{self.base}/status/stop"), 300)

    def start(self) -> None:
        if self.cd:
            # a receiver starts its CD first and its disk after it (receiver_boot):
            # started without the CD it runs whatever its disks hold
            v = str((self.api("GET", f"{self.base}/config") or {}).get(self.cd) or "")
            if not self.iso or v.split(",")[0] != self.iso or "media=cdrom" not in v:
                raise VirtError(f"{self.conn.get('name', 'Proxmox')}: the new VM's drive {self.cd} no longer holds "
                                "the receiver's CD, so the VM was not started: it would start whatever its disks hold")
        self.wait(self.api("POST", f"{self.base}/status/start"), 300)

    def reset(self) -> None:
        self.api("POST", f"{self.base}/status/reset")

    def destroy(self) -> None:
        if self.status() == "running":
            self.stop()
        self.wait(self.api("DELETE", self.base, params={"purge": 1, "destroy-unreferenced-disks": 1}))

    # the target
    def choices(self) -> dict:
        with P.client(self.conn) as px:
            st = P.storages(px, self.node)
            return {"networks": P.bridges(px, self.node),
                    "storages": [s for s in st if "images" in s["content"] and s["accessible"]],
                    "iso_storages": [s for s in st if "iso" in s["content"] and s["accessible"]]}

    def room(self) -> dict:
        n = self.api("GET", f"/nodes/{self.node}/status") or {}
        mem = n.get("memory") or {}
        # "free" is the kernel's MemFree, which page cache keeps near zero on a busy
        # node; "available" (Proxmox 9.0 and later) is what a new VM can have
        free = mem.get("available") if mem.get("available") is not None else mem.get("free")
        return {"free_mb": int((free or 0) / 1048576), "cpus": int((n.get("cpuinfo") or {}).get("cpus") or 0)}

    def upload_iso(self, storage: str, name: str, data: bytes) -> str:
        url, headers = P.upload_target(self.conn, self.node, storage)
        r = httpx.post(urlguard.check(url), headers=headers, data={"content": "iso"},
                       files={"filename": (name, data, "application/octet-stream")},
                       verify=not self.conn.get("skip_tls"), timeout=600)
        if r.status_code >= 300:
            raise VirtError(f"Proxmox refused the receiver CD (HTTP {r.status_code}) {r.text[:160]}")
        try:
            self.wait((r.json() or {}).get("data"))
        except ValueError:
            pass
        return f"{storage}:iso/{name}"

    def delete_iso(self, volid: str) -> None:
        storage = volid.split(":", 1)[0]
        self.wait(self.api("DELETE", f"/nodes/{self.node}/storage/{P.id_ok(storage, 'storage')}"
                                     f"/content/{urllib.parse.quote(volid, safe='')}"))

    def create(self, spec: dict) -> str:
        """spec: the full configuration (vmmove.pve_spec); returns the VM id."""
        vmid = int(self.api("GET", "/cluster/nextid"))
        data = {"vmid": vmid, **spec}
        self.wait(self.api("POST", f"/nodes/{self.node}/qemu", data, timeout=120), 1800)
        self.vmid = vmid
        return str(vmid)


# The new VM has exactly the VM's memory, never more usable memory (9 December 2026, F31).
# From 1 to 9 December a running VM from ESXi got 256 MB more, so that the
# firmware's own block at the top of Proxmox's low memory lay above the
# system's. But a running kernel cannot be told of memory it did not start
# with, and it gives device addresses out of the windows of the machine it
# started on, wherever nothing of its own lies: the extra memory is exactly
# such a place. On a real host the arrived system put the SATA controller's
# registers there, read memory as registers and crashed. What the system uses
# and the new VM's firmware keeps for itself is taken out of use by the sender
# before the freeze (snap.go, takeOutOfUse), or the move stops with nothing
# frozen; and the receiver refuses a system whose device windows lie on its
# memory (envmove/pciwin.go).
#
# One exception, and it adds no memory the system could take for free (F39,
# 10 December 2026). OVMF on Proxmox's q35 machine keeps the top 64 MiB of the
# memory below 4 GiB for its SMM code (0x7c000000-0x7fffffff on a 2 GiB VM,
# measured on 1 and 10 December 2026, Proxmox VE 9.1 and 9.3; Proxmox gives
# QEMU no size of its own). Outside SMM that block answers nothing, so no
# running system can be given it. A system started on ESXi has memory up to
# its size there, and its kernel's earliest allocations sit at that top: 255
# pages it reserved at boot, which nothing can take out of use ("the page at
# 0x7f6a9000 cannot be taken out of use here: ... input/output error", M006b3).
# Its new VM gets exactly the block more, which puts the block above the
# system's memory; the VM has no usable memory the system does not know of,
# and the block lies in none of the device windows VMware declares (from
# 0xc0000000; the receiver refuses a window that holds it all the same).
# Proxmox keeps the VM's own size, pending, for its next start.
PVE_OVMF_SMM_MB = 64
# QEMU's q35 keeps all of a VM's memory below 4 GiB while it is less than
# 2816 MiB (0xb0000000); from there on only the first 2 GiB.
PVE_Q35_LOW_MB = 2816
# QEMU's pc (i440fx), Proxmox's default machine: all of it below 4 GiB while
# it is less than 3584 MiB (0xe0000000); from there on only the first 3 GiB
# (gigabyte alignment, every pc machine since 1.7).
PVE_PC_LOW_MB, PVE_PC_LOW_ABOVE_MB = 3584, 3072


def pve_firmware_room(src: dict, machine: str = "q35") -> int | None:
    """The MiB a running system's new Proxmox VM (UEFI) gets on top of its
    memory so that OVMF's block lies above the system's memory below 4 GiB
    (`lowtop_mb`, from the firmware map it started with); None when no size of
    VM does that. `machine` is the new VM's (Proxmox's word; pc when blank).

    The map is the one the system STARTED with, not its VM's: a system that
    arrived on Proxmox from ESXi keeps ESXi's, with memory up to 2 GiB, and
    moving it on to another Proxmox cluster met the new VM's OVMF block there
    exactly as its first move did ("the page at 0x79e17000 cannot be taken
    out of use here", M020a/b, 10 December 2026). A system started by
    Proxmox's OVMF already has its memory below the block: no room."""
    low = int(src.get("lowtop_mb") or 0)
    if src.get("firmware") != "efi" or not low:
        return 0
    q35 = "q35" in (machine or "")
    split, above = (PVE_Q35_LOW_MB, 2048) if q35 else (PVE_PC_LOW_MB, PVE_PC_LOW_ABOVE_MB)
    mem = int(src["memory_mb"])
    below = mem if mem < split else above
    room = max(0, low - (below - PVE_OVMF_SMM_MB))
    if room and mem + room >= split:
        return None
    return room


UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def uuid_ok(u) -> str:
    """A UUID in its plain lower-case form, or "" (none, or all zeros/ones)."""
    u = str(u or "").strip().lower()
    return u if UUID_RE.match(u) and u.replace("-", "").strip("0") and u.replace("-", "").strip("f") else ""


def vmware_uuid(u: str) -> str:
    """The other side of VMware's BIOS UUID: vSphere stores and prints it with
    its first three groups big-endian, the guest reads them little-endian
    (measured on the test hosts, 11 December 2026: config.uuid
    564db4e0-ad6b-e113-9bd4-8061e22b2d39 is e0b44d56-6bad-13e1-9bd4-8061e22b2d39
    in /sys/class/dmi/id/product_uuid; the chain joins nodes the same way).
    The same swap both ways. Proxmox's smbios1 UUID is what the guest reads."""
    u = uuid_ok(u)
    if not u:
        return ""
    a, b, c, rest = u.split("-", 3)
    sw = lambda h: "".join(reversed([h[i:i + 2] for i in range(0, len(h), 2)]))   # noqa: E731
    return f"{sw(a)}-{sw(b)}-{sw(c)}-{rest}"


def pve_smbios(old: str, uuid: str) -> str:
    """Proxmox's smbios1 with this UUID, the rest of it as it was."""
    parts = [p for p in str(old or "").split(",") if p and not p.startswith("uuid=")]
    return ",".join([f"uuid={uuid}", *parts])


def receiver_boot(cd: str, after: str, disks: list[str]) -> str:
    """The receiver's start order on Proxmox: its CD, then what the VM starts
    from once the system has arrived.

    A restart from inside the arrived system (a kernel update, Windows'
    updates) is a reset, and a reset keeps the order the VM was started with:
    Proxmox applies a changed order only at the next power-on. With the CD
    alone in it, the firmware found nothing to start once the CD was out, and
    the system was gone until somebody powered the VM off and on (F56, a real
    Proxmox VE 9 host, 10 December 2026). The disk after the CD is safe while
    the VM is a receiver: Proxmox refuses to start a VM whose CD image is
    missing, a reset of a running receiver reads the image it holds open, and
    `Pve.start` refuses a receiver whose drive no longer holds its CD."""
    keys = [k for k in after[len("order="):].split(";") if k] if after.startswith("order=") else list(disks)
    return "order=" + ";".join([cd] + [k for k in keys if k != cd])


def pve_spec(src: dict, dst_flavor_from: str, *, name: str, storage: str, nets: list[dict],
             transfer: dict | None, iso: str | None, root: bool = False) -> tuple[dict, dict]:
    """The new VM's Proxmox configuration, and where its CD and transfer card
    went ({"cd": key, "transfer": key, "boot": the order to restore}).

    With `iso` None the VM gets no receiver CD and no transfer card: the new
    VM of a powered-off move, which EnvMap never starts (coldside). `root`:
    EnvMap signs in to the target as root@pam (pve_root); otherwise what only
    root may set is left out (pve_left_out)."""
    spec: dict = {"name": name}
    disks = src["disks"]
    room = 0                                 # MiB added for the firmware (pve_firmware_room)
    if dst_flavor_from == "proxmox":
        cfg = src["config"]
        left = set(pve_left_out(cfg, root))
        for k in PVE_COPY:
            if k in cfg and k not in left:
                spec[k] = cfg[k]
        if cfg.get("description"):
            spec["description"] = cfg["description"]
        if uuid_ok(src.get("uuid")):
            # the UUID the system reads, which a running one may have from an
            # earlier VM than this one (F123)
            spec["smbios1"] = pve_smbios(spec.get("smbios1", ""), uuid_ok(src["uuid"]))
        if cfg.get("bios") == "ovmf":
            ef = P._opts(cfg.get("efidisk0", ""))
            # Secure Boot off: the receiver CD's boot loader is not signed for it.
            # A VM that never starts from that CD keeps what the source had.
            keys = "0" if iso is not None else ("1" if str(ef.get("pre-enrolled-keys", "0")) == "1" else "0")
            spec["efidisk0"] = f"{storage}:1,efitype={ef.get('efitype', '4m')},pre-enrolled-keys={keys}"
        for d in disks:
            spec[d["key"]] = _pve_disk(storage, d)
        for c in src["cdroms"]:
            # a cloud-init drive is made again on the new storage, so the guest
            # finds the same settings when it next starts; other drives empty
            spec[c["key"]] = f"{storage}:cloudinit" if "cloudinit" in (c.get("volume") or "") \
                else "none,media=cdrom"
        # F133: the receiver CD goes into a drive the VM already has (emptied
        # above), so the new VM has no drive more than the VM the system
        # started in. SeaBIOS keeps memory at the top for each drive it finds,
        # and one drive more ended memory a page lower: the moving system's
        # kernel held that page, and the move was refused before anything froze
        # (FI2, 11 December 2026: two drives left behind by earlier moves, and
        # the receiver's in a third). Only a VM with no drive of its own gets
        # one, and it is taken out again on arrival (vmmove._arrived).
        cd = next((c["key"] for c in src["cdroms"] if "cloudinit" not in (c.get("volume") or "")), None)
        cd_added = cd is None
        if cd is None:
            cd = next(k for k in ("ide2", "ide0", "ide1", "ide3", "sata0", "sata1", "sata2", "sata3", "sata4", "sata5")
                      if k not in spec and k not in cfg)
        for n, m in zip(src["nics"], nets):
            spec[n["key"]] = _pve_nic(n["model"] or "virtio", n["mac"], m, n.get("opts"), card_on(n, iso is not None))
        boot_after = cfg.get("boot") or "order=" + ";".join(d["key"] for d in disks)
        # a running system the receiver must take as it is (pve_firmware_room)
        room = (pve_firmware_room(src, str(cfg.get("machine") or "")) or 0) if iso is not None else 0
        if room:
            spec["memory"] = int(src["memory_mb"]) + room
    else:
        sockets = max(1, src["cpus"] // max(1, src["cores"]))
        room = (pve_firmware_room(src) or 0) if iso is not None else 0
        spec.update(cores=max(1, src["cores"]), sockets=sockets, memory=src["memory_mb"] + room,
                    ostype="l26", scsihw="virtio-scsi-single", machine="q35", cpu="host",
                    agent="1", balloon=0)
        if uuid_ok(src.get("uuid")):
            spec["smbios1"] = f"uuid={uuid_ok(src['uuid'])}"   # the system's own identity (F123)
        if src["firmware"] == "efi":
            keys = "1" if iso is None and src.get("secure_boot") else "0"
            spec.update(bios="ovmf", efidisk0=f"{storage}:1,efitype=4m,pre-enrolled-keys={keys}")
        for i, d in enumerate(disks):
            spec[f"scsi{i}"] = _pve_disk(storage, {"bytes": d["bytes"], "opts": {"iothread": "1", "discard": "on"}})
        cd = "ide2"
        for i, (n, m) in enumerate(zip(src["nics"], nets)):
            spec[f"net{i}"] = _pve_nic("virtio", n["mac"], m, {}, card_on(n, iso is not None))
        boot_after = "order=" + ";".join(f"scsi{i}" for i in range(len(disks)))
    if iso is None:
        spec["boot"] = boot_after
        spec["onboot"] = 0                   # set as the source had it once the copy is confirmed
        return spec, {"cd": "", "transfer": "", "boot": boot_after,
                      "onboot": (src.get("config") or {}).get("onboot", 0)}
    if dst_flavor_from != "proxmox" and cd in spec:
        cd = "ide0"
    spec[cd] = f"{iso},media=cdrom"
    tkey = next(f"net{i}" for i in range(31, 0, -1) if f"net{i}" not in spec)
    spec[tkey] = _pve_nic("virtio", transfer["dst_mac"],
                          {"network": transfer["dst_net"], "vlan": transfer.get("dst_vlan", "")}, {})
    spec["boot"] = receiver_boot(cd, boot_after, [k for k, v in spec.items() if P.DISK_KEY.match(k)
                                                  and not k.startswith(("efidisk", "tpmstate"))
                                                  and "media=cdrom" not in str(v) and "cloudinit" not in str(v)])
    spec["onboot"] = 0                       # set as the source had it once the move is done
    after = {"cd": cd, "transfer": tkey, "boot": boot_after, "onboot": (src.get("config") or {}).get("onboot", 0)}
    if dst_flavor_from == "proxmox" and cd_added:
        after["cd_added"] = True             # taken out again, pending, on arrival (vmmove._arrived)
    if room:
        after["memory"] = src["memory_mb"]  # set back, pending, on arrival (vmmove._arrived)
    return spec, after


def _pve_disk(storage: str, d: dict) -> str:
    gib = d["bytes"] / 1024 ** 3
    size = f"{gib:g}" if abs(gib - round(gib)) < 1e-9 else f"{math.ceil(gib * 1024) / 1024:.4f}".rstrip("0")
    opts = "".join(f",{k}={v}" for k, v in (d.get("opts") or {}).items())
    return f"{P.id_ok(storage, 'storage')}:{size}{opts}"


def _card_word(c: dict) -> str:
    return f"card {c.get('mac') or c.get('key')}"


def card_on(n: dict, running: bool) -> bool:
    """Whether a card of the new VM is on its network: as the system has it
    now (a running move), or as the VM's own setting has it at power-on (a
    powered-off one). Found on 11 December 2026 (F137, GF71b): a move made
    every card connect at power-on, so a card somebody had disconnected, to
    keep the VM off that network, was connected again on the new host (the
    second card of an AlmaLinux 8 VM, on a network of the estate). A card
    nothing could be read about stays connected, as before."""
    if running and n.get("connected") is not None:
        return bool(n["connected"])
    return n.get("at_start") is not False


def card_differs(n: dict) -> bool:
    """A running VM's card whose power-on setting is not its state now (a
    card connected or disconnected by hand since the VM started): the new VM
    is built with the state now, and the setting follows on arrival."""
    return n.get("connected") is not None and bool(n["connected"]) != (n.get("at_start") is not False)


def _pve_nic(model: str, mac: str, m: dict, opts: dict | None, on: bool = True) -> str:
    if model not in PVE_MODELS:
        model = "virtio"
    val = f"{model}={mac_ok(mac).upper()},bridge={P.id_ok(m['network'], 'bridge')}"
    if str(m.get("vlan") or "").strip():
        v = int(m["vlan"])
        if not 1 <= v <= 4094:
            raise VirtError("a VLAN tag between 1 and 4094")
        val += f",tag={v}"
    for k, v in (opts or {}).items():
        if k != "link_down":
            val += f",{k}={v}"
    return val + ("" if on else ",link_down=1")


# ── ESXi ───────────────────────────────────────────────────────
class Esxi:
    """An ESXi host with a licence whose API takes changes. A host on the free
    licence, where the API only reads, is esxshell.EsxiShell: the same
    interface, through the host's shell and SSH to the guest."""
    flavor = "esxi"
    road = "api"

    def __init__(self, conn: dict, moid: str | None = None, guest_user: str = "",
                 guest_password: str = ""):
        self.conn = conn
        self.moid = moid
        self.user, self.password = guest_user, guest_password
        self._es = None
        self._gom: dict = {}

    @property
    def es(self) -> E.Esxi:
        if self._es is None:
            self._es = E.Esxi(self.conn)
        return self._es

    def status(self) -> str:
        p = self.es.props("VirtualMachine", self.moid, ["runtime.powerState"])
        return {"poweredOn": "running", "poweredOff": "stopped",
                "suspended": "suspended"}.get(p.get("runtime.powerState", ""), "")

    def exists(self) -> bool:
        """Whether the host still has this VM. A host that cannot be read
        raises: that is not a no."""
        if not self.moid:
            return False
        try:
            self.es.props("VirtualMachine", self.moid, ["runtime.powerState"])
        except VirtError as e:
            if getattr(e, "fault", "") == "ManagedObjectNotFound":
                return False
            raise
        return True

    def raw_devices(self) -> list:
        return list(self.es.raw("VirtualMachine", self.moid, ["config.hardware.device"])
                    .get("config.hardware.device") or [])

    def layout(self) -> str:
        """The VM's motherboard layout: "i440bxHostBridge" (PCI bridges and
        PCIe root ports, every VM before ESXi 8), "acpiHostBridges" (what ESXi
        8 gives a new VM of hardware 20 or later), or "" on a host that knows
        only the first. It decides where every PCI device of the VM sits."""
        try:
            return str(self.es.props("VirtualMachine", self.moid, ["config.hardware.motherboardLayout"])
                       .get("config.hardware.motherboardLayout") or "")
        except VirtError:
            return ""

    def nested(self) -> bool:
        """Whether the VM shows its guest hardware virtualization (VT-x or
        AMD-V): a running system that sees it keeps using the flags."""
        try:
            return str(self.es.props("VirtualMachine", self.moid, ["config.nestedHVEnabled"])
                       .get("config.nestedHVEnabled") or "").lower() == "true"
        except VirtError:
            return False

    def cpu_caps(self) -> set:
        """The processor features this host offers its guests: the `cpuid.*`
        capabilities that are on."""
        raw = self.es.raw("HostSystem", self.es.refs["host"], ["config.featureCapability"])
        out = set()
        for el in list(raw.get("config.featureCapability") or []):
            o = E.obj(el)
            if str(o.get("key") or "").startswith("cpuid.") and str(o.get("value")) == "1":
                out.add(str(o["key"]))
        return out

    def featmask(self) -> dict:
        """The VM's processor feature mask (featMask.vm.cpuid.*): carried to
        the new VM, so a VM restarted with the features two hosts share can
        move back as it came (see app/cpumask.py)."""
        from . import cpumask
        try:
            return cpumask.current(self.es, self.moid) if self.moid else {}
        except VirtError:
            return {}

    def tools_clock(self) -> dict:
        """The VM's own values of the TOOLS_CLOCK settings, only those it has
        (F63). A host that cannot be read raises: the values are put back
        after the move, and a guess would change the VM."""
        if not self.moid:
            return {}
        raw = self.es.raw("VirtualMachine", self.moid, ["config.extraConfig"])
        out = {}
        for el in list(raw.get("config.extraConfig") or []):
            o = E.obj(el)
            if str(o.get("key") or "") in TOOLS_CLOCK:
                out[str(o["key"])] = str(o.get("value") or "")
        return out

    def _tools_clock_set(self, values: dict) -> None:
        """Every TOOLS_CLOCK setting to its value in `values`; one that has
        none there is taken away. One change, read back, not assumed."""
        want = {k: str(values[k]) for k in TOOLS_CLOCK if str(values.get(k) or "")}
        self._wait({"task": self.es.task('<ReconfigVM_Task xmlns="urn:vim25">'
                                         + _moref(self.moid, "_this", "VirtualMachine") + "<spec>"
                                         + "".join(f'<extraConfig><key>{k}</key><value xsi:type="xsd:string">'
                                                   f'{_x(want.get(k, ""))}</value></extraConfig>' for k in TOOLS_CLOCK)
                                         + "</spec></ReconfigVM_Task>")})
        now = self.tools_clock()
        if {k: _vmx_bool(v) for k, v in now.items()} != {k: _vmx_bool(v) for k, v in want.items()}:
            raise VirtError("VMware Tools' clock settings read "
                            + (", ".join(f"{k} = {v}" for k, v in sorted(now.items())) or "nothing")
                            + " after they were set to "
                            + (", ".join(f"{k} = {v}" for k, v in sorted(want.items())) or "nothing"))

    def tools_clock_hold(self) -> str:
        """Before a card is added to the running VM: VMware Tools set the
        system's clock from the host at any device change while these are on
        (F63). The VM's own values are written down by the caller first."""
        self._tools_clock_set({k: "FALSE" for k in TOOLS_CLOCK})
        return ("VMware Tools kept from setting the system's clock from the host while the move adds and takes away "
                "devices (" + ", ".join(f"{k} = FALSE" for k in TOOLS_CLOCK) + ")")

    def tools_clock_back(self, values: dict, whose: str = "the new VM") -> str:
        """The move no longer changes devices on this VM: the TOOLS_CLOCK
        settings go back to the VM's own (`values`, from its facts; an empty
        one takes every setting away, as the VM had none)."""
        values = values if isinstance(values, dict) else {}
        self._tools_clock_set(values)
        if any(values.get(k) for k in TOOLS_CLOCK):
            return (f"VMware Tools' clock settings on {whose} are the VM's own again ("
                    + ", ".join(f"{k} = {values[k]}" for k in TOOLS_CLOCK if values.get(k)) + ")")
        return (f"VMware Tools may set the clock of {whose} from the host again, as before the move (at their start, "
                "after a snapshot, at a device change): they were kept from it only while the move started them "
                "and changed its devices, so the system kept its own time")

    def cpu_model(self) -> str:
        try:
            return str(E.host_detail(self.es).get("cpu_model") or "")
        except VirtError:
            return ""

    def facts(self) -> dict:
        d = E.vm_detail(self.es, self.moid)
        raw = {E.num(_text(el, "key")): E.obj(el) for el in self.raw_devices()}
        ctrls = {c["key"]: c for c in d["controllers"]}
        disks, nics, why = [], [], []
        off, off_notes = [], []                 # the same for a VM that is powered off
        for x in d["disks"]:
            c = ctrls.get(x["controller"]) or {}
            disks.append({"key": x["key"], "bytes": int(x.get("kb") or 0) * 1024,
                          "gib": x["gib"], "ctrl": c.get("type", ""), "bus": c.get("bus"),
                          "unit": x.get("unit"), "ctrl_key": x["controller"], "file": x.get("file") or ""})
            if (x.get("mode") or "").startswith("independent") or "rdm" in (x.get("file") or "").lower():
                why.append(f"{x['label']} is an independent or raw disk")
            if "rdm" in (x.get("file") or "").lower():
                off.append(f"{x['label']} is a raw device of this host, not a disk file that can be copied")
        for n in d["nics"]:
            r = raw.get(n["key"]) or {}
            nics.append({"key": n["key"], "mac": (n.get("mac") or "").lower(),
                         "model": n["type"], "network": n.get("network", ""), "vlan": "",
                         # F137: ESXi says every card of a VM that is not running is not
                         # connected, so the state now counts only while it runs
                         "connected": n.get("connected") if d.get("power") == "poweredOn" else None,
                         "at_start": n.get("start_connected"),
                         "slot": E.num(E.dig(r, "slotInfo", "pciSlotNumber"))})
        for k, r in raw.items():
            t = r.get("_type", "") if isinstance(r, dict) else ""
            if t in ("VirtualPCIPassthrough", "VirtualUSB", "VirtualParallelPort"):
                why.append(f"{t.removeprefix('Virtual')} cannot move with the VM")
                off_notes.append(f"{t.removeprefix('Virtual')} is a device of this host: the new VM is built without it")
        if d.get("template"):
            why.append("this is a template, not a running VM")
            off.append("this is a template, not a VM")
        if d.get("snapshots"):
            why.append("it has snapshots: remove them first (their disks would not move)")
            off_notes.append("it has snapshots: the new VM gets the disks as they are now; the snapshots stay "
                             "with the old copy")
        cpus = d.get("cpus") or 1
        return {"flavor": "esxi", "name": d.get("name", ""),
                "power": {"poweredOn": "running", "poweredOff": "stopped"}.get(d.get("power"), d.get("power")),
                "tools": d.get("tools", ""), "cpus": cpus,
                "cores": d.get("cores_per_socket") or cpus, "sockets": cpus // max(1, d.get("cores_per_socket") or cpus),
                "memory_mb": d.get("memory_mb") or 512, "firmware": d.get("firmware") or "bios",
                "secure_boot": bool(d.get("secure_boot")) and d.get("firmware") == "efi",
                "uuid": vmware_uuid(d.get("uuid", "")),     # what the guest reads (F123)
                "guest_id": d.get("guest_id", ""), "hw_version": d.get("hw_version", ""),
                "layout": self.layout(),
                "nested": self.nested(),
                "featmask": self.featmask(),
                "tools_clock": self.tools_clock(),
                "datastore": re.sub(r"^\[([^\]]+)\].*$", r"\1", d.get("vmx", "")),
                "disks": disks, "cdroms": d["cdroms"], "nics": nics, "blockers": why,
                "blockers_off": off, "notes_off": off_notes,
                "controllers": [{"key": c["key"], "type": c["type"], "bus": c.get("bus"),
                                 "slot": E.num(E.dig(raw.get(c["key"]) or {}, "slotInfo", "pciSlotNumber")),
                                 "shared": E.dig(raw.get(c["key"]) or {}, "sharedBus") or "noSharing"}
                                for c in d["controllers"] if c["type"] in ESXI_CTRLS]}

    # into the guest: VMware Tools guest operations, with the guest's sign-in
    def _gops(self) -> dict:
        if not self._gom:
            rv = _kid(self.es.call('<RetrieveServiceContent xmlns="urn:vim25">'
                                   '<_this type="ServiceInstance">ServiceInstance</_this>'
                                   '</RetrieveServiceContent>'), "returnval")
            gom = _text(rv, "guestOperationsManager")
            if not gom:
                raise VirtError("this host offers no guest operations")
            p = self.es.props("GuestOperationsManager", gom, ["processManager", "fileManager"])
            self._gom = {"proc": p.get("processManager", ""), "file": p.get("fileManager", "")}
        return self._gom

    HOST_LOG_MARK = " Guest: envmove: "

    def host_log(self) -> list[str]:
        """The engine's arrival lines from the VM's own log beside its files
        (vmware.log, envmove/hostlog.go), read through the host's file service:
        what the engine said on arrival when EnvMap has no sign-in in the guest
        (a system that came from Proxmox, M022a, 10 December 2026). The last
        256 KiB of the log; [] when the engine has written none yet."""
        m = re.match(r"^\[([^\]]+)\] (.+)/[^/]+$", E.vm_detail(self.es, self.moid).get("vmx") or "")
        if not m:
            raise VirtError("the VM's folder on the host is not known")
        url, headers = E.upload_target(self.es, m.group(1), m.group(2) + "/vmware.log")
        try:
            r = httpx.get(urlguard.check(url), headers={"Cookie": headers["Cookie"], "Range": "bytes=-262144"},
                          verify=not self.conn.get("skip_tls"), timeout=30)
        except httpx.HTTPError as e:
            raise VirtError(f"the VM's log could not be read from the host: {e}") from None
        if r.status_code not in (200, 206):
            raise VirtError(f"the host's file service answered {r.status_code} for the VM's log")
        out = []
        for line in r.content.decode(errors="replace").splitlines():
            i = line.find(self.HOST_LOG_MARK)
            if i >= 0:
                out.append(line[i + len(self.HOST_LOG_MARK):].strip())
        return out

    def _auth(self) -> str:
        if not self.user:
            raise VirtError("the guest's own sign-in is needed to reach into an ESXi guest")
        return ('<auth xsi:type="NamePasswordAuthentication"><interactiveSession>false'
                f"</interactiveSession><username>{_x(self.user)}</username>"
                f"<password>{_x(self.password)}</password></auth>")

    def tools_state(self) -> dict:
        """{"running": the host sees VMware Tools running, "heartbeat": its
        colour}; {} when the host could not be read."""
        try:
            p = self.es.props("VirtualMachine", self.moid, ["guest.toolsRunningStatus", "guestHeartbeatStatus"])
        except VirtError:
            return {}
        return {"running": p.get("guest.toolsRunningStatus") == "guestToolsRunning",
                "heartbeat": str(p.get("guestHeartbeatStatus") or "")}

    def agent_ok(self) -> bool:
        try:
            p = self.es.props("VirtualMachine", self.moid, ["guest.toolsRunningStatus", "guestHeartbeatStatus"])
        except VirtError:
            return False
        return p.get("guest.toolsRunningStatus") == "guestToolsRunning" and \
            p.get("guestHeartbeatStatus") in ("green", "yellow")

    def _fixhost(self, url: str) -> str:
        """ESXi names the guest-file URL's host as `*` (or by its own name):
        it is always sent to the connection's own host and port."""
        base = urllib.parse.urlsplit(self.conn["base_url"])
        got = urllib.parse.urlsplit(url)
        if not got.path.startswith("/guestFile"):
            raise VirtError("the host answered with an unexpected file address")
        return urlguard.check(urllib.parse.urlunsplit(
            (base.scheme or "https", base.netloc, got.path, got.query, "")))

    def put(self, path: str, data: bytes) -> None:
        g = self._gops()
        url = self.es.returnval(
            '<InitiateFileTransferToGuest xmlns="urn:vim25">'
            + _moref(g["file"], "_this", "GuestFileManager")
            + _moref(self.moid, "vm", "VirtualMachine") + self._auth()
            + f"<guestFilePath>{_x(path)}</guestFilePath>"
            # 0600: a script carries the move's tokens, and /tmp is everybody's (SEC-41)
            '<fileAttributes xsi:type="GuestPosixFileAttributes"><permissions>384</permissions></fileAttributes>'
            f"<fileSize>{len(data)}</fileSize><overwrite>true</overwrite>"
            "</InitiateFileTransferToGuest>")
        r = httpx.put(urlguard.check(self._fixhost(url)), content=data, verify=not self.conn.get("skip_tls"), timeout=600)
        if r.status_code >= 300:
            raise VirtError(f"the guest refused the file (HTTP {r.status_code})")

    def get(self, path: str, limit: int = 1 << 20) -> bytes:
        g = self._gops()
        rv = _kid(self.es.call(
            '<InitiateFileTransferFromGuest xmlns="urn:vim25">'
            + _moref(g["file"], "_this", "GuestFileManager")
            + _moref(self.moid, "vm", "VirtualMachine") + self._auth()
            + f"<guestFilePath>{_x(path)}</guestFilePath></InitiateFileTransferFromGuest>"), "returnval")
        url = _text(rv, "url")
        if not url:
            raise VirtError("the guest did not hand the file over")
        r = httpx.get(urlguard.check(self._fixhost(url)), verify=not self.conn.get("skip_tls"), timeout=120)
        if r.status_code >= 300:
            raise VirtError(f"the guest did not hand the file over (HTTP {r.status_code})")
        return r.content[:limit]

    def exec(self, script: str, timeout: float = 300) -> tuple[int, str]:
        """The script runs as root: directly when signed in as root, otherwise
        through sudo without a password (which the user must have)."""
        g = self._gops()
        tag = secrets.token_hex(6)
        sp, op = f"/tmp/envmove-{tag}.sh", f"/tmp/envmove-{tag}.out"
        self.put(sp, f"exec > {op} 2>&1\n{script}\n".encode())
        prog, args = ("/bin/sh", sp) if self.user == "root" else ("/usr/bin/sudo", f"-n /bin/sh {sp}")
        pid = self.es.returnval(
            '<StartProgramInGuest xmlns="urn:vim25">'
            + _moref(g["proc"], "_this", "GuestProcessManager")
            + _moref(self.moid, "vm", "VirtualMachine") + self._auth()
            + f'<spec xsi:type="GuestProgramSpec"><programPath>{prog}</programPath>'
            f"<arguments>{_x(args)}</arguments></spec></StartProgramInGuest>")
        t0, code = time.time(), None
        while time.time() - t0 < timeout:
            rv = _kid(self.es.call(
                '<ListProcessesInGuest xmlns="urn:vim25">'
                + _moref(g["proc"], "_this", "GuestProcessManager")
                + _moref(self.moid, "vm", "VirtualMachine") + self._auth()
                + f"<pids>{_x(pid)}</pids></ListProcessesInGuest>"), "returnval")
            if rv is not None and _text(rv, "endTime"):
                code = E.num(_text(rv, "exitCode"), 1)
                break
            time.sleep(1)
        if code is None:
            raise VirtError("the guest command did not finish in time")
        try:
            out = self.get(op).decode(errors="replace")
        except VirtError:
            out = ""
        self._start_quiet(f"rm -f {sp} {op}")
        return code, out

    def _start_quiet(self, cmd: str) -> None:
        try:
            g = self._gops()
            prog, args = ("/bin/sh", f"-c {sh_quote(cmd)}") if self.user == "root" else \
                ("/usr/bin/sudo", f"-n /bin/sh -c {sh_quote(cmd)}")
            self.es.returnval('<StartProgramInGuest xmlns="urn:vim25">'
                              + _moref(g["proc"], "_this", "GuestProcessManager")
                              + _moref(self.moid, "vm", "VirtualMachine") + self._auth()
                              + f'<spec xsi:type="GuestProgramSpec"><programPath>{prog}</programPath>'
                              f"<arguments>{_x(args)}</arguments></spec></StartProgramInGuest>")
        except VirtError:
            pass

    # the transfer card on a running source
    def add_card(self, mac: str, network: str, vlan: str = "", model: str = "vmxnet3") -> str:
        before = {d["key"] for d in E.vm_detail(self.es, self.moid)["nics"]}
        dev = ('<device xsi:type="VirtualVmxnet3"><key>-1</key>' + E._net_backing(E.check_name(network, "network"))
               + "<connectable><startConnected>true</startConnected><allowGuestControl>true</allowGuestControl>"
               f"<connected>true</connected></connectable><addressType>manual</addressType>"
               f"<macAddress>{mac_ok(mac)}</macAddress></device>")
        self._wait(E._reconfig(self.es, self.moid, E._change("add", dev)))
        after = [d for d in E.vm_detail(self.es, self.moid)["nics"] if d["key"] not in before]
        if not after:
            raise VirtError("the host did not add the transfer card")
        return str(after[0]["key"])

    def remove_card(self, key) -> None:
        self._wait(E.device_remove(self.es, self.moid, int(key)))

    def _wait(self, out: dict, limit: float = 600) -> None:
        t = (out or {}).get("task")
        if not t:
            return
        info = self.es.wait(t, limit)
        if info["state"] != "success":
            raise VirtError(f"ESXi: {info.get('error') or info['state']}")

    def started_at(self) -> float | None:
        """When the VM was last powered on, in the host's time
        (runtime.bootTime); None when it is off or the host does not say."""
        t = self.es.props("VirtualMachine", self.moid, ["runtime.bootTime"]).get("runtime.bootTime")
        if not isinstance(t, str) or not t:
            return None
        try:
            return datetime.datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None

    def restart_from_disk(self) -> None:
        """Power off and on: the VM starts from its disk (its CD is out)."""
        if self.status() == "running":
            self.stop()
        self.start()

    def stop(self) -> None:
        self._wait(E.power(self.es, self.moid, "off"))

    def start(self) -> None:
        self._wait(E.power(self.es, self.moid, "on"))

    def reset(self) -> None:
        E.power(self.es, self.moid, "reset")

    def rename(self, name: str) -> None:
        self._wait(E.rename(self.es, self.moid, name))

    def disconnect_cards(self) -> None:
        """Every network card disconnected and not connected at power-on, so
        whatever starts this VM again (the host's autostart list, a person)
        finds it off the network."""
        for n in E.vm_detail(self.es, self.moid)["nics"]:
            self._wait(E.nic_set(self.es, self.moid, n["key"], connected=False))

    def cards_at_start(self, cards: list[dict]) -> str:
        """F137: the new VM was built with each card as the system had it at
        the move; a card whose power-on setting on the old VM was otherwise
        gets that setting now, its connection untouched. Read back, by the
        card's address."""
        keys = self.device_keys()["nics"]
        said = []
        for c in cards:
            key = keys.get(mac_ok(c["mac"]))
            if not key:
                raise VirtError(f"the new VM has no {_card_word(c)}")
            self._wait(E.nic_set(self.es, self.moid, int(key), start_connected=bool(c["at_start"])))
            got = next((n for n in E.vm_detail(self.es, self.moid)["nics"] if str(n["key"]) == str(key)), {})
            if bool(got.get("start_connected")) is not bool(c["at_start"]):
                raise VirtError(f"the host did not keep {_card_word(c)}'s setting to connect at power-on")
            said.append(f"{_card_word(c)} set {'to' if c['at_start'] else 'not to'} connect at power-on, "
                        f"as on the old VM ({'connected' if c['connected'] else 'not connected'} now, as it was)")
        return "; ".join(said)

    def boot_disk_first(self) -> None:
        disks = E.vm_detail(self.es, self.moid)["disks"]
        if not disks:
            return
        spec = ('<spec><bootOptions><bootOrder xsi:type="VirtualMachineBootOptionsBootableDiskDevice">'
                f"<deviceKey>{int(disks[0]['key'])}</deviceKey></bootOrder></bootOptions></spec>")
        self._wait({"task": self.es.task('<ReconfigVM_Task xmlns="urn:vim25">'
                                         + _moref(self.moid, "_this", "VirtualMachine") + spec
                                         + "</ReconfigVM_Task>")})

    def destroy(self) -> None:
        if self.status() == "running":
            self.stop()
        self._wait(E.destroy(self.es, self.moid))

    # the target
    def choices(self) -> dict:
        return {"networks": E.networks(self.es),
                "storages": [{"name": d["name"], "free_gib": d.get("free_gib"),
                              "capacity_gib": d.get("capacity_gib")}
                             for d in E.datastores(self.es) if d["accessible"]]}

    def room(self) -> dict:
        h = E.host_detail(self.es)
        total = float(h.get("mem_gib") or 0) * 1024
        return {"free_mb": int(total * (1 - float(h.get("mem_pct") or 0) / 100)),
                "cpus": int(h.get("cores") or 0)}

    def upload_iso(self, datastore: str, name: str, data: bytes) -> str:
        url, headers = E.upload_target(self.es, datastore, f"envmove/{name}")
        headers["Content-Length"] = str(len(data))
        r = httpx.put(urlguard.check(url), headers=headers, content=data,
                      verify=not self.conn.get("skip_tls"), timeout=600)
        if r.status_code >= 300:
            raise VirtError(f"the host refused the receiver CD (HTTP {r.status_code})")
        return E.ds_path(datastore, f"envmove/{name}")

    def delete_iso(self, path: str) -> None:
        m = re.match(r"^\[([^\]]+)\] (.+)$", path or "")
        if m:
            self._wait(E.delete_file(self.es, m.group(1), m.group(2)))

    def create(self, cfg_xml: str) -> str:
        r = self.es.refs
        task = self.es.task('<CreateVM_Task xmlns="urn:vim25">'
                            + _moref(r["vmFolder"], "_this", "Folder")
                            + f"<config>{cfg_xml}</config>"
                            + _moref(r["pool"], "pool", "ResourcePool") + "</CreateVM_Task>")
        info = self.es.wait(task, 600)
        if info["state"] != "success":
            raise VirtError(f"ESXi did not create the VM: {info.get('error') or info['state']}")
        moid = info.get("result") or ""
        if not moid:
            raise VirtError("ESXi created the VM but did not say which")
        self.moid = moid
        return moid

    def device_keys(self) -> dict:
        d = E.vm_detail(self.es, self.moid)
        return {"cdroms": [c["key"] for c in d["cdroms"]],
                "nics": {n["mac"].lower(): n["key"] for n in d["nics"]}}

    def build(self, src: dict, *, name: str, datastore: str, nets: list[dict], transfer: dict,
              iso: str) -> dict:
        """The new VM, in the source's image: {"vm", "cd", "tcard"}."""
        self.create(esxi_spec(src, name=name, datastore=datastore, nets=nets, transfer=transfer, iso=iso,
                              target=str(self.es.svc.get("version") or "")))
        try:
            keys = self.device_keys()
        except Exception:
            try:
                self.destroy()
            except VirtError:
                pass
            raise
        return {"vm": self.moid, "cd": (keys["cdroms"] or [""])[0],
                "tcard": keys["nics"].get(mac_ok(transfer["dst_mac"]), ""),
                "tools_clock": dict(src.get("tools_clock") or {})}  # put back on arrival (F63)

    def cd_out(self, key) -> None:
        """The receiver CD taken out of the new VM. The moved system's kernel
        locks the door of a CD it sees, and ESXi then asks whether to
        disconnect anyway; nobody answers, and the change fails ("Connection
        control operation failed", real ESXi 8.0.3 hosts, 29 November 2026).
        That one question, about this CD, is answered yes: the CD holds only
        the receiver, which nothing uses after the move."""
        if not str(key or "").strip():
            return
        t = (E.cd_set(self.es, self.moid, int(key), "") or {}).get("task")
        if not t:
            return
        end = time.time() + 600
        info = self.es.task_info(t)
        while info["state"] in ("queued", "running") and time.time() < end:
            q = self.es.props("VirtualMachine", self.moid, ["runtime.question"]).get("runtime.question")
            yes = cd_lock_yes(q)
            if yes:
                self.es.call('<AnswerVM xmlns="urn:vim25">' + _moref(self.moid, "_this", "VirtualMachine")
                             + f"<questionId>{_x(yes[0])}</questionId><answerChoice>{_x(yes[1])}</answerChoice>"
                             "</AnswerVM>")
            time.sleep(0.6)
            info = self.es.task_info(t)
        if info["state"] != "success":
            raise VirtError(f"ESXi: {info.get('error') or info['state']}")


def cd_lock_yes(q) -> tuple[str, str] | None:
    """(question id, the key of its "yes") when a VM's pending question is
    ESXi's "the guest locked the CD door, disconnect anyway?"; None for any
    other question, which is never answered here."""
    if not isinstance(q, dict) or not q.get("id"):
        return None
    msgs = q.get("message")
    msgs = msgs if isinstance(msgs, list) else [msgs] if msgs else []
    ids = " ".join(str(m.get("id", "")) for m in msgs if isinstance(m, dict))
    text = str(q.get("text") or "")
    if "cdromdisconnect" not in ids.lower() and not re.search(r"locked the CD-ROM door", text, re.I):
        return None
    ch = (q.get("choice") or {}).get("choiceInfo") if isinstance(q.get("choice"), dict) else None
    ch = ch if isinstance(ch, list) else [ch] if ch else []
    for c in ch:
        # ESXi 8.0.3: {"label": "button.yes", "summary": "Yes", "key": "0"}
        if isinstance(c, dict) and (str(c.get("label") or "").strip().lower() in ("button.yes", "yes")
                                    or str(c.get("summary") or "").strip().lower() == "yes"):
            return str(q["id"]), str(c.get("key"))
    return None


def cpu_lack(src_caps: set, dst_caps: set, guest_flags: list) -> list:
    """The processor features a running system uses that the other host does
    not offer. `src_caps`/`dst_caps`: the two hosts' capabilities as ESXi
    names them (`cpuid.avx512fp16`); `guest_flags`: what the system itself
    sees (`avx512_fp16`). A feature counts only when the system sees it, its
    own host names it and the other host does not: a name the two do not
    share is left to the engine, which asks the new VM itself."""
    def norm(s: str) -> str:
        return re.sub(r"[^a-z0-9]", "", s.lower().removeprefix("cpuid."))
    gone = {norm(k) for k in set(src_caps) - set(dst_caps)}
    return sorted(f for f in set(guest_flags) if norm(f) in gone)


def _esxi_major(version: str) -> int:
    m = re.match(r"^(\d+)", version or "")
    return int(m.group(1)) if m else 0


def _vmx_bool(v: str) -> str:
    """A VMX setting as the host means it: VM 125 read "0" while it was off
    and "FALSE" while it ran, for the one value that was set."""
    t = str(v).strip().strip('"').lower()
    return "TRUE" if t in ("1", "true", "yes") else "FALSE" if t in ("0", "false", "no") else str(v)


# F63 (10 December 2026): VMware Tools set the guest's clock from the host when
# their service starts, and the engine starts them again on the new VM. So a
# moved system took the new host's clock: AlmaLinux 8.9 jumped 513 s, the gap
# between two test hosts' clocks, one second after it arrived, and a system
# kept right by NTP takes a wrong host's time the same way (the test hosts run
# 69 minutes fast). vMotion moves nothing of the kind. Measured on ESXi 8.0.3
# with open-vm-tools 12.2.5, a guest 100 s behind its host:
#   - tools.startup: a step at a start of the tools; none with it FALSE.
#   - a card added to or taken from the running VM: the host resets the tools'
#     channel and sends Time_Synchronize, a step, while EITHER continue OR
#     resume.disk is on (both on unless a VM says otherwise). With startup
#     alone FALSE, Debian 12 still jumped 513 s on arrival, when its transfer
#     card came out. With both FALSE, no step; either one back, a step.
#   - a plain settings change: no step. The host takes each of the three
#     while the VM runs, set or taken away, at the next event.
# So a running move's new VM is built with all three FALSE and has the VM's own
# values back once its last device change is done; the source has them FALSE
# from before its transfer card is added until that card is out (or the old
# copy is off), then its own again. continue also covers a snapshot, which a
# backup takes, while the move runs.
TOOLS_CLOCK = ("time.synchronize.tools.startup", "time.synchronize.continue", "time.synchronize.resume.disk")


def esxi_spec(src: dict, *, name: str, datastore: str, nets: list[dict], transfer: dict | None,
              iso: str | None, target: str = "") -> str:
    """The new VM's ESXi configuration (ConfigSpec XML). From an ESXi source:
    the same controllers in the same PCI slots, the same hardware version.
    From Proxmox: what esxi_from_pve says (Linux: one paravirtual SCSI
    controller and VMXNET3 cards; Windows: SATA and E1000e).

    `target`: the new host's ESXi version. ESXi 8 gives a new VM of hardware
    20 or later the layout "acpiHostBridges" unless told otherwise, and in
    that layout the classic slots (160, 192) do not exist: at power-on the
    host quietly puts every device somewhere else. Seen on the first real
    hosts, 28 November 2026: the disk controller of a new VM was at 02:00.0
    instead of 03:00.0, and the engine refused the move. So the VM's own
    layout is asked for, by name, wherever the host knows the word.

    With `iso` None the VM gets an empty CD drive, no transfer card, and
    starts from its disk: the new VM of a powered-off move, which EnvMap
    never starts (coldside)."""
    ds = E.check_name(datastore, "datastore")
    cps = max(1, int(src.get("cores") or src["cpus"]))
    cpus = int(src["cpus"])
    if cpus % cps:
        cps = 1
    changes, key = [], -200
    if src["flavor"] == "esxi":
        ctrl_keys = {}
        for c in src["controllers"]:
            key -= 1
            ctrl_keys[c["key"]] = key
            slot = f"<slotInfo xsi:type=\"VirtualDevicePciBusSlotInfo\"><pciSlotNumber>{c['slot']}</pciSlotNumber></slotInfo>" \
                if c.get("slot") is not None else ""
            shared = f"<sharedBus>{_x(c['shared'])}</sharedBus>" if c["type"] not in ("VirtualAHCIController", "VirtualNVMEController") else ""
            changes.append(E._change("add", f'<device xsi:type="{c["type"]}"><key>{key}</key>{slot}'
                                            f"<busNumber>{int(c.get('bus') or 0)}</busNumber>{shared}</device>"))
        # A disk on IDE sits on one of the two IDE controllers every ESXi VM
        # has (keys 200 and 201, on its chipset), so there is nothing to build
        # for it. A VM that came from Proxmox with its disk on IDE has one
        # (openSUSE, 11 December 2026): it passed the check and its move
        # between two ESXi hosts failed at the start (F129).
        disk_where = [(200 + int(d.get("bus") or 0) if d.get("ctrl") == "VirtualIDEController"
                       else ctrl_keys.get(d["ctrl_key"]), d.get("unit") or 0) for d in src["disks"]]
        if any(k is None for k, _ in disk_where):
            raise VirtError("a disk of the VM sits on a controller that cannot be built on the new VM")
        cd_ctrl = next((ctrl_keys[c["key"]] for c in src["controllers"] if c["type"] == "VirtualAHCIController"), None)
        guest = src.get("guest_id") or "otherLinux64Guest"
    else:
        like = esxi_from_pve(src)
        guest = like["guest"]
        cd_ctrl = None
        if like["disk"] == "ide":
            # the two IDE controllers every ESXi VM has, keys 200 and 201
            disk_where = [(200 + bus, unit) for bus, unit in like["places"]]
        else:
            key -= 1
            ctl = key
            if like["disk"] == "sata":
                changes.append(E._change("add", f'<device xsi:type="VirtualAHCIController"><key>{ctl}</key>'
                                                "<busNumber>0</busNumber></device>"))
                cd_ctrl = ctl          # the CD at its unit 29, beside the disks
            else:
                changes.append(E._change("add", f'<device xsi:type="ParaVirtualSCSIController"><key>{ctl}</key>'
                                                "<busNumber>0</busNumber><sharedBus>noSharing</sharedBus></device>"))
            disk_where = [(ctl, unit) for _, unit in like["places"]]
    for d, (ck, unit) in zip(src["disks"], disk_where):
        key -= 1
        kb = int(math.ceil(d["bytes"] / 1024))
        changes.append(E._change("add", f'<device xsi:type="VirtualDisk"><key>{key}</key>'
                                        '<backing xsi:type="VirtualDiskFlatVer2BackingInfo">'
                                        f"<fileName>{_x(E.ds_path(ds))}</fileName><diskMode>persistent</diskMode>"
                                        "<thinProvisioned>true</thinProvisioned></backing>"
                                        f"<controllerKey>{ck}</controllerKey><unitNumber>{unit}</unitNumber>"
                                        f"<capacityInKB>{kb}</capacityInKB></device>", "create"))
    if cd_ctrl is None:
        key -= 1
        cd_ctrl = key
        changes.append(E._change("add", f'<device xsi:type="VirtualAHCIController"><key>{cd_ctrl}</key>'
                                        "<busNumber>3</busNumber></device>"))
    key -= 1
    cd_backing = (f'<backing xsi:type="VirtualCdromIsoBackingInfo"><fileName>{_x(iso)}</fileName></backing>'
                  if iso is not None else
                  '<backing xsi:type="VirtualCdromRemotePassthroughBackingInfo"><deviceName></deviceName>'
                  "<useAutoDetect>false</useAutoDetect><exclusive>false</exclusive></backing>")
    changes.append(E._change("add", f'<device xsi:type="VirtualCdrom"><key>{key}</key>' + cd_backing
                                    + f"<connectable><startConnected>{'true' if iso is not None else 'false'}</startConnected>"
                                    "<allowGuestControl>true</allowGuestControl>"
                                    "<connected>false</connected></connectable>"
                                    f"<controllerKey>{cd_ctrl}</controllerKey><unitNumber>29</unitNumber></device>"))
    extra = []
    for i, (n, m) in enumerate(zip(src["nics"], nets)):
        key -= 1
        t = n["model"] if src["flavor"] == "esxi" and n["model"] in ESXI_NICS else \
            esxi_from_pve(src)["nic"] if src["flavor"] != "esxi" else "VirtualVmxnet3"
        slot = f"<slotInfo xsi:type=\"VirtualDevicePciBusSlotInfo\"><pciSlotNumber>{n['slot']}</pciSlotNumber></slotInfo>" \
            if src["flavor"] == "esxi" and n.get("slot") is not None else ""
        on = "true" if card_on(n, iso is not None) else "false"      # F137
        changes.append(E._change("add", f'<device xsi:type="{t}"><key>{key}</key>'
                                        + E._net_backing(E.check_name(m["network"], "network"))
                                        + f"<connectable><startConnected>{on}</startConnected><allowGuestControl>true"
                                        "</allowGuestControl><connected>false</connected></connectable>" + slot
                                        + f"<addressType>manual</addressType><macAddress>{mac_ok(n['mac'])}</macAddress></device>"))
        if not mac_ok(n["mac"]).startswith("00:50:56"):
            # an address from another hypervisor: ESXi checks manual addresses
            # against VMware's range unless told not to, card by card
            extra.append(("ethernet%d.checkMACAddress" % i, "FALSE"))
    if transfer is not None:
        key -= 1
        changes.append(E._change("add", f'<device xsi:type="VirtualVmxnet3"><key>{key}</key>'
                                        + E._net_backing(E.check_name(transfer["dst_net"], "network"))
                                        + "<connectable><startConnected>true</startConnected><allowGuestControl>true"
                                        "</allowGuestControl><connected>false</connected></connectable>"
                                        f"<addressType>manual</addressType><macAddress>{mac_ok(transfer['dst_mac'])}"
                                        "</macAddress></device>"))
    if src["flavor"] == "esxi":
        extra += sorted((src.get("featmask") or {}).items())
    if iso is not None:
        extra += [(k, "FALSE") for k in TOOLS_CLOCK]  # until its last device change on arrival (F63)
    ver = src.get("hw_version") if src["flavor"] == "esxi" and re.match(r"^vmx-\d+$", src.get("hw_version") or "") else ""
    opts = "".join(f"<extraConfig><key>{_x(k)}</key><value xsi:type=\"xsd:string\">{_x(v)}</value></extraConfig>"
                   for k, v in extra)
    return (f"<name>{_x(E.check_name(name, 'VM name'))}</name>"
            + (f"<version>{ver}</version>" if ver else "")
            # the SMBIOS UUID the system reads, kept (F123): in vSphere's form
            + (f"<uuid>{vmware_uuid(src['uuid'])}</uuid>" if uuid_ok(src.get("uuid")) else "")
            + f"<guestId>{_x(guest)}</guestId>"
            + f"<files><vmPathName>{_x(E.ds_path(ds))}</vmPathName></files>"
            + f"<numCPUs>{cpus}</numCPUs><numCoresPerSocket>{cps}</numCoresPerSocket>"
            + f"<memoryMB>{int(src['memory_mb'])}</memoryMB>"
            + "".join(changes) + opts
            + "<bootOptions><efiSecureBootEnabled>"
            + ("true" if iso is None and src.get("secure_boot") and src["firmware"] == "efi" else "false")
            + "</efiSecureBootEnabled>"
            + ("<bootOrder xsi:type=\"VirtualMachineBootOptionsBootableCdromDevice\"/>" if iso is not None else "")
            + "</bootOptions>"
            + f"<firmware>{'efi' if src['firmware'] == 'efi' else 'bios'}</firmware>"
            # A running system that saw hardware virtualization keeps its flags
            # (vmx, ept, vpid...): the receiver refuses a machine without them
            # (9 December 2026, a Proxmox VM of processor type "host" on a host
            # that offers it). The VM's own setting from ESXi; the guest's view
            # from Proxmox, which the check reads (vmmove.check).
            + ("<nestedHVEnabled>true</nestedHVEnabled>" if src.get("nested") else "")
            + _layout_xml(src, target))


def _layout_xml(src: dict, target: str) -> str:
    """The VM's own motherboard layout for the new VM, on a host that knows
    the word (ESXi 8). A VM from an older host has the classic one, and so
    does a VM from Proxmox.

    From Proxmox it was no layout at all, which on ESXi 8 is the newer one
    (seen 9 December 2026). There every card and the disk controller sit on
    root buses of their own that only the ACPI tables announce, and on a move
    across hypervisors the receiver gives those tables' pages to the moving
    system as memory (firmwareFor): the moved kernel loaded no ACPI namespace
    ("AE_NO_ACPI_TABLES"), found no network card and waited ten minutes for
    nothing. The arrived system could not have found them either: it keeps
    its old ACPI view and looks for new devices by scanning, and only the
    classic layout puts them behind bridges a scan of bus 0 reaches."""
    if src["flavor"] not in ("esxi", "proxmox") or _esxi_major(target) < 8:
        return ""
    if src["flavor"] == "proxmox":
        return "<motherboardLayout>i440bxHostBridge</motherboardLayout>"
    layout = src.get("layout") if src.get("layout") in ("i440bxHostBridge", "acpiHostBridges") else "i440bxHostBridge"
    return f"<motherboardLayout>{layout}</motherboardLayout>"


def gz(data: bytes) -> tuple[bytes, str]:
    """The engine, compressed for the trip into the guest, and its hash."""
    return gzip.compress(data, 6, mtime=0), hashlib.sha256(data).hexdigest()
