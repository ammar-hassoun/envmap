"""EnvMap Move: a running Linux VM moved to another hypervisor, or to another
host of the same one, without stopping it, in one click.

HOW A MOVE GOES
    1. Checks, before anything is created: both connections allow management
       and the person holds Administer on both; the source is a running Linux
       VM whose guest agent (Proxmox) or VMware Tools (ESXi) answers; the guest
       is x86-64, offers the kernel's snapshot device and is not locked down;
       its disks, cards and firmware can be built on the target, which has the
       memory and the space.
    2. The target VM is created stopped, in the source's image (moveside): the
       same processors, memory, firmware and disk layout, blank disks of the
       same sizes, the source's network cards with their own addresses, a
       transfer card, and this move's receiver CD (moveiso) to start from.
    3. The source gets a transfer card too, added while it runs, with an
       address of its own (link-local by default: nothing on the network is
       asked for an address), and the engine is copied into the guest.
    4. The target starts; its receiver waits on its transfer card.
    5. `envmove send` starts in the guest. The disks are copied while the
       system runs, then its memory; it freezes for the last changes, the
       picture crosses and the system resumes on the target. Before anything
       there runs again it tells the copy it left (frozen, waiting) to power
       off (envmove/core/core.c, tellold).
    6. EnvMap sees the source power off: the move is done. It takes the CD and
       the transfer card out of the new VM, gives it its own disk to start from
       and the source's name, and keeps the old VM, renamed and powered off,
       until someone deletes it.

    If it does not finish: before the freeze the guest simply carries on, and
    EnvMap removes what it built. After the freeze the system is waiting,
    frozen, for a verdict; the receiver tells it to carry on whenever the
    target starts again without the system having arrived, which is what
    "Bring it back" does (restart the target). Every way out ends with exactly
    one copy running.

WHAT IS STORED
    The job (data/moves/<id>.json, 0600): what was asked, every step with its
    time, and what was built, so a move EnvMap was restarted in the middle of
    can still be finished or undone. Never the guest's sign-in (ESXi): it is
    held in memory for the move's run and nowhere else. The tokens the guest
    and the receiver answer to are stored: they are worth nothing once the
    move has ended, and are needed until then.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import shlex
import threading
import time
from pathlib import Path

from . import coldside, esxshell, moveiso, moveside, rbac, store, virt, virtops
from .paths import DATA
from .virt import VirtError

MOVES = DATA / "moves"
# The verdict port is on the moving guest: below the kernel's range for
# outgoing connections (32768-60999), so no connection of the guest's own
# holds it by chance. The engine opens it before anything freezes.
RX_PORT, BOOT_PORT, VERDICT_PORT = 8000, 8100, 7470
PIDFILE = "/run/envmove.pid"
# The engine's log lives in memory. A move between ESXi and Proxmox holds the
# guest's storage while it is frozen, which freezes the filesystems on it, and
# the frozen engine writes every line to this file as well as to the kernel
# log: on /var/log the first line after the hold waited for ever, before the
# device release and its 60-second safety net, so every such move stalled
# frozen (real ESXi 8.0.3 to Proxmox, 1 December 2026; ESXi to ESXi moves hold
# nothing, and the lab ran the engine with its output on the console).
LOG = "/run/envmove.log"
ENGINE = "/usr/local/sbin/envmove"
# how long a Proxmox guest's agent may be silent before a step that is not
# watching for a freeze gives up (moveside.Pve._agent): seen 10 to 37 s under a
# busy disk. The check waits less: an agent that is not there at all is
# answered the same way, and the page is waiting.
AGENT_PATIENCE = 120
CHECK_PATIENCE = 15
FROZEN_LIMIT = 15 * 60          # frozen this long without arriving: stuck, the person decides
AT_ONCE = 3
DONE = ("done", "undone", "failed")
# A RUNNING VM from ESXi to Proxmox was held back by the check from 0.7.87 to
# 0.7.88. The first real hosts (ESXi 8.0.3 to Proxmox VE 9.3.1, 1 December
# 2026) found six faults, fixed then, and left two unexplained: the frozen
# system could stall after the image (3 runs of 4), and once the arrived system
# told the old copy to power off and then reset. The test matrix of 9 to 11
# December 2026 found both: the stall was the stale VMware clock records a
# system born on KVM keeps (F61, platform.go kvmClockFix: its clock went back
# 314 s, or 255 years ahead, then froze), and the reset was the console put
# back on VMware's display after it had gone (F25) and the moved kernel taking
# the firmware's spare memory for device space (F31). From M025f on, every
# running move from ESXi to Proxmox arrived whole (AlmaLinux 10.2, 9.9 and
# 8.9, Debian 13.8 and 12, Ubuntu 24.04.5, CentOS 7.9; UEFI and BIOS; one and
# two cards and disks; restarted cleanly afterwards; results.tsv) but one,
# M026q, whose system did not come up while the lab's own pause-on-reset hook
# was on; not seen again in the runs after it.
# False holds them back again, with the powered-off move as the way.
ESXI_TO_PROXMOX_RUNNING = True
_lock = threading.Lock()
_jlocks: dict = {}              # job id -> its lock: one writer at a time
_running: dict = {}             # job id -> thread
_secrets: dict = {}             # job id -> {"user", "password"} for an ESXi guest, memory only


class MoveError(VirtError):
    """Something the person must hear, in words."""


# ── jobs on disk ───────────────────────────────────────────────
def _path(jid: str) -> Path:
    if not re.match(r"^[a-z0-9]{12}$", jid or ""):
        raise MoveError("unknown move")
    return MOVES / f"{jid}.json"


def load(jid: str) -> dict | None:
    try:
        return json.loads(_path(jid).read_text())
    except (OSError, ValueError, MoveError):
        return None


def _jlock(jid: str) -> threading.RLock:
    with _lock:
        return _jlocks.setdefault(jid, threading.RLock())


# what the watcher keeps in its own copy and writes as it is; everything else
# (the log, the state, a decision) is merged into the latest record on disk
OWN = ("built", "logpos", "result")


def update(job: dict, change) -> dict:
    """Apply `change(latest)` to the latest record of this move under its lock,
    save it, and make the caller's copy the result. A decision made in the
    page and the watcher's own steps never overwrite each other."""
    with _jlock(job["id"]):
        cur = load(job["id"]) or dict(job)
        for k in OWN:
            if k in job:
                cur[k] = job[k]
        change(cur)
        save(cur)
        job.clear()
        job.update(cur)
    return job


def save(job: dict) -> None:
    MOVES.mkdir(parents=True, exist_ok=True)
    p = _path(job["id"])
    # its own name per writer: two writers of one name (the lab's second
    # watcher, in another process) renamed each other's file away (F70)
    tmp = p.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(job, f)
    os.replace(tmp, p)


def all_jobs() -> list[dict]:
    out = []
    for p in sorted(MOVES.glob("*.json")) if MOVES.exists() else []:
        try:
            out.append(json.loads(p.read_text()))
        except (OSError, ValueError):
            continue
    return sorted(out, key=lambda j: j.get("created", 0), reverse=True)


def public(job: dict) -> dict:
    """The job as the page sees it: never a token."""
    j = {k: v for k, v in job.items() if k != "tokens"}
    j["running"] = job["id"] in _running
    return j


def say(job: dict, text: str, kind: str = "step") -> None:
    def add(cur):
        cur.setdefault("log", []).append({"t": time.time(), "kind": kind, "text": str(text)[:2000]})
        cur["log"] = cur["log"][-1500:]
    update(job, add)


def phase(job: dict, state: str, text: str = "") -> None:
    def change(cur):
        cur["state"] = state
        cur.setdefault("times", {})[state] = time.time()
        if text:
            cur.setdefault("log", []).append({"t": time.time(), "kind": "step", "text": str(text)[:2000]})
            cur["log"] = cur["log"][-1500:]
    update(job, change)
    if state in DONE or state == "stuck":
        _audit_outcome(job, state, text)


def _audit_outcome(job: dict, state: str, text: str) -> None:
    """How a move ended, in the audit trail, under the name of whoever started it."""
    try:
        from . import auth
        auth.audit((job.get("by") or {}).get("email") or "envmap",
                   f"virt_vm_move_{state}",
                   f"{job['src']['conn_name']}/{job['src']['name']} -> {job['dst']['conn_name']}",
                   f"move {job['id']}: {text}"[:400])
    except Exception:                                       # noqa: BLE001
        pass


# ── sides ──────────────────────────────────────────────────────
def side(conn: dict, where: str = "", vm=None, guest: dict | None = None, road: str = ""):
    """`road`: "shell" or "api" for an ESXi host whose road a move already
    settled (it is kept in the job, and never asked of the host again while
    that move lives); empty to read it from the host's licence now."""
    f = virtops.flavor(conn)
    if f == "proxmox":
        return moveside.Pve(conn, where, vm)
    if f == "esxi":
        g = guest or {}
        moid = str(vm) if vm not in (None, "") else None
        if (road or ("shell" if esxshell.restricted(conn) else "api")) == "shell":
            # the free licence: VMware's API only reads there, so the host is
            # worked through its shell and the guest over SSH (esxshell.py)
            return esxshell.EsxiShell(conn, moid, g.get("user", ""), g.get("password", ""),
                                      g.get("host", ""), g.get("who", ""), bool(g.get("fixed")),
                                      guest_uuid=g.get("uuid", ""))
        return moveside.Esxi(conn, moid, g.get("user", ""), g.get("password", ""))
    raise MoveError("moves are between standalone ESXi hosts and Proxmox; "
                    "this connection is neither, or is not answering")


def may_move(user, src_conn: dict, dst_conn: dict) -> str:
    """"" when this person may move between these two connections, else why not."""
    for c, what in ((src_conn, "the VM's"), (dst_conn, "the target's")):
        why = virtops.manage_why(c) or virtops.may_why(user, "admin", c.get("pid") or "")
        if why:
            return f"{what} connection {c.get('name', '')}: {why}"
    return ""


def hosts_for(user, src_caps: set, flags: list, skip: tuple, most: int = 16) -> list:
    """The other ESXi hosts this person may move to whose processor offers
    everything this running system uses: [{"conn", "name"}]. A host that
    cannot be read is left out, never offered on a guess."""
    out = []
    for c in store.all_virt()[:64]:
        if len(out) >= most or c.get("id") in skip or virtops.flavor(c) != "esxi":
            continue
        if virtops.manage_why(c) or virtops.may_why(user, "admin", c.get("pid") or ""):
            continue
        try:
            if not moveside.cpu_lack(src_caps, moveside.Esxi(c).cpu_caps(), flags):
                out.append({"conn": c["id"], "name": c.get("name", "")})
        except (VirtError, KeyError, ValueError):
            continue
    return sorted(out, key=lambda h: h["name"].lower())


# ── the guest's own sign-in ────────────────────────────────────
def saved_signin(conn: dict | None) -> dict:
    """The sign-in kept on a standalone ESXi connection for its VMs' own
    systems (Settings → Hypervisors, or saved from the migration page): {} when
    there is none. It is sealed at rest with the rest of the connection and is
    never put on a page."""
    if conn and conn.get("guest_user") and conn.get("guest_password") and virtops.flavor(conn) == "esxi":
        return {"user": str(conn["guest_user"]), "password": str(conn["guest_password"])}
    return {}


def _signin(form: dict, src_conn: dict, who: str) -> tuple[dict, str]:
    """(the guest sign-in a move uses, where it came from): typed for this
    move, else the one saved for the host, else none."""
    at = str(form.get("guest_host", "")).strip()
    if str(form.get("guest_password", "")):
        return {"user": str(form.get("guest_user", "")).strip(), "password": str(form.get("guest_password", "")),
                "host": at, "who": who}, "typed"
    saved = saved_signin(src_conn)
    if saved:
        return {**saved, "host": at, "who": who}, "saved"
    return {"user": str(form.get("guest_user", "")).strip(), "password": "", "host": at, "who": who}, ""


# ── what the guest must offer ──────────────────────────────────
# A guest behind its host by more than this is set forward by VMware Tools at
# a device change (F63); within a second or two they find nothing to correct.
CLOCK_BEHIND_S = 2

GUEST_CHECK = r"""
echo "arch=$(uname -m)"
echo "kernel=$(uname -r)"
echo "uid=$(id -u)"
[ -c /dev/snapshot ] && echo snapshot=1 || echo snapshot=0
echo "lockdown=$(cat /sys/kernel/security/lockdown 2>/dev/null | tr -d '\n')"
echo "dmiuuid=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)"
[ -f /boot/vmlinuz-$(uname -r) ] && echo kernelfile=1 || echo kernelfile=0
echo "mkrx=$(command -v dracut || command -v mkinitramfs)"
echo "iptool=$(command -v ip)"
echo "gzip=$(command -v gzip)"
echo "nm=$(command -v nmcli)"
echo "os=$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"
echo "selinux=$(id -Z 2>/dev/null)"
for s in $(findmnt -rn -o SOURCE 2>/dev/null | sort -u); do
  case "$s" in /dev/mapper/*|/dev/dm-*) echo "mount=dm $s";; /dev/*) echo "mount=plain $s";; esac
done
echo "root=$(findmnt -rn -o SOURCE /)"
swapon --show=NAME --noheadings 2>/dev/null | sed 's/^/swap=/'
r=$(ip -4 route show default 2>/dev/null | head -1)
echo "defroute=$r"
echo "flags=$(grep -m1 '^flags' /proc/cpuinfo | cut -d: -f2-)"
[ -f /run/envmove.pid ] && kill -0 "$(cat /run/envmove.pid)" 2>/dev/null && echo busy=1 || echo busy=0
echo "qga=$(command -v qemu-ga)"
q=; for u in qemu-guest-agent qemu-ga; do q=$(systemctl is-enabled $u 2>/dev/null) && break; done; echo "qgaunit=$q"
echo "vmtools=$(command -v vmtoolsd)"
echo "panicwarn=$(cat /proc/sys/kernel/panic_on_warn 2>/dev/null)"
for d in /sys/bus/virtio/drivers/virtio_balloon/virtio*; do [ -f "$d/features" ] && echo "balloon=$(cat "$d/features")"; done
h=$(vmware-toolbox-cmd stat hosttime 2>/dev/null) && h=$(date -d "$h" +%s 2>/dev/null) && echo "hostlag=$(($(date +%s) - h))"
t=0; for d in /sys/firmware/memmap/*; do [ "$(cat "$d/type" 2>/dev/null)" = "System RAM" ] || continue
  e=$(($(cat "$d/end") + 1)); [ "$e" -le 4294967296 ] && [ "$e" -gt "$t" ] && t=$e; done; echo "lowtop=$t"
"""

# F115 (openSUSE Leap 15.6, 10 December 2026): which disk drivers the start-up
# image of the running kernel carries, or has built in. dracut keeps only the
# drivers of the machine it ran on ("hostonly"), so a system moved to another
# hypervisor finds no disk at its next start: moved powered off from Proxmox,
# openSUSE stopped before its root, and started at once on SATA, whose driver
# its image had. Listed only when the image could be read: unknown is not "no".
BOOT_LIST = r"""
k=$(uname -r); img=
for f in /boot/initramfs-$k.img /boot/initrd-$k /boot/initrd.img-$k; do [ -f "$f" ] && img=$f && break; done
echo "bootimg=$img"
if [ -n "$img" ]; then
  l=$(lsinitrd "$img" 2>/dev/null || lsinitramfs "$img" 2>/dev/null)
  [ -n "$l" ] && echo "bootdrv=$( { printf '%s\n' "$l"; sed 's|^|/|' /lib/modules/$k/modules.builtin 2>/dev/null; } |
    grep -oE '/(vmw_pvscsi|virtio_scsi|virtio_pci|virtio_blk|ahci|ata_piix|nvme)\.ko' | sort -u |
    sed 's|^/||; s|\.ko$||' | tr '\n' ' ')"
fi
"""
GUEST_CHECK += BOOT_LIST

# The disk driver a system needs in its start-up image to start on each side:
# the controller a running move gives the new VM (moveside.esxi_spec: VMware's
# paravirtual SCSI; moveside.pve_spec: VirtIO SCSI, whose PCI transport is
# often built in and then needs nothing).
BOOT_NEEDS = {"esxi": ("vmw_pvscsi",), "proxmox": ("virtio_scsi", "virtio_pci")}
# Added the way the system's own tool keeps it for its later images too, and
# said in the file why it is there: harmless on the old hypervisor.
BOOT_ADD = r"""
k=$(uname -r); add="$1"
if [ -d /etc/initramfs-tools ] && command -v update-initramfs >/dev/null 2>&1; then
  f=/etc/initramfs-tools/modules
  grep -q '^# EnvMap Move' "$f" 2>/dev/null || echo "# EnvMap Move: the disk drivers of the hypervisors this system moves between" >> "$f"
  for m in $add; do grep -qx "$m" "$f" || echo "$m" >> "$f"; done
  update-initramfs -u -k "$k" > /tmp/envmap-bootadd.log 2>&1 || { echo "said=$(tail -3 /tmp/envmap-bootadd.log | tr '\n' ' ')"; exit 1; }
elif command -v dracut >/dev/null 2>&1; then
  mkdir -p /etc/dracut.conf.d
  { echo "# EnvMap Move: the disk drivers of the hypervisors this system moves between, so it starts on each"
    echo "add_drivers+=\" $add \""; } > /etc/dracut.conf.d/90-envmap-move.conf
  dracut -f --kver "$k" > /tmp/envmap-bootadd.log 2>&1 || { echo "said=$(tail -3 /tmp/envmap-bootadd.log | tr '\n' ' ')"; exit 1; }
else
  echo "said=the system has neither dracut nor update-initramfs"; exit 1
fi
"""


def boot_lacks(g: dict, dst_flavor: str) -> list[str] | None:
    """The drivers the system's start-up image lacks to start on `dst_flavor`;
    None when the image could not be read."""
    if "bootdrv" not in g:
        return None
    have = set(str(g["bootdrv"]).split())
    return [m for m in BOOT_NEEDS.get(dst_flavor, ()) if m not in have]


def boot_add(side, drivers: list[str]) -> str:
    """Add `drivers` to the running system's start-up image, through its own
    tool, and read the image again: done is what the image then carries."""
    names = [m for m in drivers if re.fullmatch(r"[a-z0-9_]+", m)]
    code, out = side.exec("set -- " + shlex.quote(" ".join(names)) + "\n" + BOOT_ADD, 600)
    said = parse_kv(out).get("said", "")
    if code:
        raise MoveError(f"its start-up image could not be given {', '.join(names)}: {said or out[-300:]}")
    code, out = side.exec(BOOT_LIST, 120)
    after = parse_kv(out)
    left = [m for m in names if m not in str(after.get("bootdrv", "")).split()]
    if left:
        raise MoveError(f"the system's tool rebuilt its start-up image, and it still lacks {', '.join(left)}")
    return f"{', '.join(names)} added to its start-up image ({after.get('bootimg', '')}), so it starts there too"


def parse_kv(text: str) -> dict:
    out: dict = {}
    for line in (text or "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out.setdefault(k.strip(), []).append(v.strip())
    return {k: v if k in ("mount", "swap", "balloon") else v[-1] for k, v in out.items()}


def balloon_trap(g: dict) -> bool:
    """Whether taking the guest's memory balloon down would crash its kernel,
    which a running move must do (the hibernation's device freeze, or letting
    go of the device). See app/balloonoff.py for what was measured.

    Linux 6.11 changed virtio_pci to file each queue's record under the
    caller's number while still looking it up by the queue's own, which counts
    only the queues made (CVE-2026-64457). The balloon's queues are inflate,
    deflate, then stats, free page hints and free page reporting, each only
    when both sides agreed to it (feature bits 1, 3 and 5): one left out
    before one made leaves an empty record where the lookup lands. Proxmox
    offers stats and reporting, never hints, so every Proxmox VM with its
    default balloon and a kernel that reports free pages has the gap. A kernel
    numbered before 6.11 files and looks up alike.

    Fixed upstream in 6.12.96, 6.18.39 and 7.1.4 (and every later series);
    6.13 to 6.17, 6.19 and 7.0 ended without it. A kernel numbered with
    Linux's own patch level (Debian's 6.12.117+deb13, Fedora, Arch) carries
    the stable fixes up to it: Debian 13.8 was refused for nothing (M021a,
    10 December 2026). A distribution's own numbering (EL10's 6.12.0-211,
    Ubuntu's 6.14.0-37) says nothing about the fix: taken as affected, which
    only costs a restart."""
    m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", g.get("kernel") or "")
    if not m or (int(m[1]), int(m[2])) < (6, 11):
        return False
    series, patch = (int(m[1]), int(m[2])), int(m[3] or 0)
    if patch and (series > (7, 1) or BALLOON_FIXED.get(series, 1 << 30) <= patch):
        return False
    for f in g.get("balloon") or []:
        bit = lambda n: len(f) > n and f[n] == "1"              # noqa: E731
        stats, hint, report = bit(1), bit(3), bit(5)
        if (not stats and (hint or report)) or (not hint and report):
            return True
    return False


# the first stable release of each series with the fix (balloon_trap); a
# series not named ended without it
BALLOON_FIXED = {(6, 12): 96, (6, 18): 39, (7, 1): 4}

BALLOON_TRAP = ("its memory balloon (Proxmox's Ballooning Device) cannot be taken down by this kernel without "
                "crashing it: since Linux 6.11, virtio_pci loses track of the balloon's queues when one is left out "
                "(CVE-2026-64457), and a running move takes the device down as the system is frozen (measured on "
                "AlmaLinux 10.2: the kernel crashed). Switch the balloon device off for this VM and restart it once "
                "(EnvMap can do both), or move it powered off")


# F122 (11 December 2026, Talos 1.14 on a real Proxmox node, with and without
# its qemu-guest-agent extension): told to install qemu-guest-agent, which a
# system that installs nothing cannot, or "the guest could not be asked:
# Proxmox refused: Broken pipe". Talos has no shell, and a running move starts
# inside the system through one: it moves powered off, from its own disk.
TALOS_WAY = ("drain the node first (kubectl drain <node> --ignore-daemonsets --delete-emptydir-data), shut it down "
             "(talosctl shutdown) and move it powered off: it starts on the new VM from its own disk, and kubectl "
             "uncordon <node> lets work back on it")
TALOS_ALSO = (". Talos Linux and other systems that install nothing and have no shell cannot take a running move "
              "at all, agent or not: " + TALOS_WAY)


def no_shell_words(kernel: str) -> str:
    """Why a guest whose agent answers, but which has no shell, cannot move
    while it runs, and its way (F122)."""
    if kernel.endswith("-talos"):
        return (f"the system is Talos Linux (kernel {kernel}): its guest agent answers, but Talos has no shell, and a "
                "running move starts inside the system through one, so it cannot move while it runs: " + TALOS_WAY
                + ". Shut it down, then move it powered off does the same here: Proxmox shuts Talos down through "
                "its agent (measured on Talos 1.14.7, 11 December 2026)")
    return ("the guest agent answers, but the system has no shell (/bin/sh), and a running move starts inside the "
            "system through one: shut it down and move it powered off")


def guest_problems(g: dict, cross: bool, secure_boot: bool = False) -> list[str]:
    if ":virt_qemu_ga_t:" in (g.get("selinux") or ""):
        # Read from inside the agent's SELinux domain, every other answer is
        # false (no ip command, no kernel file...): this one is said alone.
        return ["SELinux confines what the guest agent runs, so the guest can be neither read nor moved through "
                "it. As root in the guest, once: " + moveside.QGA_STEP + " . The boolean alone is not enough: it "
                "lets the agent run unconfined only the programs in that folder, and EnvMap then runs the move's "
                "commands through that one (CentOS 7 has no such boolean and needs only the program). Undo it when no more moves are planned: " + moveside.QGA_UNDO]
    why = []
    if g.get("arch") != "x86_64":
        why.append(f"the guest is {g.get('arch') or 'not answering'}; moves are for x86-64 Linux")
    if g.get("uid") != "0":
        why.append("the guest commands do not run as root (ESXi: sign in as root, or as a user with sudo without a password)")
    if g.get("snapshot") != "1":
        why.append("the guest's kernel offers no /dev/snapshot (built without hibernation support)")
    if "[none]" not in (g.get("lockdown") or "[none]"):
        why.append(f"the guest's kernel is locked down ({g.get('lockdown')}), which forbids taking its memory"
                   + ("; Secure Boot is on for the VM, which is what locks it. Moved powered off, it keeps "
                      "Secure Boot" if secure_boot else ""))
    if g.get("kernelfile") != "1":
        why.append(f"the running kernel is not at /boot/vmlinuz-{g.get('kernel', '?')}")
    if not g.get("mkrx"):
        why.append("the guest has neither dracut nor mkinitramfs to build the receiver from its own kernel")
    if not g.get("iptool"):
        why.append("the guest has no ip command (iproute2)")
    if not g.get("gzip"):
        why.append("the guest has no gzip")
    if g.get("busy") == "1":
        why.append("a move is already running in this guest")
    if g.get("panicwarn") == "1":
        # the engine refuses too (envmove/snap.go); said here before anything is made
        why.append("the guest's kernel is set to stop at its first warning (kernel.panic_on_warn = 1), and a move "
                   "can make it print one: making the memory image does on some kernels (AlmaLinux 10). Set it "
                   "to 0 for the move (sysctl -w kernel.panic_on_warn=0) and back afterwards, or move the VM "
                   "powered off")
    if cross:
        plain = [m.split(" ", 1)[1] for m in g.get("mount", []) if m.startswith("plain ")]
        root = g.get("root", "")
        if not (root.startswith("/dev/mapper/") or root.startswith("/dev/dm-")):
            # F114 (openSUSE's default layout, 10 December 2026): the kernel cannot
            # give a mounted filesystem another disk; LVM's mapping can be re-pointed
            why.append(f"across hypervisors the disk controllers change type, and a running system can only be "
                       f"handed to the new controller when its root filesystem is on LVM, whose mapping can be "
                       f"pointed at another disk. This one ({root or '?'}) is straight on a partition, and Linux "
                       f"cannot give a mounted filesystem another disk. Shut it down and move it powered off")
        elif plain:
            pass                    # plain mounts beside an LVM root (like /boot) are taken off and put back
    return why


# ── the plan ───────────────────────────────────────────────────
def transfer_addresses(form: dict) -> dict:
    """Link-local by default: a /30 chosen at random, away from the
    169.254.169.0/24 some systems route for metadata."""
    mode = form.get("transfer_mode") or "auto"
    if mode == "auto":
        a = secrets.choice([x for x in range(1, 255) if x != 169])
        b = secrets.randbelow(63) * 4
        return {"mode": "auto", "src_ip": f"169.254.{a}.{b + 1}", "dst_ip": f"169.254.{a}.{b + 2}",
                "prefix": 30, "src_gw": "", "dst_gw": ""}
    out = {"mode": "routed"}
    for k in ("src", "dst"):
        try:
            iface = ipaddress.IPv4Interface(str(form.get(f"{k}_cidr", "")).strip())
        except ValueError:
            raise MoveError(f"the {'VM' if k == 'src' else 'new VM'}'s transfer address is IP/BITS, like 10.20.0.5/24") from None
        gw = str(form.get(f"{k}_gw", "")).strip()
        if gw:
            try:
                ipaddress.IPv4Address(gw)
            except ValueError:
                raise MoveError("a gateway is an IPv4 address") from None
        out[f"{k}_ip"], out[f"{k}_prefix"], out[f"{k}_gw"] = str(iface.ip), iface.network.prefixlen, gw
    out["prefix"] = out["dst_prefix"]
    return out


def check(user, form: dict) -> dict:
    """Everything that can be known before anything is created. Returns the
    plan ({"ok", "problems", "notes", "src", "dst", ...}); nothing changes."""
    problems, notes = [], []
    src_conn = virtops.find_conn(str(form.get("c", "")))
    dst_conn = virtops.find_conn(str(form.get("to", "")))
    if not src_conn or not dst_conn:
        raise MoveError("unknown connection")
    why = may_move(user, src_conn, dst_conn)
    if why:
        raise MoveError(why)
    from . import pvemigrate, pvestore
    if pvestore.same_node(src_conn, dst_conn, str(form.get("node", "")), str(form.get("dst_node", ""))):
        # the node the VM is on: Proxmox moves its disks to another of its storages (D7)
        src = side(src_conn, str(form.get("node", "")), str(form.get("vm", "")))
        return pvestore.check(user, form, src_conn, src, src.facts())
    if pvemigrate.same_cluster(src_conn, dst_conn, str(form.get("node", "")), str(form.get("dst_node", ""))):
        # two nodes of one cluster: Proxmox's own live migration, nothing asked of the guest
        src = side(src_conn, str(form.get("node", "")), str(form.get("vm", "")))
        return pvemigrate.check(user, form, src_conn, src, src.facts())
    ok, why = moveiso.parts()
    if not ok:
        raise MoveError(why)
    who = (user or {}).get("email", "") if isinstance(user, dict) else ""
    guest, signin = _signin(form, src_conn, who)
    refused = False
    src = side(src_conn, str(form.get("node", "")), str(form.get("vm", "")), guest)
    src.patience = CHECK_PATIENCE               # a busy guest is not one without an agent
    facts = src.facts()
    # running: the system moves itself. Powered off: its disks are copied by
    # two helpers and the VM is not started (coldmove). Anything else is neither.
    off = facts["power"] == "stopped"
    halted = facts["power"] not in ("running", "stopped")
    if halted:
        problems.append(halted_why(facts["power"]))
    if off:
        signin = ""
        problems += facts.get("blockers_off", [])
        notes += facts.get("notes_off", [])
    else:
        problems += facts["blockers"]
    if src.flavor == "proxmox":
        try:
            if src.ha_managed() and off:
                notes.append("Proxmox HA manages this VM: leave it stopped there until the move is over. The old "
                             "copy is kept, and HA must not start it again afterwards")
            elif src.ha_managed():
                problems.append("Proxmox HA manages this VM: when the old copy powers itself off at the end, HA "
                                "would start it again from its old disks. Take it out of HA for the move "
                                "(Datacenter → HA)")
        except VirtError as e:
            notes.append(f"whether Proxmox HA manages this VM could not be read: {e}")
    dst_where = str(form.get("dst_node", "")) if virtops.flavor(dst_conn) == "proxmox" else ""
    dst = side(dst_conn, dst_where, guest={"who": who})
    # a host on the free ESXi licence is worked through its shell: is that road open?
    for s_ in (src, dst):
        if getattr(s_, "road", "") == "shell":
            p_, n_ = s_.preflight()
            problems += p_
            notes += n_
    ssh_off = [{"conn": c_["id"], "name": c_.get("name", "")} for s_, c_ in ((src, src_conn), (dst, dst_conn))
               if getattr(s_, "ssh_off", False)]
    same_vm = (src_conn["id"] == dst_conn["id"] and virtops.flavor(dst_conn) == "esxi")
    shell_same = False
    if same_vm:
        # the host the VM is on, another datastore of it (D7): a new VM there, made
        # as "<name>-moving", which takes the name once the old one is renamed
        here = {disk_datastore(d) for d in facts["disks"]} - {""}
        to = str(form.get("storage", "")).strip()
        if to and here == {to}:
            problems.append(f"its disks are on {to} already: choose another datastore of this host")
        if getattr(src, "road", "") == "shell" and not off:
            # the shell cannot rename a running VM: its new copy has the VM's name from the start
            shell_same = True
            problems.append("this host is on the free licence and worked through its shell, which cannot rename a "
                            "running VM, so a running VM's new copy has its name from the start; a host has one VM "
                            "of a name, so on the same host it moves powered off")
        notes.append(f"on the same host: a new VM is made on {to or 'the datastore you choose'}, and the old one is "
                     f"kept, renamed, on {', '.join(sorted(here)) or 'its datastore'}"
                     + ("; while the move runs this host holds the VM's memory twice" if not off else ""))
    if dst.flavor == "esxi":
        # the new VM carries the VM's name there, and an ESXi host has one VM of a name
        # (the VM itself is not its own twin, on its own host)
        try:
            twins = [g for g in (virt.read(dst_conn, refresh=True) or {}).get("guests") or []
                     if g.get("name") == facts["name"]
                     and not (same_vm and str(g.get("id")) == str(form.get("vm", "")))]
        except Exception as e:                                # noqa: BLE001
            twins = []
            notes.append(f"whether {dst_conn.get('name', 'the target')} already has a VM of this name could not be read: {e}")
        if twins:
            problems.append(f"{dst_conn.get('name', 'the target')} already has a VM called {facts['name']}: rename one "
                            "of the two first")
    cross = virtops.flavor(src_conn) != virtops.flavor(dst_conn)
    # what the VM's own settings say it runs: a running move is made inside a
    # Linux system, so another one is not asked anything (F44)
    other_os = "" if off else moveside.not_linux(facts)
    # the guest
    g = {}
    unasked = False                             # running, and nothing in it answers
    off_way = False                             # a readiness problem only a running move has (F114)
    if off or halted:
        pass                                    # nothing runs in it, or nothing in it can answer (F113)
    elif other_os:
        pass                                    # said below, with the way that moves it
    elif not src.agent_ok() and not _tools_settle(src):
        unasked = True
        if src.flavor == "proxmox" and not facts.get("agent_on"):
            # the option adds the agent's device, and a device is added when QEMU starts
            problems.append("a move out of this Proxmox cluster starts inside the VM, through the QEMU guest agent, "
                            "and the agent is off for this VM in Proxmox. Turn it on (Options → QEMU Guest Agent), "
                            "install qemu-guest-agent in the guest, then power the VM off and on once: a restart "
                            "from inside is not enough, as the agent's device is added when the VM is started"
                            + TALOS_ALSO)
        elif src.flavor == "proxmox":
            problems.append("the guest agent does not answer: install and start qemu-guest-agent in the guest "
                            "(systemctl enable --now qemu-guest-agent)" + TALOS_ALSO)
        elif (src.tools_state() if hasattr(src, "tools_state") else {}).get("running"):
            problems.append(f"VMware Tools run in the guest, but the host has had no heartbeat from them in "
                            f"{TOOLS_SETTLE} seconds, so nothing can be asked of the guest through them: restart "
                            "them in the guest (systemctl restart vmtoolsd), then check again")
        else:
            # F58 (10 December 2026, a real host): an AlmaLinux 8 VM installed
            # without open-vm-tools was told only this, with nothing on how a
            # running move becomes possible; the Proxmox sentences above say how
            problems.append("VMware Tools are not running in the guest, and a running move starts inside it through "
                            "them: install open-vm-tools in the guest with its own package manager (dnf install "
                            "open-vm-tools; yum on CentOS 7 and older; apt install open-vm-tools; zypper install "
                            "open-vm-tools; it starts by itself), then check again" + TALOS_ALSO)
    else:
        try:
            code, out = src.exec(GUEST_CHECK, 60)
            g = parse_kv(out)
            if src.flavor == "proxmox" and ":virt_qemu_ga_t:" in (g.get("selinux") or "") and src.unconfine():
                code, out = src.exec(GUEST_CHECK, 60)
                g = parse_kv(out)
                notes.append(f"SELinux: the move's commands run through {moveside.QGA_HELPER}, the guest's step for "
                             f"EnvMap. Undo it when no more moves are planned: {moveside.QGA_UNDO}")
            gp = guest_problems(g, cross, secure_boot=bool(facts.get("secure_boot")))
            problems += gp
            if gp and g.get("busy") != "1":
                # F114: each of these stops only a running move, and the refusal was a dead end
                off_way = True
            if ":virt_qemu_ga_t:" in (g.get("selinux") or ""):
                unasked = True                  # read inside the agent's domain: every other answer is false
            if moveside.uuid_ok(g.get("dmiuuid")):
                # a running system keeps the UUID it read when it started, which
                # may be an earlier VM's: the new VM gets that one (F123)
                facts["uuid"] = moveside.uuid_ok(g["dmiuuid"])
            if (g.get("lowtop") or "").isdigit() and int(g["lowtop"]):
                facts["lowtop_mb"] = -(-int(g["lowtop"]) // 2**20)   # the top of its memory below 4 GiB (moveside, F39)
            if "vmx" in (g.get("flags") or "").split() or "svm" in (g.get("flags") or "").split():
                facts["nested"] = True          # the new VM shows it too (moveside.esxi_spec)
            lag = g.get("hostlag") or ""
            if getattr(src, "road", "") == "shell" and re.fullmatch(r"-\d+", lag) and int(lag) <= -CLOCK_BEHIND_S:
                # F63: the API road holds VMware Tools' clock settings around
                # the transfer card; the shell cannot change them on a running VM
                notes.append(f"the system's clock is {-int(lag)} s behind this host's, and adding the transfer card "
                             "makes VMware Tools set it to the host's (" + ", ".join(moveside.TOOLS_CLOCK[1:])
                             + ": on unless a VM says otherwise). The host's shell cannot change them on a running "
                             "VM: to keep the system's own time, set both to FALSE in the host's own client (Edit "
                             "settings, VM Options, Advanced, Configuration parameters) before the move, and back "
                             "after it")
        except VirtError as e:
            # F96 (CentOS 7 and AlmaLinux 8 with their own qemu-guest-agent, 10
            # December 2026): nothing was asked of the guest, so nothing is
            # said of what it has (it was told it had no VMware Tools, with
            # open-vm-tools installed), and the powered-off way is offered as
            # for a guest nothing answers in: the check gave none
            unasked = True
            if src.flavor == "proxmox" and ("disabled" in str(e).lower() or "not allowed" in str(e).lower()):
                problems.append("the guest agent does not run commands or write files: on RHEL, Alma and Rocky "
                                "allow guest-exec, guest-exec-status and guest-file-* in /etc/sysconfig/qemu-ga "
                                f"and restart qemu-guest-agent ({e})")
            else:
                # a sign-in the guest refused is told apart by what raised it, not by its words
                refused = bool(getattr(e, "denied", False)) or getattr(e, "fault", "") == "InvalidGuestLogin"
                if src.flavor == "proxmox" and hasattr(src, "no_shell") and src.no_shell():
                    problems.append(no_shell_words(src.guest_kernel()))           # F122: Talos
                else:
                    problems.append(f"the guest could not be asked: {e}")
        if getattr(src, "road", "") == "shell":
            notes += src.pinned
            src.pinned = []
    # A running system cannot give up processor features. Between two ESXi
    # hosts both say what they offer, and the guest says what it sees: said
    # here, before anything is built (first seen on real hosts, 28 November
    # 2026: found only by the receiver, 40 seconds and a whole new VM later).
    ways: dict = {}
    if shell_same or off_way:
        ways.update(powered_off_way(src, facts))
    if other_os:
        problems.append(f"the VM's settings say it runs {other_os}. A running move is made inside the system by the "
                        f"Linux kernel's own hibernation, which {other_os} does not have, so it moves powered off: "
                        "its disks are copied by two helpers and read back, and it is started on the other host "
                        "when you choose. If that setting is wrong and the system is Linux, correct the guest OS "
                        "in the VM's settings and check again")
        ways.update(powered_off_way(src, facts))
    elif unasked:
        ways.update(powered_off_way(src, facts))
    if not off and src.flavor == "proxmox" and balloon_trap(g):
        # one restart without the device, or a move powered off (app/balloonoff.py)
        ways = {"balloon": True, "off": True}
        problems.append(BALLOON_TRAP)
    if not off and src.flavor == "esxi" and dst.flavor == "esxi" and not same_vm and g.get("flags"):
        try:
            src_caps = src.cpu_caps()
            lack = moveside.cpu_lack(src_caps, dst.cpu_caps(), g["flags"].split())
        except VirtError as e:
            lack = []
            notes.append(f"the two hosts' processors could not be compared: {e}")
        if lack:
            # the two ways out, so the refusal is not a dead end: the hosts that
            # can take it running, and moving it powered off (any host)
            ways = {"instead": hosts_for(user, src_caps, g["flags"].split(), (src_conn["id"], dst_conn["id"])),
                    "off": True,
                    # one restart with the features both hosts share: a host whose API takes changes only
                    "mask": getattr(src, "road", "") == "api"}
            a, b = src.cpu_model(), dst.cpu_model()
            problems.append(
                f"{dst_conn.get('name', 'the new host')}'s processor" + (f" ({b})" if b else "")
                + f" does not have features this running system uses on {src_conn.get('name', 'its host')}"
                + (f" ({a})" if a else "") + f": {', '.join(lack)}. A running system cannot give up processor "
                "features, so it cannot move there while it runs. Move it to a host with the same or a newer "
                "processor, or power it off and move it then")
    # where the guest's SSH is, settled now and kept for the whole move
    guest_at = ""
    if getattr(src, "road", "") == "shell" and not off:
        try:
            guest_at = src.guest_address()
        except VirtError:
            guest_at = ""
    # the target
    fw_room = (moveside.pve_firmware_room(facts) or 0) if cross and dst.flavor == "proxmox" and not off else 0
    try:
        room = dst.room()
        if off and room["free_mb"] and room["free_mb"] < coldside.HELPER_MB + 256:
            problems.append(f"the target has {room['free_mb']} MB of memory free; the helper that takes the disks "
                            f"needs {coldside.HELPER_MB} MB")
        elif off and room["free_mb"] and room["free_mb"] < facts["memory_mb"] + 512:
            notes.append(f"the target has {room['free_mb']} MB of memory free and the VM needs {facts['memory_mb']} "
                         "MB: it can be moved there, and started there once memory is free")
        elif room["free_mb"] and room["free_mb"] < facts["memory_mb"] + fw_room + 512:
            problems.append(f"the target has {room['free_mb']} MB of memory free; the VM needs "
                            f"{facts['memory_mb'] + fw_room} MB")
    except VirtError as e:
        notes.append(f"the target's free memory could not be read: {e}")
    ch = dst.choices()
    store = str(form.get("storage", "")).strip()
    st = next((s for s in ch["storages"] if s["name"] == store), None)
    if not st:
        problems.append("choose where the new VM's disks go")
    else:
        need = sum(d["bytes"] for d in facts["disks"]) / 1024 ** 3
        if st.get("free_gib") is not None and st["free_gib"] < need + 1:
            problems.append(f"{store} has {st['free_gib']} GiB free; the disks need {need:.1f} GiB")
    if dst.flavor == "proxmox":
        iso_store = str(form.get("iso_storage", "")).strip() or next(
            (s["name"] for s in ch.get("iso_storages", [])), "")
        if not iso_store:
            problems.append("the target node has no storage that holds ISO images (for the receiver CD)")
    else:
        iso_store = store
    # powered off: what the two helpers need
    src_iso, helper_store = "", ""
    if off:
        try:
            here = src.room()
            if here["free_mb"] and here["free_mb"] < coldside.HELPER_MB + 256:
                problems.append(f"the VM's host has {here['free_mb']} MB of memory free; the helper that reads the "
                                f"disks needs {coldside.HELPER_MB} MB")
        except VirtError as e:
            notes.append(f"the free memory of the VM's host could not be read: {e}")
        if src.flavor == "proxmox":
            try:
                isos = [s["name"] for s in src.choices().get("iso_storages", [])]
            except VirtError as e:
                isos = []
                notes.append(f"the VM's node did not list its storages: {e}")
            src_iso = str(form.get("src_iso_storage", "")).strip()
            src_iso = src_iso if src_iso in isos else (isos[0] if isos else "")
            if not src_iso:
                problems.append("the VM's node has no storage that holds ISO images (for the helper's CD)")
        else:
            src_iso = helper_store = facts.get("datastore", "")
            if not src_iso:
                problems.append("the datastore the VM is on could not be read")
        n = len(facts["disks"])
        if not n:
            problems.append("the VM has no disk to move")
        for fl, what in ((src.flavor, "the old host"), (dst.flavor, "the new host")):
            if n > coldside.most(fl):
                problems.append(f"the VM has {n} disks; a helper on {what} holds {coldside.most(fl)}")
        places = [d.get("volume") or d.get("file") or "" for d in facts["disks"]]
        if n and not all(places):
            problems.append("where one of the VM's disks is kept could not be read")
        if src.flavor == "proxmox":
            lack = coldside.pve_may_attach(src, places)
            if lack:
                problems.append("a powered-off VM is read by a helper that has the VM's disks attached, and "
                                "EnvMap's Proxmox user may not attach another VM's disk on "
                                f"{', '.join(lack)}: give it Datastore.Allocate there")
        if dst.flavor == "proxmox" and st:
            if coldside.pve_may_attach(dst, [f"{store}:x"]):
                problems.append("the helper on the new host has the new VM's disks attached, and EnvMap's Proxmox "
                                f"user may not attach another VM's disk on {store}: give it Datastore.Allocate there")
        notes.append("powered off: its disks are copied by two small helper machines EnvMap makes, one on each "
                     "host, and every byte is read back from the new storage. The VM is not started, here or there")
    nets = []
    for i, n in enumerate(facts["nics"]):
        net = str(form.get(f"net{i}", "")).strip()
        vlan = str(form.get(f"vlan{i}", "")).strip()
        if net not in ch["networks"]:
            problems.append(f"choose the network for card {i + 1} ({n['mac']})")
        if vlan and not (vlan.isdigit() and 1 <= int(vlan) <= 4094):
            problems.append(f"card {i + 1}: a VLAN tag between 1 and 4094")
        nets.append({"network": net, "vlan": vlan if dst.flavor == "proxmox" else ""})
    for i, n in enumerate(facts["nics"]):
        if not moveside.card_on(n, not off):
            # F137: said before anything is made, so nobody takes it for a fault on the new host
            notes.append(f"card {i + 1} ({n['mac']}) is not connected on the old VM"
                         + ("" if not off else " at power-on") + ": the new VM's card is made not connected either")
    if not facts["nics"] and not (off and form.get("src_tnet") and form.get("dst_tnet")):
        problems.append("the VM has no network card" + (
            ": open Transfer network and choose the network the helpers talk over on each host" if off else ""))
    tr = transfer_addresses(form)
    first = facts["nics"][0] if facts["nics"] else {"network": "", "vlan": ""}
    if form.get("src_tnet"):
        src_net, src_vlan = str(form["src_tnet"]), str(form.get("src_tvlan") or "").strip()
    else:
        src_net, src_vlan = str(first["network"] or ""), str(first.get("vlan") or "")
    if form.get("dst_tnet"):
        dst_net, dst_vlan = str(form["dst_tnet"]), str(form.get("dst_tvlan") or "").strip()
    else:
        dst_net, dst_vlan = (nets[0]["network"], nets[0]["vlan"]) if nets else ("", "")
    if src.flavor != "proxmox":
        src_vlan = ""
    if dst.flavor != "proxmox":
        dst_vlan = ""
    for what, v in (("the VM's transfer card", src_vlan), ("the new VM's transfer card", dst_vlan)):
        if v and not (v.isdigit() and 1 <= int(v) <= 4094):
            problems.append(f"{what}: a VLAN tag between 1 and 4094")
    tr.update(src_net=src_net, src_vlan=src_vlan, dst_net=dst_net, dst_vlan=dst_vlan,
              src_mac=moveside.new_mac(src.flavor), dst_mac=moveside.new_mac(dst.flavor))
    # SAID BEFORE ANYTHING IS MADE, because it is not yet fixed in the engine
    # (SEC-42, 6 December 2026): the transfer is not encrypted, and the sender
    # hands its token and then the data to whatever answers at the receiver's
    # address, which proves nothing back. On the VM's own network that is
    # everybody else on it.
    if src_net and (src_net, src_vlan) == (str(first["network"] or ""), str(first.get("vlan") or "")):
        notes.append(f"the move's data crosses {src_net} unencrypted, and the new VM does not yet prove "
                     "it is the one receiving: another machine on that network could answer in its place and "
                     "receive the VM's disks" + ("" if off else " and memory") + ". Choose a network only "
                     "the two hypervisors share under Transfer network")
    if tr["dst_net"] not in ch["networks"]:
        problems.append("choose the network the new VM's transfer card goes on")
    if form.get("src_tnet"):
        try:
            if tr["src_net"] not in src.choices()["networks"]:
                problems.append("the VM's transfer network is not one of its hypervisor's networks")
        except VirtError as e:
            problems.append(f"the VM's networks could not be read: {e}")
    windows = moveside.not_linux(facts) == "Windows"
    if cross and off and src.flavor == "esxi":
        notes.append("ESXi to Proxmox, powered off: the new VM gets the device types the system already drives "
                     "where Proxmox has them (VMware's paravirtual SCSI, VMXNET3, E1000); a disk on an LSI Logic "
                     "or NVMe controller goes on SATA")
    elif cross and off and windows:
        notes.append("Proxmox to ESXi, powered off: ESXi has no VirtIO devices, so the new VM gets the ones Windows "
                     "drives with its own drivers: its disks on SATA and E1000e cards (IDE and E1000 for the "
                     "oldest Windows), and VMware's guest type for its Windows")
    elif cross and off:
        # F115: whether its start-up image carries VMware's disk driver cannot be read
        # in a system that is off, so its disks go where its old machine's drivers are
        bus = str(form.get("disk_bus", "")).strip()
        facts["disk_bus"] = bus if bus in ("pvscsi", "sata", "ide") else moveside.pve_safe_bus(facts)
        if facts["disk_bus"] == "pvscsi":
            notes.append("Proxmox to ESXi, powered off: its disks go on VMware's paravirtual SCSI, as chosen, so the "
                         "system starts there only if its start-up image carries that driver (vmw_pvscsi)")
        else:
            what = {"sata": "SATA (ahci), the controller its q35 machine has",
                    "ide": "IDE (ata_piix), the controller its machine has"}[facts["disk_bus"]]
            notes.append(f"Proxmox to ESXi, powered off: ESXi has no VirtIO devices, and whether the system's "
                         f"start-up image carries VMware's disk driver cannot be read while it is off (an image "
                         f"built by dracut keeps only the drivers of the machine it ran on). So its disks go on "
                         f"{what}, whose driver its image carries. For VMware's faster paravirtual SCSI once it "
                         f"runs there: add vmw_pvscsi to its start-up image so that later kernels keep it too "
                         f"(the line add_drivers+=\" vmw_pvscsi \" in a file in /etc/dracut.conf.d and dracut -f, "
                         f"or the line vmw_pvscsi in /etc/initramfs-tools/modules and update-initramfs -u), then "
                         f"shut it down and change the controller. A VM shut down by EnvMap for this move had "
                         f"the driver added first and goes on paravirtual SCSI")
    if cross and off and windows:
        notes.append("Windows on another hypervisor sees every card as a new one. Once the copy is confirmed, EnvMap "
                     "leaves it a one-time start-up script that puts each old card's static settings on the card "
                     "with the same address and gives it the old card's name; when its disk is on SATA there, EnvMap "
                     "also sets Windows' SATA driver to start with it. For that, Windows must have been shut down "
                     "from Windows (Start, then Shut down): one powered off from its host has not closed its volume, "
                     "one hibernated by Fast Startup will resume, and a volume encrypted with BitLocker cannot be "
                     "read. Such a VM is still moved, nothing is written in it, and the move says what it will do "
                     "and what to do instead")
    elif cross and not off:
        # F116: a powered-off move re-points nothing; its own notes say what the copy gets
        notes.append("across hypervisors: the disk controllers change type, so the storage is re-pointed on arrival")
    # F115: a running system keeps running on the new hypervisor, and starts there
    # at its next restart only if its start-up image carries that one's disk driver
    bootprep: list[str] = []
    if cross and not off and not windows and not other_os and g and not unasked:
        lacks = boot_lacks(g, dst.flavor)
        if lacks:
            bootprep = lacks
            notes.append(f"its start-up image ({g.get('bootimg')}) lacks {', '.join(lacks)}, the disk driver it "
                         f"needs to start on {dst.flavor == 'esxi' and 'ESXi' or 'Proxmox'} at its next restart. "
                         f"Before anything is made, EnvMap adds it with the system's own tool and keeps it there "
                         f"for later images ({'/etc/initramfs-tools/modules' if 'initrd.img' in str(g.get('bootimg')) else '/etc/dracut.conf.d/90-envmap-move.conf'}), "
                         f"which changes nothing on this host")
        elif lacks is None:
            notes.append("whether the system's start-up image carries the disk driver of the new hypervisor could "
                         f"not be read ({'no image at /boot for its kernel' if not g.get('bootimg') else 'no lsinitrd or lsinitramfs'}): "
                         "it runs there whatever it is, and before its first restart there make sure the image "
                         f"has {' and '.join(BOOT_NEEDS.get(dst.flavor, ()))}")
        if bootprep and dst.flavor == "esxi":
            # the shut-down way adds it before shutting down, and the copy goes on
            # paravirtual SCSI (moving to Proxmox powered off keeps VMware's types)
            ways["bootprep"] = bootprep
    if facts["firmware"] == "efi":
        notes.append("UEFI: the new VM starts with its own firmware settings; it boots from its disk's standard boot file after a restart")
        if facts.get("secure_boot") and off:
            notes.append("Secure Boot: on for this VM, and on for the new one: the system starts there as it "
                         "started here")
        elif facts.get("secure_boot"):
            # a kernel that is not locked down under Secure Boot (a locked-down one
            # is refused above, and moves powered off with Secure Boot kept)
            notes.append("Secure Boot: on for this VM. A running move starts the new VM from EnvMap's receiver "
                         "CD, whose boot loader is not signed, so the new VM has Secure Boot off, and the "
                         "hypervisors change it only while a VM is powered off. Turn it on for the new VM when it "
                         "is next powered off, or move it powered off instead, which keeps it")
    if src.flavor == "proxmox" and dst.flavor == "proxmox":
        left = moveside.pve_left_out_note(facts.get("config") or {}, moveside.pve_root(dst_conn),
                                          str(dst_conn.get("username") or ""))
        if left:
            notes.append(left)
    if cross and src.flavor == "proxmox" and not off:
        # the engine starts them on arrival (envmove/platform.go): systemd's own
        # check still says KVM until the system restarts
        if g.get("vmtools"):
            notes.append("Proxmox to ESXi: the system has VMware Tools; they start on the new VM as it arrives, "
                         "which is how EnvMap sees it there")
        elif g and not unasked:
            notes.append("Proxmox to ESXi: the system shows it has arrived through VMware Tools, and this system "
                         "has none: install open-vm-tools in it first (they start on the new VM as it arrives), "
                         "or confirm the arrival on the new VM's console when the move asks")
    if cross and dst.flavor == "proxmox" and not off and not ESXI_TO_PROXMOX_RUNNING and not other_os:
        # the one way that lands it there: its own shut-down, then the copy
        ways = {**ways, **powered_off_way(src, facts)}
        problems.append("a running VM cannot be moved from ESXi to Proxmox yet. On real hosts the move can stop "
                        "after the system's memory is taken, and once the moved system restarted after arriving, "
                        "losing what was running. Shut it down and move it powered off: its disks are copied, "
                        "read back, and it starts on Proxmox")
    elif dst.flavor == "proxmox" and not off and (cross or src.flavor == "proxmox") and moveside.pve_firmware_room(
            facts, "q35" if cross else str((facts.get("config") or {}).get("machine") or "")) is None:
        ways = {**ways, "off": True}
        problems.append(f"this system's memory below 4 GiB reaches {facts['lowtop_mb']} MB. A Proxmox VM started "
                        f"by UEFI keeps the top {moveside.PVE_OVMF_SMM_MB} MB of its memory below 4 GiB for its "
                        f"firmware, and that top is never above {moveside.PVE_Q35_LOW_MB - moveside.PVE_OVMF_SMM_MB} "
                        f"MB, so part of what the running system holds would have nowhere to go. Shut it down and "
                        f"move it powered off: it starts on Proxmox with the memory laid out afresh")
    if cross and dst.flavor == "proxmox" and not off and ESXI_TO_PROXMOX_RUNNING:
        if not g.get("qga"):
            # found on 1 December 2026: an ESXi guest seldom has it, and the move only
            # sees the system on Proxmox through it (watch, _shows_system)
            notes.append("ESXi to Proxmox: this system has no QEMU guest agent, through which Proxmox shows a "
                         "system. While the move ends, EnvMap Move answers the agent's port in its place (a ping "
                         "and the move's own log, nothing else) and lets it go once EnvMap has read that log. For "
                         "Proxmox to see inside the system after that, install qemu-guest-agent (it starts by "
                         "itself on Proxmox)")
        elif str(g.get("qgaunit", "")).startswith(("masked", "disabled")):
            # the engine stands in only where no agent is installed: one its
            # owner switched off is left off (envmove/qgastand_linux.go)
            notes.append(f"ESXi to Proxmox: this system's QEMU guest agent is switched off ({g['qgaunit']}), and "
                         "Proxmox shows a system only through it: EnvMap will not see the system arrive, and the "
                         "move will ask you to look at the new VM's console. To have it seen, switch the agent "
                         "on first (systemctl unmask qemu-guest-agent; systemctl enable qemu-guest-agent)")
    name = facts["name"]
    return {"ok": not problems, "problems": problems, "notes": notes, "mode": "off" if off else "live",
            "ways": {**ways, **({"ssh": ssh_off} if ssh_off else {})},
            "src": {"conn": src_conn["id"], "conn_name": src_conn.get("name", ""), "flavor": src.flavor,
                    "iso_storage": src_iso, "helper_store": helper_store,
                    "node": str(form.get("node", "")), "vm": str(form.get("vm", "")), "name": name,
                    "cpus": facts["cpus"], "memory_mb": facts["memory_mb"], "firmware": facts["firmware"],
                    "disks": [{"key": str(d["key"]), "gib": d["gib"]} for d in facts["disks"]],
                    "nics": [{"key": str(n["key"]), "mac": n["mac"], "network": n["network"],
                              "connected": n.get("connected"), "at_start": n.get("at_start")} for n in facts["nics"]],
                    "os": g.get("os", ""), "kernel": g.get("kernel", ""),
                    "road": getattr(src, "road", ""), "guest_at": guest_at, "via": getattr(src, "via", ""),
                    # the system's own firmware UUID, as proven at the check (esxshell, F128)
                    "guest_uuid": getattr(src, "sys_uuid", ""),
                    "signin": signin if src.flavor == "esxi" else "", "signin_refused": refused,
                    "bootprep": bootprep, "disk_bus": facts.get("disk_bus", ""),
                    "production": bool(src_conn.get("production"))},
            "dst": {"conn": dst_conn["id"], "conn_name": dst_conn.get("name", ""), "flavor": dst.flavor,
                    "node": dst_where, "storage": store, "iso_storage": iso_store, "nets": nets,
                    "road": getattr(dst, "road", ""),
                    "production": bool(dst_conn.get("production"))},
            "transfer": tr, "cross": cross, "facts": facts}


def net_key(src_conn: dict, node: str, network: str, dst_conn: dict, dst_node: str) -> str:
    return "|".join((src_conn.get("id", ""), node or "", network or "", dst_conn.get("id", ""), dst_node or ""))


def disk_datastore(d: dict) -> str:
    """The datastore an ESXi disk's file is on ("[datastore1] vm/vm.vmdk")."""
    m = re.match(r"^\[([^\]]+)\]", str(d.get("file") or ""))
    return m.group(1) if m else ""


def halted_why(power: str) -> str:
    """What to do with a VM that is neither running nor powered off: neither
    kind of move takes it, and a guest that is not running answers nothing,
    so it is said once, as its state (F113)."""
    if power == "suspended to disk":
        return ("the VM is suspended to disk (hibernated): start it to resume it, and it can be moved running, or "
                "shut it down from inside afterwards and it can be moved powered off")
    if power == "io-error":
        return ("the VM is paused on a disk error (its storage refused a write, often because it is full): free "
                "room on that storage and resume it, and it can be moved")
    return f"the VM is {power or 'in a state that could not be read'}: resume it, or power it off, and it can be moved"


def autofill(user, p: dict) -> dict:
    """What a move needs decided, decided from the two hosts: the form `check`
    and `start` take. `needs` is what could not be decided without the person:
    {"storage": why, "nets": [card numbers], "signin": "none", "confirm": name}.
    Nothing is changed and the guest is not asked anything.

    A network is chosen only when it is certain: the one the person picked, the
    one picked before for this pair of hosts, the network of the same name, or
    the only one there is. A guess here would land a VM on the wrong network."""
    src_conn, dst_conn = virtops.find_conn(str(p.get("c", ""))), virtops.find_conn(str(p.get("to", "")))
    if not src_conn or not dst_conn:
        raise MoveError("unknown connection")
    why = may_move(user, src_conn, dst_conn)
    if why:
        raise MoveError(why)
    sf, df = virtops.flavor(src_conn), virtops.flavor(dst_conn)
    node = str(p.get("node", ""))
    dst_node = str(p.get("dst_node", "")) if df == "proxmox" else ""
    if df == "proxmox" and not dst_node:
        raise MoveError("choose the node the VM goes to")
    # the host the VM is on: its disks go to another storage there (D7). The
    # page refused this, and a VM could not change storage through EnvMap at all
    same_host = src_conn["id"] == dst_conn["id"] and (df == "esxi" or node == dst_node)
    from . import pvemigrate, pvestore
    src_side = side(src_conn, node, str(p.get("vm", "")))
    facts = src_side.facts()
    ch = side(dst_conn, dst_node).choices()
    form = {"c": src_conn["id"], "vm": str(p.get("vm", "")), "node": node, "to": dst_conn["id"], "dst_node": dst_node}
    if p.get("disk_bus") in ("pvscsi", "sata", "ide"):
        form["disk_bus"] = p["disk_bus"]        # F115: the shut-down way added VMware's driver first
    needs: dict = {}
    # two nodes of one cluster: Proxmox migrates it, so only its disks on the
    # node's own storage need a place, and its cards stay as they are
    cluster = pvemigrate.same_cluster(src_conn, dst_conn, node, dst_node)
    lay = pvemigrate.layout(src_side, facts.get("config") or {}) if cluster else {}
    # where the disks go: what was picked, else the storage with the most room that holds them
    gib = (sum(d["gib"] for d in lay["local"]) if cluster
           else sum(d["bytes"] for d in facts["disks"]) / 1024 ** 3)
    storages = ch.get("storages") or []
    pick = str(p.get("storage", "")).strip()
    if same_host:
        # never chosen for the person: which storage is the whole point of this move.
        # A storage every disk is on already is not offered
        here = ({d["storage"] for d in pvestore.disks(facts.get("config") or {})}
                if sf == "proxmox" else {disk_datastore(d) for d in facts["disks"]} - {""})
        storages = [s for s in storages if not (len(here) == 1 and s["name"] in here)]
        if pick not in [s["name"] for s in storages]:
            pick = ""
            needs["storage"] = (f"choose the storage it goes to: it stays on this host, and its disks are on "
                                f"{', '.join(sorted(here)) or 'a storage that could not be read'} now"
                                if storages else "this host has no other storage for the VM's disks")
    elif pick not in [s["name"] for s in storages]:
        fits = [s for s in storages if s.get("free_gib") is None or s["free_gib"] >= gib + 1]
        # inside a cluster the storage the disks are on now, when the other node has it with room
        same = [s for s in fits if cluster and s["name"] in {d["volume"].split(":", 1)[0] for d in lay["local"]}]
        best = same[0] if same else max(fits, key=lambda s: s.get("free_gib") or 0, default=None)
        pick = best["name"] if best else ""
    if cluster and not lay["local"]:
        pick = ""                               # its disks are on storage both nodes share: nothing is copied
    form["storage"] = pick
    if not pick and not (cluster and not lay["local"]) and "storage" not in needs:
        needs["storage"] = (f"no storage on the target has room for the disks ({gib:.1f} GiB)" if storages
                            else "the target reports no storage for disks")
    on_node = same_host and df == "proxmox"         # Proxmox moves the disks itself: no CD, no new VM
    if df == "proxmox" and not cluster and not on_node:
        isos = [s["name"] for s in ch.get("iso_storages") or []]
        form["iso_storage"] = str(p.get("iso_storage", "")) if p.get("iso_storage") in isos else (isos[0] if isos else "")
    # each card's network on the other host
    memo = store.move_netmap()
    nets = list(ch.get("networks") or [])
    cards = []
    for i, n in enumerate(facts["nics"]):
        now = str(n.get("network") or "")
        kept = memo.get(net_key(src_conn, node, now, dst_conn, dst_node)) or {}
        chosen, how = str(p.get(f"net{i}", "")).strip(), "chosen"
        if cluster or on_node:
            # Proxmox keeps a VM's cards as they are: the same bridge and VLAN on the other node
            form[f"net{i}"], form[f"vlan{i}"] = now, str(n.get("vlan") or "")
            cards.append({"i": i, "mac": n["mac"], "now": now, "network": now, "how": "kept",
                          "vlan": str(n.get("vlan") or "")})
            continue
        if chosen not in nets:
            if kept.get("network") in nets:
                chosen, how = kept["network"], "as last time"
            elif now in nets:
                chosen, how = now, "same name"
            elif len(nets) == 1:
                chosen, how = nets[0], "the only network there"
            else:
                chosen, how = "", ""
        vlan = ""
        if df == "proxmox":
            vlan = str(p[f"vlan{i}"]).strip() if f"vlan{i}" in p else \
                str(kept.get("vlan") or (n.get("vlan") if sf == "proxmox" else "") or "")
            form[f"vlan{i}"] = vlan
        form[f"net{i}"] = chosen
        cards.append({"i": i, "mac": n["mac"], "now": now, "network": chosen, "how": how, "vlan": vlan})
        if not chosen:
            needs.setdefault("nets", []).append(i)
    # the guest's own sign-in, on ESXi
    signin = ""
    if sf == "esxi" and facts["power"] == "running":
        if str(p.get("guest_password", "")):
            form.update(guest_user=str(p.get("guest_user", "")).strip() or "root",
                        guest_password=str(p.get("guest_password", "")))
            signin = "typed"
        elif saved_signin(src_conn):
            signin = "saved"
        else:
            needs["signin"] = "none"
        if p.get("guest_host"):
            form["guest_host"] = str(p.get("guest_host", "")).strip()
    name = facts["name"]
    if src_conn.get("production") or dst_conn.get("production"):
        form["confirm"] = str(p.get("confirm", ""))
        if form["confirm"].strip() != (name or "").strip() or not name:
            needs["confirm"] = name
    return {"form": form, "needs": needs, "cards": cards, "networks": nets, "storages": storages,
            "iso_storages": [s["name"] for s in ch.get("iso_storages") or []], "name": name,
            "flavors": {"src": sf, "dst": df}, "signin": signin, "disks_gib": round(gib, 1),
            "running": facts["power"] == "running", "power": facts["power"],
            "saved_for": src_conn.get("name", "") if sf == "esxi" else "",
            "kind": "cluster" if cluster else "storage" if on_node else "same-host" if same_host else "",
            "local": bool(cluster and lay["local"])}


def confirm_name(plan: dict, confirm: str) -> None:
    if plan["src"]["production"] or plan["dst"]["production"]:
        name = (plan["src"]["name"] or "").strip()
        if not name:
            raise MoveError("a production hypervisor is involved, and the VM's name could not be read to confirm it")
        if (confirm or "").strip() != name:
            raise MoveError(f"a production hypervisor is involved: type {name} to confirm")


# ── starting one ───────────────────────────────────────────────
def start(user, form: dict, plan: dict | None = None) -> dict:
    """Check again, then start the move in the background. Returns the job.
    `plan`: the check of this same form, made a moment ago in the same request
    (the migration page checks once, not twice)."""
    plan = plan or check(user, form)
    if not plan["ok"]:
        raise MoveError("; ".join(plan["problems"]))
    confirm_name(plan, str(form.get("confirm", "")))
    with _lock:
        if len(_running) >= AT_ONCE:
            raise MoveError(f"{AT_ONCE} moves are running already; start this one when one has finished")
        for j in all_jobs():
            if j.get("state") not in DONE and j["src"]["conn"] == plan["src"]["conn"] \
                    and j["src"]["vm"] == plan["src"]["vm"]:
                raise MoveError("this VM is being moved already")
        jid = secrets.token_hex(6)
        job = {"id": jid, "created": time.time(), "state": "starting",
               "by": {"id": (user or {}).get("id", ""), "email": (user or {}).get("email", ""),
                      "name": (user or {}).get("name") or (user or {}).get("email", "")},
               "src": plan["src"], "dst": plan["dst"], "transfer": plan["transfer"], "cross": plan["cross"],
               "mode": plan.get("mode", "live"),
               **({"cluster": plan["cluster"]} if plan.get("cluster") else {}),
               "built": {}, "times": {"starting": time.time()}, "log": [],
               "tokens": {"boot": secrets.token_urlsafe(24), "verdict": secrets.token_urlsafe(24),
                          "cold": secrets.token_urlsafe(24)}}
        if plan["src"]["flavor"] == "esxi" and job["mode"] != "off":
            _secrets[jid] = _signin(form, virtops.find_conn(plan["src"]["conn"]) or {},
                                    (user or {}).get("email", "") if isinstance(user, dict) else "")[0]
        save(job)
        t = threading.Thread(target=_run, args=(jid, plan["facts"]), daemon=True, name=f"move-{jid}")
        _running[jid] = t
    t.start()
    return job


def _sides(job: dict):
    sc, dc = virtops.find_conn(job["src"]["conn"]), virtops.find_conn(job["dst"]["conn"])
    if not sc or not dc:
        raise MoveError("a connection of this move was deleted")
    # the road each host is worked through, and where the guest's SSH is, were
    # settled when the move was checked: they are not asked again half-way
    guest = dict(_secrets.get(job["id"]) or {})
    if not guest and job["src"].get("signin") == "saved" and saved_signin(sc):
        # the sign-in kept on the connection is still there after EnvMap restarted
        guest = {**saved_signin(sc), "who": (job.get("by") or {}).get("email", "")}
    if job["src"].get("guest_at"):
        # the system the check proved is the VM's, by the UUID it read then:
        # after it arrives it reads the same, whoever's VM it runs on (F128)
        guest.update(host=job["src"]["guest_at"], fixed=True, uuid=job["src"].get("guest_uuid", ""))
    src = side(sc, job["src"]["node"], job["src"]["vm"], guest, road=job["src"].get("road", ""))
    if src.flavor == "proxmox" and job["src"].get("via") == moveside.QGA_HELPER:
        src.via = moveside.QGA_HELPER       # settled at the check; never another path from a file
    elif src.flavor == "proxmox":
        src.via = ""
    # The system that arrives on the new VM is the one the sign-in is for, so
    # an ESXi target is given it too: without it, after a move between two ESXi
    # hosts (M023a, 10 December 2026) the new VM's guest could not be reached
    # and the move's network rules stayed in it. Never the old VM's address:
    # the new VM's own tools must report the one it is reached at.
    dguest = {k: guest[k] for k in ("user", "password", "who") if guest.get(k)} if src.flavor == "esxi" else {}
    dst = side(dc, job["dst"]["node"], job["built"].get("vm"), dguest, road=job["dst"].get("road", ""))
    if getattr(src, "via", "") and dst.flavor == "proxmox":
        dst.via = src.via                   # what arrives there is the same guest, helper and all
    if getattr(dst, "road", "") == "shell":
        dst.made_vmx = str(job["built"].get("vmx") or "")
        if job.get("state") not in ("finishing", *DONE):
            # what a start of the new VM must find connected, while it is still a receiver
            dst.cd, dst.tcard = str(job["built"].get("cd") or ""), str(job["built"].get("tcard") or "")
            dst.hand = [str(k) for k in job["built"].get("hand") or []]
            dst.blank = job.get("state") in ("starting", "preparing")
    elif dst.flavor == "proxmox" and job.get("state") not in ("finishing", *DONE):
        # the CD a start of the new VM must find, while it is still a receiver (moveside.receiver_boot)
        dst.cd, dst.iso = str(job["built"].get("cd") or ""), str(job["built"].get("iso") or "")
    return src, dst


def _run(jid: str, facts: dict) -> None:
    job = load(jid)
    off = job.get("mode") == "off"
    if job.get("mode") in ("cluster", "storage"):
        # Proxmox's own operations: a migration inside its cluster, or a disk move on the node
        from . import pvemigrate, pvestore
        mod = pvemigrate if job["mode"] == "cluster" else pvestore
        try:
            mod.run(job)
        except Exception as e:                             # noqa: BLE001
            job = load(jid) or job
            say(job, f"stopped: {e}", "error")
            mod.after_failure(job, str(e))
        finally:
            with _lock:
                _running.pop(jid, None)
        return
    try:
        if off:
            from . import coldmove
            coldmove.run(job, facts)
        else:
            _prepare(job, facts)
            _move(job)
    except Exception as e:                                 # noqa: BLE001
        job = load(jid) or job
        say(job, f"stopped: {e}", "error")
        if off:
            coldmove.after_failure(job, str(e))
        else:
            _after_failure(job, str(e))
    finally:
        with _lock:
            _running.pop(jid, None)
            if (load(jid) or {}).get("state") in DONE:
                _secrets.pop(jid, None)


def _prepare(job: dict, facts: dict) -> None:
    src, dst = _sides(job)
    src.patience = dst.patience = AGENT_PATIENCE     # nothing is frozen yet: a silent agent is a busy one
    tr, tok = job["transfer"], job["tokens"]
    name = job["src"]["name"]
    phase(job, "preparing", f"preparing: {job['src']['name']} on {job['src']['conn_name']} "
                            f"→ {job['dst']['conn_name']}" + (f" ({job['dst']['node']})" if job["dst"]["node"] else ""))
    if job["src"].get("bootprep"):
        # F115: before anything is made, so a refusal leaves nothing behind
        say(job, boot_add(src, job["src"]["bootprep"]))
    # the receiver CD, made for this move
    settings = {"ip": f"{tr['dst_ip']}/{tr.get('dst_prefix', tr['prefix'])}", "gw": tr.get("dst_gw", ""),
                "mac": tr["dst_mac"], "port": BOOT_PORT, "token": tok["boot"],
                "verdict": f"{tr['src_ip']}:{VERDICT_PORT}", "vtoken": tok["verdict"]}
    iso = moveiso.receiver_iso(settings)
    iso_name = f"envmove-{job['id']}.iso"
    say(job, f"receiver CD written ({len(iso) >> 20} MiB); uploading it to {job['dst']['iso_storage']}")
    job["built"]["iso"] = dst.upload_iso(job["dst"]["iso_storage"], iso_name, iso)
    update(job, lambda c: None)
    # the new VM
    new_name = f"{name}-moving"[:60]
    if dst.flavor == "proxmox":
        spec, where = moveside.pve_spec(facts, facts["flavor"], name=re.sub(r"[^A-Za-z0-9.-]", "-", new_name),
                                        storage=job["dst"]["storage"], nets=job["dst"]["nets"],
                                        transfer=tr, iso=job["built"]["iso"], root=moveside.pve_root(dst.conn))
        job["built"]["vm"] = dst.create(spec)
        job["built"].update(cd=where["cd"], tcard=where["transfer"], boot=where["boot"], onboot=where["onboot"],
                            memory=where.get("memory", 0), cd_added=bool(where.get("cd_added")))
        if where.get("memory"):
            say(job, f"the new VM has {spec['memory']} MB, {spec['memory'] - where['memory']} MB more than the VM: "
                     f"that much at the top of its memory below 4 GiB is its firmware's own, and the system's "
                     f"memory reaches into the same place; it is set back to {where['memory']} MB for its next start")
    elif dst.road == "shell":
        # the host's shell cannot rename a running VM: it carries the VM's
        # name from the start (another host, so the two do not clash)
        new_name = name
        # what will be made is written down before any of it is: a move that
        # dies between two commands can still be undone (_after_failure)
        job["built"]["making"] = dst.plan_build(facts, name=new_name, datastore=job["dst"]["storage"])
        update(job, lambda c: None)
        job["built"].update(dst.build(facts, name=new_name, datastore=job["dst"]["storage"], nets=job["dst"]["nets"],
                                      transfer=tr, iso=job["built"]["iso"], plan=job["built"]["making"]))
        dst.tcard, dst.cd = str(job["built"].get("tcard") or ""), str(job["built"].get("cd") or "")
        dst.hand = [str(k) for k in job["built"].get("hand") or []]
    else:
        job["built"].update(dst.build(facts, name=new_name, datastore=job["dst"]["storage"],
                                      nets=job["dst"]["nets"], transfer=tr, iso=job["built"]["iso"]))
    update(job, lambda c: None)
    say(job, f"new VM {new_name} created ({job['built']['vm']}), stopped, with blank disks of the same sizes")
    # the source's transfer card, and the engine in the guest
    if getattr(src, "road", "") == "shell":
        # through the shell, adding the card and learning which one it is are
        # two steps: the cards it had before are written down first, so one
        # that was added and then lost track of can still be found and undone
        job["built"]["cards_before"] = src.cards()
        update(job, lambda c: None)
    code, out = src.exec(leave_cards([tr["src_mac"], tr.get("dst_mac")]), 60)
    if code:
        raise MoveError(f"the guest's network settings could not be told to leave the transfer card alone: {out[-200:]}")
    job["built"]["leave"] = True
    update(job, lambda c: None)
    if src.flavor == "esxi" and getattr(src, "road", "") != "shell":
        # A card added to a running ESXi VM makes VMware Tools set the clock
        # from the host (moveside.TOOLS_CLOCK, F63): held from here until the
        # card is out, the VM's own values written down first. The shell road
        # cannot change a running VM's settings; its check says so.
        job["built"]["src_clock"] = src.tools_clock()
        update(job, lambda c: None)
        say(job, src.tools_clock_hold())
    if src.flavor == "proxmox":
        # F127: a kernel moved here before runs no ACPI program; Proxmox's hot-plug event is masked in it
        code, out = src.exec(quiet_gpe(), 30)
        how = parse_kv(out).get("gpe", "") if not code else ""
        if how in GPE_BACK:
            job["built"]["src_gpe"] = how
            update(job, lambda c: None)
            say(job, "the system runs no ACPI program (an earlier move switched it off) and nothing answers "
                     "Proxmox's hot-plug event in it, so that event is left alone while the transfer card comes "
                     "and goes: it would only print an ACPI error. The card's bridge finds it by itself")
    job["built"]["scard"] = src.add_card(tr["src_mac"], tr["src_net"], tr.get("src_vlan", ""))
    got = getattr(src, "card_mac", "")
    if got and got != tr["src_mac"]:
        # through the host's shell the card comes with an address VMware chose
        update(job, lambda c: c["transfer"].update(src_mac=got))
        tr = job["transfer"]
    update(job, lambda c: None)
    say(job, f"transfer card added to the running VM ({tr['src_mac']}, network {tr['src_net']}"
             + (f", VLAN {tr['src_vlan']}" if tr.get("src_vlan") else "") + ")")
    data, digest = moveside.gz(moveiso.engine())
    src.put("/tmp/envmove.gz", data)
    code, out = src.exec(f"gzip -dc /tmp/envmove.gz > {ENGINE}.new && rm -f /tmp/envmove.gz && chmod 755 {ENGINE}.new "
                         f"&& mv -f {ENGINE}.new {ENGINE} && (restorecon {ENGINE} 2>/dev/null; true) && sha256sum {ENGINE}", 120)
    if code or digest not in out:
        raise MoveError(f"the engine did not arrive whole in the guest: {out[-200:]}")
    say(job, f"engine copied into the guest ({ENGINE}, sha256 {digest[:12]}…)")
    route = ""
    if tr.get("src_gw"):
        route = f"ip route replace {tr['dst_ip']}/32 via {tr['src_gw']} dev $x; "
    pfx = tr.get("src_prefix", tr["prefix"])
    script = (f"x=''; for i in $(seq 1 60); do x=$(grep -l -i -x {tr['src_mac']} /sys/class/net/*/address 2>/dev/null | head -1 | cut -d/ -f5); "
              f"[ -n \"$x\" ] && break; sleep 1; done; [ -n \"$x\" ] || {{ echo 'the transfer card did not appear in the guest'; exit 1; }}; "
              f"command -v nmcli >/dev/null && timeout {NM_WAIT} nmcli dev set $x managed no 2>/dev/null; "
              f"{leave_cards([tr['src_mac'], tr.get('dst_mac')])}; "
              # what the guest's own settings gave it in the meantime is taken off, routes too
              f"had=$(ip -4 -o addr show dev $x 2>/dev/null | awk '{{print $4}}' | tr '\\n' ' '); "
              f"ip -4 addr flush dev $x 2>/dev/null; ip -4 route flush dev $x 2>/dev/null; "
              f"sysctl -qw net.ipv6.conf.$x.disable_ipv6=1 2>/dev/null; ip link set dev $x up && "
              f"ip addr replace {tr['src_ip']}/{pfx} dev $x && {route}"
              # the move's own card is let through the guest's firewall, for this run only: once frozen,
              # the system is told everything through it (the engine checks it answers before freezing)
              f"{let_through('$x', tr['dst_ip'], tr['src_ip'])} && echo card=$x && echo \"had=$had\"")
    code, out = src.exec(script, 120)
    if code:
        raise MoveError(f"the transfer card could not be set up in the guest: {out[-300:]}")
    got = parse_kv(out)
    say(job, f"transfer card set up in the guest: {got.get('card', '?')} {tr['src_ip']}/{pfx}")
    if got.get("firewalld") == "silent":
        # seen only through the QEMU guest agent's SELinux step (EL7, EL8); why firewalld stays silent there is not known
        say(job, f"firewalld did not answer within {FIREWALLD_WAIT} s when asked from the move's command in the guest, so "
                 "the transfer card was let through by rules of the move's own (iptables, and nftables where the system "
                 "uses it), which need no answer from firewalld and are taken out again when the move ends")
    if got.get("had", "").strip():
        say(job, f"the guest's own network settings had given the transfer card {got['had'].strip()}: taken off it, "
                 "and its network settings leave the move's cards alone until the guest's next start")
    dst.start()
    try:
        booted = dst.started_at()
    except Exception:                                          # noqa: BLE001
        booted = None
    if booted:
        update(job, lambda c: c.setdefault("built", {}).update(booted=booted))
    say(job, "new VM started: its receiver waits on the transfer card")


def _send_command(job: dict) -> str:
    tr, tok = job["transfer"], job["tokens"]
    after = f"{tr['dst_mac']}={tr['dst_ip']}/{tr.get('dst_prefix', tr['prefix'])}" + (f",{tr['dst_gw']}" if tr.get("dst_gw") else "")
    args = [ENGINE, "send", "-to", f"{tr['dst_ip']}:{RX_PORT}", "-boot", f"{tr['dst_ip']}:{BOOT_PORT}",
            "-copy", "-ahead", "-via", tr["src_mac"], "-after", after, "-verdict", str(VERDICT_PORT)]
    args += ["-repoint"] if job.get("cross") else ["-keep", "auto"]
    # the tokens go in the environment, not on the command line every user of
    # the guest can read; the engine's own process id goes in a file
    env = (f"ENVMOVE_BOOTTOKEN={moveside.sh_quote(tok['boot'])} "
           f"ENVMOVE_VERDICTTOKEN={moveside.sh_quote(tok['verdict'])} ")
    return ("cd /; umask 077; : > " + LOG + "; " + env + "setsid nohup " + " ".join(moveside.sh_quote(a) for a in args)
            + f" < /dev/null >> {LOG} 2>&1 & echo $! > {PIDFILE}")


BOOT_ID = "cat /proc/sys/kernel/random/boot_id"


def _boot_id(src) -> str:
    """This start of the guest's kernel, or "" when it cannot be asked."""
    try:
        code, out = src.exec(BOOT_ID, 20)
    except Exception:                                          # noqa: BLE001
        return ""
    return out.strip() if code == 0 and re.fullmatch(r"[0-9a-f-]{36}", out.strip()) else ""


def _restarted(src, job: dict) -> bool:
    """Whether the guest answers from another start of its kernel than the one
    the engine began in: the VM restarted (its kernel stopped, or somebody
    restarted it), and the engine and the move went with it.

    Found on 9 December 2026: the kernel of a Proxmox VM crashed as the engine
    let go of its devices, kdump restarted it, and its guest agent answered
    again within a minute with no engine and no log (/run is emptied at a
    start). Nothing in the log said "envmove:", so the move read as frozen for
    15 minutes and then as stuck, asking a person to bring back a VM that was
    already running."""
    was = job.get("src_boot") or ""
    now = _boot_id(src) if was else ""
    return bool(now) and now != was


RESTARTED = ("the VM restarted while the move ran: its kernel stopped (look for a crash dump in /var/crash, or "
             "the end of its log from the start before) or somebody restarted it. The move did not happen; the "
             "VM runs where it was, started afresh")


def _move(job: dict) -> None:
    src, dst = _sides(job)
    phase(job, "copying", "starting the move in the guest")
    src.patience = AGENT_PATIENCE
    boot = _boot_id(src)
    if boot:
        update(job, lambda c: c.update(src_boot=boot))
        job["src_boot"] = boot
    code, out = src.exec(_send_command(job), 60)
    if code:
        raise MoveError(f"the move did not start in the guest: {out[-300:]}")
    # from here a guest that does not answer may be frozen, and that is the answer
    src.patience = dst.patience = 0
    watch(job, src, dst)


def _read_log(src, job: dict) -> str | None:
    """New lines of the engine's log, or None when the guest does not answer."""
    pos = int(job.get("logpos") or 0)
    try:
        code, out = src.exec(f"tail -c +{pos + 1} {LOG} 2>/dev/null | head -c 12000", 20)
    except VirtError:
        return None
    if code:
        return ""
    if out:
        # The lines and the place they were read to are kept in ONE save. They
        # were two (the place first, then one save per line): a save that
        # failed between them lost the rest of the lines for good, the next
        # read starting after them. Lost with them on 10 December 2026, two
        # watchers writing one job (the lab's): "THAWED: carrying on here", so
        # the move read "frozen" with the VM running where it was, and both
        # decisions were then refused, the VM answering (F70).
        lines = [ln for ln in out.splitlines() if ln.strip()]

        def add(cur):
            cur["logpos"] = pos + len(out.encode())
            now = time.time()
            cur["log"] = (cur.get("log") or []) + [{"t": now, "kind": "guest", "text": ln[:2000]} for ln in lines]
            cur["log"] = cur["log"][-1500:]
        update(job, add)
    return out


def watch(job: dict, src, dst) -> None:
    """Follows the move to its end: the engine's log while the guest answers,
    then the two VMs. A hypervisor or guest that does not answer, for whatever
    reason, is waited out: it is never taken for an answer."""
    text, quiet, errors, last_dst, last_boot, last_host = "", 0, 0, 0.0, 0.0, 0.0
    # What the engine said before EnvMap restarted is in the job, and the log is
    # read on from where it was left: a watcher started again decides from those
    # lines too, or a THAWED read just before the restart is never acted on and
    # the move reads "copying" for ever (9 December 2026, F30).
    text = "".join(e.get("text", "") + "\n" for e in job.get("log", []) if e.get("kind") == "guest")
    can_read = not (src.flavor == "esxi" and not getattr(src, "user", ""))
    while True:
        job = load(job["id"]) or job
        state = job.get("state")
        if state in DONE:
            return
        try:
            if state == "finishing":
                return _arrived(job, src, dst)
            if state in ("copying", "frozen") and src.status() == "stopped":
                # the moved system powers the old copy off once it runs; but a
                # VM can stop for other reasons, so the new VM must show it
                if _shows_system(dst, SHOWS_LIMIT):
                    say(job, "the old copy is off and the new VM's guest agent answers")
                    return _arrived(job, src, dst)
                again = _started_again(job, dst)
                if again:
                    update(job, lambda c: c.setdefault("built", {}).update(lost=again))
                    phase(job, "stuck", LOST_ON_NEW.format(t=time.strftime("%H:%M:%S", time.localtime(again))))
                    continue
                phase(job, "stuck", "the VM powered off, but the new VM does not show the system (its guest agent "
                                    "or VMware Tools do not answer): look at the new VM's console; if the system "
                                    "runs there, keep it there")
                continue
            if state == "copying":
                got = _read_log(src, job) if can_read else None
                if got is None:
                    quiet += 1
                else:
                    quiet = 0
                    text += got
                if got == "" and time.time() - last_boot > 10:
                    # a quiet log from a guest that answers: the engine may be busy,
                    # or the VM may have started again without it (_restarted)
                    last_boot = time.time()
                    if _restarted(src, job):
                        update(job, lambda c: c.update(why=RESTARTED))
                        _after_failure(job, RESTARTED, thawed=True)
                        return
                if "THAWED" in text or stalled(text, job) or ("envmove:" in text and "WAITING" not in text
                                                              and _engine_running(src) is False):
                    # a freeze can be over before the watcher sees it: the old
                    # copy's THAWED reason counts here as well (core.c, F28)
                    why = (stalled(text, job) or refusal(text) or unreached(text, job) or stopped_first(text)
                           or came_back(text))
                    if why:
                        update(job, lambda c: c.update(why=why))
                    # every reason above is whole sentences: the next one starts
                    # with a capital (FI3, 11 December 2026, read on the page as
                    # "...were brought back. the VM carries on where it was")
                    _after_failure(job, (why + " The VM carries on where it was." if why
                                         else "the move did not happen; the VM carries on where it was"),
                                   thawed=True)
                    return
                if quiet >= 2 and not src.agent_ok():
                    phase(job, "frozen", "the VM stopped answering: it is frozen while its memory crosses to the new VM")
                time.sleep(2)
            elif state in ("frozen", "stuck"):
                if time.time() - last_dst > 8:
                    last_dst = time.time()
                    if dst.agent_ok():
                        # only the moved system has a guest agent there: the receiver has none
                        d = job.get("decision") or {}
                        if d.get("what") == "back" and d.get("restarted") and src.status() != "stopped":
                            # The new VM was restarted to be a receiver again, and a
                            # receiver has no agent: what answers there is the copy on
                            # its disks, started instead of the receiver. Taken for the
                            # VM, it would have the VM itself powered off below.
                            try:
                                dst.stop()
                                how, off = "off", "The new VM was powered off"
                            except Exception as e:              # noqa: BLE001
                                how, off = "on", f"The new VM could not be powered off ({str(e)[:160]}): power it off now"
                            # `restarted` stays: a VM that is off has no agent, so this does not come round again by
                            # itself, and a copy that could not be powered off is tried again, never taken for the VM
                            if d.get("copy") != how:
                                update(job, lambda c: c.setdefault("decision", {}).update(copy=how))
                                phase(job, "stuck", "after Bring it back a system answers on the new VM: that is the "
                                                    "copy on its disks, started instead of the receiver, not the VM. "
                                                    f"{off}; the VM itself is still frozen where it was. Bring it "
                                                    "back again; if the same happens, the new VM does not start from "
                                                    "its receiver CD: start it from the CD in its boot menu, in the "
                                                    "hypervisor's own client")
                            continue
                        if src.status() != "stopped":
                            say(job, "the new VM's guest agent answers: the system runs there; powering the old "
                                     "copy off (it was waiting for that)")
                            src.stop()
                        return _arrived(job, src, dst)
                if can_read and src.agent_ok():
                    if _restarted(src, job):
                        update(job, lambda c: c.update(why=RESTARTED))
                        _after_failure(job, RESTARTED, thawed=True)
                        return
                    got = _read_log(src, job) or ""
                    text += got
                    if "THAWED" in text or stalled(text, job) or ("envmove:" in text and _engine_running(src) is False):
                        why = stalled(text, job) or came_back(text)
                        if why:
                            update(job, lambda c: c.update(why=why))
                        _after_failure(job, why or "the VM came back where it was (thawed): the move was undone",
                                       thawed=True)
                        return
                    if state == "frozen" and _engine_running(src) and "WAITING" not in text:
                        phase(job, "copying", "the VM answers again: it was busy, not frozen; the move goes on")
                        quiet = 0
                        continue
                if time.time() - last_host > 30:
                    # the engine says so in the VM's own log too, which needs no
                    # answer from the guest (F91): never frozen, and never will be
                    last_host = time.time()
                    why = _host_stalled(src, job)
                    if why:
                        update(job, lambda c: c.update(why=why))
                        _after_failure(job, why, thawed=True)
                        return
                if state == "frozen" and time.time() - job["times"].get("frozen", time.time()) > FROZEN_LIMIT:
                    phase(job, "stuck", "frozen for more than 15 minutes without arriving: look at the new VM's "
                                        "console, then bring the VM back, or keep it on the new VM if it runs there")
                time.sleep(1 if state == "frozen" else 3)
            else:
                return
            errors = 0
        except Exception as e:                                  # noqa: BLE001
            errors += 1
            if errors in (1, 10, 60):
                say(job, f"a hypervisor or the guest did not answer ({type(e).__name__}: {str(e)[:200]}); "
                         "still watching", "error")
            if errors >= 120 and state in ("copying", "frozen"):
                phase(job, "stuck", "the hypervisors have not answered for minutes: decide once they do")
            time.sleep(5)


# What the receiver says passed (envmove/snap.go judge()): on 10 December 2026
# a refusal for an unreachable verdict port also listed "the 7 device windows
# cover no memory here", with advice about memory, and "the 1 controller(s)
# kept through the move are the same here" as if they were reasons (F45).
PASSED = re.compile(r"^receiver: (devices: the moving system's \d+ device window\(s\) cover no memory here"
                    r"|disks: the \d+ controller\(s\) kept through the move are the same here"
                    r"|network: the moving system's verdict port answers from here)$")


def refusal(log: str) -> str:
    """Why the new VM refused the system, in a sentence for the page, out of
    the engine's own lines. "" when the engine did not say it was refused."""
    if "the receiver refuses this system" not in log:
        return ""
    out = []
    for line in log.splitlines():
        t = line.strip()
        if t.startswith("receiver: processor: the sender uses features this machine does not offer: "):
            out.append("its processor does not have features this running system uses ("
                       + ", ".join(t.split(": ", 2)[2].split(": ", 1)[-1].split()) + "), and a running system "
                       "cannot give them up: move it to a host with the same or a newer processor, or power it "
                       "off and move it then")
        elif t.startswith("receiver: processor: the time-stamp counter"):
            # cpuflags.go: a flag that only says how far the counter may be trusted is
            # excused at the same rate; a different or unreadable rate is not
            m = re.search(r"runs at ([\d.]+) MHz on the sender and ([\d.]+) MHz here", t)
            out.append((f"its processor's time-stamp counter runs at {m.group(2)} MHz, this system's at {m.group(1)} MHz"
                        if m else "the two processors' time-stamp counter rates could not both be read")
                       + ", and a running system measured that rate once, at boot, so its clock and timers would run "
                       "wrong there: move it to a host whose processor runs at the same rate, or power it off and "
                       "move it then")
        elif PASSED.search(t):
            continue                            # the receiver says what passed too (F45)
        elif t.startswith("receiver: disks: "):
            out.append(t.removeprefix("receiver: disks: "))
        elif t.startswith("receiver: devices: "):
            # envmove/pciwin.go (F31): this VM's memory where the system's kernel places devices
            out.append(t.removeprefix("receiver: devices: ") + "; give the new VM no more memory than the VM "
                       "has, or move it powered off")
        elif t.startswith("receiver: kernel: ") or t.startswith("receiver: network: this receiver cannot reach"):
            out.append(t.removeprefix("receiver: ").split(": ", 1)[1])
    return ("The new VM cannot take this running system: " + "; ".join(out) + ". Nothing was frozen."
            if out else "The new VM refused this running system before anything was frozen.")


def stopped_first(log: str) -> str:
    """The engine's own reason when it stopped before freezing anything (its
    line "envmove: ...; nothing was frozen"), as a sentence for the page; ""
    when it gave none. A refusal by the new VM is refusal()'s."""
    for line in reversed(log.splitlines()):
        t = line.strip()
        if t.startswith("envmove: ") and t.endswith("; nothing was frozen") and "receiver refuses" not in t:
            said = t.removeprefix("envmove: ").removesuffix("; nothing was frozen")
            return "The move stopped before anything was frozen: " + said + "."
    return ""


def unreached(log: str, job: dict) -> str:
    """F125 (11 December 2026, between two ESXi hosts and from a nested Proxmox
    node to ESXi): the new VM's transfer card never answered the VM's, so the engine
    stopped before freezing anything, with a line that ends without "nothing
    was frozen", and the page said only "the move did not happen". Both cards
    were on a network of the same name on each host that does not join them.
    The sentence names the two networks and the way: another Transfer network."""
    for line in reversed(log.splitlines()):
        if "the receiver's card never answered on the transfer network" not in line:
            continue
        tr = job.get("transfer") or {}

        def net(side: str) -> str:
            n, v = tr.get(f"{side}_net") or "its network", str(tr.get(f"{side}_vlan") or "")
            return n + (f" (VLAN {v})" if v else "")
        m = re.search(r"in (\d+) s", line)
        return ("The move stopped before anything was frozen: the new VM's transfer card on " + net("dst")
                + " never answered the VM's on " + net("src") + (f" in {m.group(1)} s" if m else "")
                + ", so the two do not reach each other there (or a switch between them drops one side's frames: "
                "a port group that carries a nested hypervisor's guests needs promiscuous mode and forged transmits). "
                "Open Transfer network, choose on each host a network that reaches the other, and move again.")
    return ""


def stalled(log: str, job: dict) -> str:
    """The engine's own word that this move stopped before anything was
    frozen (envmove/stall.go, F91), in a sentence for the page; "" when it said
    none. On ESXi the move stops VMware Tools just before the freeze, so a
    step that never returns there reads to EnvMap like a frozen VM: on CentOS 7
    (M025d, 10 December 2026) the move asked, after 15 minutes, to keep the VM
    on the new one, which powers off the only copy that ran. The line names
    this move's receiver: the VM's own log on the host keeps older moves' lines."""
    tr = job.get("transfer") or {}
    mark = f"STALLED (to {tr.get('dst_ip', '')}:{RX_PORT}): "
    for line in reversed(log.splitlines()):
        _, sep, why = line.partition(mark)
        if sep and why.strip():
            return why.strip()
    return ""


def _host_stalled(src, job: dict) -> str:
    """stalled() out of the VM's own log on an ESXi host, read with no sign-in
    in the guest (moveside.Esxi.host_log); "" when there is none or it could
    not be read."""
    if src.flavor != "esxi" or not hasattr(src, "host_log"):
        return ""
    try:
        return stalled("\n".join(src.host_log()), job)
    except Exception:                                          # noqa: BLE001
        return ""


def came_back(log: str) -> str:
    """Why the system carries on where it was after it had frozen, in a
    sentence for the page, out of the old copy's own THAWED line. From 0.7.82
    a new VM that finds itself unfit once the system has arrived (a processor
    that does not answer) tells the old copy so with its "thaw". "" when the
    old copy was given no reason (Bring it back, a receiver started again).
    The old copy's own failures after the image are THAWED lines too, without
    "carrying on here" (core.c, thawfail): "cannot reach the receiver to send
    the image" left an undone move with no reason on the page (real ESXi 8.0.3
    hosts, 10 December 2026)."""
    for line in reversed(log.splitlines()):
        _, sep, why = line.partition("THAWED: ")
        why = why.strip()
        if why.startswith("carrying on here"):
            why = why.removeprefix("carrying on here").lstrip(":").strip()
        if sep and why:
            return ("The system came back where it was, before anything of it ran on the new VM: "
                    + why.rstrip(".") + ".")
    return ""


# How long the new VM is given to show the system once the old copy is off.
SHOWS_LIMIT = 180
# A start of the new VM later than the one the move made, by more than this:
# Proxmox gives whole seconds of uptime, read a moment apart over the network.
RESTART_SLACK = 5

# Found on a real host on 9 December 2026 (ESXi to Proxmox, F25): the system
# arrived, told the old copy to power off, and the new VM then restarted
# (a kernel fault) into its receiver CD. The page said "look at the console;
# if the system runs there, keep it there", and the console showed the
# receiver, which reads as "it does not run there". What was true: the new
# VM's disks hold the newest copy, the old one's are older, and Keep it there
# followed by a start from the disk is the way back.
LOST_ON_NEW = ("the old copy powered off (the moved system tells it to once it runs on the new VM), and the new VM "
               "started again at {t}, after the move had started it: what ran on it was lost there, and it now runs "
               "its receiver again. Its disks hold what the system wrote until then, newer than the old copy's. "
               "Keep it there: the receiver CD is taken out, the disk becomes the start device and the new VM is "
               "started from it, a cold start, as after a power cut")


def _started_again(job: dict, dst) -> float | None:
    """When the new VM started again after the move started it, or None: not
    started again, or it cannot be told (never taken for an answer)."""
    then = (job.get("built") or {}).get("booted")
    try:
        now = dst.started_at()
    except Exception:                                          # noqa: BLE001
        return None
    if then and now and now - then > RESTART_SLACK:
        return now
    return None


# VMware Tools just started run for about 30 seconds with no heartbeat (the
# host calls it gray) before it turns green: measured 10 December 2026 on
# ESXi 8.0.3 with CentOS 7 (M025b), where the check said "VMware Tools are not
# running" a minute after they had been installed and started.
TOOLS_SETTLE = 45


def _tools_settle(src) -> bool:
    """True once VMware Tools that the host sees running also send it their
    heartbeat, waited for up to TOOLS_SETTLE; False at once when the host does
    not see them running at all, or for a guest that is not on ESXi."""
    st = src.tools_state() if src.flavor == "esxi" and hasattr(src, "tools_state") else {}
    if not st.get("running"):
        return False
    end = time.time() + TOOLS_SETTLE
    while time.time() < end:
        time.sleep(3)
        if src.agent_ok():
            return True
    return False


def _shows_system(dst, limit: float) -> bool:
    """Whether the new VM's guest agent (or VMware Tools) answers within
    `limit` seconds: only the moved system has one there."""
    t0 = time.time()
    while time.time() - t0 < limit:
        try:
            if dst.agent_ok():
                return True
        except Exception:                                      # noqa: BLE001
            pass
        time.sleep(5)
    return False


def _engine_running(src):
    """True or False from the engine's own process id; None when the guest
    cannot be asked (then nobody may conclude it stopped)."""
    try:
        code, _ = src.exec(f'[ -f {PIDFILE} ] && kill -0 "$(cat {PIDFILE})" 2>/dev/null', 20)
        return code == 0
    except Exception:                                          # noqa: BLE001
        return None


def left_name(src, name: str, vm, stamp: str = "") -> str:
    """The name the old copy keeps: `<name>-left-<date>`, and `-2`, `-3`... when
    another VM of its host already has it. F141 (GF73d, 11 December 2026): a
    VM that left one ESXi host twice in a day left two copies of one name,
    and one host had eight VMs called `...-left-20261210` that nobody could
    tell apart. The old VM itself (`vm`) does not count. A host that cannot
    be read gets the plain name: the rename is tidying, never a reason to
    stop a move that has arrived."""
    base = f"{name}-left-{stamp or time.strftime('%Y%m%d')}"
    if src.flavor == "proxmox":
        base = re.sub(r"[^A-Za-z0-9.-]", "-", base)
    try:
        virt.forget(src.conn)
        taken = {g.get("name") for g in (virt.read(src.conn, refresh=True) or {}).get("guests") or []
                 if str(g.get("id")) != str(vm)}
    except Exception:                                          # noqa: BLE001
        return base
    n, old = 2, base
    while old in taken:
        old, n = f"{base}-{n}", n + 1
    return old


def _arrived(job: dict, src, dst) -> None:
    """The old copy is off: the system runs on the new VM. Make it an ordinary
    VM there, and keep the old one, renamed and stopped."""
    if job["state"] != "finishing":
        phase(job, "finishing", "the old copy powered off: the system runs on the new VM")
    b, name = job["built"], job["src"]["name"]
    stamp = time.strftime("%Y%m%d")
    steps = []
    shell = getattr(dst, "road", "") == "shell"
    same_host = dst.flavor == "esxi" and job["src"]["conn"] == job["dst"]["conn"] and not shell
    if dst.flavor == "proxmox":
        upd = {b["cd"]: "none,media=cdrom", "boot": b.get("boot") or "order=scsi0"}
        if b.get("onboot"):
            upd["onboot"] = b["onboot"]

        def cd_out():
            late = _cd_let_go(dst)      # F131: once the system has let go of the disc itself
            dst.set(upd)
            return "the receiver CD taken out, the disk made the start device" + (f" ({late})" if late else "")
        steps.append(("the receiver CD taken out, the disk made the start device", cd_out))
        if b.get("cd_added"):
            # the VM had no CD drive: the one the receiver came in goes too. A
            # running VM keeps its drive until its next start, as Proxmox does
            # with any drive (F133, moveside.pve_spec)
            steps.append((f"the receiver's CD drive ({b['cd']}) taken out of the new VM from its next start",
                          lambda: dst.set({"delete": b["cd"]})))
        steps.append(("the new VM's transfer card removed", lambda: dst.remove_card(b["tcard"])))
        steps.append((f"the new VM named {name}", lambda: dst.set({"name": re.sub(r"[^A-Za-z0-9.-]", "-", name)})))
        if b.get("memory"):
            # the new VM got room for its firmware's SMM block above the system's memory
            # (moveside.pve_firmware_room, F39); a running VM's memory is not changed
            # under it, so Proxmox keeps this as pending, for its next start
            steps.append((f"the new VM's memory set back to {b['memory']} MB from its next start",
                          lambda: dst.set({"memory": b["memory"]})))
    elif shell:
        # the shell can neither take the CD out of a running VM nor change its
        # start order: one step, and its sentence says what is true afterwards
        steps.append(("the receiver CD put out of use", lambda: dst.cd_done(b.get("cd"), b.get("iso"))))
        steps.append(("the new VM's transfer card removed", lambda: dst.remove_card(b["tcard"]) if b.get("tcard") else None))
        steps.append((f"the new VM named {name}", lambda: dst.rename(name)))
    else:
        steps.append(("the receiver CD taken out", lambda: dst.cd_out(b.get("cd"))))
        steps.append(("the new VM's transfer card removed", lambda: dst.remove_card(b["tcard"]) if b.get("tcard") else None))
        steps.append(("the disk made the start device", lambda: dst.boot_disk_first()))
        if not same_host:
            steps.append((f"the new VM named {name}", lambda: dst.rename(name)))
    differ = [n for n in job["src"].get("nics") or [] if moveside.card_differs(n)]
    if differ:
        # F137: built with each card as the system had it; the power-on
        # setting the old VM had follows where it was otherwise
        steps.append(("each card set to connect at power-on as on the old VM",
                      lambda: dst.cards_at_start(differ)))
    if dst.flavor == "esxi" and "tools_clock" in b:
        # built with VMware Tools kept from setting the clock at their start
        # (moveside.TOOLS_CLOCK, F63); a move built before that has no key
        steps.append(("VMware Tools' clock setting put back as the VM had it",
                      lambda: dst.tools_clock_back(b["tools_clock"])))
    old = left_name(src, name, job["src"].get("vm"), stamp)
    if src.flavor == "proxmox":
        steps.append(("the old VM's transfer card removed", lambda: src.remove_card(b.get("scard", ""))))
        steps.append((f"the old VM renamed {old} and kept from starting with its host",
                      lambda: src.set({"name": old, "onboot": 0})))
    else:
        steps.append(("the old VM's transfer card removed", lambda: src.remove_card(b["scard"]) if b.get("scard") else None))
        steps.append((f"the old VM renamed {old}", lambda: src.rename(old)))
    if same_host:
        # D7: one host has one VM of a name, so the new VM takes it once the old one has let it go
        steps.append((f"the new VM named {name}", lambda: dst.rename(name)))
    # a backstop for anything that starts the old VM again (a host restart, an
    # autostart list, a person): its cards come up disconnected
    steps.append(("the old VM's network cards disconnected", lambda: src.disconnect_cards()))
    if "src_clock" in b:
        steps.append(("VMware Tools' clock settings on the old VM put back as they were",
                      lambda: src.tools_clock_back(b["src_clock"], "the old VM")))
    if not shell:
        steps.append(("the receiver CD deleted", lambda: dst.delete_iso(b["iso"]) if b.get("iso") else None))
    elif b.get("making"):
        steps.append(("the new VM's folder is its own now", lambda: dst.settle(b["making"])))
    lost = b.get("lost")
    if lost:
        # The new VM started again after the arrival and runs its receiver
        # (LOST_ON_NEW): once its CD is out, a start from its disk is the
        # system again. Only if it is still that start and nobody has started
        # the system there since: that start is never repeated.
        def cold_start():
            now = dst.started_at()
            if dst.agent_ok() or not now or abs(now - lost) > RESTART_SLACK:
                return "the new VM was not started again: it was started since, or the system answers there"
            dst.restart_from_disk()
            return ("the new VM started from its disk: a cold start, as after a power cut, from what the system "
                    "wrote until it stopped there")
        steps.append(("the new VM started from its disk", cold_start))
    left = []
    for what, fn in steps:
        try:
            # a step may say what it did instead, when it could not do it the usual way
            did = fn()
            say(job, did if isinstance(did, str) and did else what)
        except Exception as e:                                # noqa: BLE001
            left.append(f"{what}: {e}")
            say(job, f"not done — {what}: {e}", "error")
    t = job.get("times", {})
    if t.get("frozen") and t.get("finishing"):
        job["result"] = {"frozen_to_seen_s": round(t["finishing"] - t["frozen"], 1)}
        update(job, lambda c: None)
    _arrival_report(job, dst, bool(b.get("leave")))
    phase(job, "done", "moved" + ("; some tidying is left: " + "; ".join(left) if left else ""))
    virt.forget(virtops.find_conn(job["src"]["conn"]) or {})
    virt.forget(virtops.find_conn(job["dst"]["conn"]) or {})


# The guest's own network manager is told to leave the move's two transfer
# cards alone (the VM's, and the new VM's, which arrives with the system), for
# this boot only: on 10 December 2026 an Ubuntu 24.04 VM's netplan matched
# every card by name, so systemd-networkd gave the hot-added card the VM's own
# address and a second default route, and the receiver was handed that
# address (F46). DHCP on every card, or NetworkManager's automatic profile
# for a new card, would do the same. A rule matches the cards' addresses, so
# it is written before the card exists; systemd-networkd before 244 reads it
# only at its next start, which is why the card is also cleared after.
#
# F101 (AlmaLinux 8 on Proxmox, M026c, 10 December 2026): through the guest
# agent's SELinux step `nmcli` never answers, as firewall-cmd does not (F98);
# the move stopped at its first command in the guest. Every call to a network
# manager's own tool is bounded (NM_WAIT), and NetworkManager is otherwise
# reloaded through systemd, which answers there (measured: `nmcli general
# reload conf` 124, `systemctl reload NetworkManager` 0).
NM_WAIT = 5
LEAVE_RULES = ("/run/systemd/network/00-envmap-move.network", "/run/NetworkManager/conf.d/00-envmap-move.conf")


# F98 (CentOS 7 and AlmaLinux 8 on Proxmox, M025g, 10 December 2026): run
# through the guest agent's SELinux step (moveside.QGA_HELPER), firewall-cmd
# never answers: the system bus does, firewalld does not, and `firewall-cmd
# --state` waited for ever in the transfer card's set-up, which the move gave
# up on after 120 s ("the guest command did not finish in time"). So no call
# to firewalld waits unbounded, and the card is also let through by rules
# that need no answer from it: iptables (firewalld's iptables back end on
# EL7), the plain nftables table, and firewalld's own nftables chain (EL8 and
# later; an accept in another table does not stop its reject).
#
# F99 (M025h and M025j): a rule naming the card is not enough. In the old
# copy the card came back under another name (envmove core.c, letgoagain), and
# every call to its verdict port was turned away, so each rule is also written
# for the move's two addresses (from the other end to this one), which no
# renaming changes.
#
# F100 (same guest, 10 December 2026): the rules stayed. The moved system
# carried "accept everything on ens192", "on eth0" and "on ens224" from three
# moves, and the next card VMware or the kernel gives one of those names would
# have been open to everything. What is added is written to FW_UNDO as the
# commands that take it away again, rule by rule (an identical rule the guest
# had already is neither added nor taken away), and those run when the move
# ends: by the engine wherever the system then runs (envmove/fwback.go), and
# by EnvMap's own clean-up (FORGET_CARDS).
FIREWALLD_WAIT = 10
FW_UNDO = "/run/envmove.fw"


def let_through(card: str, peer: str = "", me: str = "") -> str:
    """Shell that lets one card, and the move's pair of addresses, through the
    guest's firewall; prints firewalld=zone|silent when firewall-cmd is there."""
    w, u = FIREWALLD_WAIT, FW_UNDO
    pair = bool(peer and me)
    ipt = [f"-i {card} -j ACCEPT"] + ([f"-s {peer}/32 -d {me}/32 -j ACCEPT"] if pair else [])
    nft = [f"iifname {card} accept"] + ([f"ip saddr {peer} ip daddr {me} accept"] if pair else [])
    rules = "".join(f"ipa {r}; " for r in ipt)
    for t in ("inet filter input", "inet firewalld filter_INPUT"):
        rules += (f"nft list chain {t} >/dev/null 2>&1 && {{ " + "".join(f"nfa {t} {r}; " for r in nft) + "}; ")
    src = (f"timeout {2 * w} firewall-cmd --zone=trusted --add-source={peer}/32 >/dev/null 2>&1 && "
           f'echo "timeout {2 * w} firewall-cmd --zone=trusted --remove-source={peer}/32 >/dev/null 2>&1" >> {u}; ') if pair else ""
    return ("{ " f"u={u}; (umask 077; : >> $u); "
            # iptables: only a rule the guest does not have already, so that taking ours away leaves its own
            'ipa() { iptables -C INPUT "$@" 2>/dev/null && return 0; '
            'iptables -I INPUT "$@" 2>/dev/null && echo "iptables -D INPUT $* 2>/dev/null" >> $u; }; '
            # nftables: ours is the newest rule of its text, so it has the highest handle
            'nfa() { f=$1 t=$2 c=$3; shift 3; nft insert rule $f $t $c "$@" 2>/dev/null || return 0; '
            "h=$(nft -a list chain $f $t $c 2>/dev/null | tr -d '\"' | grep -F \"$* # handle \" | sed 's/.* # handle //' | sort -n | tail -1); "
            '[ -n "$h" ] && echo "nft delete rule $f $t $c handle $h 2>/dev/null" >> $u; }; '
            "if command -v firewall-cmd >/dev/null; then "
            f"if timeout {w} firewall-cmd --state >/dev/null 2>&1; then "
            f"timeout {2 * w} firewall-cmd --zone=trusted --change-interface={card} >/dev/null 2>&1 && "
            f'echo "timeout {2 * w} firewall-cmd --zone=trusted --remove-interface={card} >/dev/null 2>&1" >> $u && '
            f"echo firewalld=zone; {src}"
            "elif systemctl is-active --quiet firewalld 2>/dev/null; then echo firewalld=silent; fi; fi; "
            f"{rules}true; }}")


# What let_through added, taken away again (F100). Safe to run twice: the file goes with its first run.
FW_BACK = f"if [ -f {FW_UNDO} ]; then sh {FW_UNDO}; rm -f {FW_UNDO}; fi"
FORGET_CARDS = f"rm -f {LEAVE_RULES[0]} {LEAVE_RULES[1]}; {FW_BACK}; true"
FORGET_WAIT = 20 + 4 * FIREWALLD_WAIT       # two firewalld calls to undo, each bounded at 2 × FIREWALLD_WAIT


# F127 (X21, 11 December 2026): AlmaLinux 10.2, started on ESXi, moved
# running between Proxmox clusters, was moved again with no hot-plug answerer
# running in it, as a system moved by 0.7.88 runs (or one whose answerer was
# stopped). Its kernel runs no ACPI program (acpioff), so the transfer card's
# hot-add on the source printed "ACPI Error: AE_NOT_FOUND, while evaluating
# GPE method [_E01]". The card was found all the same, by the bridge's own
# hot-plug: QEMU raises event 1 for nothing the kernel needs here. So on such
# a system the event is masked before the card is added, as the answerer does
# on arrival (gpe.go); masked, the card came and went cleanly on the same
# system, and clearing and unmasking it afterwards printed nothing.
#
# A kernel that runs no ACPI program fails every method it is asked for: each
# device's status file (_STA) reads as an I/O error, where any other kernel
# gives a number. Only when every one read fails, and no answerer keeps the
# event already, is it masked; a kernel older than the mask (F93) takes
# "disable". `quiet_gpe` says which, and `loud_gpe` gives it back.
GPE_FILE = "/sys/firmware/acpi/interrupts/gpe01"
ACPI_DEVICES = "/sys/bus/acpi/devices"
PCIHP_PID = "/run/envmove-pcihp.pid"
GPE_BACK = {"masked": "unmask", "disabled": "enable"}


def quiet_gpe(gpe: str = GPE_FILE, devices: str = ACPI_DEVICES, pidfile: str = PCIHP_PID) -> str:
    return (f"g={gpe}; n=0; f=0; for s in {devices}/*/status; do [ -r \"$s\" ] || continue; n=$((n+1)); "
            "cat \"$s\" >/dev/null 2>&1 || f=$((f+1)); [ \"$n\" -ge 4 ] && break; done; "
            "if [ \"$n\" -gt 0 ] && [ \"$f\" -eq \"$n\" ] && [ -w \"$g\" ] && ! grep -qw -e masked -e disabled \"$g\" "
            f"&& [ ! -s {pidfile} ] && ! systemctl is-active -q envmove-pcihp 2>/dev/null; then "
            "if printf 'mask\\n' > \"$g\" 2>/dev/null; then echo gpe=masked; "
            "elif printf 'disable\\n' > \"$g\" 2>/dev/null; then echo gpe=disabled; fi; fi; true")


def loud_gpe(how: str, gpe: str = GPE_FILE) -> str:
    """Back as it was: the bit set meanwhile is cleared first, or the event
    would be taken at once, and print the error it was masked against."""
    return f"printf 'clear\\n' > {gpe} 2>/dev/null; printf '{GPE_BACK[how]}\\n' > {gpe}"


def leave_cards(macs) -> str:
    ms = [str(m).lower() for m in macs if m]
    nd, nm = LEAVE_RULES
    return ("if [ -d /run/systemd/system ]; then mkdir -p /run/systemd/network && "
            f"printf '[Match]\\nMACAddress={' '.join(ms)}\\n[Link]\\nUnmanaged=yes\\n' > {nd}; "
            f"systemctl is-active -q systemd-networkd 2>/dev/null && timeout {NM_WAIT} networkctl reload 2>/dev/null; fi; "
            "if [ -d /etc/NetworkManager ]; then mkdir -p /run/NetworkManager/conf.d && "
            f"printf '[keyfile]\\nunmanaged-devices+={';'.join('mac:' + m for m in ms)}\\n' > {nm}; "
            "systemctl is-active -q NetworkManager 2>/dev/null && "
            f"{{ timeout {NM_WAIT} nmcli general reload conf 2>/dev/null || "
            f"timeout {4 * NM_WAIT} systemctl reload NetworkManager 2>/dev/null; }}; fi; true")


BY_HAND = ("Its host cannot shut it down for EnvMap: no VMware Tools or guest agent answers in it. Shut it down "
           "from inside the system (Windows: Start, Power, Shut down, or shutdown /s /t 0; Linux: poweroff), "
           "then press the arrow again: a VM that is off is moved by copying its disks, and it is not started "
           "for you.")


def powered_off_way(src, facts: dict) -> dict:
    """The way to a powered-off move when a running one is refused, so the
    refusal is never a dead end (10 December 2026: a running Windows VM was
    told only "VMware Tools are not running in the guest", with no way out).
    EnvMap shuts the system down when its host can: Proxmox by ACPI, or
    through its agent when the agent option is on (Proxmox then uses only
    the agent); ESXi only through VMware Tools. Otherwise the person does it
    from inside, and `off_by_hand` says how."""
    if src.flavor == "proxmox" and not facts.get("agent_on"):
        return {"off": True}
    try:
        if src.agent_ok():
            return {"off": True}
    except VirtError:
        pass
    return {"off_by_hand": BY_HAND}


ARRIVAL_LINES = "disks: |memory: |OLD COPY|ARRIVED|network: |firewall: |devices: .*(CD|disc)"
# How long the engine gets to end its own steps on the new VM before its log
# is read. It hands the cards back to the system last (envmove/netagain.go):
# about a second when the system's own tools do it, up to about 20 when
# nothing does and it gives back what they had. Read at once, those lines
# were missing from the move's log (M021d, 10 December 2026).
ARRIVAL_WAIT, ARRIVAL_POLL = 40, 2


# F131 (GF43, Debian 12 moved running from ESXi to Proxmox, 11 December
# 2026): the receiver CD was taken out as soon as the new VM's guest agent
# answered, and in the same millisecond the moved kernel found the new VM's
# CD drive again, the disc in it as far as it knew: eleven lines of "Medium
# not present" and "Buffer I/O error on dev sr0" in its log. On KVM the
# engine lets go of the disc from inside once the drive is back, and says so
# (envmove/cdeject.go): the disc is taken out after that line, or after
# CD_LET_GO_WAIT (the engine looks for the drive for up to 10 s, then waits
# up to 5 s more while udev reads the disc). Through the stand-in for a
# missing agent nothing but the log can be read, and reading it to its end
# lets the stand-in go: there the engine's end is waited for instead, which
# comes after its CD step, for as long as the arrival's lines are.
CD_LET_GO = "devices: (the receiver.s CD|no disc in this machine.s CD drive|no CD drive seen here)"
CD_LET_GO_WAIT, CD_LET_GO_POLL = 20, 1


def _cd_let_go(dst, wait: float | None = None) -> str:
    """Wait until the system on the new VM (Proxmox) has let go of the
    receiver's disc. "" once it has; otherwise what the step says instead."""
    si = dst.stand_in() if hasattr(dst, "stand_in") else None
    if wait is None:
        wait = ARRIVAL_WAIT if si is not None else CD_LET_GO_WAIT
    end = time.time() + wait
    if si is None and not getattr(dst, "via", ""):
        try:
            dst.unconfine()     # an SELinux guest's agent may not read /run (arrival_lines)
        except Exception:                                    # noqa: BLE001
            pass
    while True:
        try:
            if si is not None:
                said = (dst.stand_in() or {}).get("engine") != "running"
            else:
                code, _ = dst.exec(f"grep -qE '{CD_LET_GO}' {LOG}", 20)
                said = code == 0
        except Exception:                                    # noqa: BLE001
            said = False
        if said:
            return ""
        if time.time() >= end:
            return (f"the system had not said within {wait:g} s that it let go of the disc; its log may show "
                    "read errors for the CD drive")
        time.sleep(CD_LET_GO_POLL)


def _arrival_report(job: dict, dst, leave: bool) -> None:
    """The engine's lines from the arrival into the move's log, and the move's
    network rules taken away. Each says what became of it: on 10 December 2026
    (M022a, Proxmox to ESXi) both raised for want of a sign-in in the guest, a
    bare `pass` took the exception, and the log said nothing of what the engine
    did on arrival."""
    try:
        lines = arrival_lines(dst) if dst.agent_ok() else \
            [(f"the new VM's guest tools did not answer, so the engine's lines from the arrival were not read; "
              f"they are in the system at {LOG} until its next restart", "step")]
    except Exception as e:                                   # noqa: BLE001
        lines = [(f"the engine's lines from the arrival could not be read ({e}); they are in the system at "
                  f"{LOG} until its next restart", "step")]
    for line, kind in lines:
        say(job, line, kind)
    if leave:
        try:
            dst.exec(FORGET_CARDS, FORGET_WAIT)
        except Exception as e:                               # noqa: BLE001
            say(job, "the rules that kept the system's network manager off the two transfer cards stay in /run "
                     f"until its next restart; they name only those two cards, which are gone ({e})")


def arrival_lines(dst, wait: float | None = None) -> list[tuple[str, str]]:
    """What the engine said, read on the new VM for the move's log. An SELinux
    guest's agent may read nothing in /run: after a move from ESXi to Proxmox
    (10 December 2026) the log carried grep's "Permission denied" as if the
    system had said it. The helper is used when the guest has it already
    (`unconfine` changes nothing otherwise), and a read that fails says where
    the log is instead of passing on what the command printed."""
    end = time.time() + (ARRIVAL_WAIT if wait is None else wait)
    if dst.flavor == "esxi" and not getattr(dst, "user", "") and hasattr(dst, "host_log"):
        # no sign-in in this guest (it came from Proxmox): the engine copies its
        # lines into the VM's own log on the host as it ends (envmove/hostlog.go)
        while True:
            try:
                got = dst.host_log()
            except VirtError as e:
                return [(f"the engine's lines from the arrival are in the system at {LOG} until its next "
                         f"restart; the VM's own log on the host could not be read for them: {e}", "step")]
            if got or time.time() >= end:
                break
            time.sleep(ARRIVAL_POLL)
        if not got:
            return [(f"the engine's lines from the arrival are in the system at {LOG} until its next restart: "
                     "EnvMap has no sign-in in this guest, and none reached the VM's own log on the host", "step")]
        return [(x, "guest") for x in got[-40:]]
    si = dst.stand_in() if dst.flavor == "proxmox" and hasattr(dst, "stand_in") else None
    if si is not None:
        # a system with no QEMU guest agent: the engine answers its port while
        # the move ends, and lets go once its log is read (envmove/qgastand.go)
        while si is not None and si.get("engine") == "running" and time.time() < end:
            time.sleep(ARRIVAL_POLL)
            si = dst.stand_in()
        try:
            text = dst.agent_read(LOG)
        except VirtError as e:
            return [(f"the engine's log could not be read through the stand-in for the guest agent ({e}); it is "
                     f"in the system at {LOG} until its next restart", "step")]
        pick = re.compile(ARRIVAL_LINES)
        return [(x, "guest") for x in [y for y in text.splitlines() if y.strip() and pick.search(y)][-40:]]
    if dst.flavor == "proxmox" and not dst.via:
        dst.unconfine()
    while _engine_running(dst) and time.time() < end:
        time.sleep(ARRIVAL_POLL)
    # grep says 1 for no line and 2 for a file it could not read; a pipe would
    # hide which
    code, out = dst.exec(f"o=$(grep -E '{ARRIVAL_LINES}' {LOG}); r=$?; [ $r -le 1 ] || exit 3; "
                         "printf '%s\\n' \"$o\" | tail -40", 20)
    if code:
        return [(f"the engine's log could not be read through the new VM's guest agent; it is in the "
                 f"system at {LOG} until its next restart", "step")]
    return [(x, "guest") for x in out.splitlines() if x.strip()]


def _after_failure(job: dict, why: str, thawed: bool = False) -> None:
    """The system still runs where it was (or never stopped): remove what was
    built for the move. `thawed`: the guest was seen answering again, so the
    system is certainly not on the new VM."""
    job = load(job["id"]) or job
    state = job.get("state")
    if state in DONE:
        say(job, f"after the end: {why}", "error")
        return
    if not thawed and state not in ("starting", "preparing"):
        # once the engine runs, the system may be frozen, on its way or on the
        # new VM: nothing is taken away until the guest is seen running again
        if state != "stuck":
            phase(job, "stuck", f"{why}. Nothing was removed: look at the two VMs, then bring the VM back or "
                                "keep it on the new one")
        else:
            say(job, why, "error")
        return
    say(job, why, "error")
    if not job.get("why"):
        # the pages show `why` beside "not moved"; the line above is in the
        # move's own log only, and the last line there says that nothing
        # changed, not why (two real moves ended "failed" with no reason on
        # the migration page, 10 December 2026)
        update(job, lambda c: c.update(why=str(why)[:900]))
        job["why"] = str(why)[:900]
    try:
        src, dst = _sides(job)
    except VirtError as e:
        phase(job, "failed", f"could not tidy up: {e}")
        return
    b = job.get("built", {})
    # Whether a VM of this move is still on the target is asked of the target
    # after the attempt. It was read from the words of a sentence at first: a
    # VM that was already gone then kept its image for good, and a datastore
    # that could not be looked into read as "nothing made", after which the
    # image was "deleted" under a VM that was still registered.
    gone = True
    try:
        if b.get("making") and getattr(dst, "road", "") == "shell":
            # through the shell the new VM is undone from the record of what was
            # being made, however far that got: the VM if the host knows it (by
            # this move's mark and the settings file EnvMap wrote, or by the
            # number and that file when both are on record), its files, the folder
            say(job, dst.unmake(b["making"], b.get("vm") if b.get("vmx") else ""))
        elif b.get("vm"):
            if dst.exists():
                dst.destroy()
                say(job, "the new VM deleted")
            else:
                say(job, "the new VM was already gone")
    except Exception as e:                                    # noqa: BLE001
        gone = False
        say(job, f"the new VM could not be taken away: {e}", "error")
    if b.get("iso") and not gone:
        # its CD points at this image: without the image the host asks a
        # question at that VM's next power-on
        say(job, "the receiver CD's image kept: the new VM was not taken away, and its CD points at this image", "error")
    elif b.get("iso"):
        try:
            say(job, dst.delete_iso(b["iso"]) or "the receiver CD deleted")
        except Exception as e:                                # noqa: BLE001
            say(job, f"the receiver CD could not be deleted: {e}", "error")
    scards = [b["scard"]] if b.get("scard") else []
    if not scards and b.get("cards_before") is not None and getattr(src, "road", "") == "shell":
        # a card was being added when it stopped: any the VM has now and did not have then
        try:
            scards = src.strays(b["cards_before"], (job.get("transfer") or {}).get("src_net", ""))
            if len(scards) > 1:
                # more than one: which is EnvMap's cannot be told, so none is touched
                say(job, f"the VM has {len(scards)} cards it did not have before the move, on the transfer network: "
                         "which one EnvMap added cannot be told, so they are left for a person", "error")
                scards = []
        except Exception as e:                                # noqa: BLE001
            say(job, f"whether a transfer card was left on the VM could not be read: {e}", "error")
    for key in scards:
        try:
            say(job, src.remove_card(key) or "the transfer card taken out of the VM")
        except Exception as e:                                # noqa: BLE001
            say(job, f"the transfer card could not be taken out: {e}", "error")
    if b.get("src_gpe") in GPE_BACK:
        # after the card is out (F127): the system's ACPI event as it had it
        try:
            code, out = src.exec(loud_gpe(b["src_gpe"]), 30)
            say(job, "the system's hot-plug event given back to its kernel, as it was" if not code else
                f"the system's hot-plug event could not be given back ({out.strip()[-120:]}): it stays masked "
                "until the system's next start, which is all it changes", "error" if code else "step")
        except Exception as e:                                # noqa: BLE001
            say(job, f"the system's hot-plug event could not be given back ({e}): it stays masked until its "
                     "next start, which is all it changes", "error")
    if "src_clock" in b:
        # after the card is out: taking it out is a device change too (F63)
        try:
            say(job, src.tools_clock_back(b["src_clock"], "the VM"))
        except Exception as e:                                # noqa: BLE001
            had = ", ".join(f"{k} = {v}" for k, v in sorted((b["src_clock"] or {}).items())) or "none of them"
            say(job, f"VMware Tools' clock settings could not be put back on the VM ({e}): it had {had}; "
                     f"set {', '.join(moveside.TOOLS_CLOCK)} back to that in the host's own client", "error")
    if b.get("leave"):
        try:
            src.exec(FORGET_CARDS, FORGET_WAIT)
        except Exception:                                     # noqa: BLE001
            pass                                              # in /run: gone at its next start
    phase(job, "undone" if job.get("times", {}).get("copying") else "failed",
          "nothing changed for the VM: it runs where it was")


# ── the person's decisions while frozen ────────────────────────
def _decide_gate(user, job: dict, confirm: str):
    if not job or job.get("state") not in ("frozen", "stuck"):
        raise MoveError("this move is not waiting for a decision")
    sc, dc = virtops.find_conn(job["src"]["conn"]), virtops.find_conn(job["dst"]["conn"])
    if not sc or not dc:
        raise MoveError("a connection of this move was deleted")
    why = may_move(user, sc, dc)
    if why:
        raise MoveError(why)
    if job["src"].get("production") or job["dst"].get("production"):
        name = (job["src"].get("name") or "").strip()
        if not name or (confirm or "").strip() != name:
            raise MoveError(f"a production hypervisor is involved: type {name or 'the VM name'} to confirm")
    return _sides(job)


def bring_back(user, jid: str, confirm: str = "") -> dict:
    """Restart the new VM: its receiver finds the system still waiting and
    tells it to carry on where it was. Refused when the system already runs
    on the new VM, or the other decision was taken."""
    job = load(jid)
    with _jlock(jid):
        job = load(jid)
        src, dst = _decide_gate(user, job, confirm)
        if (job.get("decision") or {}).get("what") == "keep":
            raise MoveError("it was decided to keep it on the new VM")
        if src.status() == "stopped":
            raise MoveError("the old copy is off: the system runs on the new VM")
        if dst.agent_ok():
            raise MoveError("the new VM's guest agent answers: the system runs there, and restarting it would lose "
                            "what it did since")
        if src.agent_ok():
            raise MoveError("the VM answers where it was: it is not frozen")
        why = _host_stalled(src, job)
        if why:
            raise MoveError(f"the VM was never frozen ({why}): it runs where it was")
        update(job, lambda c: c.update(decision={"what": "back", "by": job_by(user), "t": time.time()}))
        say(job, f"bring it back: {job_by(user)} restarted the new VM, whose receiver tells the VM to carry on "
                 "where it was")
        # Off first, and that written down before it is started again: once
        # the new VM has been off, nothing that answers there can be the moved
        # system (watch), whatever then becomes of the start. Written down
        # after the restart, a start that failed half-way left a copy running
        # unmarked, and the watcher powered the VM itself off for it.
        if dst.status() == "running":
            dst.stop()
        update(job, lambda c: c.setdefault("decision", {}).update(restarted=time.time()))
        dst.start()
        phase(job, "frozen")
    _resume(job)
    return job


def keep_new(user, jid: str, confirm: str = "") -> dict:
    """The system runs on the new VM but the old copy was not reached: power
    the old copy off from its hypervisor, which is what it was waiting for.
    Refused while the old copy answers (it is not frozen), or after "bring it
    back"."""
    with _jlock(jid):
        job = load(jid)
        src, dst = _decide_gate(user, job, confirm)
        if (job.get("decision") or {}).get("what") == "back":
            raise MoveError("it was decided to bring it back; wait for that to finish")
        if src.status() != "stopped":
            if src.agent_ok():
                raise MoveError("the VM answers where it was: it is running, not frozen, and is not powered off")
            why = _host_stalled(src, job)
            if why:
                raise MoveError(f"the VM was never frozen ({why}): it runs where it was, and is not powered off")
            update(job, lambda c: c.update(decision={"what": "keep", "by": job_by(user), "t": time.time()}))
            say(job, f"keep it on the new VM: {job_by(user)} powered the old copy off")
            src.stop()
        else:
            update(job, lambda c: c.update(decision={"what": "keep", "by": job_by(user), "t": time.time()}))
            say(job, f"keep it on the new VM: {job_by(user)} confirmed the system runs there")
        phase(job, "finishing")
    _resume(job)
    return job


# ── the SSH keys written down for moves on free-licence hosts ──
def _pin_conn(tid: str):
    bits = (tid or "").split(":")
    return virtops.find_conn(bits[2]) if len(bits) >= 3 and bits[0] == "move" else None


def ssh_pins(user) -> list[dict]:
    """The host and guest keys EnvMap wrote down at a first contact, for the
    connections this person administers: what a later contact is held to."""
    from . import pam
    out = []
    for tid in sorted(pam.host_pins()):
        conn = _pin_conn(tid)
        if not conn or virtops.may_why(user, "admin", conn.get("pid") or ""):
            continue
        pin = pam.host_pin(tid) or {}
        guest = tid.split(":")[1] == "guest"
        out.append({"id": tid, "what": ("a guest on " if guest else "") + conn.get("name", ""),
                    "host": pin.get("host", ""), "port": pin.get("port", 22),
                    "fingerprints": pin.get("fingerprints") or [], "pinned": pin.get("pinned", ""),
                    "by": pin.get("pinned_by", "")})
    return out


def forget_ssh_pin(user, tid: str) -> dict:
    """Let the next contact be a first one again (a host that was reinstalled)."""
    from . import pam
    conn = _pin_conn(tid)
    if not conn:
        raise MoveError("that key is not known")
    why = virtops.may_why(user, "admin", conn.get("pid") or "")
    if why:
        raise MoveError(why)
    old = pam.forget_pin(tid)
    if not old:
        raise MoveError("that key is not known")
    return {"what": conn.get("name", ""), "host": old.get("host", ""),
            "fingerprints": old.get("fingerprints") or []}


def job_by(user) -> str:
    return (user or {}).get("name") or (user or {}).get("email") or "someone"


def _resume(job: dict) -> None:
    with _lock:
        if job["id"] in _running:
            return
        t = threading.Thread(target=_watch_again, args=(job["id"],), daemon=True, name=f"move-{job['id']}")
        _running[job["id"]] = t
    t.start()


def _watch_again(jid: str) -> None:
    job = load(jid)
    try:
        src, dst = _sides(job)
        watch(job, src, dst)
    except Exception as e:                                     # noqa: BLE001
        job = load(jid) or job
        say(job, f"watching stopped: {e}", "error")
    finally:
        with _lock:
            _running.pop(jid, None)


def resume_all() -> None:
    """At start: a move that was being watched when EnvMap stopped is watched
    again (the guest went on with it meanwhile). One that was still being
    prepared is undone."""
    for job in all_jobs():
        if job.get("state") in DONE:
            continue
        if job.get("mode") == "storage":
            from . import pvestore
            if not (job.get("built") or {}).get("vm"):
                say(job, "EnvMap restarted before Proxmox was asked to move a disk", "error")
                pvestore.after_failure(job, "the move was not started")
            else:
                say(job, "EnvMap restarted: Proxmox went on with the disk move meanwhile, and is followed again")
                pvestore.resume(job)
            continue
        if job.get("mode") == "cluster":
            from . import pvemigrate
            if not (job.get("built") or {}).get("upid"):
                say(job, "EnvMap restarted before Proxmox was asked to migrate it", "error")
                pvemigrate.after_failure(job, "the move was not started")
            else:
                say(job, "EnvMap restarted: Proxmox went on with the migration meanwhile, and is followed again")
                pvemigrate.resume(job)
            continue
        if job.get("mode") == "off":
            from . import coldmove
            if job.get("state") in ("starting", "preparing"):
                say(job, "EnvMap restarted while the move was being prepared", "error")
                coldmove.after_failure(job, "the move was not started")
            else:
                say(job, "EnvMap restarted: the helpers went on meanwhile, and are listened to again")
                coldmove.resume(job)
            continue
        if job.get("state") in ("starting", "preparing"):
            say(job, "EnvMap restarted while the move was being prepared", "error")
            _after_failure(job, "the move was not started")
            continue
        if job["src"]["flavor"] == "esxi" and not (
                job["src"].get("signin") == "saved" and saved_signin(virtops.find_conn(job["src"]["conn"]))):
            say(job, "EnvMap restarted: the guest's sign-in is gone, so the move is followed through the VMs alone", "error")
        _resume(job)


def visible(user, job: dict) -> bool:
    """A move is shown to whoever may see both connections."""
    for cid in (job["src"]["conn"], job["dst"]["conn"]):
        c = virtops.find_conn(cid)
        if not c or not rbac.may_project(user, c.get("pid") or "", "virt"):
            return False
    return True
