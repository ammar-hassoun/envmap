"""A fake Proxmox whose guests answer a QEMU guest agent and run a simulated
EnvMap Move engine (tests/test_vmmove.py, and the docs demo of Move).

After the send command the guest freezes at `freeze_at` seconds (its agent stops
answering); at `end_at` either (mode "arrive") the old copy powers off and the
new VM's agent answers, or (mode "thaw") the guest answers again with THAWED in
its log. `lines` is the engine log the guest shows, spread over the run.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import time
import urllib.parse

from _fake_pve import FakePve

# the one program SELinux lets the agent run unconfined (moveside.QGA_HELPER, written
# out here so that a change of that path shows as a failing check, not a silent pass)
HELPER = "/etc/qemu-ga/fsfreeze-hook.d/envmap-move"


class AgentPve(FakePve):
    """Guest agent calls, and a simulated engine: after the send command the
    guest freezes, then (mode "arrive") the old copy powers off and the new
    VM's agent answers, or (mode "thaw") it comes back where it was."""

    def __init__(self, freeze_at: float = 1.5, end_at: float = 4.0, lines: str = ""):
        super().__init__()
        self.freeze_at, self.end_at = freeze_at, end_at
        self.lines = lines or ("receiver: memory: every range the sender uses is memory here\n"
                               "disks: pass 1 sent 812 MiB\n")
        self.files: dict = {}
        self.runs: dict = {}
        self.check_extra = ""          # more key=value lines for the guest check's answer
        # the start-up image's disk drivers (F115): None is an image nobody can list;
        # `bootadd_fail` is what the system's tool says when it cannot rebuild it
        self.bootdrv = None
        self.bootadd_fail = ""
        self.bootadd_noop = False      # the tool says nothing went wrong and leaves the image as it was
        self.bootadds: list = []
        self.pid = 1000
        self.mode = "arrive"
        # mode "restart": the guest stops answering at freeze_at, as if frozen,
        # and answers again at end_at from a fresh start of its kernel (a crash
        # that kdump restarted, 9 December 2026): another boot id, no engine,
        # no log (/run is emptied at a start)
        self.boot = "11111111-1111-4111-8111-111111111111"
        self.move = None            # {"src": vmid, "t0": time}
        self.sent: list = []
        self.ha: list = []           # HA resources, as /cluster/ha/resources lists them
        self.scripts: list = []      # every command a guest was asked to run
        self.argv_seen: list = []    # every command LINE the guest agent was given
        self.progs: list = []        # the program each guest command was started with
        # SELinux as on AlmaLinux 10.2 (measured 9 December 2026): the agent's
        # commands run confined, and only a program in the freeze hook's folder
        # runs unconfined, once the boolean is on and a person has put it there
        self.confined = False
        self.helper = False
        self._raw = b""
        # the guest's kernel and its memory balloon's features as sysfs shows
        # them; the balloon is there unless the VM was last started with
        # balloon: 0 (Proxmox takes the device away at a power-on, not before)
        self.kernel = "5.14.0-427.el9.x86_64"
        self.balloon_features = ""
        self.booted: dict = {}           # vmid -> the balloon setting it was last started with
        self.pending: list = []          # what GET .../pending answers
        self.ignore_shutdown = False     # a guest that does not shut down when asked
        # F126: ... and does when its own systemd is asked (systemctl poweroff), unless this is set too
        self.ignore_poweroff = False
        self.acpi_off = False            # F127: an earlier move left the kernel with no ACPI program
        # a guest whose disk is busy: its agent, in a file write, leaves Proxmox's
        # ping unanswered for a while (10 December 2026). The stall starts at the
        # stall_on_write-th file write and lasts stall_for seconds.
        self.busy_until = 0.0
        self.stall_on_write, self.stall_for, self.writes = 0, 0.0, 0
        self.stall_on_exec, self.execs = 0, 0      # the same, from the n-th command once it has started
        # the qemu-guest-agent of CentOS 7 and AlmaLinux 8 as packaged: guest-exec
        # and the file calls are switched off in /etc/sysconfig/qemu-ga
        self.exec_disabled = False
        # Talos (11 December 2026): the agent answers, has no /bin/sh to start,
        # and says only the kernel of what it runs
        self.no_shell = False
        # a system with no agent, arrived: the engine's stand-in answers instead
        # (envmove/qgastand.go): {"engine": "running"|"ended", "log": text}
        self.stand_in: dict | None = None
        # F131: the arrived system's engine says it let go of the receiver's
        # disc this many seconds after the arrival; when the disc came out
        self.cd_line_after = 0.0
        self.cd_out_at = 0.0

    def frozen(self, vmid) -> bool:
        m = self.move
        if not m or m["src"] != vmid:
            return False
        dt = time.time() - m["t0"]
        return self.freeze_at < dt and (self.mode == "arrive" or dt < self.end_at)

    def tick(self) -> None:
        m = self.move
        if not m or m.get("ended"):
            return
        if time.time() - m["t0"] > self.end_at:
            m["ended"] = True
            if self.mode == "restart":
                self.boot = "22222222-2222-4222-8222-222222222222"
                m["restarted"] = True
            if self.mode == "arrive":
                self.guests[m["src"]]["status"] = "stopped"
                m["arrived"] = True
                m["arrived_at"] = time.time()
            if self.mode == "lost":
                # it arrived, told the old copy to power off, and the new VM then
                # restarted into its receiver (9 December 2026): no agent there
                self.guests[m["src"]]["status"] = "stopped"
                self.guests[m["dst"]]["started"] = m["lost_at"] = time.time()
                m["lost"] = True

    def has_agent(self, vmid) -> bool:
        g = self.guests.get(vmid)
        if not g or g["status"] != "running" or str(g["config"].get("agent", "0"))[:1] != "1":
            return False
        if self.frozen(vmid):
            return False
        m = self.move
        if m and "dst" in m and vmid == m["dst"]:
            if m.get("lost") and g.get("started", 0) > m.get("lost_at", float("inf")):
                return True                    # started from its disk since: the system answers
            return bool(m.get("arrived"))      # the receiver has no agent; the moved system has
        return True

    def run_script(self, vmid, script: str, confined: bool = False) -> tuple[int, str]:
        if script == "id -Z":
            return 0, ("system_u:system_r:virt_qemu_ga_t:s0\n" if confined
                       else "system_u:system_r:virt_qemu_ga_unconfined_t:s0\n")
        if confined and 'echo "arch=' in script:
            # read from inside the domain, every answer is false: no ip command...
            return 0, ("arch=x86_64\nkernel=6.12.0-211.el10.x86_64\nuid=0\nsnapshot=1\n"
                       "lockdown=[none] integrity confidentiality\nkernelfile=1\nmkrx=/usr/bin/dracut\n"
                       "iptool=\ngzip=/usr/bin/gzip\nos=AlmaLinux 10.2 (Lavender Lion)\n"
                       "selinux=system_u:system_r:virt_qemu_ga_t:s0\nmount=plain /dev/sda2\nroot=/dev/sda2\n"
                       "busy=0\n")
        if confined:
            self.scripts.append(script)
            return 126, "sh: /usr/local/sbin/envmove: Permission denied\n"
        if 'echo "arch=' in script:
            balloon = (f"balloon={self.balloon_features}\n"
                       if self.balloon_features and self.booted.get(int(vmid), "") != "0" else "")
            boot = (f"bootimg=/boot/initramfs-{self.kernel}.img\nbootdrv={self.bootdrv}\n"
                    if self.bootdrv is not None else "")
            return 0, (f"arch=x86_64\nkernel={self.kernel}\nuid=0\nsnapshot=1\n" + balloon + boot +
                       "lockdown=[none] integrity confidentiality\nkernelfile=1\nmkrx=/usr/bin/dracut\n"
                       "iptool=/usr/sbin/ip\ngzip=/usr/bin/gzip\nnm=/usr/bin/nmcli\nos=AlmaLinux 9.4 (Seafoam Ocelot)\n"
                       "selinux=unconfined_u:unconfined_r:unconfined_t:s0\nmount=plain /dev/sda2\nroot=/dev/sda2\n"
                       "defroute=default via 10.20.0.1 dev ens18\nbusy=0\n" + self.check_extra)
        self.scripts.append(script)
        if "90-envmap-move.conf" in script:
            # the start-up image rebuilt with the drivers `set --` names
            if self.bootadd_fail:
                return 1, f"said={self.bootadd_fail}\n"
            if self.bootadd_noop:
                return 0, ""
            names = script.split("\n", 1)[0].removeprefix("set -- ").strip("'").split()
            self.bootadds.append(names)
            self.bootdrv = " ".join(sorted(set((self.bootdrv or "").split()) | set(names)))
            return 0, ""
        if 'echo "bootimg=' in script:
            return 0, (f"bootimg=/boot/initramfs-{self.kernel}.img\n"
                       + (f"bootdrv={self.bootdrv}\n" if self.bootdrv is not None else ""))
        if script.startswith("rm -f ") and ".part*" in script:
            stem = script.split()[2].split(".part")[0]
            for k in [k for k in self.files if k.startswith(stem + ".part")]:
                del self.files[k]
            return 0, ""
        if script.startswith("cat ") and ".part*" in script:
            path = script.split()[1].split(".part")[0]
            parts = sorted(k for k in self.files if k.startswith(path + ".part"))
            self.files[path] = b"".join(self.files.pop(k) for k in parts)
            return 0, ""
        if "gzip -dc /tmp/envmove.gz" in script:
            data = gzip.decompress(self.files.get("/tmp/envmove.gz", b""))
            return 0, hashlib.sha256(data).hexdigest() + "  /usr/local/sbin/envmove\n"
        if "/sys/class/net/*/address" in script:
            return 0, "card=ens19\n"
        if script.startswith("g=/sys/firmware/acpi/interrupts/gpe01;"):
            return 0, "gpe=masked\n" if self.acpi_off else ""
        if "'send'" in script:
            self.sent.append(script)
            dst = max(i for i, g in self.guests.items() if g["config"].get("name", "").endswith("-moving"))
            self.move = {"src": vmid, "t0": time.time(), "dst": dst}
            return 0, ""
        if script == "cat /proc/sys/kernel/random/boot_id":
            return 0, self.boot + "\n"
        if script.startswith("tail -c +"):
            if self.move and self.move.get("restarted"):
                return 0, ""                      # the log went with the start before
            dt = time.time() - self.move["t0"] if self.move else 0
            lines = "".join(l + "\n" for i, l in enumerate(self.lines.splitlines())
                            if i * self.freeze_at / max(1, len(self.lines.splitlines())) <= dt)
            if self.move and self.move.get("ended") and self.mode == "thaw":
                lines += "WAITING: this system stays frozen.\nTHAWED: carrying on here\n"
            if self.move and self.move.get("ended") and self.mode == "noimage":
                # the kernel answered the image as if restored (9 December 2026):
                # the engine thaws where it was and says so (core.c, F28)
                lines += ("THAWED: carrying on here: the kernel did not take the memory image; it answered as if "
                          "this system had just been restored, which it was not\n")
            pos = int(script.split("+")[1].split()[0]) - 1
            return 0, lines[pos:]
        if "kill -0" in script and "envmove.pid" in script:
            return (1 if self.move and self.move.get("ended") else 0), ""
        if "grep -qE" in script and "receiver.s CD" in script and "/run/envmove.log" in script:
            at = (self.move or {}).get("arrived_at")
            return (0 if at and time.time() - at >= self.cd_line_after else 1), ""
        if "grep -E" in script and "/run/envmove.log" in script:
            return 0, "OLD COPY: asked to power off; it answered TAKEN\nARRIVED: thawed and running here\n"
        return 0, ""

    def route(self, m, path, p, raw, headers):
        self._raw = raw
        if path == "/cluster/ha/resources":
            return 200, self.ha
        parts = [x for x in path.split("/") if x]
        if m == "GET" and parts[-1:] == ["pending"]:
            return 200, self.pending
        if m == "POST" and parts[-2:] == ["status", "shutdown"] and self.ignore_shutdown:
            return 200, self.upid(parts[1], "qmshutdown", parts[3])
        out = super().route(m, path, p, raw, headers)
        if m == "POST" and parts[-2:] == ["status", "start"]:
            self.booted[int(parts[3])] = str(self.guests[int(parts[3])]["config"].get("balloon", ""))
        return out

    def guest(self, m, node, kind, vmid, rest, p):
        self.tick()
        g = self.guests.get(vmid)
        if rest == ["config"] and m in ("POST", "PUT") and "none,media=cdrom" in p.values() and not self.cd_out_at:
            self.cd_out_at = time.time()
        if rest and rest[0] == "agent" and rest != ["agent", "network-get-interfaces"]:
            if not self.has_agent(vmid) or time.time() < self.busy_until:
                return 500, {"data": None, "message": "QEMU guest agent is not running"}
            if rest == ["agent", "ping"]:
                return 200, {}
            si = self.stand_in
            if rest == ["agent", "info"]:
                if si is not None:
                    return 200, {"result": {"version": "envmove-standin", "envmove-engine": si["engine"],
                                            "supported_commands": []}}
                return 200, {"result": {"version": "9.2.0", "supported_commands": []}}
            if si is not None and rest == ["agent", "file-read"]:
                if p.get("file") != "/run/envmove.log":
                    return 500, {"data": None, "message": "Agent error: this system has no QEMU guest agent: "
                                                          "EnvMap Move answers in its place while its move ends, "
                                                          "and reads only its own log"}
                return 200, {"content": si["log"], "bytes-read": len(si["log"])}
            if si is not None:
                self.scripts.append(f"stand-in refused {rest[-1]}")
                return 500, {"data": None, "message": f"Agent error: this system has no QEMU guest agent: EnvMap "
                                                      f"Move answers in its place while its move ends; not guest-{rest[-1]}"}
            if self.exec_disabled and rest[1] in ("exec", "exec-status", "file-write", "file-read"):
                return 500, {"data": None, "message": f"Agent error: The command guest-{rest[1]} has been "
                                                      f"disabled for this instance"}
            if rest == ["agent", "get-osinfo"]:
                return 200, {"result": {"kernel-release": self.kernel, "machine": "x86_64"}}
            if rest == ["agent", "file-read"]:
                f = p.get("file", "")
                if f in self.files:
                    return 200, {"content": self.files[f].decode(errors="replace"), "bytes-read": len(self.files[f])}
                if f == "/bin/sh" and not self.no_shell:
                    return 200, {"content": "\x7fELF", "bytes-read": 4}
                return 500, {"data": None, "message": f"Agent error: failed to open file '{f}' (mode: 'r'): "
                                                      "No such file or directory"}
            if rest == ["agent", "file-write"]:
                self.files[p["file"]] = base64.b64decode(p["content"])
                self.writes += 1
                if self.stall_on_write and self.writes == self.stall_on_write:
                    self.busy_until = time.time() + self.stall_for
                return 200, None
            if rest == ["agent", "exec"]:
                self.pid += 1
                # what a guest user could read in /proc: the command line, kept to be checked
                self.argv_seen.append(p["command"])
                argv = urllib.parse.parse_qs(self._raw.decode()).get("command") or [p["command"]]
                prog = argv[0]
                self.progs.append(prog)
                if argv == ["systemctl", "poweroff"]:
                    self.scripts.append("systemctl poweroff")
                    if not self.ignore_poweroff:
                        self.guests[vmid]["status"] = "stopped"
                    return 200, {"pid": self.pid}
                if self.no_shell and prog == "/bin/sh":
                    # the agent says "Failed to execute child process “/bin/sh” (No such file
                    # or directory)", and Proxmox VE 9's API, which cannot pass on those
                    # quotes, answers this instead (measured on a real node, 11 December 2026)
                    return 500, {"data": None, "message": "Broken pipe"}
                if prog == HELPER and not (self.confined and self.helper):
                    # not there (or the boolean off): the agent cannot start it
                    return 500, {"data": None, "message": f"Agent error: Failed to execute child process "
                                                          f"\u201c{HELPER}\u201d (Permission denied)"}
                # a script given as input runs as the input (Pve.STDIN_RUN), else the command does
                self.runs[self.pid] = self.run_script(vmid, p.get("input-data", p["command"]),
                                                      confined=self.confined and prog != HELPER)
                self.execs += 1
                if self.stall_on_exec and self.execs == self.stall_on_exec:
                    self.busy_until = time.time() + self.stall_for
                return 200, {"pid": self.pid}
            if rest == ["agent", "exec-status"]:
                code, out = self.runs[int(p["pid"])]
                return 200, {"exited": 1, "exitcode": code, "out-data": out}
        if rest == ["config"] and m == "GET" and g:
            return 200, g["config"]
        return super().guest(m, node, kind, vmid, rest, p)
