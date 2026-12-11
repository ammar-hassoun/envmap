package main

// What a system that changed hypervisor still has to be told after the move,
// found on real hosts on 9 December 2026 (Proxmox to ESXi, AlmaLinux 10):
//
//   - Its start-up image holds only the old machine's disk drivers (dracut
//     builds for the hardware it ran on). The system runs after the move, and
//     its first restart on the new VM waits for ever for its root disk:
//     "dracut-initqueue: timeout, still waiting for ... root". So before
//     anything freezes, every installed kernel's start-up image is made to
//     carry the drivers of the receiver's disk controllers, and checked.
//   - The new hypervisor's guest tools never start: systemd decided at boot
//     that the machine is KVM, keeps that answer for the life of the process
//     (detect_virtualization caches it), and VMware Tools' unit asks for
//     ConditionVirtualization=vmware. EnvMap then cannot see the system arrive.
//   - The receiver's hot-plug is not the kernel's: on VMware the slots are
//     native PCIe hot-plug, granted to the kernel through ACPI _OSC at boot,
//     and the moved kernel holds KVM's answer. The transfer card then cannot
//     be taken out ("The guest operating system did not respond to a
//     hot-remove request").

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// platformOf names a hypervisor from its own signature (hvVendor), then the
// clock, then the firmware's maker. The signature comes first because it is
// what the hypervisor says of itself, and it is there when the firmware
// tables are not (a kernel started by kexec without them). The firmware's
// maker stays for a VM whose hypervisor hides itself from the processor
// (VMware's hypervisor.cpuid.v0 = FALSE).
func platformOf(hv, sysVendor string, kvm bool) string {
	switch {
	case hv == "VMwareVMware":
		return "vmware"
	case hv == "KVMKVMKVM":
		return "kvm"
	case hv == "Microsoft Hv" && !kvm:
		return "hyperv"
	case strings.Contains(sysVendor, "VMware"):
		return "vmware"
	case kvm:
		return "kvm"
	case strings.Contains(sysVendor, "Microsoft"):
		return "hyperv"
	}
	return "other"
}

// kvmClockFix says whether the receiver must write the arriving system's KVM
// clock records (the "kvm" fix, kvmfix.go). A kernel that started on KVM
// reads its time from records KVM keeps, and KVM keeps them only while the
// kernel has registered them with it. A move off KVM makes that registration
// return at once, for good (until the system restarts), so KVM never takes
// the records over again, not even back on KVM. The receiver writes them:
//   - whenever it is not KVM;
//   - whenever this system is not on KVM now: it was moved off KVM, so its
//     registration already returns at once;
//   - whenever the registration is seen to return at once, or could not be
//     looked at (regLeft): writing records KVM would have kept costs KVM's
//     own clock until the next restart, leaving stale ones stops the clock.
//
// Found on real hosts on 10 December 2026 (AlmaLinux 9, round trips Proxmox
// to ESXi and back): on the way back the target "was KVM too", so nothing was
// written, and the records still described the ESXi VM's counter. Read with
// the new VM's counter they put the clock 314 s back on one move; on another
// the new counter was 1.4 s behind the old one's last reading, the clock read
// 255 years ahead, and when the counter caught up a second later it read 818
// s again. Timekeeping does not go back: it stopped, no timer fired again,
// and the arrived system sat idle for good, its old copy frozen.
func kvmClockFix(onKVM, regLeft, targetKVM bool) bool {
	return !targetKVM || !onKVM || regLeft
}

// kvmStub is what kvmFix writes at a KVM routine's first instruction:
// xor %eax,%eax ; ret.
var kvmStub = []byte{0x31, 0xc0, 0xc3}

// stubbedEntry says whether a routine's first bytes are kvmStub, after a
// branch-tracking mark if there is one.
func stubbedEntry(b []byte) bool {
	if len(b) >= 4 && b[0] == 0xf3 && b[1] == 0x0f && b[2] == 0x1e && b[3] == 0xfa {
		b = b[4:]
	}
	return len(b) >= len(kvmStub) && string(b[:len(kvmStub)]) == string(kvmStub)
}

// F62 (10 December 2026, Ubuntu 24.04 moved running from ESXi to a Proxmox
// q35 VM): the hot-plug answerer is a copy of this program, and it was
// written to /run, which the initramfs of Ubuntu and Debian mounts noexec.
// systemd-run refused it ("Permission denied"), the plain start was refused
// the same way, nobody answered QEMU, and Proxmox's removal of the transfer
// card ended "still busy in guest?" four times, leaving the card in the VM.
// The EL guests used until then mount /run without noexec, so no run showed
// it. A program is written only where a program may run: the first of these
// whose mount does not carry noexec, and there in a directory of its own
// that only root can enter (/dev/shm and /tmp are open to every user, and a
// name fixed in advance there can be planted). Memory filesystems come
// first: what is written there is gone at the next restart.
var execDirs = []string{"/run", "/dev/shm", "/tmp", "/var/tmp"}

// execCandidates keeps, in order, the directories whose mount lets a program
// run; one that cannot be asked about is left out.
func execCandidates(dirs []string, noexec func(string) (bool, error)) []string {
	var out []string
	for _, d := range dirs {
		if ne, err := noexec(d); err == nil && !ne {
			out = append(out, d)
		}
	}
	return out
}

// toolUnits are the services that make a hypervisor see its guest, in the
// order they are started (VMware's authentication service before its tools,
// which require it). Names differ between distributions; those not installed
// are skipped.
func toolUnits(platform string) []string {
	switch platform {
	case "vmware":
		return []string{"vgauthd.service", "VGAuthService.service", "vgauth.service", "vmtoolsd.service", "open-vm-tools.service"}
	case "kvm":
		return []string{"qemu-guest-agent.service", "qemu-ga.service"}
	}
	return nil
}

// toolsDropIn lifts a unit's conditions until the next restart (a file in
// /run). An empty Condition assignment clears every condition of the unit;
// the guest tools' only one is the hypervisor they belong to, which this
// engine has just established itself. After a restart systemd asks afresh
// and the unit's own file decides again.
const toolsDropIn = "# EnvMap Move: this system moved here while running; systemd still holds the old\n" +
	"# machine's answer to ConditionVirtualization until it restarts.\n" +
	"[Unit]\nConditionVirtualization=\n"

// storageAliases keeps, from the receiver's device names, those of disk
// controllers: PCI class 01, and virtio's block and SCSI kinds (the virtio
// PCI device itself only names the transport).
func storageAliases(aliases []string) []string {
	var out []string
	for _, a := range aliases {
		switch {
		case strings.HasPrefix(a, "pci:") && strings.Contains(a, "bc01"):
			out = append(out, a)
		case strings.HasPrefix(a, "virtio:d00000002v") || strings.HasPrefix(a, "virtio:d00000008v"):
			out = append(out, a)
		}
	}
	return out
}

// moduleBase is a module's name as the loader compares it, from a path in an
// image or in modules.builtin: no directory, no .ko and compression suffix,
// dashes as underscores.
func moduleBase(p string) string {
	b := filepath.Base(strings.TrimSpace(p))
	if i := strings.Index(b, ".ko"); i >= 0 {
		b = b[:i]
	}
	return strings.ReplaceAll(b, "-", "_")
}

// builtinSet reads modules.builtin.
func builtinSet(text string) map[string]bool {
	out := map[string]bool{}
	for _, l := range strings.Split(text, "\n") {
		if strings.TrimSpace(l) != "" {
			out[moduleBase(l)] = true
		}
	}
	return out
}

// imageLacks says which of the modules an image's listing does not hold. The
// listing is what lsinitrd or lsinitramfs print: one path per line, maybe
// with ls -l columns before it.
func imageLacks(need []string, listing string) []string {
	have := map[string]bool{}
	for _, l := range strings.Split(listing, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		p := f[len(f)-1]
		if strings.Contains(p, ".ko") {
			have[moduleBase(p)] = true
		}
	}
	var out []string
	for _, m := range need {
		if !have[strings.ReplaceAll(m, "-", "_")] {
			out = append(out, m)
		}
	}
	return out
}

// lsinitrdImage is the image file lsinitrd says it read ("Image: PATH: 40M").
func lsinitrdImage(out string) string {
	for _, l := range strings.Split(out, "\n") {
		if p, ok := strings.CutPrefix(strings.TrimSpace(l), "Image: "); ok {
			if i := strings.LastIndex(p, ": "); i > 0 {
				p = p[:i]
			}
			return p
		}
	}
	return ""
}

// initramfsHook is an initramfs-tools hook that puts the modules into every
// image built from now on, without loading them at start (udev loads a driver
// when its device is there). Debian builds with MODULES=most, which already
// carries every disk driver; this is for systems set to MODULES=dep.
func initramfsHook(mods []string) string {
	m := append([]string(nil), mods...)
	sort.Strings(m)
	return "#!/bin/sh\n# EnvMap Move: the disk drivers of the machine this system moved to.\n" +
		"PREREQ=\"\"\nprereqs() { echo \"$PREREQ\"; }\ncase $1 in prereqs) prereqs; exit 0;; esac\n" +
		". /usr/share/initramfs-tools/hook-functions\n" +
		"for m in " + strings.Join(m, " ") + "; do manual_add_modules \"$m\"; done\n"
}

// uniq keeps the first of each name.
func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// agentPort is the QEMU guest agent's channel. On arrival it comes back with
// the devices and udev names it a moment later: looked at once, it was
// missing on a VM that had it (10 December 2026, ESXi to Proxmox: the agent
// started 23 s after the thaw), and the step said "no guest agent channel" and
// skipped the case it is for, a unit waiting on a condition this step lifts.
const agentPort = "/dev/virtio-ports/org.qemu.guest_agent.0"

const agentPortWait = 30 * time.Second

// appears waits up to limit for path to exist.
func appears(path string, limit, every time.Duration) bool {
	end := time.Now().Add(limit)
	for {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		if !time.Now().Before(end) {
			return false
		}
		time.Sleep(every)
	}
}

// unitProp is one property of a systemd unit, as `systemctl show -p NAME`
// prints it ("NAME=value"). Not `--value`: systemd 219 (CentOS 7, RHEL 7)
// has no such option, and on 10 December 2026 (M025b) the mount hold read
// "systemctl: unrecognized option '--value'" as a unit's state and stopped
// the move.
func unitProp(run func(args ...string) (string, error), unit, name string) string {
	out, _ := run("show", "-p", name, unit)
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), name+"="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
