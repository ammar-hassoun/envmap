package main

// KVM inside the moving system, and the processors it can cost (found on a
// real host on 9 December 2026, Proxmox to ESXi, AlmaLinux 10).
//
// A system that has kvm_intel loaded set up its processors' virtualization
// when it started (6.12 does it at load), and checks every processor brought
// up later against what it found then. After a move the processors are
// another hypervisor's, their virtualization features differ ("Inconsistent
// VMCS config on CPU 0"), and the kernel refuses to bring up a processor that
// KVM cannot set up: the moved system came back on one of its two processors
// ("Error taking CPU1 up: -5"), with nothing said. The CPU's own online file
// then still reads 1, and the kernel refuses to take its last processor down,
// so the only way back up is its hotplug target.
//
// So KVM is let go of for the move when nothing uses it, and loaded again
// afterwards, where it sets itself up for the processors it then finds; a
// system that runs virtual machines of its own is refused before anything
// freezes. And whatever the cause, a processor that was online before the
// freeze and is not after it is brought up again, or said.

import (
	"sort"
	"strconv"
	"strings"
)

// kvmVendors are the modules that hold the processors' virtualization set-up.
var kvmVendors = []string{"kvm_intel", "kvm_amd"}

// virtOffered says whether this processor offers the virtualization a KVM
// vendor module needs: VMX for Intel (CPUID 1, ECX bit 5), SVM for AMD
// (CPUID 0x80000001, ECX bit 2).
func virtOffered(module string, ecx1, ecx81 uint32) bool {
	switch module {
	case "kvm_intel":
		return ecx1&(1<<5) != 0
	case "kvm_amd":
		return ecx81&(1<<2) != 0
	}
	return false
}

// cpuList reads the kernel's list of processors ("0-3,5").
func cpuList(s string) map[int]bool {
	out := map[int]bool{}
	for _, part := range strings.Split(strings.TrimSpace(s), ",") {
		if part == "" {
			continue
		}
		lo, hi, rng := strings.Cut(part, "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			continue
		}
		b := a
		if rng {
			if b, err = strconv.Atoi(hi); err != nil || b < a {
				continue
			}
		}
		for i := a; i <= b; i++ {
			out[i] = true
		}
	}
	return out
}

// cpusMissing are the processors online before and not after, in order.
func cpusMissing(before, after string) []int {
	now := cpuList(after)
	var out []int
	for c := range cpuList(before) {
		if !now[c] {
			out = append(out, c)
		}
	}
	sort.Ints(out)
	return out
}

// onlineState is the number of the hotplug state "online" in the kernel's
// list (/sys/devices/system/cpu/hotplug/states, "235: online").
func onlineState(states string) (int, bool) {
	for _, l := range strings.Split(states, "\n") {
		n, name, ok := strings.Cut(l, ":")
		if ok && strings.TrimSpace(name) == "online" {
			if v, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
				return v, true
			}
		}
	}
	return 0, false
}
