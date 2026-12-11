package main

// Which of the sender's processor flags the receiving machine must offer.
//
// A running system keeps using every instruction set its processor showed it
// at boot, so a flag missing here is normally a refusal. Four flags are not
// instruction sets: they only say how far the kernel may trust the
// time-stamp counter (it keeps a constant rate, it does not stop in sleep
// states, the hypervisor vouches for it, its rate is known without
// measuring). VMware gives its guests all four; Proxmox's KVM by default
// offers none of nonstop_tsc and tsc_reliable. Found on 1 December 2026 with
// the first move from a real ESXi host to Proxmox: every running VM from ESXi
// was refused for them, where the lab, whose "ESXi-shaped" guests were not
// really on VMware, never showed them.
//
// What those flags stand for is still needed: the running kernel measured the
// counter's rate once, at boot, and its clock, its timers (TSC-deadline mode)
// and its scheduler clock all run on that number. The counter restarting on
// the new machine is ordinary (it does on every resume from hibernation, and
// the kernel's resume path handles it); a different RATE is not, because
// nothing measures it again. So a missing clock flag is accepted only when the
// two counters run at the same rate, within what NTP can slew.

import (
	"fmt"
	"strings"
)

var clockFlags = map[string]bool{
	"constant_tsc":   true,
	"nonstop_tsc":    true,
	"tsc_reliable":   true,
	"tsc_known_freq": true,
}

// notNeeded are flags a running system keeps working without, each with what
// it costs, which the verdict says. Two kinds, both found on 9 December 2026
// moving a Proxmox VM to ESXi (the only two flags its guest had that an ESXi
// guest on the target host lacked):
//
// A switch a process may ask the kernel for. cpuid_fault lets a process have CPUID trap
// (arch_prctl ARCH_SET_CPUID: a record-and-replay debugger such as rr). KVM
// emulates it for every guest and VMware for none, so every running system
// from Proxmox was refused by an ESXi receiver for it (9 December 2026). Here
// a process that turned it on runs on with CPUID allowed, and the kernel's
// first write of that switch on this processor is a warning it survives
// (an unchecked MSR write is caught and reported), not a crash. The verdict
// says so; it does not refuse the system for it.
//
// A choice the kernel made at boot. pti (kaiser on older backports) says the
// kernel isolates its page tables from user space, a Meltdown defence it
// turns on when it believes the processor needs it (QEMU's named processor
// types do not say they are immune). It is no instruction: the moved kernel
// keeps doing it on any x86-64 processor, which costs a little speed and
// protects as before.
var notNeeded = map[string]string{
	"cpuid_fault": "a process that made CPUID trap (a record-and-replay debugger such as rr) runs on with it allowed",
	"pti":         "the kernel keeps isolating its page tables (a Meltdown defence it chose at boot), which works here and costs a little speed",
	"kaiser":      "the kernel keeps isolating its page tables (a Meltdown defence it chose at boot), which works here and costs a little speed",
}

// tscTolerancePPM is how far apart the two counter rates may be: the most an
// NTP client slews a clock (500 ppm), so a running system's time can still be
// kept right.
const tscTolerancePPM = 500

// flagVerdict is the receiver's line about the processor, and whether the
// system may come here. sent is the sender's flags, mine this machine's;
// sentHz and myHz are the two counters' rates (0 when one could not be read).
func flagVerdict(sent []string, mine map[string]bool, sentHz, myHz uint64) (string, bool) {
	var missing, clock, control []string
	for _, f := range sent {
		switch {
		case mine[f]:
		case clockFlags[f]:
			clock = append(clock, f)
		case notNeeded[f] != "":
			control = append(control, f+": "+notNeeded[f])
		default:
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		return "processor: the sender uses features this machine does not offer: " + strings.Join(missing, " "), false
	}
	lost := ""
	if len(control) > 0 {
		lost = "; not offered here, and not needed to run: " + strings.Join(control, "; ")
	}
	if len(clock) == 0 {
		return fmt.Sprintf("processor: all %d features the sender sees are offered here", len(sent)-len(control)) + lost, true
	}
	trust := strings.Join(clock, " ")
	if sentHz == 0 || myHz == 0 {
		return "processor: the time-stamp counter's rate could not be read on both sides, and this machine does not offer " +
			trust + ": the running system's clock and timers could run at the wrong rate here", false
	}
	ppm := ppmApart(sentHz, myHz)
	if ppm > tscTolerancePPM {
		return fmt.Sprintf("processor: the time-stamp counter runs at %.3f MHz on the sender and %.3f MHz here (%d ppm apart): "+
			"the running system measured that rate once, at boot, so its clock and timers would run wrong here",
			float64(sentHz)/1e6, float64(myHz)/1e6, ppm), false
	}
	return fmt.Sprintf("processor: every feature the sender uses is offered here; %s only say how the time-stamp counter "+
		"may be trusted, and it runs at the same rate on both sides (%.3f and %.3f MHz, %d ppm apart)",
		trust, float64(sentHz)/1e6, float64(myHz)/1e6, ppm) + lost, true
}

func ppmApart(a, b uint64) uint64 {
	if a < b {
		a, b = b, a
	}
	return (a - b) * 1_000_000 / b
}
