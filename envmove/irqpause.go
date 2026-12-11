package main

// irqbalance held still for the move (F134): plain logic, tested on any system.

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// irqBalancers is the process ids of every irqbalance under procRoot (/proc).
//
// Found on 11 December 2026 (F134, GF14b): CentOS 7 (3.10.0-1160) moving
// between two ESXi hosts while it ran stopped as its kernel took its second
// processor down for the freeze: "BUG: unable to handle kernel NULL pointer
// dereference at 0000000000000040", in check_irq_vectors_for_cpu_disable,
// for vector 0x94 of interrupt 57, which was ens160-rxtx-1 of the network
// card the move had let go of a moment before. kdump caught it and the system
// started afresh where it was. An interrupt moved to another processor stays
// in its old processor's vector table until that processor has cleaned it
// up; freed in between, as letting go of its device frees it, the old entry
// names an interrupt that no longer exists, and that kernel reads it without
// asking (Linux 4.1 asks: d97eb8966c91, "x86/irq: Check for valid irq
// descriptor in check_irq_vectors_for_cpu_disable()"; this kernel does not).
// What moves interrupts between processors on a running system is
// irqbalance; the same move again, a few minutes later, went through (GF14c).
// So irqbalance is held still (SIGSTOP) from before the devices are let go of
// until the system runs again, here or there: no interrupt is on its way to
// another processor when its device lets it go.
func irqBalancers(procRoot string) []int {
	var out []int
	ents, _ := os.ReadDir(procRoot)
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "comm")); err == nil &&
			strings.TrimSpace(string(b)) == "irqbalance" {
			out = append(out, pid)
		}
	}
	return out
}
