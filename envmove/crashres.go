package main

import (
	"fmt"
	"strconv"
	"strings"
)

// The crash kernel's reservation (kdump) and memory the receiver does not
// have (F38). The kernel reserves it at start-up from the top of the memory
// below 4 GiB down, which is exactly where a different firmware keeps memory
// for itself: an EL10 system started on ESXi with 2 GiB reserved
// 0x6f000000-0x7effffff, and Proxmox's OVMF keeps 0x7c000000-0x7fffffff (M006b,
// 10 December 2026). Those pages can never be taken out of use one by one
// (the kernel answers "input/output error"), so the move stopped. The kernel
// gives back the END of a reservation (/sys/kernel/kexec_crash_size, with the
// crash kernel unloaded), so the reservation is cut to end below the first
// page the receiver lacks, and the crash kernel is loaded again there.

// crashRegionsIn reads the crash kernel's reservations out of /proc/iomem, in
// address order: one, or the one below 4 GiB and the main one with
// crashkernel=...,high.
func crashRegionsIn(iomem string) []span {
	var out []span
	for _, l := range strings.Split(iomem, "\n") {
		r, name, ok := strings.Cut(strings.TrimSpace(l), " : ")
		if !ok || name != "Crash kernel" {
			continue
		}
		s, e, ok := strings.Cut(r, "-")
		a, err1 := strconv.ParseUint(s, 16, 64)
		b, err2 := strconv.ParseUint(e, 16, 64)
		if !ok || err1 != nil || err2 != nil || b < a || (a == 0 && b == 0) {
			continue
		}
		out = append(out, span{a, b, 0})
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Start < out[j-1].Start; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// crashShrink is the size to write to /sys/kernel/kexec_crash_size so that no
// reservation holds a page of gaps, and whether one must be written at all.
// regions are as crashRegionsIn gives them; reported is what that file says
// now. A newer kernel counts both reservations and gives back the main one's
// end first, then, once the main one is gone, the low one's end; an older one
// counts and shrinks only the main one.
func crashShrink(regions []span, reported uint64, gaps []span) (uint64, bool, error) {
	if len(regions) == 0 || len(regions) > 2 {
		return 0, false, nil
	}
	size := func(r span) uint64 { return r.End - r.Start + 1 }
	keep := func(r span) uint64 { // what of r lies below its first page in gaps
		k := size(r)
		for _, g := range gaps {
			if g.End >= r.Start && g.Start <= r.End {
				k = min(k, (max(g.Start, r.Start)-r.Start)&^0xfff)
			}
		}
		return k
	}
	main := regions[len(regions)-1]
	var low span
	hasLow := len(regions) == 2
	if hasLow {
		low = regions[0]
	}
	km := keep(main)
	switch {
	case hasLow && keep(low) < size(low):
		if reported != size(main)+size(low) {
			return 0, false, fmt.Errorf("the crash kernel's low reservation %#x-%#x holds memory the receiver does not have, and this kernel gives back only the end of its main one", low.Start, low.End)
		}
		return keep(low), true, nil // the main one goes, the low one ends below the gap
	case km < size(main):
		if hasLow && reported == size(main)+size(low) {
			return size(low) + km, true, nil
		}
		if reported != size(main) {
			return 0, false, fmt.Errorf("the kernel says its crash reservation is %d bytes, and %#x-%#x was read", reported, main.Start, main.End)
		}
		return km, true, nil
	}
	return 0, false, nil
}

// crashSaid is what the move says it did to the reservation.
func crashSaid(before, after []span, gaps []span, size uint64) string {
	var b []string
	for _, r := range before {
		b = append(b, fmt.Sprintf("%#x-%#x", r.Start, r.End))
	}
	var g []string
	for _, x := range gaps {
		for _, r := range before {
			if x.End >= r.Start && x.Start <= r.End {
				g = append(g, fmt.Sprintf("%#x-%#x", max(x.Start, r.Start), min(x.End, r.End)))
			}
		}
	}
	s := fmt.Sprintf("kdump: the crash kernel's reservation %s holds memory the receiver does not have (%s)", strings.Join(b, ", "), strings.Join(g, ", "))
	if size == 0 || len(after) == 0 {
		return s + "; the receiver has no memory where it starts, so it is given up: kdump stays off until the system next restarts"
	}
	var a []string
	for _, r := range after {
		a = append(a, fmt.Sprintf("%#x-%#x", r.Start, r.End))
	}
	return s + fmt.Sprintf("; it now ends below that, %d MiB at %s, and keeps so until the system next restarts", size>>20, strings.Join(a, ", "))
}
