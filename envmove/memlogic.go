package main

// Which firmware pages a receiver may hand to the moving system as memory:
// plain logic, tested on any system.

// span is a memory-map entry: [Start, End] inclusive, of a firmware type
// (1 RAM, 4 ACPI NVS).
type span struct {
	Start, End uint64
	Kind       uint32
}

// lonePages finds the single 4 KiB ACPI NVS pages that sit between two
// stretches of memory, and returns the map with each of them made part of the
// memory around it, and the pages so changed.
//
// VMware's UEFI firmware puts such a page in low memory at a place that
// depends on how the machine started: a VM started from its disk had it at
// 0xea00000, the receiver started from EnvMap's CD at 0xdef0000, 0xdf00000 or
// 0xdf10000 (real ESXi 8.0.3 hosts, 29 November 2026). Where the moving system
// has memory, the receiver had none, and the page there on the sender often
// held kernel data that cannot be moved, so whether a move could go was luck.
// The page is the firmware's, for its ACPI and runtime services, which the
// arriving system no longer calls; given to the next kernel as memory, it
// takes the system's page like any other.
func lonePages(m []span) ([]span, []span) {
	var out, changed []span
	for i := 0; i < len(m); i++ {
		r := m[i]
		if r.Kind == 4 && r.End-r.Start+1 == 4096 && i > 0 && i+1 < len(m) &&
			m[i-1].Kind == 1 && m[i+1].Kind == 1 && m[i-1].End+1 == r.Start && r.End+1 == m[i+1].Start &&
			len(out) > 0 && out[len(out)-1].Kind == 1 && out[len(out)-1].End+1 == r.Start {
			changed = append(changed, r)
			out[len(out)-1].End = m[i+1].End // the page and the memory after it join the memory before
			i++
			continue
		}
		out = append(out, r)
	}
	return out, changed
}
