package main

// F105. Pages in use that the kernel leaves out of its own memory image.
//
// A kernel before Linux 6.15 marks as "not to be saved" every page that two
// neighbouring entries of its memory map share when the line between them is
// not on a page boundary (e820__register_nosave_regions, fixed upstream in
// April 2025 and not in Red Hat 8's 4.18). Boot data draws such lines: under
// UEFI the kernel's own start-up code passes the PCI cards' option ROMs on as
// setup_data, each a block of memory starting and ending mid-page, whatever
// the firmware or the hypervisor. Those pages stay memory, and
// the kernel puts its own early records right after the blocks: on an
// AlmaLinux 8 guest on Proxmox the per-processor allocator's chunk records
// (pcpu_first_chunk, 0x7a1c2d00) shared a page with the end of a ROM.
//
// Restored on the same machine, such a page usually still holds what it held,
// because the kernel that restores is that same kernel, booted the same way.
// Restored on another machine it holds whatever the receiver put there. Every
// running move of that guest from Proxmox to ESXi failed after it arrived
// (five runs, 10 December 2026, M026j-M026o): an oops in free_percpu when an
// interrupt's record was released, or the new VM simply resetting.
//
// Nothing in user space can read those pages: /proc/kcore maps only whole
// pages of one "System RAM" entry, and /dev/mem refuses memory. The kernel can,
// so a return probe on swsusp_save reads them, 64 values to an event, right
// after the kernel has copied everything else for the image, and the frozen
// part puts them into the image itself (core.c, carryparse and carrymerge).

import (
	"bufio"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	carryGroup    = "envmove" // the probe events' group
	carryInstance = "envmove-carry"
	carryFn       = "swsusp_save" // returns right after the image's pages were copied
	carryPerEvent = 64            // values per event: well under the kernel's 128 and its 4 KiB command
	carryMaxPages = 64            // core.c's carrypfn[]
)

// splitPages lists the page frames that lie wholly in memory but in more than
// one "System RAM" entry of /proc/iomem: the pages a kernel with the fault
// above leaves out of its image. Only the top level of /proc/iomem counts;
// "Kernel code" and the like are inside an entry, not entries of their own.
func splitPages(iomem string) []uint64 {
	type span struct{ start, end uint64 }
	var ram []span
	sc := bufio.NewScanner(strings.NewReader(iomem))
	for sc.Scan() {
		l := sc.Text()
		if l == "" || l[0] == ' ' {
			continue
		}
		rng, name, ok := strings.Cut(l, " : ")
		if !ok || strings.TrimSpace(name) != "System RAM" {
			continue
		}
		a, b, ok := strings.Cut(strings.TrimSpace(rng), "-")
		if !ok {
			continue
		}
		s, e1 := strconv.ParseUint(a, 16, 64)
		e, e2 := strconv.ParseUint(b, 16, 64)
		if e1 != nil || e2 != nil || e < s {
			continue
		}
		ram = append(ram, span{s, e})
	}
	sort.Slice(ram, func(i, j int) bool { return ram[i].start < ram[j].start })
	seen := map[uint64]bool{}
	var out []uint64
	for i := 0; i < len(ram); {
		// one run of entries that follow each other with no gap
		j, end := i, ram[i].end
		for j+1 < len(ram) && ram[j+1].start == end+1 {
			j++
			end = ram[j].end
		}
		for k := i + 1; k <= j; k++ {
			b := ram[k].start
			if b%framePage == 0 {
				continue
			}
			pfn := b / framePage
			if pfn*framePage >= ram[i].start && pfn*framePage+framePage-1 <= end && !seen[pfn] {
				seen[pfn] = true
				out = append(out, pfn)
			}
		}
		i = j + 1
	}
	sort.Slice(out, func(a, b int) bool { return out[a] < out[b] })
	return out
}

// carryEvent is the name of the event that reads values from byte part*512 of
// the n-th page to carry.
func carryEvent(n, part int) string { return fmt.Sprintf("c%d_%d", n, part) }

// carryProbes are the lines for kprobe_events that read the pages: eight
// return probes on swsusp_save per page, each reading 64 values at the page's
// address in the kernel's map of physical memory. hex says whether the kernel
// knows the x64 type (it printed u64 in decimal before Linux 4.20).
func carryProbes(pfns []uint64, pageOffset uint64, hex bool) []string {
	typ := "u64"
	if hex {
		typ = "x64"
	}
	var out []string
	for n, pfn := range pfns {
		for part := 0; part < framePage/(carryPerEvent*8); part++ {
			var b strings.Builder
			fmt.Fprintf(&b, "r:%s/%s %s", carryGroup, carryEvent(n, part), carryFn)
			at := pageOffset + pfn*framePage + uint64(part*carryPerEvent*8)
			for k := 0; k < carryPerEvent; k++ {
				fmt.Fprintf(&b, " a%d=@0x%x:%s", k, at+uint64(k*8), typ)
			}
			out = append(out, b.String())
		}
	}
	return out
}
