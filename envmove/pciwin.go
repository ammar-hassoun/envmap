//go:build linux

package main

// The moving kernel's device windows, and memory on the new machine (found on
// a real host on 9 December 2026, F31: AlmaLinux 10.2 started on a 2 GiB
// Proxmox VM, moved to ESXi and back to Proxmox).
//
// A kernel keeps the PCI windows the machine it started on declared (ACPI's
// root-bus resources): devices get addresses inside them for as long as it
// runs. On arrival it looks at the new machine's devices again and gives
// addresses to those it does not know, from those old windows. This system
// started on Proxmox with 2 GiB, so its window began at 0x80000000. The new
// Proxmox VM had 256 MiB more memory (room for its firmware), so memory ran
// to 0x8fffffff there: the SATA controller's registers were given
// 0x8230a000, which is memory on that machine, the driver read memory as
// registers, and the kernel crashed in ahci_save_initial_config. A device
// written to there would have written the machine's memory instead.
//
// A kernel gives out only what nothing in its tree holds, and every entry of
// its own firmware map is held there (as memory, reserved or ACPI), whatever
// the windows say: VMware's firmware declares one window over the whole
// address space. So what is exposed is a window, less the kernel's own map,
// where the new machine has memory. That is exactly memory the new machine has
// and the moving system's own machine did not: extra memory given to the new
// VM below 4 GiB is exposed for every kernel, wherever it started, and a
// kernel cannot be told of it at run time (no memory probe on EL10).
//
// So the sender tells the receiver its windows, and the receiver refuses,
// before anything freezes, a window that exposes memory here. What counts as
// memory is what a virtual machine backs with memory: below 4 GiB the unbroken
// run of firmware-map entries from 1 MiB up (the firmware's own reserved
// block at its top is memory too), and above 4 GiB its memory entries. An
// address that is neither (ESXi leaves 0x80000000-0xbfffffff to nothing for a
// 2 GiB VM) works as device space, and moves through it worked.

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

var iomemPath = "/proc/iomem"

// pciWindows reads the memory windows of the PCI root buses from /proc/iomem's
// top level ("80000000-dfffffff : PCI Bus 0000:00"). Nothing when they cannot
// be read: an unprivileged reader sees every address as 0, and then nothing is
// claimed.
func pciWindows(iomem string) []region {
	var out []region
	for _, l := range strings.Split(iomem, "\n") {
		if l == "" || l[0] == ' ' {
			continue // nested entries are inside a window, or memory
		}
		rng, name, ok := strings.Cut(l, " : ")
		if !ok || !strings.HasPrefix(name, "PCI Bus ") {
			continue
		}
		var r region
		if _, err := fmt.Sscanf(rng, "%x-%x", &r.Start, &r.End); err != nil || r.End <= r.Start {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

func readPCIWindows() []region {
	b, err := os.ReadFile(iomemPath)
	if err != nil {
		return nil
	}
	return pciWindows(string(b))
}

// backedByMemory is what this machine backs with memory, from its firmware
// map: below 4 GiB the entries that follow one another without a gap from
// 1 MiB up, whatever their kind; above it the memory, ACPI and persistent
// memory entries.
func backedByMemory(m []region) []region {
	s := append([]region(nil), m...)
	sort.Slice(s, func(i, j int) bool { return s[i].Start < s[j].Start })
	var out []region
	run := region{Start: 0x100000, End: 0x100000 - 1, Type: 1}
	for _, r := range s {
		if r.End < run.Start || r.Start >= 1<<32 {
			continue
		}
		if r.Start > run.End+1 {
			break
		}
		if r.End > run.End {
			run.End = r.End
		}
	}
	if run.End >= run.Start {
		if run.End >= 1<<32 {
			run.End = 1<<32 - 1
		}
		out = append(out, run)
	}
	for _, r := range s {
		if r.End >= 1<<32 && (r.Type == 1 || r.Type == 3 || r.Type == 4 || r.Type == 7 || r.Type == 12) {
			out = append(out, region{max(r.Start, 1<<32), r.End, r.Type})
		}
	}
	return out
}

// windowsOnMemory are the places the moving kernel may give a device that are
// memory on this machine: its windows, less its own firmware map (own), where
// this machine's firmware map (here) has memory.
func windowsOnMemory(windows, own, here []region) []region {
	var out []region
	for _, w := range windows {
		for _, m := range backedByMemory(here) {
			if s, e := max(w.Start, m.Start), min(w.End, m.End); s <= e {
				out = append(out, without([]region{{s, e, 1}}, own)...) // without cuts what is marked memory
			}
		}
	}
	return out
}

// formatWindows / parseWindows carry the windows in the hello ("start-end,…").
func formatWindows(ws []region) string {
	parts := make([]string, len(ws))
	for i, w := range ws {
		parts[i] = fmt.Sprintf("%x-%x", w.Start, w.End)
	}
	return strings.Join(parts, ",")
}

func parseWindows(s string) ([]region, error) {
	var out []region
	if s == "" {
		return nil, nil
	}
	for _, p := range strings.Split(s, ",") {
		var r region
		if _, err := fmt.Sscanf(p, "%x-%x", &r.Start, &r.End); err != nil || r.End < r.Start {
			return nil, fmt.Errorf("bad window %q", p)
		}
		out = append(out, r)
	}
	if len(out) > 64 {
		return nil, fmt.Errorf("%d windows, more than any machine has", len(out))
	}
	return out, nil
}
