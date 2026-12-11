package main

// Which firmware pages a receiver may hand to the moving system as memory,
// and which of the sender's firmware memory goes along: plain logic, tested on
// any system.

import (
	"fmt"
	"sort"
	"strings"
)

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

// firmwareFor gives the moving system, as memory, the firmware's own pages on
// this machine that it uses as memory itself: m is this machine's map, need
// the sender's memory (kind 1) below 4 GiB. It returns the new map and the
// stretches given.
//
// Found on 1 December 2026, moving from a real ESXi 8.0.3 host to Proxmox:
// OVMF keeps 0x30000-0x4ffff, 0x9f000 and 0x812000 for itself, where VMware's
// firmware leaves memory, and a kernel will not let go of anything in its
// first megabyte (it keeps it for itself since Linux 5.13), so taking those
// pages out of use on the sender failed. They are the firmware's, for its
// ACPI and runtime services and its own start-up, which the arriving system
// no longer calls (acpioff, efioff); given to it as memory, it takes them like
// any other page, as lonePages does on VMware.
//
// Only firmware memory is given (reserved, ACPI tables, ACPI NVS), and only
// where a virtual machine always has memory behind it: below the legacy video
// window at 0xa0000, and from 1 MiB to the end of this machine's own memory
// below 4 GiB. A device window is never memory, whatever the sender had
// there, and the receiver still refuses the system for it.
//
// A receiver started by a BIOS (efi false) also gives the firmware's block
// right after that memory (biosBlock). Found on 10 December 2026 (F68), Debian
// 12 from an ESXi BIOS VM to a Proxmox one (SeaBIOS, q35, 2 GiB): SeaBIOS keeps
// 0x7ffdc000-0x7fffffff for its tables, memory behind it, and the sender's
// earliest kernel memory there could not be taken out of use (EIO): the move
// was refused before anything froze. Never under UEFI: OVMF's block at the top
// is SMM's (TSEG), which nothing outside SMM can write; the new VM's added
// memory (F39, moveside.PVE_FIRMWARE_ROOM_MB) is what answers there.
func firmwareFor(m []span, need []span, efi bool) ([]span, []span) {
	var top uint64
	for _, r := range m {
		if r.Kind == 1 && r.Start < 1<<32 && r.End > top {
			top = r.End
		}
	}
	if s, e := biosBlock(m); !efi && e > s {
		top = e
	}
	windows := []span{{0x1000, 0x9ffff, 0}, {0x100000, top, 0}}
	var give []span
	for _, r := range m {
		if r.Kind != 2 && r.Kind != 3 && r.Kind != 4 {
			continue
		}
		for _, n := range need {
			if n.Kind != 1 {
				continue
			}
			for _, w := range windows {
				s, e := max(r.Start, n.Start, w.Start), min(r.End, n.End, w.End)
				if s <= e && w.End > w.Start {
					give = append(give, span{s &^ 0xfff, e | 0xfff, 1})
				}
			}
		}
	}
	if len(give) == 0 {
		return m, nil
	}
	return giveAsMemory(m, give)
}

// giveAsMemory turns the stretches give, of the firmware's kinds in m
// (reserved, ACPI tables, ACPI NVS), into memory, and returns the new map and
// the stretches given.
func giveAsMemory(m []span, give []span) ([]span, []span) {
	var out []span
	for _, r := range m {
		pieces := []span{r}
		if r.Kind == 2 || r.Kind == 3 || r.Kind == 4 {
			for _, g := range give {
				var next []span
				for _, p := range pieces {
					if p.Kind != r.Kind || g.End < p.Start || g.Start > p.End {
						next = append(next, p)
						continue
					}
					s, e := max(p.Start, g.Start), min(p.End, g.End)
					if p.Start < s {
						next = append(next, span{p.Start, s - 1, p.Kind})
					}
					next = append(next, span{s, e, 1})
					if e < p.End {
						next = append(next, span{e + 1, p.End, p.Kind})
					}
				}
				pieces = next
			}
		}
		out = append(out, pieces...)
	}
	// memory next to memory is one stretch: the next kernel's map holds at most 128
	var merged []span
	for _, r := range out {
		if n := len(merged); n > 0 && merged[n-1].Kind == 1 && r.Kind == 1 && merged[n-1].End+1 == r.Start {
			merged[n-1].End = r.End
			continue
		}
		merged = append(merged, r)
	}
	var given []span
	for _, r := range out {
		for _, o := range m {
			if r.Kind == 1 && o.Kind != 1 && r.Start >= o.Start && r.End <= o.End {
				given = append(given, r)
			}
		}
	}
	return merged, given
}

// acpiGiven says whether a stretch given to the moving system (firmwareFor)
// held this machine's ACPI tables or ACPI NVS. The next kernel then cannot
// load the ACPI namespace ("AE_NO_ACPI_TABLES": the pages are memory in its
// map, and a kernel does not map memory as firmware), and a kernel that uses
// ACPI asks the namespace, and nothing else, for its PCI root bridges: it
// found no device at all, so no network card (VMware's tables at 0xfbf1000,
// inside a Proxmox system's memory, 9 December 2026). Told this, the receiver
// starts the next kernel with pci=noacpi, which scans the bus from its root.
// withoutACPI is the next kernel's command line once this machine's ACPI
// tables are given to the moving system (acpiGiven), with what to say:
//   - pci=noacpi: it finds its PCI devices by scanning the bus from its root.
//   - maxcpus=1 (F64): Linux takes pci=noacpi for acpi_noirq as well, so it
//     never reads the IO-APIC from the tables and routes interrupts through
//     the PIC. On more than one processor that is a shape Linux rarely runs:
//     AlmaLinux 8.9 (4.18) stopped in it on Proxmox VE 9 (10 December 2026,
//     "kernel BUG at arch/x86/kernel/apic/vector.c:174" while virtio_scsi
//     asked for its first MSI-X vector, given 0x30: the second processor holds
//     the PIC's vectors 0x30-0x3f while its allocator counts them free).
//     Debian 12, Ubuntu 24.04 and EL10 got past it. A receiver needs one
//     processor; the moving system starts its others itself when it resumes,
//     as after any hibernation (and cpusBack, kvm_linux.go, if one is late).
func withoutACPI(cmdline string) (string, []string) {
	var said []string
	if !cmdlineHas(cmdline, "pci=noacpi") {
		cmdline += " pci=noacpi"
		said = append(said, "the next kernel scans the PCI bus itself: this machine's ACPI tables are given to the moving system as memory")
	}
	if !cmdlineHas(cmdline, "maxcpus=1") {
		cmdline += " maxcpus=1"
		said = append(said, "the next kernel receives on one processor: without ACPI it has no IO-APIC, and more than one "+
			"processor without one stopped an older kernel; the moving system starts its others itself")
	}
	return cmdline, said
}

// cmdlineHas says whether a kernel reads w from its command line: a word
// anywhere, and for maxcpus= the last one, which is the one a kernel keeps.
func cmdlineHas(cmdline, w string) bool {
	f := strings.Fields(cmdline)
	if strings.HasPrefix(w, "maxcpus=") {
		for i := len(f) - 1; i >= 0; i-- {
			if strings.HasPrefix(f[i], "maxcpus=") {
				return f[i] == w
			}
		}
		return false
	}
	for _, x := range f {
		if x == w {
			return true
		}
	}
	return false
}

// biosBlockMax caps the block biosBlock finds: SeaBIOS's is tens or hundreds
// of KiB. A device window can sit right after memory too (q35's PCI
// configuration window at 0xb0000000, after 2.75 GiB of memory), 256 MiB of
// it, and is never memory.
const biosBlockMax = 4 << 20

// biosBlock is the firmware's block (reserved, ACPI tables, ACPI NVS) right
// after the last memory below 4 GiB, as SeaBIOS keeps it; {0, 0} when there is
// none, or when what is there is larger than a firmware's (biosBlockMax).
func biosBlock(m []span) (uint64, uint64) {
	var top uint64
	for _, r := range m {
		if r.Kind == 1 && r.Start < 1<<32 && r.End > top {
			top = r.End
		}
	}
	if top == 0 {
		return 0, 0
	}
	end := top
	for grew := true; grew; {
		grew = false
		for _, r := range m {
			if (r.Kind == 2 || r.Kind == 3 || r.Kind == 4) && r.Start == end+1 && r.End < 1<<32 {
				end, grew = r.End, true
			}
		}
	}
	if end == top || end-top > biosBlockMax {
		return 0, 0
	}
	return top + 1, end
}

// biosBlockGiven: firmwareFor gave some of biosBlock. SeaBIOS keeps its ACPI
// tables in that block under the reserved kind, so the next kernel is told the
// same as when tables of the ACPI kind are given (withoutACPI). Under UEFI
// firmwareFor gives none of it.
func biosBlockGiven(m []span, given []span) bool {
	s, e := biosBlock(m)
	if e <= s {
		return false
	}
	for _, g := range given {
		if g.Start <= e && g.End >= s {
			return true
		}
	}
	return false
}

func acpiGiven(m []span, given []span) bool {
	for _, g := range given {
		for _, r := range m {
			if (r.Kind == 3 || r.Kind == 4) && g.Start <= r.End && g.End >= r.Start {
				return true
			}
		}
	}
	return false
}

// fwCarryMax caps what firmwareCarry takes along: the firmware's tables are a
// few MiB; more than this is not tables.
const fwCarryMax = 32 << 20

// firmwareCarry is what of the sender's firmware memory (reserved, ACPI
// tables, ACPI NVS) is read before the freeze and written back at the same
// addresses once the system has arrived. from is the sender's map, here this
// machine's; it returns the stretches, and whether the cap cut it short.
//
// The kernel reads some firmware tables where the firmware left them, for as
// long as it runs: the ACPI tables (/sys/firmware/acpi/tables), the SMBIOS
// table (/sys/firmware/dmi/tables), the boot loader's key list
// (/sys/firmware/efi/mok-variables). A move carries the kernel's memory, not
// the firmware's, so after a move between ESXi and Proxmox those files are
// the new machine's bytes at those addresses, and a program that reads them
// fails: fwupd crashed on an empty HSIStatus (F37, M006a, 9 December 2026).
//
// Only a stretch the sender could hold memory at (below 0xa0000 from the
// second page, or from 1 MiB to its memory's end below 4 GiB) and that is
// memory here too: this machine's RAM, ACPI tables or NVS anywhere, its
// reserved memory only within the same bounds of its own. A device window is
// never written. It is written only for a system that will call neither of
// this machine's firmware programs (acpioff, efioff), whose memory there it
// takes over.
func firmwareCarry(from, here []span) ([]span, bool) {
	bounds := func(m []span) []span {
		var top uint64
		for _, r := range m {
			if r.Kind == 1 && r.Start < 1<<32 && r.End > top {
				top = min(r.End, 1<<32-1)
			}
		}
		return []span{{0x1000, 0x9ffff, 0}, {0x100000, top, 0}}
	}
	clip := func(rs, ws []span) []span {
		var out []span
		for _, r := range rs {
			for _, w := range ws {
				if s, e := max(r.Start, w.Start), min(r.End, w.End); s <= e && w.End > w.Start {
					out = append(out, span{s, e, r.Kind})
				}
			}
		}
		return out
	}
	var fw, backed []span
	for _, r := range from {
		if r.Kind == 2 || r.Kind == 3 || r.Kind == 4 {
			fw = append(fw, r)
		}
	}
	fw = clip(fw, bounds(from))
	var own []span
	for _, r := range here {
		switch r.Kind {
		case 1, 3, 4:
			backed = append(backed, r)
		case 2:
			own = append(own, r)
		}
	}
	backed = append(backed, clip(own, bounds(here))...)
	pieces := clip(fw, backed)
	sort.Slice(pieces, func(i, j int) bool { return pieces[i].Start < pieces[j].Start })
	var out []span
	var total uint64
	for _, p := range pieces {
		s, e := (p.Start+0xfff)&^0xfff, (p.End+1)&^0xfff // whole pages only
		if s >= e {
			continue
		}
		cut := total+(e-s) > fwCarryMax
		if cut {
			e = s + (fwCarryMax - total) // as much as the cap leaves
		}
		total += e - s
		if n := len(out); n > 0 && out[n-1].End+1 == s {
			out[n-1].End = e - 1
		} else if e > s {
			out = append(out, span{s, e - 1, 0})
		}
		if cut {
			return out, true
		}
	}
	return out, false
}

// fwMemSpec is the carry as the receiver says it (FWMEM=), and parseFWMem
// reads it back; nil for anything that is not exactly that.
func fwMemSpec(s []span) string {
	var p []string
	for _, r := range s {
		p = append(p, fmt.Sprintf("%x-%x", r.Start, r.End))
	}
	return strings.Join(p, ",")
}

func parseFWMem(v string) []span {
	var out []span
	var total uint64
	for _, f := range strings.Split(v, ",") {
		var s, e uint64
		if n, err := fmt.Sscanf(f, "%x-%x", &s, &e); n != 2 || err != nil || s > e || s&0xfff != 0 || e&0xfff != 0xfff || e >= 1<<32 {
			return nil
		}
		if total += e - s + 1; total > fwCarryMax {
			return nil
		}
		out = append(out, span{s, e, 0})
	}
	return out
}

// busyTries is how often a page is asked for again when the kernel answers
// that it is busy: a program's page whose move to another page failed for a
// moment (M006b2, 10 December 2026: "page migration failed", and the same page
// was free a minute later).
const busyTries = 10

// takeOut takes every page of gaps out of use with offline, asking again,
// after pause, for a page offline calls busy. It returns the pages it took,
// also when it stops at one it cannot take: those go back into use if the
// system carries on here (giveBack).
func takeOut(gaps []span, offline func(uint64) error, busy func(error) bool, pause func()) ([]uint64, error) {
	var took []uint64
	for _, g := range gaps {
		for a := g.Start &^ 0xfff; a <= g.End; a += 0x1000 {
			err := offline(a)
			for n := 1; err != nil && busy(err) && n < busyTries; n++ {
				pause()
				err = offline(a)
			}
			if err != nil {
				return took, fmt.Errorf("the page at %#x cannot be taken out of use here: %w", a, err)
			}
			took = append(took, a)
		}
	}
	return took, nil
}

// giveBack puts the pages a move took out of use back into use with unpoison,
// when the system carries on where it is (found on 10 December 2026: three
// moves refused one after another left 55 MiB of a 2 GiB system out of use,
// counted by the kernel as broken memory, until its next restart). Only pages
// this move took are given back: a page the kernel took out for a real memory
// fault must stay out. It says what it did, and what stays out and why.
func giveBack(took []uint64, unpoison func(uint64) error) string {
	if len(took) == 0 {
		return ""
	}
	back, why := 0, ""
	for _, a := range took {
		if err := unpoison(a); err != nil {
			if why == "" {
				why = fmt.Sprintf("%#x: %v", a, err)
			}
			continue
		}
		back++
	}
	if back == len(took) {
		return fmt.Sprintf("memory: the %d KiB taken out of use for the move are in use again", back*4)
	}
	return fmt.Sprintf("memory: %d KiB taken out of use for the move are in use again; %d KiB stay out of use until the system next restarts (%s)",
		back*4, (len(took)-back)*4, why)
}
