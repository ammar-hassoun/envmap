package main

// The lowest pages of SeaBIOS's block, given to a system that keeps calling
// this machine's firmware (F133): plain logic, tested on any system.

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// firmwareEdgeFor gives the moving system, as memory, the lowest pages of the
// firmware's block right after memory (biosBlock) where the system has memory
// itself, when it keeps using this machine's ACPI (a move between two hosts
// of one kind). Only pages below everything of the firmware's that is still
// read or written there (used: its ACPI tables, its SMBIOS table, the buffers
// QEMU writes to) are given; when the system's memory reaches that far,
// nothing is given and why says so. It returns the new map, the stretches
// given, and why.
//
// Found on 11 December 2026 (F133, FI2): Debian 12, started by SeaBIOS on a
// Proxmox q35 VM with one CD drive, had memory up to 0x7ffcffff. Its new VM
// on another Proxmox host had three CD drives (two the moves before it had
// left behind, and the receiver's), and SeaBIOS kept one page more at the top
// of memory for them (measured on the same VM: one or two drives end memory
// at 0x7ffcffff, three at 0x7ffcefff). The sender's page there held its
// kernel's earliest memory, which nothing can take out of use ("the page at
// 0x7ffcf000 cannot be taken out of use here: ... input/output error"), and
// the move was refused. SeaBIOS fills its block from the top down: its tables
// first, then what its drivers need while it starts, so the pages a device
// more adds are at the bottom. Those are only used while it starts; the CD's
// receiver resets every device before the next kernel (letGo), so none of
// them is written to again. The tables, the SMBIOS table and QEMU's buffers
// are found by their addresses, never assumed, and nothing at or above the
// lowest of them is given. firmwareFor gives the whole block, for a system
// that calls none of this firmware; this gives only its unused bottom.
func firmwareEdgeFor(m, need, used []span) ([]span, []span, string) {
	s, e := biosBlock(m)
	if e <= s {
		return m, nil, ""
	}
	var want []span
	for _, n := range need {
		if n.Kind != 1 {
			continue
		}
		if a, b := max(n.Start, s), min(n.End, e); a <= b && b|0xfff <= e {
			want = append(want, span{a &^ 0xfff, b | 0xfff, 1})
		}
	}
	if len(want) == 0 {
		return m, nil, ""
	}
	low := e + 1
	for _, u := range used {
		if u.End >= s && u.Start <= e {
			if a := max(u.Start, s) &^ 0xfff; a < low {
				low = a
			}
		}
	}
	for _, w := range want {
		if w.End >= low {
			return m, nil, fmt.Sprintf("the moving system's memory reaches %#x-%#x, inside the firmware's block "+
				"after memory, and from %#x on that block holds what is still read or written there (its tables, "+
				"or a buffer QEMU writes to): not given", w.Start, w.End, low)
		}
	}
	out, given := giveAsMemory(m, want)
	return out, given, ""
}

// loaderLeftovers gives the moving system, as memory, the ACPI-reclaim
// stretches of this machine's map below 4 GiB that hold nothing of the
// firmware's (used: its ACPI tables, SMBIOS, what its ACPI program names, a
// TPM's log), where the moving system has memory: under UEFI, to a system that
// keeps this machine's ACPI. It returns the new map and the stretches given.
//
// Found on 11 December 2026 (F139, GF74c): AlmaLinux 8.9, started by
// Proxmox's OVMF, moving running to another Proxmox cluster, was refused
// before anything froze ("the page at 0x7dd4c000 cannot be taken out of use
// here: ... input/output error"); the receiver's map lacked
// 0x7dd4c000-0x7dd4dfff. The CD's own "look" role with efi=debug, on a VM of
// the same shape on the same host, showed OVMF's map equal to the sender's
// but for one ACPI Reclaim stretch (0x7dd61000-0x7dd63fff on that start)
// holding none of the ACPI tables (the RSDP, the XSDT and the rest lay at
// 0x7ff66000-0x7ff77fff); Debian's GRUB on the same VM showed that memory
// free. It is set aside while the CD's boot loader and kernel start,
// in a different place each time, so a move was refused only when the
// sender's page there was one its kernel cannot let go of. The next kernel is
// started by kexec without the firmware's tables (acpi_rsdp alone), and the
// moving system had memory there: it is nobody's. A cross move gives it with
// the rest (firmwareFor).
func loaderLeftovers(m, need, used []span) ([]span, []span) {
	var give []span
	for _, r := range m {
		if r.Kind != 3 || r.End >= 1<<32 {
			continue
		}
		held := false
		for _, u := range used {
			if u.Start <= r.End && u.End >= r.Start {
				held = true
				break
			}
		}
		if held {
			continue
		}
		for _, n := range need {
			if a, b := max(r.Start, n.Start), min(r.End, n.End); n.Kind == 1 && a <= b {
				give = append(give, span{a &^ 0xfff, b | 0xfff, 1})
			}
		}
	}
	if len(give) == 0 {
		return m, nil
	}
	return giveAsMemory(m, give)
}

// acpiTableLine is how a kernel lists each ACPI table as it starts:
// "ACPI: DSDT 0x000000007FFE0040 001A3C (v01 BOCHS  BXPC ...)".
var acpiTableLine = regexp.MustCompile(`ACPI: (\S{4}) 0x([0-9A-Fa-f]{8,16}) ([0-9A-Fa-f]{6,8})\b`)

// acpiTableSpans is where the ACPI tables a kernel's log lists lie.
func acpiTableSpans(log string) []span {
	var out []span
	for _, m := range acpiTableLine.FindAllStringSubmatch(log, -1) {
		a, err1 := strconv.ParseUint(m[2], 16, 64)
		n, err2 := strconv.ParseUint(m[3], 16, 64)
		if err1 != nil || err2 != nil || n == 0 {
			continue
		}
		out = append(out, span{a, a + n - 1, 3})
	}
	return out
}

// smbiosTable is where the SMBIOS table lies, from its entry point
// (/sys/firmware/dmi/tables/smbios_entry_point): 64-bit (_SM3_), 32-bit
// (_SM_ with its _DMI_ part) or the oldest (_DMI_ alone).
func smbiosTable(b []byte) (span, bool) {
	le := binary.LittleEndian
	var a, n uint64
	switch {
	case len(b) >= 24 && string(b[:5]) == "_SM3_":
		n, a = uint64(le.Uint32(b[12:])), le.Uint64(b[16:])
	case len(b) >= 30 && string(b[:4]) == "_SM_" && string(b[16:21]) == "_DMI_":
		n, a = uint64(le.Uint16(b[22:])), uint64(le.Uint32(b[24:]))
	case len(b) >= 14 && string(b[:5]) == "_DMI_":
		n, a = uint64(le.Uint16(b[6:])), uint64(le.Uint32(b[8:]))
	default:
		return span{}, false
	}
	if n == 0 {
		return span{}, false
	}
	return span{a, a + n - 1, 2}, true
}

// amlPointers is every address an ACPI table names as a plain number
// (Name (XXXX, 0x...)), page by page. QEMU's firmware loader writes the
// address of each buffer it places for QEMU itself this way: the VM generation
// ID's (VGIA, which QEMU writes a new ID into), NVDIMM's (MEMA). A number that
// is no address only keeps a page from being given.
func amlPointers(b []byte) []span {
	le := binary.LittleEndian
	var out []span
	for i := 0; i+10 <= len(b); i++ {
		if b[i] != 0x08 || !nameSeg(b[i+1:i+5]) {
			continue
		}
		var v uint64
		switch b[i+5] {
		case 0x0c:
			v = uint64(le.Uint32(b[i+6:]))
		case 0x0e:
			if i+14 > len(b) {
				continue
			}
			v = le.Uint64(b[i+6:])
		default:
			continue
		}
		if v < 1<<20 {
			continue
		}
		out = append(out, span{(v - min(v, 64)) &^ 0xfff, v | 0xfff, 2})
	}
	return out
}

func nameSeg(n []byte) bool {
	for i, c := range n {
		if !(c >= 'A' && c <= 'Z' || c == '_' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

// tpmLog is where a TPM's event log lies, from the TPM2 or TCPA table: QEMU's
// firmware loader places it in the same block.
func tpmLog(sig string, b []byte) (span, bool) {
	le := binary.LittleEndian
	var n, a uint64
	switch {
	case sig == "TPM2" && len(b) >= 76:
		n, a = uint64(le.Uint32(b[64:])), le.Uint64(b[68:])
	case sig == "TCPA" && len(b) >= 50:
		n, a = uint64(le.Uint32(b[38:])), le.Uint64(b[42:])
	default:
		return span{}, false
	}
	if n == 0 || a == 0 {
		return span{}, false
	}
	return span{a, a + n - 1, 2}, true
}

// keepsFirmware takes envmove.keepfw=1 out of the command line it handed over
// (the system keeps calling this machine's ACPI: F133) and returns the rest.
func keepsFirmware(cmdline string) (bool, string) {
	var keep bool
	var rest []string
	for _, f := range strings.Fields(cmdline) {
		if f == "envmove.keepfw=1" {
			keep = true
			continue
		}
		rest = append(rest, f)
	}
	return keep, strings.Join(rest, " ")
}
