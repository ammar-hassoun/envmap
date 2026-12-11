package main

import (
	"sort"
	"strings"
)

// Stubs written over the start of a kernel function in transit (patch.go:
// efioff, acpioff). Plain logic, tested on any system.

// endbr64Mark is the branch-tracking mark (ENDBR64) a function may begin
// with. A processor without branch tracking runs it as a no-op, so writing it
// where there was none is harmless, and with branch tracking it is what an
// indirect call must land on.
var endbr64Mark = []byte{0xf3, 0x0f, 0x1e, 0xfa}

// framePage is a page frame of the memory image: page on Linux (main.go),
// PAGE in core.c; this file is also built where main.go is not.
const framePage = 4096

// pagePut is one write into a page frame of the memory image.
type pagePut struct {
	pfn       uint64
	off       int
	data      []byte
	keepEndbr bool // write after the mark when the image has it there (core.c, apply)
}

// entryPuts makes the function whose first byte is at physical address p
// answer with stub. Where the stub fits in p's page with room left for the
// mark, it is one write that keeps a mark the image has there: core.c moves
// it past the mark only when off + 4 + len <= PAGE. Otherwise the mark and
// the stub are written as plain bytes over that page and the next, which is
// right for the kernel's own code: its image is one run of physical memory
// (patch.go, put).
//
// F102 (AlmaLinux 8, Proxmox to ESXi, M026c and M026d, 10 December 2026):
// efi_call began 16 bytes before the end of its page. efioff asked for 20 and
// was skipped ("the call gate sits across a page boundary"), so the firmware
// memory was not taken along either, and the first call into the firmware
// after the arrival read Proxmox's firmware tables out of VMware's memory:
// "[Firmware Bug]: Page fault caused by firmware", and Linux switched the
// firmware's runtime services off. A stub fits in 15 bytes; no entry is
// skipped for where it lies.
func entryPuts(p uint64, stub []byte) []pagePut {
	if framePage-int(p%framePage) >= len(endbr64Mark)+len(stub) {
		return []pagePut{{p / framePage, int(p % framePage), stub, true}}
	}
	all := append(append([]byte(nil), endbr64Mark...), stub...)
	var out []pagePut
	for len(all) > 0 {
		n := min(framePage-int(p%framePage), len(all))
		out = append(out, pagePut{p / framePage, int(p % framePage), all[:n], false})
		p, all = p+uint64(n), all[n:]
	}
	return out
}

// efiWrappers are the kernel's own entries to the firmware's runtime
// services, long enough for a stub of need bytes: virt_efi_get_variable and
// the rest (Linux 3.10 to today), and efi_thunk_* for 32-bit firmware. syms
// holds the kernel's own symbols (no module's); end gives where a symbol's
// code ends. A name with a dot is a piece the compiler split off a function
// (virt_efi_get_variable.cold.11), never entered from outside it.
//
// Only code between lo and hi (_stext and _etext) is the kernel's for good.
// F103 (M026e to M026h, 10 December 2026, engine t67 in the lab only):
// efi_thunk_runtime_setup is start-up code (__init); Linux frees that memory
// after it starts and uses it again, and the kallsyms list still names it.
// The stub written there landed in a page table of systemd-journald, whose
// exit then read the stub's bytes as two page entries ("Bad page map", taint
// B, "Bad rss-counter state").
//
// F102, the second half: a stub on the call gate alone (efi_call) comes too
// late. Each wrapper reads the firmware's system table and its table of
// runtime services first (efi.systab->runtime->get_variable), and those lie in
// the OLD machine's firmware memory, which goes along only where the new
// machine has memory there (fwcarry.go). Where it does not, the read finds the
// new machine's bytes: Linux 4.18 and later recover with a warning and switch
// the services off, Linux 3.10 oopses, and EL7 sets panic_on_oops. Answered at
// the wrapper, no call reads anything of the old firmware.
func efiWrappers(syms map[string]uint64, end func(uint64) uint64, need int, lo, hi uint64) []uint64 {
	var out []uint64
	for n, a := range syms {
		if (strings.HasPrefix(n, "virt_efi_") || strings.HasPrefix(n, "efi_thunk_")) && !strings.Contains(n, ".") &&
			lo != 0 && a >= lo && a+uint64(need) <= hi && end(a) >= a+uint64(need) {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
