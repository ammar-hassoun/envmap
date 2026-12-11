package main

// The processor registers the kernel writes back on waking, kept to what the
// new machine takes (F132, 11 December 2026).
//
// A kernel keeps a short list of model-specific registers that it reads when
// it freezes and writes back when it wakes (saved_context.saved_msrs in
// arch/x86/power/cpu.c: speculation controls, TSX, and on some processors
// AMD's DE_CFG). Each entry carries "valid", decided once at boot by trying
// to read the register on the machine the system started on. After a move
// the waking happens on another machine, which may not have it: Debian 12
// (6.1.0-50), started on ESXi and moved running to Proxmox, woke with
// "unchecked MSR access error: WRMSR to 0xc0011029" and a call trace in its
// log, because ESXi let the kernel read AMD's DE_CFG and KVM refuses it.
//
// The receiver is the moving system's own kernel, started in the new VM on
// the new machine before the freeze (startReceiver, mkrx), so it built the
// same list at its boot, there: which of these registers the kernel keeps on
// that machine. It says which of them that machine's processor lets be read
// (MSRS=), and every entry on this kernel's list that the new machine does not
// take is marked not valid in the image in transit: the kernel then neither
// writes it on waking nor reads it on a later freeze. A receiver that could
// not say changes nothing. The running system keeps its list.
//
// F138 (11 December 2026, AlmaLinux 8.9, 4.18.0-513.5.1.el8_9, moved running
// from ESXi to Proxmox): it woke with "WRMSR to 0x122" (IA32_TSX_CTRL) from
// restore_processor_state, and the correction had said "nothing to do". That
// kernel, like every kernel from 4.10 to 5.17 (and the stable ones before the
// 2022 fix), decides "valid" at each freeze (msr_save_context: valid =
// !rdmsrl_safe), not at boot: before the first freeze every entry reads not
// valid, here and on the receiver (measured on the moved system on Proxmox:
// all six entries 0, while the msr device read 0x48 there). So the receiver
// measures each register itself, through the msr device (rdmsr_safe, the same
// answer), and the sender marks every entry the new machine cannot read, valid
// now or not: the freeze sets the byte before the image is taken, and the
// edit is made on the image.

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// savedMSRSize is one entry of the list: bool valid, then struct msr_info
// {u32 msr_no; struct msr reg; struct msr *msrs; int err}, on 64-bit, in
// every kernel that keeps the list (4.10 on, and RHEL 8's 4.18).
const savedMSRSize = 40

// knownSaved are the registers kernels have put on the list
// (arch/x86/power/cpu.c, over the years): one of them must be there for a
// list to be taken for the kernel's.
var knownSaved = map[uint32]bool{
	0x48:       true, // IA32_SPEC_CTRL
	0x10f:      true, // TSX_FORCE_ABORT
	0x122:      true, // IA32_TSX_CTRL
	0x123:      true, // IA32_MCU_OPT_CTRL
	0x19a:      true, // IA32_THERM_CONTROL (Broadwell)
	0xc0011004: true, // AMD64_CPUID_FN_1
	0xc0011020: true, // AMD64_LS_CFG
	0xc0011029: true, // AMD64_DE_CFG
}

type savedMSR struct {
	no    uint32
	valid bool
	va    uint64 // where its "valid" byte is, in the kernel's memory
}

// plausibleMSR: an architectural or model register, or one of AMD's.
func plausibleMSR(n uint32) bool {
	return (n > 0 && n < 0x3000) || (n >= 0xc0000000 && n < 0xc0020000)
}

// findSavedMSRs finds the list in ctx, the first bytes of saved_context.
// The structure is packed and its fields have changed over the years, so
// saved_msrs ({unsigned int num; struct saved_msr *array}) is looked for at
// every offset: a count of 1 to 64, four zero bytes, and a pointer into
// direct (the range where the kernel maps all memory, so a kmalloc'd array)
// whose entries all read as entries, at least one of them a register the
// kernel is known to keep. Exactly one place may qualify. read reads kernel
// memory.
func findSavedMSRs(ctx []byte, direct [2]uint64, read func(va uint64, n int) ([]byte, error)) ([]savedMSR, error) {
	le := binary.LittleEndian
	var found []savedMSR
	places := 0
	for o := 0; o+16 <= len(ctx); o++ {
		num := le.Uint32(ctx[o:])
		ptr := le.Uint64(ctx[o+8:])
		if num == 0 || num > 64 || le.Uint32(ctx[o+4:]) != 0 || ptr < direct[0] || ptr >= direct[1] || ptr%8 != 0 {
			continue
		}
		arr, err := read(ptr, int(num)*savedMSRSize)
		if err != nil {
			continue
		}
		list, known := make([]savedMSR, 0, num), false
		seen := map[uint32]bool{}
		for i := 0; i < int(num); i++ {
			e := arr[i*savedMSRSize:]
			n := le.Uint32(e[8:])
			if e[0] > 1 || !plausibleMSR(n) || seen[n] {
				list = nil
				break
			}
			seen[n] = true
			known = known || knownSaved[n]
			list = append(list, savedMSR{no: n, valid: e[0] == 1, va: ptr + uint64(i*savedMSRSize)})
		}
		if list == nil || !known {
			continue
		}
		places++
		found = list
	}
	switch places {
	case 0:
		return nil, nil
	case 1:
		return found, nil
	}
	return nil, fmt.Errorf("%d places in saved_context read as its list of processor registers", places)
}

// msrsLine is MSRS= and each register with 1 (the new machine takes it) or 0,
// "MSRS=?" when err says it could not be told.
func msrsLine(list []savedMSR, err error) string {
	if err != nil {
		return "MSRS=?"
	}
	var p []string
	for _, m := range list {
		v := 0
		if m.valid {
			v = 1
		}
		p = append(p, fmt.Sprintf("%x:%d", m.no, v))
	}
	return "MSRS=" + strings.Join(p, ",")
}

// msrsReport is the receiver's MSRS= line: each register its kernel keeps on
// the list, and each a kernel is known to keep, with whether this machine's
// processor lets it be read, measured one by one (read, the msr device; nil
// when there is none). Without a measurement, a list with an entry valid was
// decided at boot, here, and is said as it is; a list with none valid cannot
// be told from one decided at each freeze (F138), and is "?". listErr: the
// kernel's list could not be read.
func msrsReport(list []savedMSR, listErr error, read func(uint32) (bool, error)) string {
	if read != nil {
		regs := map[uint32]bool{}
		for n := range knownSaved {
			regs[n] = true
		}
		for _, m := range list {
			regs[m.no] = true
		}
		var got []savedMSR
		for n := range regs {
			ok, err := read(n)
			if err != nil {
				got = nil
				break
			}
			got = append(got, savedMSR{no: n, valid: ok})
		}
		if got != nil {
			sort.Slice(got, func(i, j int) bool { return got[i].no < got[j].no })
			return msrsLine(got, nil)
		}
	}
	if listErr != nil {
		return "MSRS=?"
	}
	for _, m := range list {
		if m.valid {
			return msrsLine(list, nil)
		}
	}
	if len(list) == 0 {
		return "MSRS="
	}
	return "MSRS=?"
}

// parseMSRs reads the receiver's MSRS= value: the registers it said, and
// which of them the new machine takes; ok is false for "?" or anything
// unreadable.
func parseMSRs(s string) (map[uint32]bool, bool) {
	out := map[uint32]bool{}
	if s == "" {
		return out, true
	}
	for _, f := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(f, ":")
		n, err := strconv.ParseUint(k, 16, 32)
		if !ok || err != nil || (v != "0" && v != "1") {
			return nil, false
		}
		out[uint32(n)] = v == "1"
	}
	return out, true
}

// msrsToDrop: the registers on this kernel's list that the new machine does
// not take, or that the receiver did not name, whether valid now or not: a
// kernel that decides at each freeze sets the byte then (F138). An empty
// answer from the receiver drops nothing.
func msrsToDrop(mine []savedMSR, there map[uint32]bool) []savedMSR {
	var out []savedMSR
	for _, m := range mine {
		if len(there) > 0 && !there[m.no] {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].no < out[j].no })
	return out
}

// msrsEdits is the correction (patch.go's "msrs"): each register this kernel
// writes back on waking that the receiver's kernel would not is marked
// not valid in the image, its one "valid" byte set to 0 at the physical
// address pa finds for it. said is whether the receiver said anything.
func msrsEdits(mine []savedMSR, there map[uint32]bool, said bool, pa func(va uint64) (uint64, error),
	putPA func(string, uint64, []byte)) string {
	if !said {
		return "msrs: nothing to correct (the receiver could not say which processor registers its kernel writes back there)"
	}
	if len(mine) == 0 {
		return "msrs: nothing to do (this kernel keeps no processor registers to write back on waking)"
	}
	if len(there) == 0 {
		return "msrs: nothing to correct (the receiver's kernel keeps no processor registers to write back there)"
	}
	drop := msrsToDrop(mine, there)
	if len(drop) == 0 {
		return fmt.Sprintf("msrs: nothing to correct (the new machine's processor takes all %d processor registers this kernel may write back on waking)", len(mine))
	}
	var did, left []string
	for _, m := range drop {
		at, err := pa(m.va)
		if err != nil {
			left = append(left, fmt.Sprintf("%#x (%v)", m.no, err))
			continue
		}
		putPA("msrs", at, []byte{0})
		did = append(did, fmt.Sprintf("%#x", m.no))
	}
	note := "msrs: "
	if len(did) > 0 {
		them := "it"
		if len(did) > 1 {
			them = "them"
		}
		note += "the kernel will not write back " + strings.Join(did, ", ") + " on waking: the new machine's processor " +
			"does not take " + them + ", and writing " + them + " there prints an unchecked MSR access error and a call trace in the system's log"
	}
	if len(left) > 0 {
		if len(did) > 0 {
			note += "; "
		}
		them, its := "it", "its place"
		if len(left) > 1 {
			them, its = "them", "their places"
		}
		note += "the new machine's processor does not take " + strings.Join(left, ", ") +
			", and " + its + " in the kernel could not be found: writing " + them + " on waking may print an error in the system's log"
	}
	return note
}
