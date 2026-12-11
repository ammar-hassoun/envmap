package main

// Two corrections for what a running kernel learned about its processor at
// boot and never asks again (procfix_linux.go reads the kernel and makes
// them; the arithmetic is here, where it is tested on any machine). Both were
// found on 9 December 2026 with the first running move from a Proxmox VM to
// an ESXi host to get past the restore.
//
// Features (caps). A kernel reads its processor's features once, at boot,
// and decides by them for good: which instructions its code uses, how its
// timers run, which protections it switches on. The processors it starts
// later, which on arrival is every processor but the first, are asked again
// on the machine they now run on. A feature the new machine has and the old
// one did not is then on for that processor alone, against what the rest of
// the kernel decided. VMware offers the TSC-deadline timer and the VM's
// processor type on Proxmox did not: the kernel had set its timers to count
// down (a choice it makes by the first processor's features,
// __setup_APIC_LVTT), the second processor, started on VMware, chose
// deadline mode for itself (setup_APIC_timer) and wrote its next wake-up
// where a counting timer never looks. Its timer never fired, RCU waited on it
// for ever, and the arrived system stopped. SMEP did the same on the way
// ("pinned CR4 bits changed: 0x100000"). The kernel keeps a list for this,
// cpu_caps_cleared (what clearcpuid= takes away, applied to every processor
// as it is identified): in transit every feature the kernel did not start
// with goes on it. Features the new machine lacks are refused before anything
// freezes (cpuflags.go).
//
// Timer rate (apicrate). A kernel whose processors count their timer down
// measured the counting rate once, at boot. KVM's timer counts at 1 GHz,
// VMware's at 66 MHz (both divided by 16 by the kernel), so on the new machine
// every timer of such a kernel would fire fifteen times late, and the other
// way round fifteen times early. Nothing measures it again, so the rate the
// receiver counts at is written into the kernel in transit: its timer devices'
// conversion factor and limits, and the period it starts a timer with. A
// kernel whose timers run on the TSC deadline needs none of this: their rate
// is the time-stamp counter's, which is checked (cpuflags.go).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// findCaps finds where the kernel keeps its boot processor's features inside
// boot_cpu_data (mem): the place where the bits the kernel names (names, one
// per bit, "" for an unnamed one) agree with the features /proc/cpuinfo shows
// on every processor (have). The array's place moves with the kernel's
// version and build, so it is found, never assumed, and found only when one
// place agrees clearly better than any other.
func findCaps(mem []byte, names []string, have map[string]bool) (int, error) {
	words := len(names) / 32
	best, bestAt, second := -1, -1, -1
	for off := 0; off+words*4 <= len(mem); off += 4 {
		miss := 0
		for i, n := range names {
			if n == "" {
				continue
			}
			on := mem[off+i/8]>>(uint(i)%8)&1 == 1 // little-endian 32-bit words: bit i of the array
			if on != have[n] {
				miss++
			}
		}
		if best < 0 || miss < best {
			second, best, bestAt = best, miss, off
		} else if second < 0 || miss < second {
			second = miss
		}
	}
	if bestAt < 0 {
		return 0, errors.New("boot_cpu_data is smaller than its feature list")
	}
	// A shift of one word disagrees on dozens of bits; the right place on
	// none, or on the odd feature the kernel turned off after it copied the
	// first processor's list (cpu_data(0), which /proc/cpuinfo prints).
	if best > 4 || (second >= 0 && second < 4*best+16) {
		return 0, fmt.Errorf("the boot processor's feature list was not found for certain in boot_cpu_data (best place disagrees on %d features, the next on %d)", best, second)
	}
	return bestAt, nil
}

// capsCleared is what cpu_caps_cleared must hold so that a processor
// identified later keeps only the features in boot (words 32-bit, as the
// kernel keeps them): what it held, and everything the kernel did not start
// with.
func capsCleared(cur, boot []uint32) []uint32 {
	out := make([]uint32, len(cur))
	for i := range cur {
		out[i] = cur[i] | ^boot[i]
	}
	return out
}

// cevDelta2ns is the kernel's own conversion of a timer device's tick count
// into nanoseconds (cev_delta2ns in kernel/time/clockevents.c), which gives a
// device its limits.
func cevDelta2ns(latch uint64, mult, shift uint32, isMax bool) uint64 {
	if mult == 0 {
		mult = 1
	}
	clc := latch << shift
	if clc>>shift != latch {
		clc = math.MaxUint64
	}
	rnd := uint64(mult) - 1
	if math.MaxUint64-clc > rnd && (!isMax || uint64(mult) <= uint64(1)<<shift) {
		clc += rnd
	}
	clc /= uint64(mult)
	if clc > 1000 {
		return clc
	}
	return 1000
}

// The local APIC timer's limits, in ticks, as the kernel registers it
// (calibrate_APIC_clock, setup_APIC_timer): the same in every version.
const (
	lapicMaxTicks = 0x7FFFFFFF
	lapicMinTicks = 0xF
	apicDivisor   = 16 // the kernel divides the bus clock by 16 for its timer
)

// cev is the part of a kernel timer device (struct clock_event_device) this
// correction reads and writes, with where each field is.
type cev struct {
	maxNs, minNs    uint64
	mult, shift     uint32
	maxAt, minAt    int
	multAt, shiftAt int
}

// lapicDevice reads a local APIC timer device from its bytes. The fields
// this needs sit right after three routines and the next event's time; a
// kernel without set_next_ktime has them 8 bytes earlier. A layout counts
// only when its numbers are the ones the kernel itself would have computed
// from that factor, so a wrong guess is never written to.
func lapicDevice(b []byte) (cev, error) {
	le := binary.LittleEndian
	for _, at := range []int{32, 24} {
		if at+24 > len(b) {
			continue
		}
		c := cev{maxNs: le.Uint64(b[at:]), minNs: le.Uint64(b[at+8:]), mult: le.Uint32(b[at+16:]), shift: le.Uint32(b[at+20:]),
			maxAt: at, minAt: at + 8, multAt: at + 16, shiftAt: at + 20}
		if c.mult == 0 || c.shift == 0 || c.shift > 32 {
			continue
		}
		if cevDelta2ns(lapicMaxTicks, c.mult, c.shift, true) == c.maxNs && cevDelta2ns(lapicMinTicks, c.mult, c.shift, false) == c.minNs {
			return c, nil
		}
	}
	return cev{}, errors.New("the timer device's fields are not where this kernel's versions keep them")
}

// tickHz is how many timer ticks a second a device counts, by its factor.
func (c cev) tickHz() float64 { return float64(c.mult) * 1e9 / math.Ldexp(1, int(c.shift)) }

// rescaled is the device for a timer that counts at hz ticks a second.
func (c cev) rescaled(hz float64) (cev, error) {
	m := math.Round(hz * math.Ldexp(1, int(c.shift)) / 1e9)
	if m < 1 || m > math.MaxUint32 {
		return cev{}, fmt.Errorf("a timer at %.0f Hz does not fit this kernel's conversion factor", hz)
	}
	n := c
	n.mult = uint32(m)
	n.maxNs = cevDelta2ns(lapicMaxTicks, n.mult, n.shift, true)
	n.minNs = cevDelta2ns(lapicMinTicks, n.mult, n.shift, false)
	return n, nil
}

// put writes the device's numbers into its bytes.
func (c cev) put(b []byte) {
	le := binary.LittleEndian
	le.PutUint64(b[c.maxAt:], c.maxNs)
	le.PutUint64(b[c.minAt:], c.minNs)
	le.PutUint32(b[c.multAt:], c.mult)
}

// busHzFrom reads the local APIC bus clock a VMware guest's kernel was told
// at boot, from its log.
func busHzFrom(kmsg string) uint64 {
	const key = "Host bus clock speed read from hypervisor : "
	for _, line := range strings.Split(kmsg, "\n") {
		if i := strings.Index(line, key); i >= 0 {
			v := strings.Fields(line[i+len(key):])
			if len(v) > 0 {
				if hz, err := strconv.ParseUint(v[0], 10, 64); err == nil {
					return hz
				}
			}
		}
	}
	return 0
}

// sameRate says whether two rates agree within what NTP can slew (as the
// time-stamp counter check does, cpuflags.go).
func sameRate(a, b float64) bool {
	return math.Abs(a-b) <= b*tscTolerancePPM/1e6
}

// Machine-check banks in a kernel that keeps ONE count for the whole system
// (every kernel before 5.3 that was not given the per-processor count; RHEL
// 8 was, CentOS 7 was not). Found on 10 December 2026 (M025e, F92): CentOS 7
// moved running from an ESXi VM (8 banks) to a Proxmox one (KVM: 10) arrived,
// started its second processor, and faulted in mce_device_create, reading a
// NULL name. That kernel has upstream's later rule "mca_cfg.banks =
// max(mca_cfg.banks, this processor's)" and allocates its list mce_banks for
// all 32 banks, but gives names (the sysfs files bank0, bank1, ...) only to
// the banks it counted at boot: the processor that counts 10 raises the count
// and the kernel then makes files for banks 8 and 9, which have none. So in
// transit those entries are named the way the kernel named its own. The other
// way, to a machine with fewer banks, the count is lowered to the receiver's:
// the kernel walks every bank it counts on resume, and a 3.10 kernel writes
// their registers with no fault handler (a bank ESXi does not have is a
// general protection fault). A kernel whose list is only as long as its count
// (upstream before the "max" rule) cannot be helped in transit: a processor
// started there reads past the list, so the move is refused before anything
// freezes when more than one processor would start there.

// maxMCEBanks is MAX_NR_BANKS in every kernel that keeps one count.
const maxMCEBanks = 32

// mceList is the layout of a kernel's list of machine-check banks, as read
// from its two first entries: how long an entry is, where its name pointer and
// its name are, and what lies between them (the file's mode and its show and
// store functions, alike in every named entry).
type mceList struct {
	base           uint64
	size           int
	nameAt, textAt int
	attr           []byte
}

func cString(b []byte) string {
	if i := strings.IndexByte(string(b), 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// mceListLayout proves the layout from head, the list's first bytes read
// from base (at least its first two entries): entry 0 points into itself at
// the text "bank0", and exactly one entry size puts "bank1" where entry 1
// points. Nothing is guessed: any doubt is an error.
func mceListLayout(head []byte, base uint64) (mceList, error) {
	le := binary.LittleEndian
	var found []mceList
	for off := 0; off+8 <= len(head) && off < 256; off += 8 {
		t := int64(le.Uint64(head[off:]) - base)
		if t < int64(off+8) || t >= 256 || int(t)+8 > len(head) || cString(head[t:]) != "bank0" {
			continue
		}
		for s := (int(t) + 6 + 7) &^ 7; s <= 512; s += 8 {
			if s+off+8 > len(head) || s+int(t)+8 > len(head) {
				break
			}
			if le.Uint64(head[s+off:]) == base+uint64(s)+uint64(t) && cString(head[s+int(t):]) == "bank1" {
				found = append(found, mceList{base: base, size: s, nameAt: off, textAt: int(t),
					attr: append([]byte(nil), head[off+8:t]...)})
			}
		}
	}
	if len(found) != 1 {
		return mceList{}, fmt.Errorf("the kernel's list of machine-check banks reads %d ways", len(found))
	}
	l := found[0]
	if l.textAt+len("bank31")+1 > l.size {
		return mceList{}, errors.New("a bank's name has no room in the kernel's list")
	}
	if string(head[l.size+l.nameAt+8:l.size+l.textAt]) != string(l.attr) {
		return mceList{}, errors.New("the kernel's first two banks are not alike")
	}
	return l, nil
}

// named is how many entries, from the first, the kernel has named (mem: the
// whole list, maxMCEBanks entries); every one must be alike but for its name.
func (l mceList) named(mem []byte) (int, error) {
	le := binary.LittleEndian
	n := 0
	for ; n < maxMCEBanks && (n+1)*l.size <= len(mem); n++ {
		e := mem[n*l.size : (n+1)*l.size]
		if le.Uint64(e[l.nameAt:]) != l.base+uint64(n*l.size+l.textAt) || cString(e[l.textAt:]) != fmt.Sprintf("bank%d", n) {
			break
		}
		if string(e[l.nameAt+8:l.textAt]) != string(l.attr) {
			return 0, fmt.Errorf("bank %d of the kernel's list is not like the others", n)
		}
	}
	return n, nil
}

// fresh says whether entries from..maxMCEBanks-1 are what the kernel set up
// and never named: alike, something before the name pointer (its control
// mask and init flag), nothing from it on. That is the proof the list runs to
// 32: memory past a list as long as its count is other objects.
func (l mceList) fresh(mem []byte, from int) bool {
	if from >= maxMCEBanks {
		return true
	}
	if maxMCEBanks*l.size > len(mem) {
		return false
	}
	first := mem[from*l.size : from*l.size+l.nameAt]
	if strings.Trim(string(first), "\x00") == "" {
		return false
	}
	for j := from; j < maxMCEBanks; j++ {
		e := mem[j*l.size : (j+1)*l.size]
		if string(e[:l.nameAt]) != string(first) || strings.Trim(string(e[l.nameAt:]), "\x00") != "" {
			return false
		}
	}
	return true
}

// naming is what entry j holds from its name pointer on once named the way
// the kernel names its own (mce_init_banks): a pointer to its own text, the
// same mode and functions, and "bank<j>".
func (l mceList) naming(j int) []byte {
	b := make([]byte, l.size-l.nameAt)
	binary.LittleEndian.PutUint64(b, l.base+uint64(j*l.size+l.textAt))
	copy(b[8:], l.attr)
	copy(b[l.textAt-l.nameAt:], fmt.Sprintf("bank%d", j))
	return b
}

// mcaBanksAt finds the one count in mca_cfg (struct mca_config, cfg): the
// byte before bootlog (-1, 0 or 1), followed at the next four-byte boundary
// by tolerant (0 to 3), monarch_timeout, panic_timeout and rip_msr (0, or
// MSR_IA32_MCG_EIP), with only flags before it. Its offset moved from 8 (3.10)
// to 16 (4.15, flags became bits in a u64); exactly one place may fit.
func mcaBanksAt(cfg []byte) (int, error) {
	le := binary.LittleEndian
	var at []int
	for i := 1; i+2 <= len(cfg); i++ {
		if b := cfg[i]; b < 1 || b > maxMCEBanks {
			continue
		}
		if bl := int8(cfg[i+1]); bl < -1 || bl > 1 {
			continue
		}
		a := (i + 2 + 3) &^ 3
		if a+16 > len(cfg) {
			continue
		}
		if tol := int32(le.Uint32(cfg[a:])); tol < 0 || tol > 3 {
			continue
		}
		if rip := le.Uint32(cfg[a+12:]); rip != 0 && rip != 0x17a {
			continue
		}
		flags := true
		for _, c := range cfg[:i] {
			flags = flags && c < 0x20
		}
		if flags {
			at = append(at, i)
		}
	}
	if len(at) != 1 {
		return 0, fmt.Errorf("the kernel's machine-check settings show %d places for its bank count", len(at))
	}
	return at[0], nil
}

// cpuListCount counts the processors in a kernel CPU list ("0-3,6").
func cpuListCount(s string) int {
	n := 0
	for _, part := range strings.Split(strings.TrimSpace(s), ",") {
		lo, hi, rng := strings.Cut(part, "-")
		a, err1 := strconv.Atoi(lo)
		b := a
		var err2 error
		if rng {
			b, err2 = strconv.Atoi(hi)
		}
		if err1 == nil && err2 == nil && b >= a {
			n += b - a + 1
		}
	}
	return n
}
