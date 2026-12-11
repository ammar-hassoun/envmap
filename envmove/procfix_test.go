package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The numbers here are a real kernel's: AlmaLinux 10.2 (6.12.0-211.7.3) on a
// Proxmox VM, read on 9 December 2026 (/proc/timer_list, and the engine's own
// dry run, envmove fixes -bus 66000000).

func TestKernelTimerLimits(t *testing.T) {
	// The KVM guest's local APIC timer: mult 268431161, shift 32, limits as
	// /proc/timer_list showed them. The kernel's conversion, redone here,
	// must give the same limits, or lapicDevice would refuse every kernel.
	if got := cevDelta2ns(lapicMaxTicks, 268431161, 32, true); got != 34360288121 {
		t.Fatalf("max_delta_ns: got %d, the kernel has 34360288121", got)
	}
	if got := cevDelta2ns(lapicMinTicks, 268431161, 32, false); got != 1000 {
		t.Fatalf("min_delta_ns: got %d, the kernel has 1000", got)
	}
}

func device(at int, maxNs, minNs uint64, mult, shift uint32) []byte {
	b := make([]byte, 64)
	le := binary.LittleEndian
	le.PutUint64(b[8:], 0xffffffff81234560) // set_next_event
	le.PutUint64(b[at:], maxNs)
	le.PutUint64(b[at+8:], minNs)
	le.PutUint32(b[at+16:], mult)
	le.PutUint32(b[at+20:], shift)
	return b
}

func TestTimerRescaled(t *testing.T) {
	for _, at := range []int{32, 24} { // with and without set_next_ktime
		d, err := lapicDevice(device(at, 34360288121, 1000, 268431161, 32))
		if err != nil {
			t.Fatalf("layout at %d: %v", at, err)
		}
		if d.multAt != at+16 || d.maxAt != at {
			t.Fatalf("layout at %d read at %d", at, d.maxAt)
		}
		if hz := d.tickHz(); hz < 62.49e6 || hz > 62.51e6 {
			t.Fatalf("the KVM timer counts at %.0f Hz, want 62.5 MHz (1 GHz / 16)", hz)
		}
		// To VMware's 66 MHz bus: the factor and limits the dry run planned.
		n, err := d.rescaled(66e6 / apicDivisor)
		if err != nil {
			t.Fatal(err)
		}
		if n.mult != 17716740 || n.maxNs != 520602099064 || n.minNs != 3637 { // as the real dry run planned: 0x79364d9d78, 0xe35
			t.Fatalf("rescaled to %d / %d / %d", n.mult, n.maxNs, n.minNs)
		}
		b := device(at, 34360288121, 1000, 268431161, 32)
		n.put(b)
		back, err := lapicDevice(b)
		if err != nil || back.mult != n.mult || back.tickHz() < 4.12e6 || back.tickHz() > 4.13e6 {
			t.Fatalf("written device reads back as %+v (%v)", back, err)
		}
	}
	// Numbers that are not the kernel's own for that factor are never taken
	// for a timer device: a wrong layout must not be written to.
	if _, err := lapicDevice(device(32, 34360288120, 1000, 268431161, 32)); err == nil {
		t.Fatal("a device whose limits do not follow from its factor was accepted")
	}
	if _, err := lapicDevice(make([]byte, 64)); err == nil {
		t.Fatal("an empty device was accepted")
	}
	if !sameRate(62.5e6, 62.5e6*(1+400e-6)) || sameRate(62.5e6, 4.125e6) {
		t.Fatal("sameRate")
	}
}

func TestBusFromVMwareLog(t *testing.T) {
	log := "[    0.000000] vmware: TSC freq read from hypervisor : 2294.609 MHz\n" +
		"[    0.000000] vmware: Host bus clock speed read from hypervisor : 66000000 Hz\n"
	if got := busHzFrom(log); got != 66000000 {
		t.Fatalf("got %d", got)
	}
	if busHzFrom("[ 0.000] kvm-clock: Using msrs 4b564d01 and 4b564d00\n") != 0 {
		t.Fatal("a KVM log has no bus clock line")
	}
}

// capsFixture is boot_cpu_data with its feature words at off, after some
// unrelated fields, and a names table of words words.
func capsFixture(off, words int) (mem []byte, names []string, boot []uint32) {
	names = make([]string, words*32)
	for i := range names {
		if i%3 != 2 { // some bits have no name, as in the kernel's table
			names[i] = "f" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676))
		}
	}
	names[0], names[4*32+31] = "fpu", "hypervisor"
	boot = make([]uint32, words)
	x := uint32(0x9e3779b9)
	for i := range boot {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		boot[i] = x
	}
	boot[0] |= 1
	mem = make([]byte, off+words*4+96)
	for i := 0; i < off; i++ {
		mem[i] = byte(i * 7)
	}
	for i, w := range boot {
		binary.LittleEndian.PutUint32(mem[off+4*i:], w)
	}
	copy(mem[off+words*4:], "GenuineIntel")
	return mem, names, boot
}

func TestCapsFound(t *testing.T) {
	for _, off := range []int{20, 24, 40} {
		mem, names, boot := capsFixture(off, 22)
		have := map[string]bool{}
		for i, n := range names {
			if n != "" && boot[i/32]>>(uint(i)%32)&1 == 1 {
				have[n] = true
			}
		}
		got, err := findCaps(mem, names, have)
		if err != nil || got != off {
			t.Fatalf("features at %d: found at %d (%v)", off, got, err)
		}
		// A feature the kernel turned off after copying the first
		// processor's list: still found, by a wide margin.
		for _, n := range []string{names[4*32+24], names[9*32+7]} {
			have[n] = !have[n]
		}
		if got, err := findCaps(mem, names, have); err != nil || got != off {
			t.Fatalf("with two late changes: found at %d (%v)", got, err)
		}
	}
	// Processors that share nothing with the memory: no place is certain.
	mem, names, _ := capsFixture(24, 22)
	if _, err := findCaps(mem, names, map[string]bool{"fpu": true}); err == nil {
		t.Fatal("a list that matches nowhere was taken")
	}
}

func TestCapsCleared(t *testing.T) {
	// What the kernel already took away stays taken away; everything the
	// boot processor lacked is added; nothing it had is.
	cur := []uint32{0x00000002, 0, 0x80000000} // bits a kernel took away are never bits it has
	boot := []uint32{0x178bfbfd, 0xffffffff, 0x00000128}
	got := capsCleared(cur, boot)
	for i := range got {
		if got[i]&boot[i] != 0 || got[i]|boot[i] != 0xffffffff || got[i]&cur[i] != cur[i] {
			t.Fatalf("word %d: %#x", i, got[i])
		}
	}
	// TSC deadline (word 4 bit 24) and SMEP (word 9 bit 7), absent at boot
	// on the Proxmox VM, end up taken away.
	b := make([]uint32, 22)
	b[4], b[9] = 0xbef83201, 0x00000128
	c := capsCleared(make([]uint32, 22), b)
	if c[4]>>24&1 != 1 || c[9]>>7&1 != 1 {
		t.Fatalf("tsc_deadline_timer or smep not taken away: %#x %#x", c[4], c[9])
	}
}

func TestProcFixWired(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	snap, patch := read("snap.go"), read("patch.go")
	for _, re := range []string{
		`return append\(f, "caps", "apicrate", "mcebanks", "msrs", "pciehp", "display"(, "gfpcount")?\)`, // every move asks for all five
		`lines = append\(lines, fmt.Sprintf\("MCEBANKS=%d", mceBanks\(\)\)\)`,
		`targetBanks, _ = strconv.Atoi\(line\[9:\]\)`,
		`lines = append\(lines, fmt.Sprintf\("APICBUS=%d", apicBusHz\(\)\)\)`, // the receiver says its clock
		`targetAPICBus, _ = strconv.ParseUint\(line\[8:\], 10, 64\)`,          // the sender hears it
	} {
		if !regexp.MustCompile(re).MatchString(snap) {
			t.Errorf("snap.go lacks %s", re)
		}
	}
	for _, re := range []string{
		`case "caps":\s+fs.notes = append\(fs.notes, capsFix\(putPA\)\)`,
		`case "apicrate":\s+n, err := apicRateFix\(putPA, targetAPICBus\)\s+if err != nil \{\s+return nil, err`,
		`case "mcebanks":\s+n, err := mceBanksFix\(putPA, targetBanks\)\s+if err != nil \{\s+return nil, err`, // F92: it may refuse
	} {
		if !regexp.MustCompile(re).MatchString(patch) {
			t.Errorf("patch.go lacks %s", re)
		}
	}
	// a kernel without the per-processor count goes to oneCountBanks, which
	// names the receiver's banks, lowers the count, and refuses otherwise
	pl := read("procfix_linux.go")
	for _, re := range []string{
		`if _, ok := syms\["mce_num_banks"\]; !ok \{\s+return oneCountBanks\(putPA, syms, addrs, rx\)`,
		`if rx > named \{`,
		`case l.fresh\(mem, named\):\s+for j := named; j < rx; j\+\+ \{\s+data := l.naming\(j\)`,
		`putPA\("mcebanks", pa, data\)`,
		`if count > rx \{\s+pa, err := k.verified\(cs.addr\+uint64\(at\), 1\)`,
		`default:\s+return refuse\(`,
	} {
		if !regexp.MustCompile(re).MatchString(pl) {
			t.Errorf("procfix_linux.go lacks %s", re)
		}
	}
}

// el7Banks is CentOS 7's (3.10.0-1160) list of machine-check banks as read
// on 10 December 2026 from a VM on ESXi 8 (8 banks): 32 entries of 64 bytes,
// 0 to 7 named. long=false gives the shape of a kernel whose list is only as
// long as its count: other objects follow the 8th entry.
func el7Banks(base uint64, named int, long bool) []byte {
	le := binary.LittleEndian
	mem := make([]byte, 33*64)
	n := 32
	if !long {
		n = named
	}
	for j := 0; j < n; j++ {
		e := mem[j*64:]
		le.PutUint64(e, ^uint64(0))
		e[8] = 1
		if j < named {
			le.PutUint64(e[16:], base+uint64(j*64+48))
			le.PutUint16(e[24:], 0o644)
			le.PutUint64(e[32:], 0xffffffffa544a860) // show_bank
			le.PutUint64(e[40:], 0xffffffffa544a670) // set_bank
			copy(e[48:], fmt.Sprintf("bank%d", j))
		}
	}
	for i := n * 64; i < len(mem); i++ {
		mem[i] = byte(i*7 + 3) // another object
	}
	return mem
}

func TestMCEOneCount(t *testing.T) {
	const base = 0xffff9dcd3af7b000
	mem := el7Banks(base, 8, true)
	l, err := mceListLayout(mem[:1024], base)
	if err != nil {
		t.Fatal(err)
	}
	if l.size != 64 || l.nameAt != 16 || l.textAt != 48 {
		t.Fatalf("layout %+v", l)
	}
	named, err := l.named(mem)
	if err != nil || named != 8 {
		t.Fatalf("named %d %v", named, err)
	}
	if !l.fresh(mem, 8) {
		t.Fatal("a list set up for 32 banks not seen as such")
	}
	if l.fresh(el7Banks(base, 8, false), 8) {
		t.Fatal("a list as long as its count taken for one of 32")
	}
	// bank 8 named the way the kernel named bank 0 to 7 (the field the
	// processor that counts 10 reads, the NULL of M025e)
	want := el7Banks(base, 10, true)[8*64+16 : 9*64]
	if got := l.naming(8); string(got) != string(want) {
		t.Fatalf("bank 8 named\n%x\nnot as the kernel names its own\n%x", got, want)
	}
	// and a list named that way reads as named, as the next move sees it
	m2 := append([]byte(nil), mem...)
	copy(m2[8*64+16:], l.naming(8))
	copy(m2[9*64+16:], l.naming(9))
	if n, _ := l.named(m2); n != 10 || !l.fresh(m2, 10) {
		t.Fatalf("after naming: named %d, rest fresh %v", n, l.fresh(m2, 10))
	}
	// a list with entries unlike each other is not corrected
	m3 := append([]byte(nil), mem...)
	m3[3*64+32] ^= 1
	if _, err := l.named(m3); err == nil {
		t.Fatal("a bank unlike the others accepted")
	}
	if _, err := mceListLayout(make([]byte, 1024), base); err == nil {
		t.Fatal("a layout found in zeros")
	}
}

func TestMCACount(t *testing.T) {
	// CentOS 7, 3.10.0-1160: eight flags, banks 8, bootlog -1, tolerant 1,
	// monarch_timeout 1000000, panic_timeout 30, rip_msr 0 (read 10 December 2026)
	el7, _ := hex.DecodeString("000000000000000008ff00000100000040420f001e0000000000000000000000")
	if at, err := mcaBanksAt(el7); err != nil || at != 8 {
		t.Fatalf("3.10: %d %v", at, err)
	}
	// read eight bytes further (a kernel listing no symbol between), panic_timeout
	// (30) and what follows also fit the fields: only flags come before the count
	if at, err := mcaBanksAt(append(el7, make([]byte, 8)...)); err != nil || at != 8 {
		t.Fatalf("3.10, read longer: %d %v", at, err)
	}
	// 4.15 to 5.2: four flags, a u64 of bits, then the same fields
	v4, _ := hex.DecodeString("0000000000000000" + "0400000000000000" + "0a00000001000000" + "40420f001e0000007a010000")
	if at, err := mcaBanksAt(v4); err != nil || at != 16 {
		t.Fatalf("4.15: %d %v", at, err)
	}
	if _, err := mcaBanksAt(make([]byte, 32)); err == nil {
		t.Fatal("a count found where there is none")
	}
	for s, n := range map[string]int{"0-1": 2, "0": 1, "0-3,6": 5, "": 0, "0-1\n": 2} {
		if got := cpuListCount(s); got != n {
			t.Errorf("cpuListCount(%q) = %d, want %d", s, got, n)
		}
	}
}
