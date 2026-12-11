package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// msrMem is kernel memory for findSavedMSRs: arrays of entries by address.
type msrMem map[uint64][]byte

func (m msrMem) read(va uint64, n int) ([]byte, error) {
	b, ok := m[va]
	if !ok || len(b) < n {
		return nil, fmt.Errorf("not mapped")
	}
	return b[:n], nil
}

// entries builds a list as a kernel keeps it: valid, padding (kmalloc'd, so
// not zero), msr_no, more padding, the saved value and the unused fields.
func entries(es ...[2]uint32) []byte {
	b := make([]byte, len(es)*savedMSRSize)
	for i, e := range es {
		x := b[i*savedMSRSize:]
		for j := range x[:savedMSRSize] {
			x[j] = 0xa5
		}
		x[0] = byte(e[1])
		binary.LittleEndian.PutUint32(x[8:], e[0])
		binary.LittleEndian.PutUint64(x[16:], 0)
	}
	return b
}

var direct = [2]uint64{0xffff888000000000, 0xffff888000000000 + 1<<46}

func putList(ctx []byte, at int, num uint32, ptr uint64) {
	binary.LittleEndian.PutUint32(ctx[at:], num)
	binary.LittleEndian.PutUint32(ctx[at+4:], 0)
	binary.LittleEndian.PutUint64(ctx[at+8:], ptr)
}

func TestFindSavedMSRs(t *testing.T) {
	ctx := make([]byte, 512)
	for i := range ctx {
		ctx[i] = byte(i * 7)
	}
	mem := msrMem{}
	// RHEL 8's layout: the list after a one-byte bool, at an odd offset (the structure is packed)
	arr := uint64(0xffff888000123000)
	mem[arr] = entries([2]uint32{0x48, 1}, [2]uint32{0x122, 0}, [2]uint32{0xc0011029, 1})
	putList(ctx, 249, 3, arr)
	// decoys: a pair whose "valid" is no bool, one of registers no kernel
	// keeps, and one pointing outside the map of all memory
	mem[0xffff888000200000] = entries([2]uint32{0x48, 7}, [2]uint32{0x122, 1})
	putList(ctx, 16, 2, 0xffff888000200000)
	mem[0xffff888000300000] = entries([2]uint32{0x10, 1}, [2]uint32{0x20, 1})
	putList(ctx, 40, 2, 0xffff888000300000)
	mem[0xffffffffc0001000] = entries([2]uint32{0x48, 1})
	putList(ctx, 80, 1, 0xffffffffc0001000)

	list, err := findSavedMSRs(ctx, direct, mem.read)
	if err != nil || len(list) != 3 {
		t.Fatalf("found %v, %v (want the three registers at offset 249)", list, err)
	}
	want := []savedMSR{{0x48, true, arr}, {0x122, false, arr + 40}, {0xc0011029, true, arr + 80}}
	for i, w := range want {
		if list[i] != w {
			t.Errorf("entry %d read as %+v, not %+v", i, list[i], w)
		}
	}
	// two places that both qualify: not guessed between
	mem[0xffff888000400000] = entries([2]uint32{0x48, 1})
	putList(ctx, 120, 1, 0xffff888000400000)
	if l, err := findSavedMSRs(ctx, direct, mem.read); err == nil || l != nil {
		t.Errorf("two candidate lists were not refused: %v", l)
	}
	// a kernel with no list (3.10): nothing, and no error
	if l, err := findSavedMSRs(make([]byte, 512), direct, mem.read); err != nil || l != nil {
		t.Errorf("an empty saved_context gave %v, %v", l, err)
	}
}

func TestMSRsLine(t *testing.T) {
	l := msrsLine([]savedMSR{{0x48, true, 0}, {0xc0011029, false, 0}}, nil)
	if l != "MSRS=48:1,c0011029:0" {
		t.Errorf("said %q", l)
	}
	m, ok := parseMSRs(strings.TrimPrefix(l, "MSRS="))
	if !ok || len(m) != 2 || !m[0x48] || m[0xc0011029] {
		t.Errorf("read back as %v, %v", m, ok)
	}
	if msrsLine(nil, errors.New("no kcore")) != "MSRS=?" {
		t.Error("an unreadable list is not said as unknown")
	}
	if _, ok := parseMSRs("?"); ok {
		t.Error("a receiver that could not read its list was taken as having said")
	}
	if m, ok := parseMSRs(""); !ok || len(m) != 0 {
		t.Error("a receiver whose kernel keeps no list was not taken at its word")
	}
	for _, bad := range []string{"48", "48:2", "zz:1", "48:1,"} {
		if _, ok := parseMSRs(bad); ok {
			t.Errorf("%q was read as an answer", bad)
		}
	}
}

func TestMSRsEdits(t *testing.T) {
	mine := []savedMSR{{0x48, true, 0xffff888000123000}, {0x122, false, 0xffff888000123028}, {0xc0011029, true, 0xffff888000123050}}
	pa := func(va uint64) (uint64, error) { return va - direct[0], nil }
	type put struct {
		pa   uint64
		data []byte
	}
	var puts []put
	putPA := func(fix string, at uint64, d []byte) {
		if fix != "msrs" {
			t.Errorf("edit filed under %q", fix)
		}
		puts = append(puts, put{at, d})
	}
	// the receiver's kernel found DE_CFG not valid on the new machine, and TSX_CTRL
	// valid there (not valid here: left as it is, the kernel's own decision here)
	note := msrsEdits(mine, map[uint32]bool{0x48: true, 0x122: true, 0xc0011029: false}, true, pa, putPA)
	if len(puts) != 1 || puts[0].pa != 0x123050 || len(puts[0].data) != 1 || puts[0].data[0] != 0 {
		t.Errorf("edits %+v (want DE_CFG's valid byte set to 0, nothing else)", puts)
	}
	if !strings.Contains(note, "0xc0011029") || strings.Contains(note, "0x48") {
		t.Errorf("note %q", note)
	}
	// a register the receiver did not name is not written there either
	puts = nil
	msrsEdits(mine, map[uint32]bool{0xc0011029: true}, true, pa, putPA)
	if len(puts) != 2 || puts[0].pa != 0x123000 || puts[1].pa != 0x123028 {
		t.Errorf("a register missing from the receiver's answer was kept: %+v", puts)
	}
	// F138: RHEL 8's 4.18 decides "valid" at each freeze, so before the freeze
	// every entry reads not valid; the receiver measured what the new
	// machine takes, and TSX_CTRL, which ESXi took, is cleared all the same
	rhel8 := []savedMSR{{0x48, false, 0xffff888000123000}, {0x122, false, 0xffff888000123028},
		{0x10f, false, 0xffff888000123050}, {0xc0011029, false, 0xffff888000123078}}
	puts = nil
	note = msrsEdits(rhel8, map[uint32]bool{0x48: true, 0x122: false, 0x10f: false, 0x123: false, 0xc0011020: false,
		0xc0011029: false}, true, pa, putPA)
	if len(puts) != 3 || puts[0].pa != 0x123050 || puts[1].pa != 0x123028 || puts[2].pa != 0x123078 {
		t.Errorf("F138: edits %+v (want TSX_FORCE_ABORT, TSX_CTRL and DE_CFG cleared, SPEC_CTRL kept)", puts)
	}
	if !strings.Contains(note, "0x122") || strings.Contains(note, "0x48,") || strings.Contains(note, "nothing") ||
		!strings.Contains(note, "does not take them, and writing them there") {
		t.Errorf("F138: note %q", note)
	}
	// a receiver whose kernel keeps no list there: nothing changed
	puts = nil
	if n := msrsEdits(mine, map[uint32]bool{}, true, pa, putPA); len(puts) != 0 {
		t.Errorf("an empty list from the receiver dropped registers: %q, %+v", n, puts)
	}
	// nothing to do, and a receiver that said nothing changes nothing
	puts = nil
	if n := msrsEdits(mine, map[uint32]bool{0x48: true, 0x122: true, 0xc0011029: true}, true, pa, putPA); len(puts) != 0 || !strings.Contains(n, "nothing to correct") {
		t.Errorf("all writable: %q, %+v", n, puts)
	}
	if n := msrsEdits(mine, nil, false, pa, putPA); len(puts) != 0 || !strings.Contains(n, "could not say") {
		t.Errorf("unsaid: %q, %+v", n, puts)
	}
	if n := msrsEdits(nil, map[uint32]bool{0x48: false}, true, pa, putPA); len(puts) != 0 || !strings.Contains(n, "keeps no processor registers") {
		t.Errorf("no list: %q, %+v", n, puts)
	}
	// a place that cannot be proved is left, and said
	n := msrsEdits(mine, map[uint32]bool{0x48: true}, true, func(uint64) (uint64, error) { return 0, fmt.Errorf("holds other bytes") }, putPA)
	if len(puts) != 0 || !strings.Contains(n, "could not be found") {
		t.Errorf("unproved place: %q, %+v", n, puts)
	}
}

// F138: what the receiver says. Measured, every register a kernel is known to
// keep is said, with what this machine's processor answered; without the msr
// device, only a list decided at boot can be taken at its word.
func TestMSRsReport(t *testing.T) {
	// RHEL 8's list before any freeze: every entry not valid, whatever the processor takes
	list := []savedMSR{{0x48, false, 0}, {0x122, false, 0}, {0x10f, false, 0}, {0x123, false, 0},
		{0xc0011020, false, 0}, {0xc0011029, false, 0}}
	takes := map[uint32]bool{0x48: true, 0x10a: true}
	asked := map[uint32]bool{}
	read := func(n uint32) (bool, error) { asked[n] = true; return takes[n], nil }
	l := msrsReport(list, nil, read)
	m, ok := parseMSRs(strings.TrimPrefix(l, "MSRS="))
	if !ok || !m[0x48] || m[0x122] || len(m) != len(knownSaved) {
		t.Errorf("measured: %q", l)
	}
	for n := range knownSaved {
		if !asked[n] {
			t.Errorf("%#x, a register kernels keep, was not asked", n)
		}
	}
	// a register on the list that no kernel was known to keep is asked too
	asked = map[uint32]bool{}
	if l := msrsReport(append(list, savedMSR{0x1a0, false, 0}), nil, read); !asked[0x1a0] || !strings.Contains(l, "1a0:0") {
		t.Errorf("the kernel's own register was not measured: %q", l)
	}
	// the device fails half way: not a measurement; the list decides, or nothing does
	broken := func(n uint32) (bool, error) {
		if n == 0x122 {
			return false, errors.New("no such device")
		}
		return true, nil
	}
	if l := msrsReport(list, nil, broken); l != "MSRS=?" {
		t.Errorf("a broken measurement over an undecided list: %q", l)
	}
	boot := []savedMSR{{0x48, true, 0}, {0xc0011029, false, 0}}
	if l := msrsReport(boot, nil, nil); l != "MSRS=48:1,c0011029:0" {
		t.Errorf("a list decided at boot, unmeasured: %q", l)
	}
	if l := msrsReport(list, nil, nil); l != "MSRS=?" {
		t.Errorf("a list with nothing valid, unmeasured, was taken at its word: %q", l)
	}
	if l := msrsReport(nil, nil, nil); l != "MSRS=" {
		t.Errorf("no list, unmeasured: %q", l)
	}
	if l := msrsReport(nil, errors.New("no kcore"), nil); l != "MSRS=?" {
		t.Errorf("an unreadable list, unmeasured: %q", l)
	}
	// the receiver measures, and its initramfs carries the device's module without depending on it
	b, _ := os.ReadFile("msrs_linux.go")
	if !regexp.MustCompile(`(?s)func msrsHello\(\) string \{.*?f, ferr := os\.Open\("/dev/cpu/0/msr"\)\s+if ferr != nil \{[^}]*modprobeCmd\("-q", "msr"\)\.Run\(\)\s+f, ferr = os\.Open\("/dev/cpu/0/msr"\)\s+\}\s+if ferr != nil \{\s+return msrsReport\(list, err, nil\)\s+\}\s+defer f\.Close\(\)\s+return msrsReport\(list, err, func`).Match(b) {
		t.Error("the receiver does not measure through the msr device")
	}
	bt, _ := os.ReadFile("boot.go")
	for _, re := range []string{`var rxOptional = \[\]string\{"msr"\}`, `opt, _, _ := rxPlan\(rxOptional, files, inKernel\)\s+ask := append\(append\(\[\]string\(nil\), add\.\.\.\), opt\.\.\.\)`,
		`"--add-drivers", strings\.Join\(ask, " "\)`, `f\.WriteString\("\\n" \+ strings\.Join\(ask, "\\n"\) \+ "\\n"\)`, `missingFrom\(add, have\)`} {
		if !regexp.MustCompile(re).Match(bt) {
			t.Errorf("mkrx: %s", re)
		}
	}
}

// The receiver says it, the sender reads it, and every move asks for it.
func TestMSRsWiring(t *testing.T) {
	snap, _ := os.ReadFile("snap.go")
	patch, _ := os.ReadFile("patch.go")
	s := string(snap)
	if !regexp.MustCompile(`lines = append\(lines, fmt.Sprintf\("MCEBANKS=%d", mceBanks\(\)\)\)[^\n]*\n\s+lines = append\(lines, msrsHello\(\)\)`).MatchString(s) {
		t.Error("the receiver does not say which processor registers its kernel can write back")
	}
	if !regexp.MustCompile(`strings.HasPrefix\(line, "MSRS="\) \{\s+targetMSRs, targetMSRsSaid = parseMSRs\(line\[5:\]\)`).MatchString(s) {
		t.Error("the sender does not read the receiver's MSRS= line")
	}
	if !regexp.MustCompile(`return append\(f, "caps", "apicrate", "mcebanks", "msrs", `).MatchString(s) {
		t.Error("a move does not ask for the msrs correction")
	}
	if !regexp.MustCompile(`case "msrs":\s+fs.notes = append\(fs.notes, msrsFix\(putPA, targetMSRs, targetMSRsSaid\)\)`).Match(patch) {
		t.Error("the msrs correction is not made")
	}
}
