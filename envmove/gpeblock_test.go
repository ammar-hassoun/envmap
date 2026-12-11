package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"testing"
)

// fakeKernel is a piece of a kernel's memory: objects placed at addresses in
// the direct map, everything between them zeros.
type fakeKernel struct {
	base uint64
	mem  []byte
}

func newFakeKernel() *fakeKernel {
	return &fakeKernel{base: 0xffff888000100000, mem: make([]byte, 1<<16)}
}

func (f *fakeKernel) read(va uint64, n int) ([]byte, error) {
	if va < f.base || va+uint64(n) > f.base+uint64(len(f.mem)) {
		return nil, fmt.Errorf("unmapped %#x", va)
	}
	return append([]byte(nil), f.mem[va-f.base:va-f.base+uint64(n)]...), nil
}
func (f *fakeKernel) at(va uint64) []byte       { return f.mem[va-f.base:] }
func (f *fakeKernel) put64(va uint64, v uint64) { binary.LittleEndian.PutUint64(f.at(va), v) }

// gpeLayout is one kernel version's shape of the block, a register pair and
// a per-event entry.
type gpeLayout struct {
	name                               string
	regsOff, eventsOff, addrOff        int
	countOff                           int
	stride, statusOff, enableOff, desc int // desc: 8 for ACPICA's acpi_gpe_address, 4 for a packed acpi_generic_address
	eventSize, eventRegOff             int
}

var (
	// ACPICA since 2020 (Linux 5.10 on): acpi_gpe_address {u8 space_id; u64 address}
	newGPELayout = gpeLayout{"acpi_gpe_address", 32, 40, 48, 56, 40, 8, 24, 8, 24, 8}
	// before it (CentOS 7's 3.10, EL8's 4.18): packed acpi_generic_address
	oldGPELayout = gpeLayout{"acpi_generic_address", 32, 40, 52, 60, 30, 4, 16, 4, 24, 8}
)

const (
	fakeBlock  = 0xffff888000100100
	fakeRegs   = 0xffff888000101000
	fakeEvents = 0xffff888000104000
)

// boot lays a block out as the kernel makes it at boot: pairs register pairs
// whose status ports start at base.
func (f *fakeKernel) boot(l gpeLayout, base uint64, pairs int) {
	f.put64(fakeBlock+uint64(l.regsOff), fakeRegs)
	f.put64(fakeBlock+uint64(l.eventsOff), fakeEvents)
	f.put64(fakeBlock+8, 0xffff888000100800) // other pointers of the block
	f.put64(fakeBlock+uint64(l.addrOff), base)
	binary.LittleEndian.PutUint32(f.at(fakeBlock+uint64(l.countOff)), uint32(pairs))
	binary.LittleEndian.PutUint16(f.at(fakeBlock+uint64(l.countOff+4)), uint16(pairs*8))
	for i := 0; i < pairs; i++ {
		e := fakeRegs + uint64(i*l.stride)
		for _, o := range []int{l.statusOff, l.enableOff} {
			f.at(e + uint64(o-l.desc))[0] = 1 // I/O space
			if l.desc == 4 {
				f.at(e + uint64(o-l.desc))[1] = 8 // 8 bits wide
			}
		}
		f.put64(e+uint64(l.statusOff), base+uint64(i))
		f.put64(e+uint64(l.enableOff), base+uint64(pairs+i))
		f.at(e + uint64(l.enableOff+8))[0] = byte(i * 8) // its first event's number
		for j := 0; j < 8; j++ {
			ev := fakeEvents + uint64((i*8+j)*l.eventSize)
			f.put64(ev, 0xffff888000108000+uint64(j)) // what the event runs
			f.put64(ev+uint64(l.eventRegOff), e)
		}
	}
}

func (f *fakeKernel) block() []byte { b, _ := f.read(fakeBlock, 96); return b }

// move is the fix as acpiports does it, applied to this memory.
func (f *fakeKernel) move(t *testing.T, rb uint64, rn int) gpeShape {
	t.Helper()
	sh, err := gpeShapeOf(f.block(), f.read)
	if err != nil {
		t.Fatal(err)
	}
	ws, _, err := gpePlan(sh, rb, rn)
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range ws {
		at := uint64(fakeBlock)
		if w.regs {
			at = fakeRegs
		}
		copy(f.at(at+uint64(w.off)), w.data)
	}
	return sh
}

// reads is what the kernel's ACPI interrupt handler reads: for every pair it
// counts, the status port and the enable port (acpi_ev_gpe_detect).
func (f *fakeKernel) reads(l gpeLayout) [][2]uint64 {
	n := int(binary.LittleEndian.Uint32(f.at(fakeBlock + uint64(l.countOff))))
	var out [][2]uint64
	for i := 0; i < n; i++ {
		e := fakeRegs + uint64(i*l.stride)
		out = append(out, [2]uint64{binary.LittleEndian.Uint64(f.at(e + uint64(l.statusOff))), binary.LittleEndian.Uint64(f.at(e + uint64(l.enableOff)))})
	}
	return out
}

func wantPorts(t *testing.T, what string, got [][2]uint64, base uint64, half, n int) {
	t.Helper()
	if len(got) != n {
		t.Fatalf("%s: the kernel reads %d pair(s), want %d", what, len(got), n)
	}
	for i, p := range got {
		if p[0] != base+uint64(i) || p[1] != base+uint64(half+i) {
			t.Errorf("%s: pair %d reads status %#x, enable %#x; want %#x, %#x", what, i, p[0], p[1], base+uint64(i), base+uint64(half+i))
		}
	}
}

// The machines of 10 December 2026: a Proxmox VM with the i440fx chipset
// (2 pairs at 0xafe0), one with q35 (8 pairs at 0x620), and a machine with one
// pair (a smaller block, to see the kernel's room given back).
func TestGPEBlockAcrossMachines(t *testing.T) {
	for _, l := range []gpeLayout{newGPELayout, oldGPELayout} {
		t.Run(l.name, func(t *testing.T) {
			f := newFakeKernel()
			f.boot(l, 0xafe0, 2)
			sh := f.move(t, 0x620, 8)
			if sh.base != 0xafe0 || sh.count != 2 || sh.capacity != 2 || sh.stride != l.stride || sh.addrOff != l.addrOff {
				t.Fatalf("the boot block read as %+v", sh)
			}
			wantPorts(t, "i440fx to q35", f.reads(l), 0x620, 8, 2)
			if got := binary.LittleEndian.Uint64(f.at(fakeBlock + uint64(l.addrOff))); got != 0x620 {
				t.Errorf("the block's own address is %#x", got)
			}
			f.move(t, 0x1020, 1)
			wantPorts(t, "q35 to a machine with one pair", f.reads(l), 0x1020, 1, 1)
			sh = f.move(t, 0xafe0, 2)
			if sh.capacity != 2 {
				t.Errorf("the room the kernel made at boot is read as %d pair(s), want 2", sh.capacity)
			}
			wantPorts(t, "back to i440fx: both pairs read again", f.reads(l), 0xafe0, 2, 2)
			if ws, _, _ := gpePlan(f.shape(t), 0xafe0, 2); len(ws) != 0 {
				t.Errorf("a block already at the receiver's ports was changed again: %d writes", len(ws))
			}
			if f.at(fakeRegs + uint64(l.enableOff+8))[0] != 0 || f.at(fakeRegs + uint64(l.stride+l.enableOff+8))[0] != 8 {
				t.Error("the pairs' own event numbers were touched")
			}
		})
	}
}

func (f *fakeKernel) shape(t *testing.T) gpeShape {
	t.Helper()
	sh, err := gpeShapeOf(f.block(), f.read)
	if err != nil {
		t.Fatal(err)
	}
	return sh
}

// A kernel started on a machine with one pair (spacing not visible in use):
// it learns the spacing from its per-event list only once a later move left
// it room; until then only the pair in use changes.
func TestGPEBlockOnePair(t *testing.T) {
	f := newFakeKernel()
	f.boot(newGPELayout, 0x1020, 1)
	sh := f.move(t, 0x620, 8)
	if sh.capacity != 1 {
		t.Fatalf("room read as %d", sh.capacity)
	}
	wantPorts(t, "one pair to q35", f.reads(newGPELayout), 0x620, 8, 1)
	if binary.LittleEndian.Uint64(f.at(fakeRegs+uint64(newGPELayout.stride+newGPELayout.statusOff))) != 0 {
		t.Error("memory past the kernel's one pair was written")
	}
}

// Room past the pairs in use is believed only where the pairs hold the
// ports one after another: memory the kernel's list does not describe is
// never written.
func TestGPEBlockRoomProved(t *testing.T) {
	f := newFakeKernel()
	f.boot(newGPELayout, 0xafe0, 2)
	binary.LittleEndian.PutUint32(f.at(fakeBlock+uint64(newGPELayout.countOff)), 1)
	binary.LittleEndian.PutUint16(f.at(fakeBlock+uint64(newGPELayout.countOff+4)), 8)
	second := fakeRegs + uint64(newGPELayout.stride+newGPELayout.statusOff)
	f.put64(second, 0x5000)
	sh := f.move(t, 0x620, 8)
	if sh.capacity != 1 {
		t.Errorf("room read as %d pair(s) past a pair holding other ports", sh.capacity)
	}
	wantPorts(t, "one pair in use", f.reads(newGPELayout), 0x620, 8, 1)
	if binary.LittleEndian.Uint64(f.at(second)) != 0x5000 {
		t.Error("a pair the kernel's list does not describe was written")
	}
}

func TestGPEBlockNoneOnReceiver(t *testing.T) {
	f := newFakeKernel()
	f.boot(newGPELayout, 0xafe0, 2)
	sh := f.shape(t)
	ws, n, err := gpePlan(sh, 0, 0)
	if err != nil || n != 0 || len(ws) != 1 || ws[0].regs || ws[0].off != sh.countOff {
		t.Fatalf("a receiver without the block: %v %d %+v", err, n, ws)
	}
	if _, _, err := gpePlan(sh, 0xfff8, 8); err == nil {
		t.Error("ports past 0xffff taken")
	}
}

func TestGPEBlockRefusals(t *testing.T) {
	f := newFakeKernel()
	f.boot(newGPELayout, 0xafe0, 2)
	b := f.block()
	binary.LittleEndian.PutUint32(b[newGPELayout.countOff:], 3) // the count no longer matches the event count beside it
	if _, err := gpeShapeOf(b, f.read); err == nil {
		t.Error("a block without a register count taken")
	}
	g := newFakeKernel()
	g.boot(newGPELayout, 0xafe0, 2)
	g.put64(fakeRegs+uint64(newGPELayout.stride+newGPELayout.statusOff), 0xafe5) // the second pair is not the first's neighbour
	if _, err := gpeShapeOf(g.block(), g.read); err == nil {
		t.Error("a register list that does not hold one pair after another taken")
	}
	d := newFakeKernel()
	d.boot(newGPELayout, 0xafe0, 2)
	copy(d.at(fakeRegs+0x800), d.at(fakeRegs)[:2*newGPELayout.stride])
	d.put64(fakeBlock+8, fakeRegs+0x800) // another pointer of the block leads to a list of the same shape
	if _, err := gpeShapeOf(d.block(), d.read); err == nil {
		t.Error("two lists that both fit taken: which one the kernel reads cannot be told")
	}
	h := newFakeKernel()
	h.boot(newGPELayout, 0xafe0, 2)
	h.at(fakeRegs)[0], h.at(fakeRegs + 16)[0] = 0, 0 // the ports are not described as ports
	if _, err := gpeShapeOf(h.block(), h.read); err == nil {
		t.Error("addresses not described as I/O ports taken")
	}
}

func TestFADTGPE(t *testing.T) {
	fadt := make([]byte, 244)
	binary.LittleEndian.PutUint32(fadt[80:], 0xafe0)
	fadt[92] = 4
	if b, n, ok := fadtGPE(fadt, 0); b != 0xafe0 || n != 2 || !ok {
		t.Errorf("the 32-bit block: %#x %d %v", b, n, ok)
	}
	fadt[220] = 1
	binary.LittleEndian.PutUint64(fadt[224:], 0x620)
	fadt[92] = 16
	if b, n, ok := fadtGPE(fadt, 0); b != 0x620 || n != 8 || !ok {
		t.Errorf("the 64-bit block wins: %#x %d %v", b, n, ok)
	}
	if b, n, ok := fadtGPE(fadt, 1); b != 0 || n != 0 || !ok {
		t.Errorf("no second block: %#x %d %v", b, n, ok)
	}
	fadt[220] = 0 // memory space
	if _, _, ok := fadtGPE(fadt, 0); ok {
		t.Error("a block in memory space read as ports")
	}
}

func TestGPEBlockWired(t *testing.T) {
	b, err := os.ReadFile("patch.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)case "acpiports":.*?fs.notes = append\(fs.notes, gpeBlockFix\(putPA, fadt\)\)\s+case "pcigsi":`).Match(b) {
		t.Error("acpiports does not move the kernel's event registers (F55)")
	}
	g, err := os.ReadFile("gpeblock_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)for _, p := range puts \{ // all or nothing`).Match(g) {
		t.Error("event registers written before every address was proved")
	}
}
