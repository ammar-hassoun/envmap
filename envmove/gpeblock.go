package main

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// F55, measured 10 December 2026: an AlmaLinux 9.9 system started on a
// Proxmox VM with the i440fx chipset, moved running to ESXi and back to a
// Proxmox VM with the q35 chipset, logged 17,857 "ACPI Error: No handler or
// method for GPE 00 (03, 04, 06, 07), disabling event" in three seconds after
// it arrived, then reset, and the firmware found nothing to start (F56).
//
// The kernel keeps its own list of the firmware's event (GPE) registers,
// made once at boot from the table acpiports rewrites: acpiports moved the
// table but not that list. So the kernel read its events at i440fx's port
// 0xafe0, where q35 has nothing (every bit reads 1), while q35's real
// registers at 0x620 kept the interrupt line raised: every event looked
// pending and enabled, and none could be cleared. The same is true of any
// move between machines whose event registers sit apart (VMware, i440fx and
// q35 all differ).
//
// The fix gives the kernel's register list the receiver's addresses, for as
// many register pairs as both have; the kernel goes on handling its events
// with its own code, at ports that answer for them. The list's layout is not
// assumed from one kernel version: it is found in the kernel's memory by what
// it must hold (a status port and an enable port per register pair, each one
// more than the last) and refused when that is not found exactly once.

// gpeMaxRegs bounds a register block: 1024 events, more than any firmware gives.
const gpeMaxRegs = 128

// gpeShape is where a kernel keeps one event register block.
type gpeShape struct {
	count     int    // register pairs the kernel reads (register_count)
	countOff  int    // register_count (u32) in the block, the event count (u16) right after it
	addrOff   int    // the block's own first port (u64) in the block, -1 when not found
	regsOff   int    // the pointer to the register list in the block
	stride    int    // bytes per register pair in the list (0: one pair, not known)
	statusOff int    // the status port (u64) in a pair
	enableOff int    // the enable port (u64) in a pair
	base      uint64 // the first status port the kernel uses
	half      int    // enable ports start this many ports after the status ports
	capacity  int    // pairs the kernel made room for at boot
	eventsOff int    // the pointer to the per-event list in the block, -1 when not found
}

func kernelPtr(v uint64) bool { return v >= 0xffff800000000000 }

// gpeShapeOf finds the layout of the block whose first bytes are blk. read
// reads the kernel's memory.
func gpeShapeOf(blk []byte, read func(va uint64, n int) ([]byte, error)) (gpeShape, error) {
	var sh gpeShape
	found := 0
	for o := 32; o+6 <= len(blk); o += 4 {
		n := int(binary.LittleEndian.Uint32(blk[o:]))
		if n >= 1 && n <= gpeMaxRegs && int(binary.LittleEndian.Uint16(blk[o+4:])) == n*8 {
			sh.count, sh.countOff = n, o
			found++
		}
	}
	if found != 1 {
		return sh, fmt.Errorf("the kernel's event register block could not be read (%d places hold a register count)", found)
	}
	type cand struct{ regsOff, so, eo, stride, half int }
	var cands []cand
	var bases []uint64
	for po := 0; po+8 <= sh.countOff; po += 8 {
		p := binary.LittleEndian.Uint64(blk[po:])
		if !kernelPtr(p) {
			continue
		}
		buf, err := read(p, sh.count*64+64)
		if err != nil {
			continue
		}
		u := func(i int) uint64 { return binary.LittleEndian.Uint64(buf[i:]) }
		for so := 0; so <= 16; so++ {
			a := u(so)
			if a == 0 || a >= 0x10000 || !(so >= 8 && buf[so-8] == 1 || so >= 4 && buf[so-4] == 1 && buf[so-3] == 8) {
				continue // a port, described as one (space 1: I/O; an old kernel's description also says 8 bits)
			}
			for eo := so + 8; eo <= so+24; eo++ {
				e := u(eo)
				half := int(e - a)
				if e <= a || half < sh.count || half > gpeMaxRegs {
					continue
				}
				strides := []int{0}
				if sh.count > 1 {
					strides = strides[:0]
					for s := eo + 8; s <= 64; s++ {
						strides = append(strides, s)
					}
				}
				for _, s := range strides {
					ok := true
					for i := 1; i < sh.count && ok; i++ {
						ok = u(i*s+so) == a+uint64(i) && u(i*s+eo) == e+uint64(i)
					}
					if ok {
						cands = append(cands, cand{po, so, eo, s, half})
						bases = append(bases, a)
					}
				}
			}
		}
	}
	if len(cands) != 1 {
		return sh, fmt.Errorf("the kernel's event register list could not be told apart (%d readings fit)", len(cands))
	}
	c := cands[0]
	sh.regsOff, sh.statusOff, sh.enableOff, sh.stride, sh.half, sh.base = c.regsOff, c.so, c.eo, c.stride, c.half, bases[0]
	sh.addrOff = -1
	for o := 0; o+8 <= sh.countOff; o += 4 {
		if o != sh.regsOff && binary.LittleEndian.Uint64(blk[o:]) == sh.base {
			sh.addrOff = o
			break
		}
	}
	sh.capacity, sh.eventsOff, sh.stride = gpeCapacity(blk, sh, read)
	return sh, nil
}

// gpeCapacity is how many register pairs the kernel made room for, from its
// per-event list: one entry per event, each pointing at its register pair, so
// entry 8i points at pair i for every pair there is. After a move to a machine
// with fewer pairs the kernel reads fewer; this lets a later move give them
// back. The register count when the list cannot be read. Also the spacing of
// the register list, which one pair in use cannot show: proved on the list
// itself before it is believed.
func gpeCapacity(blk []byte, sh gpeShape, read func(va uint64, n int) ([]byte, error)) (int, int, int) {
	regs := binary.LittleEndian.Uint64(blk[sh.regsOff:])
	ptrAt := func(va uint64) (uint64, bool) {
		b, err := read(va, 8)
		if err != nil {
			return 0, false
		}
		return binary.LittleEndian.Uint64(b), true
	}
	for po := 0; po+8 <= sh.countOff; po += 8 {
		ev := binary.LittleEndian.Uint64(blk[po:])
		if po == sh.regsOff || !kernelPtr(ev) {
			continue
		}
		for es := 16; es <= 48; es += 8 {
			for ro := 0; ro+8 <= es; ro += 8 {
				ok := true
				for j := 0; j < 8 && ok; j++ {
					v, r := ptrAt(ev + uint64(j*es+ro))
					ok = r && v == regs
				}
				if !ok {
					continue
				}
				stride := sh.stride
				if stride == 0 { // one pair read: the next entry's pointer says how far pairs lie apart
					v, r := ptrAt(ev + uint64(8*es+ro))
					if !r || v <= regs || v-regs < uint64(sh.enableOff+8) || v-regs > 64 {
						return sh.count, po, sh.stride
					}
					stride = int(v - regs)
				}
				c := 1
				for ; c < gpeMaxRegs; c++ {
					v, r := ptrAt(ev + uint64(c*8*es+ro))
					if !r || v != regs+uint64(c*stride) {
						break
					}
					s, r1 := ptrAt(regs + uint64(c*stride+sh.statusOff))
					e, r2 := ptrAt(regs + uint64(c*stride+sh.enableOff))
					if !r1 || !r2 || s != sh.base+uint64(c) || e != sh.base+uint64(sh.half+c) {
						break // a pair the kernel has room for holds other ports: the room is not believed past it
					}
				}
				if c < sh.count {
					return sh.count, po, sh.stride
				}
				if c == 1 {
					stride = sh.stride
				}
				return c, po, stride
			}
		}
	}
	return sh.count, -1, sh.stride
}

// gpeWrite is one change to the kernel's memory: in the block (regs false) or
// in its register list, at an offset.
type gpeWrite struct {
	regs bool
	off  int
	data []byte
}

// gpePlan is what makes the kernel's block read the receiver's registers:
// rb its first status port, rn its register pairs (0: the receiver has no such
// block). Every pair the kernel has room for gets the receiver's ports, so a
// later move finds the list whole; the kernel reads as many as both have.
func gpePlan(sh gpeShape, rb uint64, rn int) (out []gpeWrite, count int, err error) {
	if rn < 0 || rn > gpeMaxRegs || rn > 0 && (rb == 0 || rb+uint64(2*rn) > 0x10000) {
		return nil, 0, errors.New("the receiver describes its event registers in a way that is not ports")
	}
	count = min(sh.capacity, rn)
	if rn > 0 && rb == sh.base && rn == sh.half && count == sh.count {
		return nil, count, nil
	}
	// With the list's spacing unknown (one pair, and no room proved past it)
	// the capacity is that one pair, so i*stride stays inside it.
	stride, pairs := sh.stride, sh.capacity
	le := func(v uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, v); return b }
	if rn > 0 {
		for i := 0; i < pairs; i++ {
			out = append(out, gpeWrite{true, i*stride + sh.statusOff, le(rb + uint64(i))},
				gpeWrite{true, i*stride + sh.enableOff, le(rb + uint64(rn) + uint64(i))})
		}
		if sh.addrOff >= 0 {
			out = append(out, gpeWrite{false, sh.addrOff, le(rb)})
		}
	}
	cnt := make([]byte, 6)
	binary.LittleEndian.PutUint32(cnt, uint32(count))
	binary.LittleEndian.PutUint16(cnt[4:], uint16(count*8))
	out = append(out, gpeWrite{false, sh.countOff, cnt})
	return out, count, nil
}

// fadtGPE is a machine's event register block j (0 or 1) from its ACPI
// table: the first status port and the number of register pairs; 0, 0 for
// none, and ok false when it is not in port space.
func fadtGPE(fadt []byte, j int) (base uint64, pairs int, ok bool) {
	if len(fadt) < 94 {
		return 0, 0, true
	}
	n := int(fadt[92+j]) / 2
	if x := 220 + 12*j; len(fadt) >= x+12 && binary.LittleEndian.Uint64(fadt[x+4:]) != 0 {
		if fadt[x] != 1 {
			return 0, 0, false
		}
		base = binary.LittleEndian.Uint64(fadt[x+4:])
	} else {
		base = uint64(binary.LittleEndian.Uint32(fadt[80+4*j:]))
	}
	if base == 0 || n == 0 {
		return 0, 0, true
	}
	return base, n, true
}
