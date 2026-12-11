//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// gpeBlockFix gives the kernel's event register blocks the receiver's ports
// (gpeblock.go, F55). Part of acpiports: the table it rewrites names the same
// registers.
func gpeBlockFix(putPA func(string, uint64, []byte), fadt []byte) string {
	syms, _, err := allSymbols()
	if err != nil {
		return "acpiports: event registers skipped, " + err.Error()
	}
	s, ok := syms["acpi_gbl_gpe_fadt_blocks"]
	if !ok || s.module != "" {
		return "acpiports: event registers skipped, this kernel does not name acpi_gbl_gpe_fadt_blocks; " +
			"an event of the receiver may raise an interrupt the kernel cannot clear"
	}
	k, err := openKernel(syms)
	if err != nil {
		return "acpiports: event registers skipped, " + err.Error()
	}
	defer k.close()
	read := func(va uint64, n int) ([]byte, error) {
		b := make([]byte, n)
		return b, k.read(va, b)
	}
	var puts []func()
	stage := func(va uint64, data []byte) error {
		for len(data) > 0 {
			c := min(page-int(va%page), len(data))
			pa, err := k.verified(va, c)
			if err != nil {
				return err
			}
			d := data[:c]
			puts = append(puts, func() { putPA("acpiports", pa, d) })
			va, data = va+uint64(c), data[c:]
		}
		return nil
	}
	var said []string
	for j := 0; j < 2; j++ {
		blk, err := k.u64(s.addr + uint64(8*j))
		if err != nil {
			return "acpiports: event registers skipped, " + err.Error()
		}
		rb, rn, ok := fadtGPE(fadt, j)
		if blk == 0 {
			if rn > 0 {
				said = append(said, fmt.Sprintf("block %d: the receiver has %d register pair(s) at port %#x that this kernel never set up; its events there stay off", j, rn, rb))
			}
			continue
		}
		if !ok {
			return fmt.Sprintf("acpiports: event registers skipped, the receiver's block %d is not in port space", j)
		}
		b, err := read(blk, 96)
		if err != nil {
			return "acpiports: event registers skipped, " + err.Error()
		}
		sh, err := gpeShapeOf(b, read)
		if err != nil {
			return "acpiports: event registers skipped, " + err.Error()
		}
		writes, count, err := gpePlan(sh, rb, rn)
		if err != nil {
			return "acpiports: event registers skipped, " + err.Error()
		}
		if len(writes) == 0 {
			said = append(said, fmt.Sprintf("block %d already at the receiver's port %#x", j, rb))
			continue
		}
		regs := binary.LittleEndian.Uint64(b[sh.regsOff:])
		for _, w := range writes {
			at := blk
			if w.regs {
				at = regs
			}
			if err := stage(at+uint64(w.off), w.data); err != nil {
				return "acpiports: event registers skipped, " + err.Error()
			}
		}
		if rn == 0 {
			said = append(said, fmt.Sprintf("block %d: the receiver has none, so the kernel reads none of its %d pair(s)", j, sh.count))
			continue
		}
		said = append(said, fmt.Sprintf("block %d moves from port %#x (%d pair(s)) to the receiver's %#x (%d), %d read",
			j, sh.base, sh.half, rb, rn, count))
	}
	for _, p := range puts { // all or nothing: every address was proved first
		p()
	}
	if len(said) == 0 {
		return "acpiports: the kernel has no event registers to move"
	}
	return "acpiports: the kernel's event registers: " + strings.Join(said, "; ")
}
