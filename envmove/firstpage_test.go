//go:build linux

package main

import "testing"

// Page 0 is never in an image: a target whose firmware keeps it (VMware's
// UEFI: ACPI NVS) still covers a sender whose firmware called it memory, and
// the next page is still counted (9 December 2026).
func TestFirstPageNeverSaved(t *testing.T) {
	ovmf := []region{{0x0, 0x2ffff, 1}, {0x30000, 0x4ffff, 2}, {0x50000, 0x9efff, 1}}
	vmw := []region{{0x0, 0xfff, 4}, {0x1000, 0x1fff, 2}, {0x2000, 0x9ffff, 1}}
	gaps := uncovered(ovmf, vmw)
	if len(gaps) != 1 || gaps[0].Start != 0x1000 || gaps[0].End != 0x1fff {
		t.Fatalf("want only 0x1000-0x1fff uncovered, got %v", gaps)
	}
	if g := uncovered([]region{{0x0, 0xfff, 1}}, nil); len(g) != 0 {
		t.Fatalf("a sender whose only memory is page 0 needs nothing: %v", g)
	}
}
