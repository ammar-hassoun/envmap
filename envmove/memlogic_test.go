package main

import "testing"

func TestLonePagesBecomeMemory(t *testing.T) {
	m := []span{
		{0x0, 0xfff, 4}, {0x1000, 0x1fff, 2}, {0x2000, 0x9ffff, 1},
		{0x100000, 0xdeeffff, 1}, {0xdef0000, 0xdef0fff, 4}, {0xdef1000, 0xfb6efff, 1},
		{0xfb6f000, 0xfbdefff, 2}, {0xfbdf000, 0xfbfafff, 1}, {0xfbfb000, 0xfbfefff, 4}, {0xfbff000, 0x7fffffff, 1},
	}
	got, changed := lonePages(m)
	if len(changed) != 1 || changed[0].Start != 0xdef0000 {
		t.Fatalf("changed %v, want only the page at 0xdef0000", changed)
	}
	want := []span{
		{0x0, 0xfff, 4}, {0x1000, 0x1fff, 2}, {0x2000, 0x9ffff, 1},
		{0x100000, 0xfb6efff, 1},
		{0xfb6f000, 0xfbdefff, 2}, {0xfbdf000, 0xfbfafff, 1}, {0xfbfb000, 0xfbfefff, 4}, {0xfbff000, 0x7fffffff, 1},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d: %v, want %v", i, got[i], want[i])
		}
	}
	// the page at 0 (no memory before it), a 16 KiB stretch, a reserved page: all stay
	if _, c := lonePages([]span{{0x0, 0xfff, 4}, {0x1000, 0x9ffff, 1}}); len(c) != 0 {
		t.Error("the first page is not between two stretches of memory")
	}
	if _, c := lonePages([]span{{0x0, 0xfff, 1}, {0x1000, 0x4fff, 4}, {0x5000, 0x9fff, 1}}); len(c) != 0 {
		t.Error("16 KiB of NVS is not a lone page")
	}
	if _, c := lonePages([]span{{0x0, 0xfff, 1}, {0x1000, 0x1fff, 2}, {0x2000, 0x9fff, 1}}); len(c) != 0 {
		t.Error("a reserved page is not ACPI NVS")
	}
}
