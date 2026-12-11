//go:build linux

package main

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// Measured on 9 December 2026.

// AlmaLinux 10.2 started on a 2 GiB Proxmox VM (OVMF, q35): its own firmware
// map (/sys/firmware/memmap) and the top of its /proc/iomem.
var pveStarted = []region{
	{0x0, 0x2ffff, 1}, {0x30000, 0x4ffff, 2}, {0x50000, 0x9efff, 1}, {0x9f000, 0x9ffff, 2},
	{0x100000, 0x811fff, 1}, {0x812000, 0x812fff, 2}, {0x813000, 0x79be1fff, 1},
	{0x79be2000, 0x79be4fff, 3}, {0x79be5000, 0x7bce5fff, 1}, {0x7bce6000, 0x7bf65fff, 2},
	{0x7bf66000, 0x7bf77fff, 3}, {0x7bf78000, 0x7bff7fff, 4}, {0x7bff8000, 0x7bffffff, 1},
	{0x7c000000, 0x7fffffff, 2}, {0xe0000000, 0xefffffff, 2}, {0xfeffc000, 0xfeffffff, 2},
}

const pveStartedIomem = `00000000-00000fff : Reserved
00001000-0002ffff : System RAM
000a0000-000bffff : PCI Bus 0000:00
000f0000-000fffff : System ROM
00100000-00811fff : System RAM
00813000-79ace017 : System RAM
  01000000-01ffffff : Kernel code
7c000000-7fffffff : Reserved
80000000-dfffffff : PCI Bus 0000:00
  c2200000-c23fffff : PCI Bus 0000:01
  c2444000-c2444fff : 0000:00:1f.2
e0000000-efffffff : PCI ECAM 0000 [bus 00-ff]
f0000000-febfffff : PCI Bus 0000:00
fec00000-fec003ff : IOAPIC 0
1c0000000000-1c1fffffffff : PCI Bus 0000:00
`

// The new Proxmox VM of M004d: 2 GiB and 256 MiB of room for its firmware.
var pveRoomy = []region{
	{0x0, 0x2ffff, 1}, {0x30000, 0x4ffff, 2}, {0x50000, 0x9efff, 1}, {0x9f000, 0x9ffff, 2},
	{0x100000, 0x811fff, 1}, {0x812000, 0x812fff, 2}, {0x813000, 0x89e30fff, 1},
	{0x89e31000, 0x89e33fff, 3}, {0x89e34000, 0x8bce5fff, 1}, {0x8bce6000, 0x8bf65fff, 2},
	{0x8bf66000, 0x8bf77fff, 3}, {0x8bf78000, 0x8bff7fff, 4}, {0x8bff8000, 0x8bffffff, 1},
	{0x8c000000, 0x8fffffff, 2}, {0xe0000000, 0xefffffff, 2}, {0xfeffc000, 0xfeffffff, 2},
}

// A 2 GiB VM on ESXi 8.0.3 (VMware's EFI firmware), the receiver of M003u;
// its kernel's one window is the whole address space.
var esxi2g = []region{
	{0x0, 0xfff, 4}, {0x1000, 0x9ffff, 1}, {0xc0000, 0xfffff, 2}, {0x100000, 0x7fffffff, 1}, {0xffc00000, 0xffc29fff, 2},
}
var esxiWindows = []region{{0x0, 0x1fffffffffff, 0}}

func TestPCIWindows(t *testing.T) {
	got := pciWindows(pveStartedIomem)
	want := []region{{0xa0000, 0xbffff, 0}, {0x80000000, 0xdfffffff, 0}, {0xf0000000, 0xfebfffff, 0}, {0x1c0000000000, 0x1c1fffffffff, 0}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("windows: %x", got)
	}
	// an unprivileged reader sees zeros: nothing is claimed from them
	if got := pciWindows("00000000-00000000 : PCI Bus 0000:00\n"); len(got) != 0 {
		t.Errorf("zeros taken for a window: %x", got)
	}
	ws, err := parseWindows(formatWindows(want))
	if err != nil || !reflect.DeepEqual(ws, []region{{0xa0000, 0xbffff, 0}, {0x80000000, 0xdfffffff, 0}, {0xf0000000, 0xfebfffff, 0}, {0x1c0000000000, 0x1c1fffffffff, 0}}) {
		t.Errorf("round trip: %x %v", ws, err)
	}
	if _, err := parseWindows("80000000-7fffffff"); err == nil {
		t.Error("a window ending before it starts was read")
	}
}

func TestBackedByMemory(t *testing.T) {
	// the firmware's reserved block at the top is memory; the ECAM window is not
	if got := backedByMemory(pveRoomy); !reflect.DeepEqual(got, []region{{0x100000, 0x8fffffff, 1}}) {
		t.Errorf("Proxmox: %x", got)
	}
	if got := backedByMemory(esxi2g); !reflect.DeepEqual(got, []region{{0x100000, 0x7fffffff, 1}}) {
		t.Errorf("ESXi: %x", got)
	}
	big := append(append([]region(nil), pveStarted...), region{0x100000000, 0x17fffffff, 1})
	if got := backedByMemory(big); len(got) != 2 || got[1] != (region{0x100000000, 0x17fffffff, 1}) {
		t.Errorf("above 4 GiB: %x", got)
	}
}

func TestWindowsOnMemory(t *testing.T) {
	pveWin := pciWindows(pveStartedIomem)
	for _, c := range []struct {
		name         string
		windows, own []region
		here         []region
		want         []region
	}{
		// M004d: started on Proxmox with 2 GiB, arriving on Proxmox with 256 MiB of room
		{"Proxmox-started to a roomier Proxmox VM", pveWin, pveStarted, pveRoomy, []region{{0x80000000, 0x8fffffff, 1}}},
		// the same size: the firmware's block is where it held it
		{"Proxmox-started to Proxmox, same size", pveWin, pveStarted, pveStarted, nil},
		// M003t/u: arrived on ESXi and ran
		{"Proxmox-started to ESXi", pveWin, pveStarted, esxi2g, nil},
		// one window over everything, and still only the room is exposed
		{"ESXi-started to a roomier Proxmox VM", esxiWindows, esxi2g, pveRoomy, []region{{0x80000000, 0x8fffffff, 1}}},
		{"ESXi-started to ESXi", esxiWindows, esxi2g, esxi2g, nil},
	} {
		if got := windowsOnMemory(c.windows, c.own, c.here); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %x", c.name, got)
		}
	}
}

func TestJudgeRefusesWindowsOnMemory(t *testing.T) {
	h := hello{Map: formatMap(pveStarted), Windows: formatWindows(pciWindows(pveStartedIomem))}
	lines, ok := judge(h, pveRoomy)
	said := strings.Join(lines, "\n")
	if ok || !strings.Contains(said, "devices: the moving system's kernel gives devices addresses in 80000000-8fffffff") {
		t.Errorf("not refused (%v):\n%s", ok, said)
	}
	// the same system, the same size: no devices line refuses it
	lines, _ = judge(h, pveStarted)
	for _, l := range lines {
		if strings.HasPrefix(l, "devices: the moving system's kernel gives") {
			t.Errorf("refused at the same size: %s", l)
		}
	}
	// the sender sends them
	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`h := hello\{[^}]*Windows: formatWindows\(readPCIWindows\(\)\)`).Match(b) {
		t.Error("the sender does not tell the receiver its windows")
	}
}
