package main

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The two firmware maps of the lab's EL10 guest (2 GiB, EFI), read on
// 9 December 2026: Proxmox VE 9.3.1 OVMF (q35) and ESXi 8.0.3.
var (
	pveMap = []span{
		{0x0, 0x2ffff, 1}, {0x30000, 0x4ffff, 2}, {0x50000, 0x9efff, 1}, {0x9f000, 0x9ffff, 2},
		{0x100000, 0x811fff, 1}, {0x812000, 0x812fff, 2}, {0x813000, 0x79984fff, 1},
		{0x79985000, 0x79986fff, 3}, {0x79987000, 0x7ba4bfff, 1}, {0x7ba4c000, 0x7bf65fff, 2},
		{0x7bf66000, 0x7bf77fff, 3}, {0x7bf78000, 0x7bff7fff, 4}, {0x7bff8000, 0x7bffffff, 1},
		{0x7c000000, 0x7fffffff, 2}, {0xe0000000, 0xefffffff, 2}, {0xfeffc000, 0xfeffffff, 2},
	}
	esxMap = []span{
		{0x0, 0xfff, 4}, {0x1000, 0x1fff, 2}, {0x2000, 0x9ffff, 1}, {0xc0000, 0xfffff, 2},
		{0x100000, 0xe9fffff, 1}, {0xea00000, 0xea00fff, 4}, {0xea01000, 0xfb6efff, 1},
		{0xfb6f000, 0xfbdefff, 2}, {0xfbdf000, 0xfbfafff, 3}, {0xfbfb000, 0xfbfefff, 4},
		{0xfbff000, 0x7fffffff, 1}, {0xffc00000, 0xffc29fff, 2},
	}
)

func carried(c []span, at uint64) bool {
	for _, s := range c {
		if at >= s.Start && at <= s.End {
			return true
		}
	}
	return false
}

func TestFirmwareCarryRealMaps(t *testing.T) {
	for _, c := range []struct {
		name       string
		from, here []span
		want       string
		has        map[string]uint64 // what the kernel reads in place, by the system table's address
		never      map[string]uint64
	}{
		{"Proxmox to ESXi", pveMap, esxMap,
			"30000-4ffff,9f000-9ffff,812000-812fff,79985000-79986fff,7ba4c000-7bff7fff",
			map[string]uint64{"ACPI root": 0x7bf77014, "SMBIOS": 0x7bd26000, "boot keys (MOKvar)": 0x7bcd1000},
			map[string]uint64{"the SMM memory above the RAM": 0x7c000000, "PCI configuration space": 0xe0000000}},
		{"ESXi to Proxmox", esxMap, pveMap,
			"1000-1fff,ea00000-ea00fff,fb6f000-fbfefff",
			map[string]uint64{"ACPI root": 0xfbf0000, "SMBIOS": 0xfbfb000},
			map[string]uint64{"the first page": 0x0, "the BIOS area": 0xf0000, "the firmware's flash": 0xffc00000}},
	} {
		got, cut := firmwareCarry(c.from, c.here)
		if cut || fwMemSpec(got) != c.want {
			t.Errorf("%s: %s (cut %v), want %s", c.name, fwMemSpec(got), cut, c.want)
		}
		for what, at := range c.has {
			if !carried(got, at) {
				t.Errorf("%s: %s at %#x stays behind", c.name, what, at)
			}
		}
		for what, at := range c.never {
			if carried(got, at) {
				t.Errorf("%s: %s at %#x is written", c.name, what, at)
			}
		}
		if back := parseFWMem(fwMemSpec(got)); fwMemSpec(back) != c.want {
			t.Errorf("%s: the hello reads back as %s", c.name, fwMemSpec(back))
		}
	}
}

// The new machine's reserved memory above its own RAM is a device window:
// never written, whatever the sender had there.
func TestFirmwareCarryNeverIntoADeviceWindow(t *testing.T) {
	from := []span{{0x100000, 0x7fffffff, 1}, {0x80000000, 0x80ffffff, 2}, {0x81000000, 0xbfffffff, 1}}
	here := []span{{0x100000, 0x7fffffff, 1}, {0x80000000, 0xffffffff, 2}}
	if got, _ := firmwareCarry(from, here); len(got) != 0 {
		t.Errorf("written into the device window: %s", fwMemSpec(got))
	}
	// the same stretch is taken where the new machine has memory there
	here = []span{{0x100000, 0xbfffffff, 1}}
	if got, _ := firmwareCarry(from, here); fwMemSpec(got) != "80000000-80ffffff" {
		t.Errorf("got %s", fwMemSpec(got))
	}
	// the new machine's own ACPI tables and NVS are memory, wherever they are
	from = []span{{0x100000, 0x7effffff, 1}, {0x7f000000, 0x7f00ffff, 3}, {0x7f010000, 0x7fffffff, 1}}
	here = []span{{0x100000, 0x7effffff, 1}, {0x7f000000, 0x7f007fff, 4}, {0x7f008000, 0x7f00ffff, 3}, {0x7f010000, 0x7fffffff, 1}}
	if got, _ := firmwareCarry(from, here); fwMemSpec(got) != "7f000000-7f00ffff" {
		t.Errorf("onto the new machine's ACPI areas: %q", fwMemSpec(got))
	}
	// one stretch over the new machine's reserved memory and then its RAM: one piece, in order
	from = []span{{0x100000, 0x7effffff, 1}, {0x7f000000, 0x7f00ffff, 2}, {0x7f010000, 0x7fffffff, 1}}
	here = []span{{0x100000, 0x7effffff, 1}, {0x7f000000, 0x7f007fff, 2}, {0x7f008000, 0x7fffffff, 1}}
	if got, _ := firmwareCarry(from, here); fwMemSpec(got) != "7f000000-7f00ffff" {
		t.Errorf("over reserved and RAM: %q", fwMemSpec(got))
	}
	here = []span{{0x100000, 0xbfffffff, 1}}
	// whole pages only
	from = []span{{0x100000, 0x7fffffff, 1}, {0x10000800, 0x10002fff, 3}}
	if got, _ := firmwareCarry(from, here); fwMemSpec(got) != "10001000-10002fff" {
		t.Errorf("part pages: %s", fwMemSpec(got))
	}
}

func TestFirmwareCarryCap(t *testing.T) {
	from := []span{{0x100000, 0xffffff, 1}, {0x1000000, 0x3fffffff, 2}, {0x40000000, 0x7fffffff, 1}}
	got, cut := firmwareCarry(from, []span{{0, 0x7fffffff, 1}})
	var n uint64
	for _, s := range got {
		n += s.End - s.Start + 1
	}
	if !cut || n != fwCarryMax || fwMemSpec(got) != "1000000-2ffffff" {
		t.Errorf("cut %v, %d bytes", cut, n)
	}
	for _, bad := range []string{"", "x", "1000-1ffe", "1001-1fff", "100000000-100000fff", "2000-1fff", "1000-1fff,", "1000-3000fff"} {
		if parseFWMem(bad) != nil {
			t.Errorf("parseFWMem(%q) took it", bad)
		}
	}
	if parseFWMem("1000-1fff,3000-3fff") == nil {
		t.Error("two stretches refused")
	}
}

func TestFirmwareCarryWhen(t *testing.T) {
	for _, c := range []struct {
		said, acpiOff, efi, efiQuiet bool
		n                            int
		ok                           bool
		why                          string
	}{
		{true, false, true, true, 3, false, ""}, // same platform: nothing to say
		{false, true, true, true, 3, false, "older receiver"},
		{true, true, true, false, 3, false, "runtime services"},
		{true, true, false, false, 3, true, ""}, // a BIOS system calls no runtime services
		{true, true, true, true, 0, false, "none of this system's firmware memory"},
		{true, true, true, true, 3, true, ""},
	} {
		ok, why := carryWhy(c.said, c.acpiOff, c.efi, c.efiQuiet, c.n)
		if ok != c.ok || (c.why == "") != (why == "") || !strings.Contains(why, c.why) {
			t.Errorf("%+v: %v %q", c, ok, why)
		}
	}
}

// memDev is /dev/mem as the kernel answers it: a page it refuses fails, a
// page it does not allow writing takes the write and keeps its bytes.
type memDev struct {
	m       map[uint64]byte
	refuse  map[uint64]bool
	dropped map[uint64]bool
}

func (d *memDev) ReadAt(b []byte, off int64) (int, error) {
	for i := range b {
		a := uint64(off) + uint64(i)
		if d.refuse[a&^0xfff] {
			return i, errors.New("operation not permitted")
		}
		b[i] = d.m[a]
	}
	return len(b), nil
}

func (d *memDev) WriteAt(b []byte, off int64) (int, error) {
	for i := range b {
		a := uint64(off) + uint64(i)
		if d.refuse[a&^0xfff] {
			return i, errors.New("operation not permitted")
		}
		if !d.dropped[a&^0xfff] {
			d.m[a] = b[i]
		}
	}
	return len(b), nil
}

func TestFirmwarePiecesThroughDevMem(t *testing.T) {
	old := &memDev{m: map[uint64]byte{}, refuse: map[uint64]bool{0x3000: true, 0x4000: true}}
	for a := uint64(0x1000); a < 0x9000; a++ {
		old.m[a] = byte(a*7 + a>>12)
	}
	pieces, bad := readPieces(old, []span{{0x1000, 0x5fff, 0}, {0x8000, 0x8fff, 0}})
	if len(pieces) != 3 || pieces[0].at != 0x1000 || len(pieces[0].data) != 0x2000 || pieces[1].at != 0x5000 || pieces[2].at != 0x8000 {
		t.Fatalf("pieces: %d", len(pieces))
	}
	if strings.Join(bad, "; ") != "0x3000-0x4fff: operation not permitted" {
		t.Errorf("unread: %q", bad)
	}
	// the new machine: other bytes there; one page refused, one dropped
	nw := &memDev{m: map[uint64]byte{}, refuse: map[uint64]bool{0x8000: true}, dropped: map[uint64]bool{0x2000: true}}
	took, bad := writePieces(nw, pieces)
	if took != 0x2000 || strings.Join(bad, "; ") != "0x2000-0x2fff: reads otherwise afterwards; 0x8000-0x8fff: operation not permitted" {
		t.Errorf("took %#x, %q", took, bad)
	}
	for a := uint64(0x1000); a < 0x2000; a++ {
		if nw.m[a] != old.m[a] {
			t.Fatalf("%#x not put back", a)
		}
	}
	if nw.m[0x5123] != old.m[0x5123] {
		t.Error("the second piece not put back")
	}
}

// Where the carry is decided, taken, said and put back.
func TestFirmwareCarryWired(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	snap, patch := read("snap.go"), read("patch.go")
	for _, c := range []struct{ src, re, what string }{
		{snap, `(?s)func judge\(.*?fw, cut := firmwareCarry\(spansOf\(from\), spansOf\(here\)\)\s+lines = append\(lines, "FWMEM="\+fwMemSpec\(fw\)\)`, "the receiver says where the firmware memory can go"},
		{snap, `if strings\.HasPrefix\(line, "FWMEM="\) \{\s+fwSaid, targetFWMem = true, parseFWMem\(line\[6:\]\)`, "the sender reads it"},
		{snap, `(?s)ps, err := resolveFixes\(.*?movedNoACPI = ps\.acpiOff\s+takeFirmware\(ps\).*?syscall\.Open\("/dev/snapshot"`, "taken after the fixes are known and before the freeze"},
		{snap, `startPCIHP\(\)\s+putFirmwareBack\(\)[^\n]*\n\s+((//[^\n]*\n\s+)*cardsBack := netBack\(\)\n\s+)?(<-cdGone\n\s+)?if targetPlatform != "" \{\s+platformTools`, "put back on arrival, before the guest tools"},
	} {
		if !regexp.MustCompile(c.re).MatchString(c.src) {
			t.Errorf("not wired: %s", c.what)
		}
	}
	efi := regexp.MustCompile(`(?s)case "efioff":(.*?)case "acpioff":`).FindStringSubmatch(patch)
	if efi == nil || strings.Count(efi[1], "fs.efiQuiet = true") != 2 {
		t.Error("efioff does not say when the firmware's runtime services are quiet (stubbed, or never called), and only then")
	}
}
