package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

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

// An OVMF receiver (Proxmox, q35) against a sender from VMware: the shape of
// the maps found on 1 December 2026.
func TestFirmwareFor(t *testing.T) {
	ovmf := []span{
		{0x0, 0x2ffff, 1}, {0x30000, 0x4ffff, 2}, {0x50000, 0x9efff, 1}, {0x9f000, 0x9ffff, 2},
		{0xa0000, 0xfffff, 2}, // the legacy video window and ROMs: never memory
		{0x100000, 0x7fffff, 1}, {0x800000, 0x807fff, 4}, {0x808000, 0x810fff, 1}, {0x811000, 0x8fffff, 4},
		{0x900000, 0x87ffffff, 1},
		{0xb0000000, 0xbfffffff, 2}, // a device window above this machine's memory
	}
	need := []span{{0x0, 0x9ffff, 1}, {0xa0000, 0xfffff, 1}, {0x100000, 0x7fffffff, 1}, {0xb0000000, 0xb00fffff, 1}}
	got, given := firmwareFor(ovmf, need, true)
	isMem := func(m []span, a uint64) bool {
		for _, r := range m {
			if a >= r.Start && a <= r.End {
				return r.Kind == 1
			}
		}
		return false
	}
	for _, a := range []uint64{0x30000, 0x4f000, 0x9f000, 0x800000, 0x812000, 0x8ff000} {
		if !isMem(got, a) {
			t.Errorf("%#x should be given as memory", a)
		}
	}
	for _, a := range []uint64{0xa0000, 0xc0000, 0xb0000000} {
		if isMem(got, a) {
			t.Errorf("%#x is a device window and must never be memory", a)
		}
	}
	if len(given) != 4 {
		t.Errorf("four firmware stretches given, got %d: %v", len(given), given)
	}
	// only what the sender needs: a firmware stretch it does not use stays the firmware's
	got, given = firmwareFor(ovmf, []span{{0x0, 0x3ffff, 1}}, true)
	if !isMem(got, 0x30000) || isMem(got, 0x40000) || isMem(got, 0x9f000) || len(given) != 1 {
		t.Errorf("only the needed part: %v (given %v)", got, given)
	}
	// a hole in the map is not firmware memory: nothing is made up there
	holed := []span{{0x0, 0x2ffff, 1}, {0x50000, 0x9ffff, 1}, {0x100000, 0x7fffffff, 1}}
	if _, g := firmwareFor(holed, need, true); len(g) != 0 {
		t.Errorf("a hole must stay a hole: %v", g)
	}
	// unusable memory and persistent memory are not the firmware's to give
	odd := []span{{0x0, 0x9ffff, 1}, {0x100000, 0x7fffff, 1}, {0x800000, 0x80ffff, 5}, {0x810000, 0x81ffff, 7}, {0x820000, 0x7fffffff, 1}}
	if m, g := firmwareFor(odd, need, true); len(g) != 0 || isMem(m, 0x800000) || isMem(m, 0x810000) {
		t.Errorf("unusable or persistent memory given: %v", g)
	}
	// nothing needed, nothing changed
	if m, g := firmwareFor(ovmf, nil, true); len(g) != 0 || len(m) != len(ovmf) {
		t.Error("no need, no change")
	}
	// the result merges memory next to memory
	got, _ = firmwareFor(ovmf, need, true)
	for i := 1; i < len(got); i++ {
		if got[i-1].Kind == 1 && got[i].Kind == 1 && got[i-1].End+1 == got[i].Start {
			t.Errorf("unmerged memory at %#x", got[i].Start)
		}
	}
}

// F68 (10 December 2026): a Proxmox VM started by SeaBIOS (q35, 2 GiB) keeps
// its tables in a reserved block right after its memory; a sender from an
// ESXi BIOS VM has kernel memory there. Given under a BIOS, never under UEFI,
// and never a device window that happens to follow memory.
func TestFirmwareForBIOS(t *testing.T) {
	isMem := func(m []span, a uint64) bool {
		for _, r := range m {
			if a >= r.Start && a <= r.End {
				return r.Kind == 1
			}
		}
		return false
	}
	seabios := []span{
		{0x0, 0x9fbff, 1}, {0x9fc00, 0x9ffff, 2}, {0xf0000, 0xfffff, 2},
		{0x100000, 0x7ffdbfff, 1}, {0x7ffdc000, 0x7fffffff, 2},
		{0xb0000000, 0xbfffffff, 2}, {0xfed1c000, 0xfed1ffff, 2}, {0xfeffc000, 0xfeffffff, 2}, {0xfffc0000, 0xffffffff, 2},
	}
	need := []span{{0x0, 0x9f7ff, 1}, {0x100000, 0x7fffffff, 1}}
	got, given := firmwareFor(seabios, need, false)
	if !isMem(got, 0x7ffdc000) || !isMem(got, 0x7ffff000) {
		t.Errorf("SeaBIOS's block after memory should be given under a BIOS: %v", given)
	}
	for _, a := range []uint64{0xb0000000, 0xfed1c000, 0xfffc0000, 0xf0000} {
		if isMem(got, a) {
			t.Errorf("%#x is not memory", a)
		}
	}
	if !biosBlockGiven(seabios, given) {
		t.Error("the block holds SeaBIOS's ACPI tables: the next kernel must be told (withoutACPI)")
	}
	// the same map under UEFI: the block at the top is never given (OVMF's is SMM's)
	got, given = firmwareFor(seabios, need, true)
	if isMem(got, 0x7ffdc000) || biosBlockGiven(seabios, given) {
		t.Errorf("under UEFI the block after memory stays the firmware's: %v", given)
	}
	// 2.75 GiB of memory: q35's PCI configuration window follows it at once, and
	// a sender with memory there must not have it given
	q35 := []span{{0x0, 0x9fbff, 1}, {0x100000, 0xafffffff, 1}, {0xb0000000, 0xbfffffff, 2}}
	if got, g := firmwareFor(q35, []span{{0x100000, 0xbfffffff, 1}}, false); isMem(got, 0xb0000000) || len(g) != 0 {
		t.Errorf("a device window after memory was given: %v", g)
	}
	// a block bigger than a firmware's is not one
	big := []span{{0x0, 0x9fbff, 1}, {0x100000, 0x7f7fffff, 1}, {0x7f800000, 0x7fffffff, 2}}
	if _, g := firmwareFor(big, need, false); len(g) != 0 {
		t.Errorf("8 MiB after memory is not a firmware's block: %v", g)
	}
	// the block is given only where the sender has memory
	if got, _ := firmwareFor(seabios, []span{{0x100000, 0x7ffdbfff, 1}}, false); isMem(got, 0x7ffdc000) {
		t.Error("a sender without memory there needs none of it")
	}
}

// VMware's ACPI tables given away mean the next kernel must scan the PCI bus
// itself; reserved pages alone do not (9 December 2026).
func TestACPIGiven(t *testing.T) {
	vmw := []span{{0x0, 0x9ffff, 1}, {0x100000, 0xfbf0fff, 1}, {0xfbf1000, 0xfbfffff, 3}, {0xfc00000, 0xfdfffff, 1},
		{0xfe00000, 0xfe0ffff, 4}, {0xfe10000, 0x7fffffff, 1}, {0x9000000, 0x9000fff, 2}}
	need := []span{{0x100000, 0x7fffffff, 1}}
	_, given := firmwareFor(vmw, need, true)
	if !acpiGiven(vmw, given) {
		t.Fatalf("the tables were given (%v) and that was not seen", given)
	}
	res := []span{{0x0, 0x9ffff, 1}, {0x100000, 0x7fffffff, 1}, {0x30000, 0x4ffff, 2}}
	_, given = firmwareFor(res, []span{{0x0, 0x9ffff, 1}}, true)
	if acpiGiven(res, given) {
		t.Fatal("reserved pages alone counted as ACPI")
	}
	if acpiGiven(vmw, nil) {
		t.Fatal("nothing given, yet ACPI said to be")
	}
}

// F64 (10 December 2026): a receiver whose ACPI tables are the moving system's
// memory scans the PCI bus itself, and starts on one processor: Linux reads
// pci=noacpi as acpi_noirq too, so it has no IO-APIC, and AlmaLinux 8.9's
// 4.18 stopped in that shape on two processors (apic/vector.c:174).
func TestWithoutACPI(t *testing.T) {
	base := "rdinit=/envmove envmove.role=rx envmove.port=8000 console=ttyS0,115200 acpi_rsdp=0x7ff77014"
	got, said := withoutACPI(base)
	f := strings.Fields(got)
	if !cmdlineHas(got, "pci=noacpi") || f[len(f)-1] != "maxcpus=1" || len(said) != 2 {
		t.Fatalf("not both: %q (%q)", got, said)
	}
	again, said := withoutACPI(got)
	if again != got || len(said) != 0 {
		t.Fatalf("added twice: %q (%q)", again, said)
	}
	// a line that already asks for more processors ends with one: a kernel keeps the last maxcpus=
	more, _ := withoutACPI(base + " maxcpus=4 pci=noacpi")
	if strings.Count(more, "pci=noacpi") != 1 || !strings.HasSuffix(more, " maxcpus=1") {
		t.Fatalf("an earlier maxcpus=4 kept the receiver on more than one processor: %q", more)
	}
	if cmdlineHas("x pci=noacpix", "pci=noacpi") || cmdlineHas("maxcpus=1 maxcpus=2", "maxcpus=1") {
		t.Fatal("a word read where it is not, or a maxcpus= a kernel would not keep")
	}
	// the hand-over itself goes through it, only when the tables were given
	src, err := os.ReadFile("boot.go")
	if err != nil {
		t.Fatal(err)
	}
	b := string(src)
	i := strings.Index(b, "here, acpi = withFirmwareFor(here, need, say)")
	j := strings.Index(b, "cmdline, said = withoutACPI(cmdline)")
	if i < 0 || j < i || !strings.Contains(b[i:j], "if acpi {") || strings.Contains(b, `cmdline += " pci=noacpi"`) {
		t.Fatal("the hand-over does not take the next kernel's line from withoutACPI when the tables were given")
	}
}

// boot.go (linux only) asks the receiver's own firmware and tells the next
// kernel when SeaBIOS's block went (F68).
func TestFirmwareForWired(t *testing.T) {
	b, err := os.ReadFile("boot.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`(?s)func withFirmwareFor\(.*_, err := os\.Stat\("/sys/firmware/efi"\)[^\n]*\n\s+efi := err == nil\s+out, given := firmwareFor\(sp, need, efi\).*return res, acpiGiven\(sp, given\) \|\| biosBlockGiven\(sp, given\)\n`)
	if !re.Match(b) {
		t.Error("F68: withFirmwareFor must pass the receiver's own firmware (UEFI or BIOS) and report SeaBIOS's tables given")
	}
}
