package main

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// bootTable is the interrupt table of the AlmaLinux 10.2 kernel measured on a
// moved test VM (10 December 2026, started on QEMU): fifteen ISA entries on
// bus 0, IO-APIC 0, legacy line 0 on input 2, line 9 level/high, bus 0 marked
// "not PCI".
func bootTable() gsiTable {
	var t gsiTable
	for l := uint8(0); l < 16; l++ {
		if l == 2 {
			continue
		}
		e := mpIRQ{mpIntSrc, mpINT, 0, 0, l, 0, l}
		if l == 0 {
			e.dstirq = 2
		}
		if l == 9 {
			e.flag = 0x0d
		}
		t.entries = append(t.entries, e)
	}
	setBusBit(&t.notPCI, 0, true)
	return t
}

// kernelLookup is IO_APIC_get_PCI_irq_vector (arch/x86/kernel/apic/io_apic.c)
// as far as it decides which input a PCI pin reaches: a bus marked "not PCI"
// is refused, then the first entry of that bus, slot and pin wins.
func kernelLookup(t gsiTable, bus, slot, pin uint8) int {
	if busBit(t.notPCI, bus) {
		return -1
	}
	for _, e := range t.entries {
		if e.srcbus == bus && e.irqtype == mpINT && (e.srcbusirq>>2)&0x1f == slot && e.srcbusirq&3 == pin-1 {
			return int(e.dstirq)
		}
	}
	return -1
}

// isaEntries is what the kernel reads as ISA: entries on a bus marked "not
// PCI" (irq_polarity, irq_trigger, mp_map_pin_to_irq's legacy test).
func isaEntries(t gsiTable) []mpIRQ {
	var out []mpIRQ
	for _, e := range t.entries {
		if busBit(t.notPCI, e.srcbus) {
			e.srcbus = 0
			out = append(out, e)
		}
	}
	return out
}

var vmwareRoutes = []gsiRoute{{0, 0x0f, 1, 16}, {0, 0x07, 1, 17}, {2, 0, 1, 18}, {3, 0, 1, 19}}

func TestGSISpec(t *testing.T) {
	s := gsiSpec(vmwareRoutes)
	if s != "00:0f.1=16,00:07.1=17,02:00.1=18,03:00.1=19" {
		t.Fatalf("spec %q", s)
	}
	back, err := parseGSISpec(s)
	if err != nil || !reflect.DeepEqual(back, vmwareRoutes) {
		t.Fatalf("round trip: %v %v", back, err)
	}
	if rs, err := parseGSISpec(" "); err != nil || rs != nil {
		t.Errorf("empty: %v %v", rs, err)
	}
	for _, bad := range []string{"00:0f.0=16", "00:0f.5=16", "00:0f.1=11", "00:20.1=16", "00:0f.1=256", "00:0f.1", "zz:0f.1=16"} {
		if _, err := parseGSISpec(bad); err == nil {
			t.Errorf("%q taken", bad)
		}
	}
}

func TestGSIPlanSplit(t *testing.T) {
	boot := bootTable()
	if kernelLookup(boot, 0, 0x0f, 1) != -1 {
		t.Fatal("the model finds a PCI pin on ACPI's ISA bus")
	}
	busy := map[uint8]bool{0: true, 1: true, 2: true, 3: true}
	out, isa, skipped, changed, err := gsiPlan(boot, vmwareRoutes, busy)
	if err != nil || !changed || len(skipped) != 0 {
		t.Fatalf("plan: %v %v %v", err, changed, skipped)
	}
	if isa != 255 || busBit(out.notPCI, 0) || !busBit(out.notPCI, 255) {
		t.Fatalf("ISA bus %d, bus 0 not-PCI %v, bus 255 not-PCI %v", isa, busBit(out.notPCI, 0), busBit(out.notPCI, 255))
	}
	for _, r := range vmwareRoutes {
		if g := kernelLookup(out, r.bus, r.slot, r.pin); g != int(r.gsi) {
			t.Errorf("%02x:%02x pin %d reaches %d, want %d", r.bus, r.slot, r.pin, g, r.gsi)
		}
	}
	if got := isaEntries(out); !reflect.DeepEqual(got, boot.entries) {
		t.Errorf("the ISA entries changed meaning:\n got %v\nwant %v", got, boot.entries)
	}
	for _, e := range out.entries[len(boot.entries):] {
		if e.flag != mpLevelLow || e.typ != mpIntSrc || e.dstapic != 0 {
			t.Errorf("a route is not a level, active-low source on IO-APIC 0: %+v", e)
		}
	}
	// a legacy line's lookup (find_irq_entry by input) still finds the ISA entry first
	for _, e := range out.entries {
		if e.dstirq == 9 {
			if !busBit(out.notPCI, e.srcbus) || e.flag != 0x0d {
				t.Errorf("input 9 is found as %+v", e)
			}
			break
		}
	}
	if len(mpEncode(out.entries)) != 8*len(out.entries) || !reflect.DeepEqual(mpDecode(mpEncode(out.entries)), out.entries) {
		t.Error("the entries do not encode as the kernel lays them out")
	}
}

func TestGSIPlanISABusChoice(t *testing.T) {
	busy := map[uint8]bool{0: true, 255: true}
	out, isa, _, _, err := gsiPlan(bootTable(), []gsiRoute{{254, 0, 1, 16}, {0, 0x0f, 1, 16}}, busy)
	if err != nil || isa != 253 {
		t.Fatalf("ISA bus %d (%v), want 253: 255 is in use, 254 has a route", isa, err)
	}
	if kernelLookup(out, 254, 0, 1) != 16 {
		t.Error("the route on bus 254 is not found")
	}
}

func TestGSIPlanAgainAndBack(t *testing.T) {
	busy := map[uint8]bool{0: true}
	first, isa1, _, _, err := gsiPlan(bootTable(), vmwareRoutes, busy)
	if err != nil {
		t.Fatal(err)
	}
	if first.isaBus() != isa1 {
		t.Fatalf("a split table reads its ISA bus as %d, not %d", first.isaBus(), isa1)
	}
	// another VMware receiver, wired differently: the old routes go, the ISA bus stays
	again, isa2, _, changed, err := gsiPlan(first, []gsiRoute{{0, 0x0f, 1, 18}}, busy)
	if err != nil || !changed || isa2 != isa1 {
		t.Fatalf("again: %v %v ISA %d/%d", err, changed, isa2, isa1)
	}
	if g := kernelLookup(again, 0, 0x0f, 1); g != 18 {
		t.Errorf("the display's pin reaches %d after the second move, want 18 (an old route shadows it)", g)
	}
	if kernelLookup(again, 2, 0, 1) != -1 || len(again.entries) != len(bootTable().entries)+1 {
		t.Errorf("routes of the machine left behind stayed: %d entries", len(again.entries))
	}
	// a receiver whose chipset routes to legacy lines: back as the kernel started
	back, isa3, _, changed, err := gsiPlan(again, nil, busy)
	if err != nil || !changed || isa3 != 0 {
		t.Fatalf("back: %v %v %d", err, changed, isa3)
	}
	if !reflect.DeepEqual(back, bootTable()) {
		t.Errorf("not back as the kernel started:\n got %+v\nwant %+v", back, bootTable())
	}
	if _, _, _, changed, err := gsiPlan(bootTable(), nil, busy); changed || err != nil {
		t.Errorf("a table as the kernel started was changed (%v, %v)", changed, err)
	}
}

func TestGSIPlanRefusals(t *testing.T) {
	two := bootTable()
	two.entries[3].dstapic = 1
	if _, _, _, _, err := gsiPlan(two, vmwareRoutes, nil); err == nil {
		t.Error("legacy interrupts on two IO-APICs taken")
	}
	var mp gsiTable // a kernel started from an MP table: no bus marked as ACPI leaves it
	mp.entries = bootTable().entries
	if _, _, _, _, err := gsiPlan(mp, vmwareRoutes, nil); err == nil {
		t.Error("a table not shaped as ACPI leaves it taken")
	}
	out, _, skipped, _, err := gsiPlan(bootTable(), []gsiRoute{{0, 0x0f, 1, 16}, {0, 0x0f, 1, 16}, {0, 0x10, 1, 30}}, nil)
	if err != nil || len(skipped) != 1 || skipped[0].gsi != 30 || len(out.entries) != len(bootTable().entries)+1 {
		t.Errorf("duplicates or inputs past the first IO-APIC: %v, %d entries, skipped %v", err, len(out.entries), skipped)
	}
}

func TestLegacyIDE(t *testing.T) {
	cfg := func(class, sub, progif byte) []byte {
		c := make([]byte, 64)
		c[0x0b], c[0x0a], c[0x09] = class, sub, progif
		return c
	}
	if !legacyIDE(cfg(1, 1, 0x8a)) {
		t.Error("VMware's PIIX4 IDE (both channels in compatibility mode, bus mastering) warned about")
	}
	for _, c := range [][]byte{cfg(1, 1, 0x8f), cfg(1, 1, 0x8b), cfg(1, 1, 0x8e), cfg(1, 6, 0x01), cfg(2, 0, 0)} {
		if legacyIDE(c) {
			t.Errorf("a controller that interrupts on its PCI pin (%x:%x:%x) not warned about", c[0x0b], c[0x0a], c[0x09])
		}
	}
	snap, _ := os.ReadFile("snap.go")
	if !regexp.MustCompile(`(?s)func noMessageInterrupts\(.*?if legacyIDE\(c\) \{\s+continue`).Match(snap) {
		t.Error("the warning does not leave compatibility-mode IDE alone")
	}
}

func TestNextFBSlot(t *testing.T) {
	list := make([]byte, fbMax*8)
	if nextFBSlot(list) != 0 {
		t.Error("an empty list")
	}
	list[0], list[8+7] = 0x10, 0xff // fb0 VMware's, fb1 another
	if n := nextFBSlot(list); n != 2 {
		t.Errorf("next is %d, want 2", n)
	}
	for i := range list {
		list[i] = 1
	}
	if nextFBSlot(list) != -1 {
		t.Error("a full list")
	}
}

// What the routing needs, wired where it is decided, read and done.
func TestPCIGSIWired(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	snap, patch, gsi, disp, facts := read("snap.go"), read("patch.go"), read("pcigsi_linux.go"), read("display_linux.go"), read("acpifacts.go")
	for _, c := range []struct{ src, re, what string }{
		{snap, `if mine == "" \|\| targetDSDT != mine \|\| acpiOffAlready\(\) \{(\s*//[^\n]*)*\s+f = append\(f, "acpioff", "acpiports", "pcigsi"\)`, "pcigsi chosen with acpioff, and acpioff again for a kernel that runs no ACPI already"},
		{snap, `if strings.HasPrefix\(line, "PCIGSI="\) \{\s+targetPCIGSI = line\[7:\]`, "the sender reads the receiver's routing"},
		{snap, `(?s)func acpiFacts\(\) \[\]string \{.*?if l := pciGSILine\(\); l != "" \{\s+out = append\(out, l\)`, "the receiver's routing is one of its ACPI facts"},
		{facts, `"PCIGSI="\}`, "the routing is handed to the next kernel"},
		{snap, `noMessageInterrupts\(routed\)`, "a routed pin is not warned about"},
		{patch, `case "pcigsi":\s+spec := targetPCIGSI\s+if targetIRQRoute != "" \{\s+spec = ""`, "a chipset router wins over the routing"},
		{patch, `case "display":\s+fs.notes = append\(fs.notes, displayPMFix\(putPA, targetPlatform\)\)\s+if n := conMapFix\(putPA, targetPlatform\); n != ""`, "the console's start-up choice set with the display fix"},
		{gsi, `(?s)os.WriteFile\(d\+"/enable", \[\]byte\("1"\), 0o200\) == nil \{.*?os.WriteFile\(d\+"/enable", \[\]byte\("0"\), 0o200\)`, "a device enabled to read its input is disabled again"},
		{gsi, `(?s)g, ok := ioapicInput\(irq\)\s+if !ok && readTrim\(d\+"/enable"\) == "0" \{.*?irq, _ = strconv.Atoi\(readTrim\(d \+ "/irq"\)\)\s+g, ok = ioapicInput\(irq\)\s+os.WriteFile\(d\+"/enable", \[\]byte\("0"\)`, "every pin not live is looked up, and its input read while the device is enabled"},
		{gsi, `(?s)for _, p := range puts \{ // all or nothing`, "nothing is written unless every address was proved"},
		{gsi, `readTrim\(d\+"/chip_name"\) != "IO-APIC" \|\| readTrim\(d\+"/hwirq"\) != strconv.Itoa\(irq\)`, "only an IO-APIC input numbered by its input"},
		{disp, `(?s)func conMapFix.*?if !consoleWaits\(platform\) \{\s+return ""`, "the console's choice changes only when it waits for a new screen"},
		{disp, `(?s)if len\(ps\) == 0 \{.*?if fbconBound\(\)`, "a kernel without frame buffer files reports where the console is"},
	} {
		if !regexp.MustCompile(c.re).MatchString(c.src) {
			t.Errorf("not wired: %s", c.what)
		}
	}
	if strings.Contains(read("core/core.c"), "displayline") {
		t.Error("core.c still gives a display adapter a legacy line: it then runs without interrupts, and the next freeze stalls (F54)")
	}
}
