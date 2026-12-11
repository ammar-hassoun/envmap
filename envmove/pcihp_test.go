package main

import (
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// What a fresh AlmaLinux 10.2 boot on Proxmox VE 9.3 said about every device
// with an interrupt pin (9 December 2026): its address and id, pin, the line
// the firmware wrote, and the interrupt the ACPI program gave it, on QEMU's
// q35 machine and on its i440fx one. The two tables in testdata are the same
// machines' ACPI programs.
type measured struct {
	addr, id  string
	pin, line byte
	irq       int
	path      string
}

var q35Devices = []measured{
	{"0000:00:1a.0", "8086:2937", 1, 0x0a, 16, "00:1a.0"},
	{"0000:00:1a.1", "8086:2938", 2, 0x0a, 17, "00:1a.1"},
	{"0000:00:1a.2", "8086:2939", 3, 0x0b, 18, "00:1a.2"},
	{"0000:00:1a.7", "8086:293c", 4, 0x0b, 19, "00:1a.7"},
	{"0000:00:1b.0", "8086:293e", 1, 0x0a, 44, "00:1b.0"}, // sound: message interrupts, says nothing
	{"0000:00:1c.0", "1b36:000c", 1, 0x0a, 16, "00:1c.0"},
	{"0000:00:1c.1", "1b36:000c", 1, 0x0a, 16, "00:1c.1"},
	{"0000:00:1c.2", "1b36:000c", 1, 0x0a, 16, "00:1c.2"},
	{"0000:00:1c.3", "1b36:000c", 1, 0x0a, 16, "00:1c.3"},
	{"0000:00:1d.0", "8086:2934", 1, 0x0a, 16, "00:1d.0"},
	{"0000:00:1d.1", "8086:2935", 2, 0x0a, 17, "00:1d.1"},
	{"0000:00:1d.2", "8086:2936", 3, 0x0b, 18, "00:1d.2"},
	{"0000:00:1d.7", "8086:293a", 4, 0x0b, 19, "00:1d.7"},
	{"0000:00:1f.2", "8086:2922", 1, 0x0a, 38, "00:1f.2"},
	{"0000:00:1f.3", "8086:2930", 1, 0x0a, 16, "00:1f.3"},
	{"0000:05:01.0", "1b36:0001", 1, 0x0a, 21, "00:1e.0/05:01.0"},
	{"0000:05:02.0", "1b36:0001", 1, 0x0b, 22, "00:1e.0/05:02.0"},
	{"0000:05:03.0", "1b36:0001", 1, 0x0b, 23, "00:1e.0/05:03.0"},
	{"0000:05:04.0", "1b36:0001", 1, 0x0a, 20, "00:1e.0/05:04.0"},
	{"0000:06:08.0", "1af4:1003", 1, 0x0a, 21, "00:1e.0/05:01.0/06:08.0"},
	{"0000:06:12.0", "1af4:1000", 1, 0x0b, 23, "00:1e.0/05:01.0/06:12.0"},
	{"0000:07:1c.0", "1b36:0001", 1, 0x0b, 22, "00:1e.0/05:02.0/07:1c.0"},
	{"0000:0a:01.0", "1af4:1004", 1, 0x0a, 21, "00:1e.0/05:04.0/0a:01.0"},
	{"0000:0a:02.0", "1af4:1004", 1, 0x0b, 22, "00:1e.0/05:04.0/0a:02.0"},
}

// The routing registers as the q35 receiver left them: every PIRQ switched
// off (bit 7), the firmware's line still in the low bits.
var q35Route = map[byte]byte{0x60: 0x8a, 0x61: 0x8a, 0x62: 0x8b, 0x63: 0x8b, 0x68: 0x8a, 0x69: 0x8a, 0x6a: 0x8b, 0x6b: 0x8b}

var fxDevices = []measured{
	{"0000:00:01.2", "8086:7020", 4, 0x0b, 11, "00:01.2"},
	{"0000:00:01.3", "8086:7113", 1, 0x0a, 9, "00:01.3"}, // the SCI, not a PCI pin
	{"0000:00:05.0", "1b36:0001", 1, 0x0a, 10, "00:05.0"},
	{"0000:00:08.0", "1af4:1003", 1, 0x0b, 11, "00:08.0"},
	{"0000:00:12.0", "1af4:1000", 1, 0x0a, 10, "00:12.0"},
	{"0000:00:1e.0", "1b36:0001", 1, 0x0a, 10, "00:1e.0"},
	{"0000:00:1f.0", "1b36:0001", 1, 0x0b, 11, "00:1f.0"},
	{"0000:01:01.0", "1af4:1004", 1, 0x0a, 10, "00:05.0/01:01.0"},
	{"0000:01:02.0", "1af4:1004", 1, 0x0b, 11, "00:05.0/01:02.0"},
	{"0000:02:1c.0", "1b36:0001", 1, 0x0a, 10, "00:1e.0/02:1c.0"},
}

var fxRoute = map[byte]byte{0x60: 0x0a, 0x61: 0x0a, 0x62: 0x0b, 0x63: 0x0b} // setpci -s 00:01.0 60.l = 0b0b0a0a

func devfnPath(t *testing.T, s string) []int {
	var out []int
	for _, step := range strings.Split(s, "/") {
		var bus, slot, fn int
		if _, err := fmt.Sscanf(step, "%x:%x.%x", &bus, &slot, &fn); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		out = append(out, slot<<3|fn)
	}
	return out
}

func asDevs(t *testing.T, ms []measured) []irqDev {
	var ds []irqDev
	for _, m := range ms {
		ds = append(ds, irqDev{addr: m.addr, id: m.id, pin: m.pin, line: m.line, irq: m.irq, path: devfnPath(t, m.path)})
	}
	return ds
}

// The wiring EnvMap assumes is checked against what the ACPI program said for
// every device of both machines, and the plan routes each PIRQ to the line its
// devices were given.
func TestPirqMatchesTheACPIProgram(t *testing.T) {
	plan, notes, err := irqRoutePlan("ich9", asDevs(t, q35Devices), q35Route)
	if err != nil || len(notes) > 0 {
		t.Fatalf("q35: %v %q", err, notes)
	}
	want := map[byte]byte{0x60: 0x0a, 0x61: 0x0a, 0x62: 0x0b, 0x63: 0x0b, 0x68: 0x0a, 0x69: 0x0a, 0x6a: 0x0b, 0x6b: 0x0b}
	if !reflect.DeepEqual(plan, want) {
		t.Errorf("q35 plan %x, want %x", plan, want)
	}
	// Every device with an ACPI answer in 16-23 is on the PIRQ the wiring says.
	for _, d := range asDevs(t, q35Devices) {
		slot, intx := rootPin(d.path, int(d.pin))
		if d.irq >= 16 && d.irq < 24 && 16+pirqOf("ich9", slot, intx) != d.irq {
			t.Errorf("q35 %s: wiring says %d, ACPI said %d", d.addr, 16+pirqOf("ich9", slot, intx), d.irq)
		}
	}

	plan, notes, err = irqRoutePlan("piix", asDevs(t, fxDevices), fxRoute)
	if err != nil || len(notes) > 0 {
		t.Fatalf("i440fx: %v %q", err, notes)
	}
	want = map[byte]byte{0x60: 0x0a, 0x61: 0x0a, 0x62: 0x0b, 0x63: 0x0b}
	if !reflect.DeepEqual(plan, want) {
		t.Errorf("i440fx plan %x, want %x", plan, want)
	}
	for _, d := range asDevs(t, fxDevices) {
		if d.id == "8086:7113" {
			continue
		}
		slot, intx := rootPin(d.path, int(d.pin))
		if got := int(fxRoute[routeReg(pirqOf("piix", slot, intx))] & 0x0f); got != d.irq {
			t.Errorf("i440fx %s: wiring routes it to %d, ACPI said %d", d.addr, got, d.irq)
		}
	}
}

// The plan is the firmware's own lines switched back on, whatever devices
// there are: a PIRQ nobody uses yet is switched on too (a device added later
// may use it), one the firmware gave no line stays off. A device whose line
// is not its PIRQ's gets no plan at all: the wiring is not what EnvMap knows.
// An ACPI answer that is not the wiring's is said and changes nothing (what
// the q35 receiver said for 05:01.0 on 9 December 2026).
func TestRoutePlanIsTheFirmwares(t *testing.T) {
	plan, _, err := irqRoutePlan("piix", nil, map[byte]byte{0x60: 0x8a, 0x61: 0x0b, 0x62: 0x80, 0x63: 0x88})
	if err != nil || !reflect.DeepEqual(plan, map[byte]byte{0x60: 0x0a, 0x61: 0x0b}) {
		t.Errorf("plan %x %v", plan, err)
	}
	ds := asDevs(t, q35Devices)
	ds[15].irq = 20 // 05:01.0, as the receiver said
	plan, notes, err := irqRoutePlan("ich9", ds, q35Route)
	if err != nil || len(plan) != 8 || len(notes) != 1 || !strings.Contains(notes[0], "0000:05:01.0 (pin A, path 1e.0/01.0)") {
		t.Errorf("an ACPI disagreement: plan %x, notes %q, %v", plan, notes, err)
	}
	ds = asDevs(t, fxDevices)
	ds[3].irq = 10 // 00:08.0 on PIRQ D, routed to 11
	if _, notes, err := irqRoutePlan("piix", ds, fxRoute); err != nil || len(notes) != 1 {
		t.Errorf("an i440fx ACPI disagreement: %q %v", notes, err)
	}
	ds = asDevs(t, q35Devices)
	ds[1].line = 0x0b // 00:1a.1 is on PIRQ B, which the firmware set to 10
	if _, _, err := irqRoutePlan("ich9", ds, q35Route); err == nil || !strings.Contains(err.Error(), "PIRQ B") {
		t.Errorf("a line that is not its PIRQ's was taken: %v", err)
	}
	r := map[byte]byte{}
	for k, v := range q35Route {
		r[k] = v
	}
	r[0x69] = 0x80 // PIRQ F given no line, though 05:01.0 has one
	if _, _, err := irqRoutePlan("ich9", asDevs(t, q35Devices), r); err == nil {
		t.Error("a device on a PIRQ the firmware gave no line was taken")
	}
	if _, _, err := irqRoutePlan("440bx", nil, nil); err == nil {
		t.Error("an unknown chipset got a plan")
	}
	if got := routeSpec("0000:00:1f.0", "8086:2918", map[byte]byte{0x69: 0x0a, 0x60: 0x0b}); got != "0000:00:1f.0 8086:2918 60=0b 69=0a" {
		t.Errorf("routeSpec %q", got)
	}
}

func TestHotplugRegistersFromTheACPIProgram(t *testing.T) {
	q35, err := os.ReadFile("testdata/qemu-q35-dsdt.bin")
	if err != nil {
		t.Fatal(err)
	}
	fx, err := os.ReadFile("testdata/qemu-i440fx-dsdt.bin")
	if err != nil {
		t.Fatal(err)
	}
	if got := hotplugLine(q35); got != "PCIHP=0cc0 0=1e.0 1=1e.0/04.0 2=1e.0/03.0 3=1e.0/02.0 4=1e.0/02.0/1c.0 5=1e.0/01.0 6=1c.3 7=1c.2 8=1c.1 9=1c.0" {
		t.Errorf("q35: %q", got)
	}
	if got := hotplugLine(fx); got != "PCIHP=ae00 0=- 1=05.0 2=1f.0 3=1e.0 4=1e.0/1c.0" {
		t.Errorf("i440fx: %q", got)
	}
	base, m, ok := parseHotplug(strings.TrimPrefix(hotplugLine(fx), "PCIHP="))
	if !ok || base != 0xae00 || m[0] != "" || m[4] != "1e.0/1c.0" || len(m) != 5 {
		t.Errorf("read back: %v %#x %v", ok, base, m)
	}
	for _, bad := range []string{"", "0cc0", "zz 0=-", "0cc0 x=-", "0cc0 0=1e", "0cc0 0=20.0", "0cc0 0=1e.8", "0000 0=-"} {
		if _, _, ok := parseHotplug(bad); ok {
			t.Errorf("parseHotplug took %q", bad)
		}
	}
	// A table with no hot-plug registers, or one whose selectors cannot all
	// be placed, gives no line: a selector is never guessed.
	if hotplugLine(q35[:len(q35)/2]) != "" {
		t.Error("half a table gave a line")
	}
	// A second PCI root, with no selectors of its own: whose bus a path
	// starts from cannot be told.
	two := append(append([]byte(nil), q35...), 0x5b, 0x82, 0x0f, 'P', 'C', 'I', '0', 0x08, '_', 'H', 'I', 'D', 0x0c, 0x41, 0xd0, 0x0a, 0x03)
	if bselMap(two) != nil {
		t.Error("a table with two PCI roots gave a map")
	}
	// Two bridges claiming one selector: which one QEMU means cannot be told.
	same := append([]byte(nil), q35...)
	i := strings.Index(string(same), "\x08BSEL\x0a")
	if i < 0 {
		t.Fatal("no byte-sized selector in the q35 table")
	}
	same[i+6] = 9 // another bridge's selector
	if q35[i+6] == 9 {
		same[i+6] = 8
	}
	if same[i+6] == q35[i+6] || bselMap(same) != nil {
		t.Errorf("a selector named twice gave a map: %v", bselMap(same))
	}
}

type fakeHPIO struct {
	sel  uint32
	up   map[uint32]uint32
	down map[uint32]uint32
	log  []string
	none bool
}

func (f *fakeHPIO) read(off uint16) uint32 {
	if f.none {
		return ^uint32(0)
	}
	switch off {
	case hpUp:
		v := f.up[f.sel]
		f.up[f.sel] = 0 // reading clears it (QEMU, not the legacy PIIX mode)
		return v
	case hpDown:
		return f.down[f.sel]
	}
	return 0
}

func (f *fakeHPIO) write(off uint16, v uint32) {
	switch off {
	case hpSel:
		f.sel = v
	case hpEject:
		f.log = append(f.log, fmt.Sprintf("eject sel=%d slots=%#x", f.sel, v))
		f.down[f.sel] &^= v
	}
}

type fakeHPSys struct {
	buses   map[string]string
	devs    map[string][]string // bus/slot -> devices
	refuse  map[string]bool
	log     *[]string
	scanned []string
}

func (f *fakeHPSys) bus(p string) (string, bool) { b, ok := f.buses[p]; return b, ok }
func (f *fakeHPSys) slotDevices(bus string, slot int) []string {
	return f.devs[fmt.Sprintf("%s/%02x", bus, slot)]
}
func (f *fakeHPSys) remove(a string) bool {
	*f.log = append(*f.log, "remove "+a)
	return !f.refuse[a]
}
func (f *fakeHPSys) added(bus string) []string {
	f.scanned = append(f.scanned, bus)
	return []string{"0000:06:13.0"}
}

// A slot is handed back to QEMU only after the system let go of what is in
// it, and only that once; one it cannot let go of is said once and kept.
func TestHotplugPass(t *testing.T) {
	io := &fakeHPIO{up: map[uint32]uint32{}, down: map[uint32]uint32{5: 1 << 0x1f, 3: 1 << 2}}
	sys := &fakeHPSys{
		buses: map[string]string{"1e.0/01.0": "0000:06", "1e.0/02.0": "0000:07"},
		devs: map[string][]string{
			"0000:06/1f": {"0000:06:1f.0"},
			"0000:07/02": {"0000:07:02.1", "0000:07:02.0"},
		},
		refuse: map[string]bool{"0000:07:02.0": true},
		log:    &io.log,
	}
	sel := map[int]string{3: "1e.0/02.0", 5: "1e.0/01.0", 6: "1c.3"}
	said := map[[2]int]bool{}
	out, ok := hotplugPass(io, sys, sel, said)
	if !ok {
		t.Fatal("the registers read as absent")
	}
	want := []string{"remove 0000:07:02.1", "remove 0000:07:02.0", "remove 0000:06:1f.0", "eject sel=5 slots=0x80000000"}
	if !reflect.DeepEqual(io.log, want) {
		t.Errorf("did %q, want %q", io.log, want)
	}
	if len(out) != 2 || !strings.Contains(out[0], "could not let go") || !strings.Contains(out[1], "handed back") {
		t.Errorf("said %q", out)
	}
	io.log = nil
	out, _ = hotplugPass(io, sys, sel, said)
	if len(out) != 0 || len(io.log) != 2 { // tried again, quietly; still not handed back
		t.Errorf("second pass said %q, did %q", out, io.log)
	}
	// The system lets go now: handed back, and said.
	sys.refuse = nil
	io.log = nil
	out, _ = hotplugPass(io, sys, sel, said)
	if len(io.log) != 3 || io.log[2] != "eject sel=3 slots=0x4" || len(out) != 1 {
		t.Errorf("third pass said %q, did %q", out, io.log)
	}
	// An added device is looked for on its bus; one behind a bus not here
	// (a selector the system has no bridge for) is looked for everywhere and
	// never handed back.
	io.up[5] = 1 << 0x13
	io.up[6] = 1 << 0
	io.down[6] = 1 << 0
	io.log = nil
	out, _ = hotplugPass(io, sys, sel, said)
	if !reflect.DeepEqual(sys.scanned, []string{"0000:06", ""}) || len(io.log) != 0 {
		t.Errorf("scanned %q, did %q", sys.scanned, io.log)
	}
	if len(out) != 3 || !strings.Contains(out[2], "is not here") {
		t.Errorf("said %q", out)
	}
	// Registers that read as nothing: not QEMU's (another machine, after a
	// move on): the pass says so and the answerer stops.
	io.none = true
	if _, ok := hotplugPass(io, sys, sel, said); ok {
		t.Error("all-ones registers taken for QEMU's")
	}
}

// The core switches the routing on between the kernel finding the new
// devices and their drivers starting, and switches probing back on whatever
// happened; the sender hands it the plan only for a kernel that runs no ACPI
// program, and the answerer starts only then.
func TestIRQRouteWired(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	core, plan, snap := read("core/core.c"), read("core.go"), read("snap.go")
	for what, re := range map[string]string{
		"probing off, found, routed, probing on, the new ones probed": `(?s)long off = writefile\("/sys/bus/pci/drivers_autoprobe", "0"\);\s+rescan\(\);\s+if \(IR.addr\[0\]\)\s+irqroute\(\);\s+if \(off >= 0\)\s+writefile\("/sys/bus/pci/drivers_autoprobe", "1"\);.*?if \(!seen\)\s+writefile\("/sys/bus/pci/drivers_probe", d\[i\].addr\);`,
		"only with a plan":                   `if \(!IR.addr\[0\]\) \{\s+rescan\(\);`,
		"the chipset checked before a write": `(?s)static void irqroute\(void\).*?if \(!seq\(live, IR.id\)\) \{.*?return;.*?pwrite64`,
		"each register read back":            `back != v\)`,
		"only routing registers, lines on":   `reg < 0x60 \|\| reg > 0x6b \|\| val > 15\)\s+return -22;`,
	} {
		if !regexp.MustCompile(re).MatchString(core) {
			t.Errorf("core.c: %s: lacks %s", what, re)
		}
	}
	if !regexp.MustCompile(`if ps.acpiOff && targetIRQRoute != "" \{\s+fmt.Fprintf\(&b, "irqroute %s\\n", targetIRQRoute\)`).MatchString(plan) {
		t.Error("core.go does not hand the core the routing plan, or hands it to a kernel that runs ACPI")
	}
	if !regexp.MustCompile(`movedNoACPI = ps.acpiOff`).MatchString(snap) ||
		!regexp.MustCompile(`func afterArrival\(\) \{\s+keepNames\(\)\s+((//[^\n]*\n\s+)*cdGone := make\(chan struct\{\}\)\n\s+go func\(\) \{ ejectReceiverCD\(\); close\(cdGone\) \}\(\)\n\s+)?(//[^\n]*\n\s+)*startPCIHP\(\)\s+(putFirmwareBack\(\)[^\n]*\n\s+)?((//[^\n]*\n\s+)*cardsBack := netBack\(\)\n\s+)?(<-cdGone\n\s+)?if targetPlatform != "" \{\s+platformTools`).MatchString(snap) ||
		!regexp.MustCompile(`lines = append\(lines, pciHello\(\)\.\.\.\)`).MatchString(snap) {
		t.Error("snap.go does not say, carry or act on the hot-plug and routing lines")
	}
	lx := read("pcihp_linux.go")
	if !regexp.MustCompile(`if targetPCIHP == "" \|\| !movedNoACPI( \|\| pcihpStarted)? \{\s+return`).MatchString(lx) {
		t.Error("the answerer starts for a kernel that runs the new machine's ACPI program itself")
	}
}

// F62: the answerer (and the core, without memfd) is written only where a
// program may run, never to a fixed name, and leaves nothing behind.
func TestExecDirNeverNoexec(t *testing.T) {
	ubuntu := map[string]bool{"/run": true} // initramfs-tools: nodev,noexec,nosuid
	ask := func(no map[string]bool, gone ...string) func(string) (bool, error) {
		return func(d string) (bool, error) {
			for _, g := range gone {
				if d == g {
					return false, fmt.Errorf("statfs %s: no such file", d)
				}
			}
			return no[d], nil
		}
	}
	for _, c := range []struct {
		name string
		fn   func(string) (bool, error)
		want []string
	}{
		{"EL: /run runs programs", ask(nil), []string{"/run", "/dev/shm", "/tmp", "/var/tmp"}},
		{"Ubuntu and Debian: /run is noexec", ask(ubuntu), []string{"/dev/shm", "/tmp", "/var/tmp"}},
		{"hardened: every memory filesystem noexec", ask(map[string]bool{"/run": true, "/dev/shm": true, "/tmp": true}), []string{"/var/tmp"}},
		{"a directory that cannot be asked about is left out", ask(ubuntu, "/dev/shm"), []string{"/tmp", "/var/tmp"}},
		{"nowhere", ask(map[string]bool{"/run": true, "/dev/shm": true, "/tmp": true, "/var/tmp": true}), nil},
	} {
		if got := execCandidates(execDirs, c.fn); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	read := func(f string) string { b, _ := os.ReadFile(f); return string(b) }
	hp, core, pl := read("pcihp_linux.go"), read("core.go"), read("platform_linux.go")
	for _, re := range []string{
		`privateExecDir\(pcihpDir\)`,                                     // a directory of its own on an exec mount
		`keep := filepath\.Join\(dir, "envmove-pcihp"\)`,                 // the copy inside it
		`os\.RemoveAll\(filepath\.Dir\(self\)\)`,                         // the answerer removes its copy
		`HasPrefix\(filepath\.Base\(filepath\.Dir\(self\)\), pcihpDir\)`, // and only that copy
	} {
		if !regexp.MustCompile(re).MatchString(hp) {
			t.Errorf("pcihp_linux.go lacks %s", re)
		}
	}
	if regexp.MustCompile(`"/run/envmove-pcihp"`).MatchString(hp) {
		t.Error("the answerer's copy is written to a fixed name in /run again")
	}
	if !regexp.MustCompile(`range execCandidates\(execDirs, noexecMount\)`).MatchString(core) {
		t.Error("the core's fallback does not ask which mounts let a program run")
	}
	if !regexp.MustCompile(`st\.Flags&0x8 != 0`).MatchString(pl) || !regexp.MustCompile(`os\.MkdirTemp\(d, prefix\)`).MatchString(pl) {
		t.Error("noexecMount must read ST_NOEXEC (8) and privateExecDir must make its own directory")
	}
}

// The answerer starts right after the thaw, before send's deferred
// give-backs: on Proxmox the guest agent starts by itself at the thaw and
// EnvMap takes the transfer card away as soon as it answers (M018d, 10
// December 2026: started after them, the answerer came 52 seconds late and
// Proxmox had given up four times).
func TestAnswererStartsAtTheThaw(t *testing.T) {
	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	thaw := regexp.MustCompile(`err = runCore\("leave", snap, core, extra\.\.\.\)[\s\S]*?arrivedElsewhere = err == nil\s+thawedAt = time\.Now\(\)\s+if arrivedElsewhere \{\s+(//[^\n]*\n\s+)*startPCIHP\(\)\s+\}`)
	if !thaw.MatchString(s) {
		t.Error("snap.go: the answerer is not started right after the thaw")
	}
	p, err := os.ReadFile("pcihp_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`if pcihpStarted \{\s+return\s+\}\s+pcihpStarted = true`).Match(p) {
		t.Error("pcihp_linux.go: startPCIHP can start a second answerer (afterArrival calls it again)")
	}
}
