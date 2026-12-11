package main

// F34 and F35 (9 December 2026, AlmaLinux 10.2 moved from ESXi to a Proxmox
// q35 VM). A system that arrives on another kind of machine runs no ACPI
// program there (acpioff, patch.go): the one it read at boot belongs to the
// machine it left. Two things on a Proxmox VM ask for one.
//
//   - Proxmox adds and removes PCI devices through QEMU's ACPI hot-plug. QEMU
//     raises an ACPI event; the guest's ACPI program reads which slot changed
//     and, for a removal, writes the slot back once the system has let go of
//     the device. Nobody answered: Proxmox's removal of the new VM's transfer
//     card ended "still busy in guest?", and the card stayed, its link up on
//     the transfer network, until the VM was next powered off. Every device
//     added or removed in Proxmox afterwards would have done the same.
//   - A device whose interrupt is a PCI pin (USB, sound) gets it from the ACPI
//     program's routing table. Without one the kernel takes the line the
//     firmware wrote into the device, and the chipset's routing of the pins to
//     those lines had been switched off by the receiving kernel's ACPI program
//     (Linux disables every PCI interrupt link it finds, and enables only the
//     ones its own devices use). The USB tablet never answered ("device not
//     accepting address"), so the console had no mouse, and the sound card
//     found no codecs.
//
// The receiver runs this system's own kernel with the new machine's ACPI
// program. It reads where QEMU's hot-plug registers are and which bus each bus
// selector names (hotplugLine), and which routing registers to switch back on
// (irqRoutePlan), checked against what its own ACPI program answered. Once
// arrived, the system switches the routing back on before any driver sees a
// new device (core.c, irqroute) and answers QEMU's hot-plug itself until its
// next restart (pcihp_linux.go). Measured on Proxmox VE 9.3 with QEMU's q35
// and i440fx machines; the two tables in testdata are theirs.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// QEMU's PCI hot-plug registers, from its base (hw/acpi/pcihp.c): the slots
// with a device added and with one to remove on the selected bus, the slot to
// hand back, and the bus selector.
const (
	hpUp    = 0x00
	hpDown  = 0x04
	hpEject = 0x08
	hpSel   = 0x10
)

// amlPkgLen reads an AML PkgLength at b[i]: its value, which counts its own
// bytes, and how many bytes it takes.
func amlPkgLen(b []byte, i int) (int, int, bool) {
	if i >= len(b) {
		return 0, 0, false
	}
	n := int(b[i] >> 6)
	if n == 0 {
		return int(b[i] & 0x3f), 1, true
	}
	if i+n >= len(b) {
		return 0, 0, false
	}
	v := int(b[i] & 0x0f)
	for k := 1; k <= n; k++ {
		v |= int(b[i+k]) << (4 + 8*(k-1))
	}
	return v, n + 1, true
}

// amlInt reads an AML integer constant at b[i].
func amlInt(b []byte, i int) (uint64, bool) {
	if i >= len(b) {
		return 0, false
	}
	switch b[i] {
	case 0x00:
		return 0, true
	case 0x01:
		return 1, true
	case 0xff:
		return ^uint64(0), true
	case 0x0a:
		if i+1 < len(b) {
			return uint64(b[i+1]), true
		}
	case 0x0b:
		if i+2 < len(b) {
			return uint64(binary.LittleEndian.Uint16(b[i+1:])), true
		}
	case 0x0c:
		if i+4 < len(b) {
			return uint64(binary.LittleEndian.Uint32(b[i+1:])), true
		}
	case 0x0e:
		if i+8 < len(b) {
			return binary.LittleEndian.Uint64(b[i+1:]), true
		}
	}
	return 0, false
}

// amlSeg reads one four-character AML name at b[i].
func amlSeg(b []byte, i int) (string, bool) {
	if i < 0 || i+4 > len(b) {
		return "", false
	}
	for k := 0; k < 4; k++ {
		c := b[i+k]
		if !(c >= 'A' && c <= 'Z' || c == '_' || k > 0 && c >= '0' && c <= '9') {
			return "", false
		}
	}
	return string(b[i : i+4]), true
}

// amlName reads an AML name at b[i] and returns its last part.
func amlName(b []byte, i int) (string, bool) {
	for i < len(b) && (b[i] == '\\' || b[i] == '^') {
		i++
	}
	if i >= len(b) {
		return "", false
	}
	switch b[i] {
	case 0x2e: // two parts
		if _, ok := amlSeg(b, i+1); !ok {
			return "", false
		}
		return amlSeg(b, i+5)
	case 0x2f: // several
		if i+1 >= len(b) || b[i+1] == 0 {
			return "", false
		}
		n := int(b[i+1])
		for k := 0; k < n-1; k++ {
			if _, ok := amlSeg(b, i+2+4*k); !ok {
				return "", false
			}
		}
		return amlSeg(b, i+2+4*(n-1))
	}
	return amlSeg(b, i)
}

type amlDevice struct {
	start, end int // the Device op and the end of its package
	name       string
	scope      bool // a Scope (\_SB.PCI0) { ... } block: QEMU declares the root bus's slots in one
	parent     int  // index of the device it is declared in, -1 at the top
	adr, bsel  int64
	hid        int64
}

// amlDevices finds every Device in an AML table, with what it is declared in,
// and the Scope blocks that reopen the PCI root. A Device op is two bytes, its
// length and its name: bytes that only look like one are taken only if they
// fit wholly inside what holds them.
func amlDevices(b []byte) []amlDevice {
	var ds []amlDevice
	var open []int
	for i := 0; i+3 < len(b); i++ {
		op := 0
		switch {
		case b[i] == 0x5b && b[i+1] == 0x82:
			op = 2
		case b[i] == 0x10:
			op = 1
		default:
			continue
		}
		l, n, ok := amlPkgLen(b, i+op)
		if !ok || l < n+4 || i+op+l > len(b) {
			continue
		}
		name, ok := amlName(b, i+op+n)
		if !ok || op == 1 && name != "PCI0" {
			continue
		}
		end := i + op + l
		for len(open) > 0 && ds[open[len(open)-1]].end <= i {
			open = open[:len(open)-1]
		}
		parent := -1
		if len(open) > 0 {
			parent = open[len(open)-1]
			if end > ds[parent].end {
				continue
			}
		}
		ds = append(ds, amlDevice{start: i, end: end, name: name, scope: op == 1, parent: parent, adr: -1, bsel: -1, hid: -1})
		open = append(open, len(ds)-1)
	}
	return ds
}

// amlNamed gives each Device the integer value of a Name it declares itself.
func amlNamed(b []byte, ds []amlDevice, seg string, set func(*amlDevice, int64)) {
	pat := append([]byte{0x08}, seg...)
	for i := 0; i < len(b); {
		k := bytes.Index(b[i:], pat)
		if k < 0 {
			return
		}
		at := i + k
		i = at + 1
		v, ok := amlInt(b, at+len(pat))
		if !ok {
			continue
		}
		in := -1 // the innermost Device around it: the last one in table order that holds it
		for j := range ds {
			if ds[j].start < at && at < ds[j].end {
				in = j
			}
		}
		if in >= 0 {
			set(&ds[in], int64(v))
		}
	}
}

// EISA ids of a PCI host bridge (PNP0A03) and a PCI Express one (PNP0A08), as AML holds them.
const eisaPNP0A03, eisaPNP0A08 = 0x030ad041, 0x080ad041

// bselMap reads QEMU's bus selectors from its ACPI program: which bus each
// selector number names, as the path of slot.function steps from the PCI root
// ("" for the root bus itself). nil when the program is not one this can read
// all the way: a selector that cannot be placed is never guessed.
func bselMap(dsdt []byte) map[int]string {
	ds := amlDevices(dsdt)
	amlNamed(dsdt, ds, "_ADR", func(d *amlDevice, v int64) { d.adr = v })
	amlNamed(dsdt, ds, "BSEL", func(d *amlDevice, v int64) { d.bsel = v })
	amlNamed(dsdt, ds, "_HID", func(d *amlDevice, v int64) { d.hid = v })
	roots := 0
	for _, d := range ds {
		if d.name == "PCI0" && !d.scope && (d.hid == eisaPNP0A03 || d.hid == eisaPNP0A08) {
			roots++
		}
	}
	if roots != 1 {
		return nil
	}
	isRoot := func(k int) bool {
		return ds[k].name == "PCI0" && (ds[k].scope || ds[k].parent < 0 || !ds[ds[k].parent].scope)
	}
	out, paths := map[int]string{}, map[string]bool{}
	for j, d := range ds {
		if d.bsel < 0 {
			continue
		}
		var path []string
		k := j
		for ; k >= 0 && !isRoot(k); k = ds[k].parent {
			if ds[k].adr < 0 {
				break
			}
			path = append([]string{fmt.Sprintf("%02x.%x", ds[k].adr>>16&0xffff, ds[k].adr&0xffff)}, path...)
		}
		if k < 0 || !isRoot(k) {
			return nil
		}
		p := strings.Join(path, "/")
		if _, dup := out[int(d.bsel)]; dup || paths[p] {
			return nil
		}
		out[int(d.bsel)], paths[p] = p, true
	}
	return out
}

// hotplugBase is the I/O address of QEMU's PCI hot-plug registers, from the
// ACPI program's own regions for them; 0 when it has none (or not all three
// where QEMU puts them).
func hotplugBase(dsdt []byte) uint16 {
	region := func(name string) uint64 {
		pat := []byte("\x5b\x80" + name + "\x01") // OperationRegion (name, SystemIO, ...
		i := bytes.Index(dsdt, pat)
		if i < 0 {
			return 0
		}
		v, _ := amlInt(dsdt, i+len(pat))
		return v
	}
	base := region("PCST")
	if base == 0 || base > 0xffe0 || region("SEJ_") != base+hpEject || region("BNMR") != base+hpSel {
		return 0
	}
	return uint16(base)
}

// hotplugLine is what the receiver says about QEMU's hot-plug: "PCIHP=" with
// the registers' address and each selector's bus ("-" for the root bus), or ""
// when this machine has none that this can read.
func hotplugLine(dsdt []byte) string {
	base, m := hotplugBase(dsdt), bselMap(dsdt)
	if base == 0 || len(m) == 0 {
		return ""
	}
	return "PCIHP=" + hotplugSpec(base, m)
}

func hotplugSpec(base uint16, m map[int]string) string {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	parts := []string{fmt.Sprintf("%04x", base)}
	for _, k := range keys {
		p := m[k]
		if p == "" {
			p = "-"
		}
		parts = append(parts, fmt.Sprintf("%d=%s", k, p))
	}
	return strings.Join(parts, " ")
}

// parseHotplug reads hotplugSpec back.
func parseHotplug(s string) (uint16, map[int]string, bool) {
	f := strings.Fields(s)
	if len(f) < 2 {
		return 0, nil, false
	}
	base, err := strconv.ParseUint(f[0], 16, 16)
	if err != nil || base == 0 {
		return 0, nil, false
	}
	m := map[int]string{}
	for _, kv := range f[1:] {
		k, p, ok := strings.Cut(kv, "=")
		b, err := strconv.Atoi(k)
		if !ok || err != nil || b < 0 || b > 255 {
			return 0, nil, false
		}
		if p == "-" {
			p = ""
		}
		for _, step := range strings.Split(p, "/") {
			if p != "" && !devfnOK(step) {
				return 0, nil, false
			}
		}
		m[b] = p
	}
	return uint16(base), m, true
}

func devfnOK(s string) bool {
	sl, fn, ok := strings.Cut(s, ".")
	a, e1 := strconv.ParseUint(sl, 16, 8)
	f, e2 := strconv.ParseUint(fn, 16, 8)
	return ok && e1 == nil && e2 == nil && a < 32 && f < 8
}

// pirqOf is the chipset's interrupt line (PIRQ A-H as 0-7) that a pin (0-3)
// of a device in a slot of the root bus drives, as QEMU wires them: PIIX3
// (i440fx) by slot, ICH9 (q35) from its chip settings, which no firmware here
// changes from their reset value (hw/isa/lpc_ich9.c). Measured against the
// ACPI program's own answer for every device of both machines on 9 December
// 2026 (TestPirqMatchesTheACPIProgram).
func pirqOf(chip string, slot, intx int) int {
	switch chip {
	case "piix":
		return (slot - 1 + intx) & 3
	case "ich9":
		switch {
		case slot == 30: // the DMI-to-PCI bridge: QEMU gives what is behind it PIRQ E-H
			return intx + 4
		case slot >= 25: // D25IR to D31IR at 0x3210: pin A on PIRQ A ...
			return intx
		default:
			return (slot+intx)%4 + 4
		}
	}
	return -1
}

// routeReg is the chipset's register that routes a PIRQ to an ISA interrupt
// (bit 7 set: switched off).
func routeReg(pirq int) byte {
	if pirq < 4 {
		return 0x60 + byte(pirq)
	}
	return 0x68 + byte(pirq-4)
}

// rootPin follows a pin (1-4) up through the bridges a device sits behind
// (path: the devfn of each step from the root bus, the device last) to the
// slot and pin (0-3) its interrupt arrives on at the root bus.
func rootPin(path []int, pin int) (int, int) {
	intx := pin - 1
	for k := len(path) - 1; k >= 1; k-- {
		intx = (intx + path[k]>>3) % 4
	}
	return path[0] >> 3, intx
}

// irqDev is what the receiver knows of one PCI device for the routing.
type irqDev struct {
	addr, id  string // 0000:00:1a.0, 8086:2937
	pin, line byte   // the interrupt pin (1-4, 0: none) and the line the firmware wrote
	irq       int    // what the receiver's kernel says its interrupt is (the ACPI program's answer, once enabled)
	path      []int  // devfn of each step from the root bus, the device last
}

// isaLine says whether a routing register's low bits name an interrupt a
// PCI device can be given (3-7, 9-12, 14, 15: not the timer, the cascade, the
// clock, the coprocessor or 0).
func isaLine(n byte) bool {
	return n >= 3 && n <= 15 && n != 8 && n != 13
}

// irqRoutePlan says which routing registers to switch back on, and to what:
// the line the firmware gave each PIRQ, which the receiving kernel's ACPI
// program switched off (bit 7) and left in the low bits. `route` is the
// registers as they are now. The firmware wrote the same line into every
// device on that PIRQ, so each device's line is checked against its PIRQ's
// as pirqOf says they are wired: a machine where they disagree gets no plan.
// Where the receiver's ACPI program answered for a device and its answer is
// not the wiring's, that is said (notes) and changes nothing: the plan rests
// on the firmware's own settings, not on that answer (9 December 2026: the
// receiver said 20 for a bridge a full boot of the same machine put on 21).
func irqRoutePlan(chip string, devs []irqDev, route map[byte]byte) (map[byte]byte, []string, error) {
	if chip != "piix" && chip != "ich9" {
		return nil, nil, fmt.Errorf("not a chipset EnvMap knows")
	}
	var notes []string
	for _, d := range devs {
		if d.pin < 1 || d.pin > 4 || len(d.path) == 0 {
			continue
		}
		if chip == "piix" && d.id == "8086:7113" {
			continue // the power-management function: its interrupt is the SCI, not a PCI pin
		}
		slot, intx := rootPin(d.path, int(d.pin))
		n := pirqOf(chip, slot, intx)
		r, ok := route[routeReg(n)]
		if d.line != 0 && d.line != 0xff {
			if !ok || !isaLine(r&0x0f) || r&0x0f != d.line {
				return nil, nil, fmt.Errorf("%s has line %d from the firmware, its PIRQ %c is set to %d", d.addr, d.line, 'A'+n, r&0x0f)
			}
		}
		// what the ACPI program here answered: PIRQ n is GSI 16+n on ICH9; on
		// PIIX3 it is the line the link routes PIRQ n to. An interrupt outside
		// those (MSI, or not yet given) says nothing either way.
		if chip == "ich9" && d.irq >= 16 && d.irq < 24 && d.irq != 16+n {
			notes = append(notes, fmt.Sprintf("%s (pin %c, path %s): the ACPI program here gave %d, the wiring %d", d.addr, '@'+d.pin, devfnString(d.path), d.irq, 16+n))
		}
		if chip == "piix" && ok && r&0x80 == 0 && d.irq > 0 && d.irq < 16 && int(r&0x0f) != d.irq {
			notes = append(notes, fmt.Sprintf("%s (pin %c, path %s): the ACPI program here gave %d, its PIRQ %c is routed to %d", d.addr, '@'+d.pin, devfnString(d.path), d.irq, 'A'+n, r&0x0f))
		}
	}
	out := map[byte]byte{}
	for reg, v := range route {
		if isaLine(v & 0x0f) {
			out[reg] = v & 0x0f
		}
	}
	return out, notes, nil
}

func devfnString(p []int) string {
	var s []string
	for _, d := range p {
		s = append(s, fmt.Sprintf("%02x.%x", d>>3, d&7))
	}
	return strings.Join(s, "/")
}

// routeSpec is the plan as the sender passes it on: the chipset device, its
// id, and reg=value pairs in hex.
func routeSpec(isa, id string, plan map[byte]byte) string {
	regs := make([]int, 0, len(plan))
	for r := range plan {
		regs = append(regs, int(r))
	}
	sort.Ints(regs)
	parts := []string{isa, id}
	for _, r := range regs {
		parts = append(parts, fmt.Sprintf("%02x=%02x", r, plan[byte(r)]))
	}
	return strings.Join(parts, " ")
}

// hpIO is QEMU's hot-plug registers, at offsets from their base.
type hpIO interface {
	read(off uint16) uint32
	write(off uint16, v uint32)
}

// hpSys is the kernel's PCI devices, as the hot-plug answerer needs them.
type hpSys interface {
	bus(path string) (string, bool)            // the bus a path from the root names now ("0000:06")
	slotDevices(bus string, slot int) []string // what the kernel has in that slot, highest function first
	remove(addr string) bool                   // let go of it; true once it is gone
	added(bus string) []string                 // look for new devices on that bus ("": everywhere)
}

// hotplugPass looks at each bus once. A device Proxmox added is looked for; a
// device it asks back is let go of and handed back, and only then: handing
// back a slot the system still uses takes the device away under its driver.
// A slot that cannot be placed or let go of is said once (`said`) and left,
// which is what Proxmox then reports. It returns what it did, and false when
// the registers read as nothing there (another machine, or none).
func hotplugPass(io hpIO, sys hpSys, sel map[int]string, said map[[2]int]bool) ([]string, bool) {
	keys := make([]int, 0, len(sel))
	for k := range sel {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	var out []string
	for _, b := range keys {
		io.write(hpSel, uint32(b))
		up, down := io.read(hpUp), io.read(hpDown)
		if up == ^uint32(0) && down == ^uint32(0) {
			return out, false
		}
		bus, placed := sys.bus(sel[b])
		if up != 0 {
			where := bus
			if !placed {
				where = ""
			}
			found := sys.added(where)
			out = append(out, fmt.Sprintf("hot-plug: Proxmox added a device (selector %d, slots %#x); found: %s",
				b, up, orNone(found)))
		}
		for s := 0; s < 32; s++ {
			if down&(1<<s) == 0 {
				continue
			}
			key := [2]int{b, s}
			if !placed {
				if !said[key] {
					said[key] = true
					out = append(out, fmt.Sprintf("hot-plug: Proxmox asks for the device in slot %02x behind selector %d back; "+
						"the bus it names is not here, so nothing was let go of", s, b))
				}
				continue
			}
			devs := sys.slotDevices(bus, s)
			gone := true
			for _, a := range devs {
				gone = sys.remove(a) && gone
			}
			if !gone {
				if !said[key] {
					said[key] = true
					out = append(out, fmt.Sprintf("hot-plug: Proxmox asks for %s back; the system could not let go of it, so it was not handed back",
						strings.Join(devs, ", ")))
				}
				continue
			}
			io.write(hpSel, uint32(b))
			io.write(hpEject, 1<<s)
			delete(said, key)
			out = append(out, fmt.Sprintf("hot-plug: Proxmox asked for bus %s slot %02x back: %s let go of and handed back",
				bus, s, orNone(devs)))
		}
	}
	return out, true
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "nothing"
	}
	return strings.Join(s, ", ")
}
