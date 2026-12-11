//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// targetPCIGSI is the receiver's routing (gsiSpec), "" when it gave none.
var targetPCIGSI string

// pciGSILine is where this machine's PCI interrupt pins go, as its own ACPI
// program says ("PCIGSI=" and gsiSpec), "" when no pin goes to an input from
// 16 up. It is read by the CD's receiver, whose kernel runs this machine's
// ACPI program with its tables intact, and handed on with the other ACPI facts
// (acpifacts.go): the next kernel may scan the bus without ACPI (pci=noacpi)
// and then knows no input.
func pciGSILine() string {
	devs, _ := filepath.Glob(pciRoot + "/0000:*")
	var rs []gsiRoute
	for _, d := range devs {
		var bus, slot, fn uint
		if n, _ := fmt.Sscanf(filepath.Base(d), "0000:%x:%x.%x", &bus, &slot, &fn); n != 3 {
			continue
		}
		c := pciConfig(filepath.Base(d), 0x40)
		if len(c) < 0x40 || c[0x3d] == 0 || c[0x3d] > 4 {
			continue
		}
		irq, _ := strconv.Atoi(readTrim(d + "/irq"))
		g, ok := ioapicInput(irq)
		if !ok && readTrim(d+"/enable") == "0" {
			// No driver holds this device's interrupt now. A device never
			// enabled shows its line register (255 on VMware's display), and one
			// whose driver was let go keeps the number of an interrupt that is
			// gone. Enabling it looks its pin up (running this machine's ACPI
			// program); the input is read while it is enabled, and disabling it
			// gives the input back. Only decoding is switched on, never bus
			// mastering. (Measured on ESXi 8.0.3, 10 December 2026: read only
			// for devices showing a number below 16, no pin was found at all.)
			if os.WriteFile(d+"/enable", []byte("1"), 0o200) == nil {
				irq, _ = strconv.Atoi(readTrim(d + "/irq"))
				g, ok = ioapicInput(irq)
				os.WriteFile(d+"/enable", []byte("0"), 0o200)
			}
		}
		if ok {
			rs = append(rs, gsiRoute{uint8(bus), uint8(slot), c[0x3d], uint8(g)})
		}
	}
	if len(rs) == 0 {
		return ""
	}
	return "PCIGSI=" + gsiSpec(rs)
}

// ioapicInput is the IO-APIC input behind a kernel interrupt number, for an
// input from 16 up: the kernel numbers those by their input on the first
// IO-APIC, and says so under /sys/kernel/irq. An interrupt of anything else
// (a message interrupt, a legacy line) is no input.
func ioapicInput(irq int) (int, bool) {
	if irq < 16 || irq > 255 {
		return 0, false
	}
	d := fmt.Sprintf("/sys/kernel/irq/%d", irq)
	if readTrim(d+"/chip_name") != "IO-APIC" || readTrim(d+"/hwirq") != strconv.Itoa(irq) || readTrim(d+"/type") != "level" {
		return 0, false
	}
	return irq, true
}

// pciBuses is every PCI bus number this machine uses.
func pciBuses() map[uint8]bool {
	out := map[uint8]bool{0: true}
	devs, _ := filepath.Glob(pciRoot + "/0000:*")
	for _, d := range devs {
		var bus, slot, fn uint
		if n, _ := fmt.Sscanf(filepath.Base(d), "0000:%x:%x.%x", &bus, &slot, &fn); n == 3 {
			out[uint8(bus)] = true
		}
		if c := pciConfig(filepath.Base(d), 0x20); len(c) >= 0x1b && c[0x0e]&0x7f == 1 {
			for b := int(c[0x19]); b <= int(c[0x1a]) && b < 256; b++ { // a bridge: its buses, found or not
				out[uint8(b)] = true
			}
		}
	}
	return out
}

// pciGSIFix makes the moved kernel's interrupt table and PCI interrupt hook
// what the receiver needs (above, and pcigsi.go): the receiver's routes and the
// plain hook when it gave routes, as the kernel started when it gave none.
func pciGSIFix(putPA func(string, uint64, []byte), spec string) string {
	routes, err := parseGSISpec(spec)
	if err != nil {
		return "pcigsi: skipped, " + err.Error()
	}
	syms, addrs, err := allSymbols()
	if err != nil {
		return "pcigsi: skipped, " + err.Error()
	}
	for _, n := range []string{"mp_irqs", "mp_irq_entries", "mp_bus_not_pci", "pcibios_enable_irq", "pcibios_disable_irq", "pirq_enable_irq", "pirq_disable_irq"} {
		if s, ok := syms[n]; !ok || s.module != "" {
			if len(routes) == 0 {
				return "pcigsi: nothing to do (this kernel does not name " + n + ")"
			}
			return "pcigsi: skipped, this kernel does not name " + n + "; devices found on arrival that have no message interrupts may get none"
		}
	}
	k, err := openKernel(syms)
	if err != nil {
		return "pcigsi: skipped, " + err.Error()
	}
	defer k.close()
	var nb [4]byte
	if err := k.read(syms["mp_irq_entries"].addr, nb[:]); err != nil {
		return "pcigsi: skipped, " + err.Error()
	}
	at := syms["mp_irqs"].addr
	room := 0
	if end := symbolEnd(addrs, at); end > at {
		room = int(end-at) / 8
	}
	n := int(int32(binary.LittleEndian.Uint32(nb[:])))
	if n < 0 || n > room {
		return fmt.Sprintf("pcigsi: skipped, the kernel's interrupt table says it holds %d entries in room for %d", n, room)
	}
	raw := make([]byte, 8*n)
	var t gsiTable
	if err := k.read(at, raw); err != nil {
		return "pcigsi: skipped, " + err.Error()
	}
	if err := k.read(syms["mp_bus_not_pci"].addr, t.notPCI[:]); err != nil {
		return "pcigsi: skipped, " + err.Error()
	}
	t.entries = mpDecode(raw)
	hook, err := k.u64(syms["pcibios_enable_irq"].addr)
	if err != nil {
		return "pcigsi: skipped, " + err.Error()
	}
	out, isa, skipped, changed, err := gsiPlan(t, routes, mergeBuses(pciBuses(), routes))
	if err != nil {
		if len(routes) == 0 {
			return "pcigsi: nothing to do (" + err.Error() + ")"
		}
		return "pcigsi: skipped, " + err.Error() + "; devices found on arrival that have no message interrupts may get none"
	}
	enable, disable := syms["pirq_enable_irq"].addr, syms["pirq_disable_irq"].addr
	if len(routes) == 0 {
		a, b := syms["acpi_pci_irq_enable"], syms["acpi_pci_irq_disable"]
		if hook != enable || a.addr == 0 || b.addr == 0 || a.module != "" || b.module != "" {
			enable = 0 // the hook is ACPI's, as the kernel started; or there is no ACPI hook to give back
		} else {
			enable, disable = a.addr, b.addr
		}
		if !changed && enable == 0 {
			return "pcigsi: nothing to do (the kernel's interrupt table is as it started)"
		}
	}
	if len(out.entries) > room {
		return fmt.Sprintf("pcigsi: skipped, the receiver's %d pins do not fit the kernel's interrupt table (room for %d)", len(out.entries), room)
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
			puts = append(puts, func() { putPA("pcigsi", pa, d) })
			va, data = va+uint64(c), data[c:]
		}
		return nil
	}
	cnt := make([]byte, 4)
	binary.LittleEndian.PutUint32(cnt, uint32(len(out.entries)))
	le := func(v uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, v); return b }
	for _, s := range []struct {
		va   uint64
		data []byte
	}{{at, mpEncode(out.entries)}, {syms["mp_irq_entries"].addr, cnt}, {syms["mp_bus_not_pci"].addr, out.notPCI[:]}} {
		if !changed {
			break
		}
		if err := stage(s.va, s.data); err != nil {
			return "pcigsi: skipped, " + err.Error()
		}
	}
	if enable != 0 {
		if err := stage(syms["pcibios_enable_irq"].addr, le(enable)); err != nil {
			return "pcigsi: skipped, " + err.Error()
		}
		if err := stage(syms["pcibios_disable_irq"].addr, le(disable)); err != nil {
			return "pcigsi: skipped, " + err.Error()
		}
	}
	for _, p := range puts { // all or nothing: every address was proved first
		p()
	}
	if len(routes) == 0 {
		return "pcigsi: the kernel's PCI interrupt table and hook are put back as the kernel started (the receiver's chipset routes PCI interrupts to legacy lines)"
	}
	note := fmt.Sprintf("pcigsi: %d PCI interrupt pin(s) of the receiver will reach their IO-APIC inputs through the kernel's MP interrupt table "+
		"(the ISA entries keep their meaning on bus %d); each input is set up when its device's driver starts", len(out.entries)-countLegacy(out), isa)
	if len(skipped) > 0 {
		note += "; not routed: " + gsiSpec(skipped)
	}
	return note
}

func countLegacy(t gsiTable) int {
	n := 0
	for _, e := range t.entries {
		if busBit(t.notPCI, e.srcbus) {
			n++
		}
	}
	return n
}

func mergeBuses(b map[uint8]bool, rs []gsiRoute) map[uint8]bool {
	for _, r := range rs {
		b[r.bus] = true
	}
	return b
}
