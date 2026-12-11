package main

import (
	"errors"
	"fmt"
	"strings"
)

// Interrupts for devices found on arrival when the moved kernel runs no ACPI
// program (F54, real hosts, 10 December 2026, Proxmox to ESXi).
//
// A PCI device's interrupt pin reaches the interrupt controller (IO-APIC) by
// wiring that only the machine's firmware describes, and ACPI describes it in
// a program (_PRT) the kernel runs when a driver asks for the device's
// interrupt. A system that leaves its platform stops running its ACPI program
// (acpioff: the program is the old machine's). On QEMU's chipsets the pins
// also reach legacy lines through a router, and EnvMap switches that router on
// (irqroute). VMware wires every pin straight to an IO-APIC input from 16 up,
// which only its ACPI program names: the kernel found no interrupt for the
// device ("PCI INT A: no GSI"), and VMware's display adapter, which has no
// message interrupts, either refused to start or, given a legacy line, ran
// without interrupts: every wait for the device timed out, and the next move's
// freeze took 56 s instead of 0.2 s, with a command buffer error.
//
// The kernel has a second way to find a pin's input, older than ACPI: the
// table the MP specification describes, which it keeps in memory (mp_irqs)
// whatever it booted with, and reads when its PCI interrupt hook is the plain
// one (pirq_enable_irq) instead of ACPI's. So the receiver, whose own kernel
// runs the new machine's ACPI program, says where each of its pins goes
// (PCIGSI), and in transit the moved kernel's table gets those pins and its
// hook the plain one. The kernel then sets each input up as PCI wants it
// (level-triggered, active low) when the device's driver starts, as it does on
// a machine an MP table describes.
//
// One knot: ACPI calls the ISA bus number 0 (MP_ISA_BUS), and PCI's first bus
// is 0 too. The kernel marks bus 0 "not PCI" (mp_bus_not_pci) and refuses
// every PCI lookup on it. So the table's ISA entries move to a bus number
// nobody uses, marked "not PCI" instead, and bus 0 is PCI's again: the ISA
// entries keep meaning what they meant (legacy lines, with their polarity and
// trigger), and only the start-up code, long finished, uses the number 0
// itself. Leaving for a machine that gives no such routing (QEMU, where the
// router does it) puts the table and the hook back as the kernel started.

// gsiRoute is one PCI interrupt pin of the receiver and the IO-APIC input its
// firmware wires it to. pin is 1 for INTA to 4 for INTD.
type gsiRoute struct{ bus, slot, pin, gsi uint8 }

// gsiSpec is the receiver's routing as it says it: "00:0f.1=16,02:00.1=17".
func gsiSpec(rs []gsiRoute) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = fmt.Sprintf("%02x:%02x.%d=%d", r.bus, r.slot, r.pin, r.gsi)
	}
	return strings.Join(parts, ",")
}

func parseGSISpec(s string) ([]gsiRoute, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	var out []gsiRoute
	for _, p := range strings.Split(s, ",") {
		var b, sl, pin, g uint
		n, err := fmt.Sscanf(p, "%x:%x.%d=%d", &b, &sl, &pin, &g)
		// Inputs below 16 are legacy lines the moved kernel set up at its own
		// start, with its own machine's polarity: those stay the router's.
		if err != nil || n != 4 || b > 255 || sl > 31 || pin < 1 || pin > 4 || g < 16 || g > 255 {
			return nil, fmt.Errorf("interrupt routing %q is not bus:slot.pin=input (an input from 16 up)", p)
		}
		out = append(out, gsiRoute{uint8(b), uint8(sl), uint8(pin), uint8(g)})
	}
	return out, nil
}

// mpIRQ is the kernel's struct mpc_intsrc: eight bytes, as the MP
// specification lays an interrupt source out.
type mpIRQ struct {
	typ, irqtype      uint8
	flag              uint16
	srcbus, srcbusirq uint8
	dstapic, dstirq   uint8
}

const (
	mpIntSrc   = 3    // MP_INTSRC
	mpINT      = 0    // mp_INT, a vectored interrupt
	mpLevelLow = 0x0f // MP_IRQTRIG_LEVEL | MP_IRQPOL_ACTIVE_LOW: what PCI wants
	mpBusBits  = 256  // MAX_MP_BUSSES: mp_bus_not_pci is this many bits
	// The moved kernel's first IO-APIC is its old machine's, with inputs 0-23
	// from global input 0 on every hypervisor EnvMap moves between; an input
	// past it is not one this table can name.
	firstIOAPICInputs = 24
)

func mpDecode(b []byte) []mpIRQ {
	out := make([]mpIRQ, 0, len(b)/8)
	for i := 0; i+8 <= len(b); i += 8 {
		out = append(out, mpIRQ{b[i], b[i+1], uint16(b[i+2]) | uint16(b[i+3])<<8, b[i+4], b[i+5], b[i+6], b[i+7]})
	}
	return out
}

func mpEncode(es []mpIRQ) []byte {
	b := make([]byte, 0, 8*len(es))
	for _, e := range es {
		b = append(b, e.typ, e.irqtype, byte(e.flag), byte(e.flag>>8), e.srcbus, e.srcbusirq, e.dstapic, e.dstirq)
	}
	return b
}

func busBit(bits [mpBusBits / 8]byte, n uint8) bool { return bits[n/8]>>(n%8)&1 == 1 }

func setBusBit(bits *[mpBusBits / 8]byte, n uint8, on bool) {
	if on {
		bits[n/8] |= 1 << (n % 8)
	} else {
		bits[n/8] &^= 1 << (n % 8)
	}
}

// gsiTable is the kernel's interrupt table and its "not PCI" buses.
type gsiTable struct {
	entries []mpIRQ
	notPCI  [mpBusBits / 8]byte
}

// isaBus is the bus number the table's ISA entries are on: 0 as the kernel
// started (ACPI's MP_ISA_BUS), or the one an earlier move gave them. -1 for a
// table shaped some other way (a kernel started from an MP table, or a
// moved one this code does not know).
func (t gsiTable) isaBus() int {
	if busBit(t.notPCI, 0) {
		return 0
	}
	at := -1
	for b := 1; b < mpBusBits; b++ {
		if busBit(t.notPCI, uint8(b)) {
			if at >= 0 {
				return -1
			}
			at = b
		}
	}
	return at
}

// gsiPlan is the table as it must be on the receiver: its ISA entries on a
// bus of their own and the receiver's routes on PCI's buses when it gave
// routes, or as the kernel started when it gave none. busy is every bus
// number in use on either machine. changed is false when the table is right
// already.
func gsiPlan(t gsiTable, routes []gsiRoute, busy map[uint8]bool) (out gsiTable, isa int, skipped []gsiRoute, changed bool, err error) {
	isa = t.isaBus()
	if isa < 0 {
		return t, -1, nil, false, errors.New("the kernel's interrupt table does not have its ISA bus where ACPI leaves it")
	}
	if len(routes) == 0 && isa == 0 {
		return t, 0, nil, false, nil // as the kernel started: nothing to undo
	}
	var legacy []mpIRQ
	apic := -1
	for _, e := range t.entries {
		if !busBit(t.notPCI, e.srcbus) {
			continue // a route for the machine being left
		}
		legacy = append(legacy, e)
		if e.irqtype == mpINT && e.dstapic != 0xff {
			if apic >= 0 && int(e.dstapic) != apic {
				return t, isa, nil, false, errors.New("the kernel's legacy interrupts go to more than one IO-APIC")
			}
			apic = int(e.dstapic)
		}
	}
	if apic < 0 {
		return t, isa, nil, false, errors.New("the kernel's interrupt table names no IO-APIC for its legacy interrupts")
	}
	out.notPCI = t.notPCI
	if len(routes) == 0 {
		// back as the kernel started: ISA on bus 0, no PCI routes
		for i := range legacy {
			legacy[i].srcbus = 0
		}
		setBusBit(&out.notPCI, uint8(isa), false)
		setBusBit(&out.notPCI, 0, true)
		out.entries = legacy
		return out, 0, nil, true, nil
	}
	to := isa
	if to == 0 {
		used := map[uint8]bool{}
		for b := range busy {
			used[b] = true
		}
		for _, r := range routes {
			used[r.bus] = true
		}
		for b := mpBusBits - 1; b >= 1; b-- {
			if !used[uint8(b)] && !busBit(t.notPCI, uint8(b)) {
				to = b
				break
			}
		}
		if to == 0 {
			return t, isa, nil, false, errors.New("every bus number is in use; the ISA entries have nowhere to go")
		}
	}
	for i := range legacy {
		legacy[i].srcbus = uint8(to)
	}
	setBusBit(&out.notPCI, 0, false)
	setBusBit(&out.notPCI, uint8(to), true)
	seen := map[[3]uint8]bool{}
	for _, r := range routes {
		k := [3]uint8{r.bus, r.slot, r.pin}
		if seen[k] {
			continue // functions of one slot share their pins' wiring
		}
		seen[k] = true
		if r.bus == uint8(to) || int(r.gsi) >= firstIOAPICInputs {
			skipped = append(skipped, r)
			continue
		}
		legacy = append(legacy, mpIRQ{mpIntSrc, mpINT, mpLevelLow, r.bus, r.slot<<2 | (r.pin - 1), uint8(apic), r.gsi})
	}
	out.entries = legacy
	return out, to, skipped, true, nil
}

// legacyIDE is an IDE controller with both channels in compatibility mode:
// it interrupts on ISA lines 14 and 15, which every receiver's interrupt table
// keeps, never on its PCI pin. VMware's PIIX4 IDE controller (8086:7111) is
// one; the receiver warned that it would not work, and it did (F57, 10
// December 2026).
func legacyIDE(c []byte) bool {
	return len(c) > 0x0b && c[0x0b] == 0x01 && c[0x0a] == 0x01 && c[0x09]&0x05 == 0
}
