package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
)

// What the receiver says about its own ACPI tables (judge): whether it is the
// same platform (DSDT=), how it is powered off (S5=), its ACPI registers
// (FADT=), whether it has a floppy controller (FDC=), its PCI hot-plug
// registers (PCIHP=), and where its PCI interrupt pins go (PCIGSI=, pcigsi.go).
//
// The moving system's own kernel, started after the CD's receiver, answers
// the hello, and it may have been given the firmware's table pages as memory
// (firmwareFor): what it reads there is whatever its own start wrote over
// them. On ESXi, VMware's DSDT ends on the last page of that range with \_S5
// in its last bytes, and the power-off codes never reached the sender (F36;
// M005a, M006a, 9 December 2026: "the receiver's power-off codes are not known"),
// while the FADT, further down, still read right. So the CD's receiver, whose
// tables are intact, reads them and hands its reading to the next kernel as
// one file in an extra start-up archive (boot.go); that kernel answers with it.

// handedACPIPath is where the next kernel finds the CD receiver's reading.
const handedACPIPath = "/envmove-acpi"

// handedNote starts a line the CD's receiver hands the next kernel to say in
// its answer, about memory it gave it (F133, withFirmwareEdgeFor).
const handedNote = "memory: "

// handedNotes is those lines, for the handed file.
func handedNotes(notes []string) string {
	var b strings.Builder
	for _, n := range notes {
		if strings.HasPrefix(n, handedNote) && !strings.Contains(n, "\n") {
			b.WriteString(n + "\n")
		}
	}
	return b.String()
}

var acpiFactKeys = []string{"DSDT=", "S5=", "FADT=", "FDC=", "PCIHP=", "PCIGSI="}

func isACPIFact(l string) bool {
	for _, k := range acpiFactKeys {
		if strings.HasPrefix(l, k) {
			return true
		}
	}
	return false
}

// acpiFactLines is the receiver's ACPI facts from its tables' bytes.
func acpiFactLines(dsdt, facp []byte, fdc int) []string {
	var out []string
	if len(dsdt) > 0 {
		out = append(out, fmt.Sprintf("DSDT=%x", sha256.Sum256(dsdt))) // to tell whether this is the same platform
		if a, b, ok := powerOffIn(dsdt); ok {
			out = append(out, fmt.Sprintf("S5=%d,%d", a, b)) // what this machine wants written to power off
		}
		if l := hotplugLine(dsdt); l != "" {
			out = append(out, l)
		}
	}
	if len(facp) > 0 {
		out = append(out, fmt.Sprintf("FADT=%x", facp)) // this machine's ACPI register addresses, for the acpiports fix
	}
	return append(out, fmt.Sprintf("FDC=%d", fdc)) // a floppy controller here (ISA, announced by ACPI)
}

// handedACPI is the facts in the file the CD's receiver wrote; nothing else
// in it is taken.
func handedACPI(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); isACPIFact(l) || strings.HasPrefix(l, handedNote) {
			out = append(out, l)
		}
	}
	return out
}

// powerOffIn reads, from an ACPI program, the two numbers that ask the
// machine to power off (the \_S5 package). It only reads the table as data;
// nothing is executed.
func powerOffIn(d []byte) (a, b byte, ok bool) {
	for i := bytes.Index(d, []byte("_S5_")); i > 0 && i+12 < len(d); {
		p := i + 4
		if (d[i-1] == 0x08 || (i > 1 && d[i-1] == 0x5c && d[i-2] == 0x08)) && d[p] == 0x12 { // a Name holding a Package
			p += 1 + 1 + int(d[p+1]>>6) // the package opcode and its length bytes
			p++                         // the element count
			val := func() (byte, bool) {
				if p >= len(d) {
					return 0, false
				}
				switch d[p] {
				case 0x00, 0x01: // Zero, One
					p++
					return d[p-1], true
				case 0x0a: // a byte constant
					p += 2
					return d[p-1], p <= len(d)
				}
				return 0, false
			}
			if a, ok = val(); ok {
				if b, ok = val(); ok {
					return a, b, true
				}
			}
		}
		j := bytes.Index(d[i+4:], []byte("_S5_"))
		if j < 0 {
			break
		}
		i += 4 + j
	}
	return 0, 0, false
}

// cpioNewc is a one-file cpio archive (newc), appended after an initramfs.
func cpioNewc(name string, mode uint32, data []byte) []byte {
	var b []byte
	pad := func() {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	entry := func(ino uint32, name string, mode uint32, data []byte) {
		n := name + "\x00"
		b = append(b, fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
			ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(n), 0)...)
		b = append(b, n...)
		pad()
		b = append(b, data...)
		pad()
	}
	entry(1, name, mode, data)
	entry(2, "TRAILER!!!", 0, nil)
	return b
}
