//go:build linux

package main

import (
	"fmt"
	"os"
	"strings"
)

// The firmware memory this system takes along (F37, memlogic.go
// firmwareCarry). The kernel reads the ACPI tables, the SMBIOS table and the
// boot loader's key list where the firmware left them, for as long as it
// runs; a move carries the kernel's memory and not the firmware's, so after a
// move between ESXi and Proxmox those were the new machine's bytes, and fwupd
// crashed reading them (M006a, 9 December 2026). The pieces are read through
// /dev/mem before the freeze, travel in this process's memory, which is in the
// image, and are written back at the same addresses on arrival.

var (
	targetFWMem []span // where the receiver can take this system's firmware memory (FWMEM=)
	fwSaid      bool   // the receiver said FWMEM= at all
	fwCarry     []fwPiece
)

const devMem = "/dev/mem"

func spansOf(m []region) []span {
	sp := make([]span, len(m))
	for i, r := range m {
		sp[i] = span{r.Start, r.End, r.Type}
	}
	return sp
}

// takeFirmware reads, before the freeze, the firmware memory the receiver
// can take, for a system that will call neither of the new machine's
// firmware programs, and says what goes along or why nothing does.
func takeFirmware(ps *fixSet) {
	fwCarry = nil
	_, err := os.Stat("/sys/firmware/efi")
	ok, why := carryWhy(fwSaid, ps.acpiOff, err == nil, ps.efiQuiet, len(targetFWMem))
	if !ok {
		if why != "" {
			fmt.Println("firmware tables:", why)
		}
		return
	}
	f, err := os.Open(devMem)
	if err != nil {
		fmt.Printf("firmware tables: cannot read %s (%v), so programs that read the firmware's tables will read the new machine's bytes after the move\n", devMem, err)
		return
	}
	defer f.Close()
	pieces, bad := readPieces(f, targetFWMem)
	n := 0
	for _, p := range pieces {
		n += len(p.data)
	}
	fwCarry = pieces
	fmt.Printf("firmware tables: %d KiB of this system's firmware memory (its ACPI tables, SMBIOS table and boot keys) go along and are put back on arrival\n", n>>10)
	if len(bad) > 0 {
		fmt.Println("firmware tables: these could not be read and stay behind:", strings.Join(bad, "; "))
	}
}

// putFirmwareBack writes the firmware memory taken along back where it was,
// reads it again, and says what did not take.
func putFirmwareBack() {
	if len(fwCarry) == 0 {
		return
	}
	defer func() { fwCarry = nil }()
	f, err := os.OpenFile(devMem, os.O_RDWR, 0)
	if err != nil {
		fmt.Printf("firmware tables: cannot open %s to put them back (%v); programs that read them read the new machine's bytes\n", devMem, err)
		return
	}
	defer f.Close()
	took, bad := writePieces(f, fwCarry)
	fmt.Printf("firmware tables: %d KiB put back where the firmware had them\n", took>>10)
	if len(bad) > 0 {
		fmt.Println("firmware tables: these did not take:", strings.Join(bad, "; "))
	}
}
