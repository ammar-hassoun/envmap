//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// firmwareUses is what of this machine's firmware is still read or written
// where it lies (firmwareEdgeFor): its ACPI tables as this kernel listed them
// when it started, its SMBIOS table, every address its ACPI tables name as a
// number, and a TPM's event log. It fails when this kernel's log names no ACPI
// table: then where they are is not known, and nothing may be given.
func firmwareUses() ([]span, error) {
	k, err := readKmsg()
	if err != nil {
		return nil, err
	}
	used := acpiTableSpans(k)
	if len(used) == 0 {
		return nil, errors.New("this kernel's log names none of the firmware's ACPI tables, so where they lie is not known")
	}
	if b, err := os.ReadFile("/sys/firmware/dmi/tables/smbios_entry_point"); err == nil {
		if s, ok := smbiosTable(b); ok {
			used = append(used, s)
		}
	}
	files, _ := filepath.Glob("/sys/firmware/acpi/tables/*")
	for _, f := range files {
		name := filepath.Base(f)
		if name != "DSDT" && !strings.HasPrefix(name, "SSDT") && name != "TPM2" && name != "TCPA" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("cannot read the firmware's %s table: %v", name, err)
		}
		if name == "TPM2" || name == "TCPA" {
			if s, ok := tpmLog(name, b); ok {
				used = append(used, s)
			}
			continue
		}
		used = append(used, amlPointers(b)...)
	}
	return used, nil
}

// withFirmwareEdgeFor gives the next kernel, as memory, for a system that
// keeps this machine's ACPI: the bottom of SeaBIOS's block where the moving
// system has memory (firmwareEdgeFor), or under UEFI what the CD's own start
// set aside (loaderLeftovers; OVMF's block at the top is SMM's, firmwareFor).
// It returns the lines the next kernel says in its answer (handed with its
// ACPI facts).
func withFirmwareEdgeFor(m []region, need []span, say func(string, ...any)) ([]region, []string) {
	sp := make([]span, len(m))
	for i, r := range m {
		sp[i] = span{r.Start, r.End, r.Type}
	}
	used, uerr := firmwareUses()
	if uerr != nil {
		used = []span{{0, 1<<32 - 1, 2}} // nothing below anything: nothing is given
	}
	if _, err := os.Stat("/sys/firmware/efi"); err == nil {
		out, given := loaderLeftovers(sp, need, used)
		var notes []string
		if uerr != nil {
			notes = append(notes, "memory: nothing set aside while this CD started is given ("+uerr.Error()+")")
		}
		for _, g := range given {
			notes = append(notes, fmt.Sprintf("memory: %#x-%#x is given to the moving system as memory, which it "+
				"is there: set aside while this CD started, and holding none of the firmware's tables", g.Start, g.End))
		}
		for _, n := range notes {
			say("%s", n)
		}
		res := make([]region, len(out))
		for i, r := range out {
			res[i] = region{r.Start, r.End, r.Kind}
		}
		return res, notes
	}
	out, given, why := firmwareEdgeFor(sp, need, used)
	var notes []string
	if why != "" {
		if uerr != nil {
			why += " (" + uerr.Error() + ")"
		}
		notes = append(notes, "memory: "+why)
	}
	for _, g := range given {
		notes = append(notes, fmt.Sprintf("memory: the firmware's %#x-%#x is given to the moving system as memory, "+
			"which it is there: the bottom of the firmware's block, below all its tables and buffers, used only "+
			"while it started", g.Start, g.End))
	}
	for _, n := range notes {
		say("%s", n)
	}
	res := make([]region, len(out))
	for i, r := range out {
		res[i] = region{r.Start, r.End, r.Kind}
	}
	return res, notes
}
