package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// gpeDir is where the kernel lists its ACPI events (a folder in tests).
var gpeDir = "/sys/firmware/acpi/interrupts"

// QEMU signals a PCI hot-plug as ACPI event 1 (hw/acpi/pcihp.c,
// ACPI_PCI_HOTPLUG_STATUS, on pc and q35 alike). A moved kernel runs no ACPI
// program (acpioff), so it took each such event to the method _E01 and
// printed "ACPI Error: AE_NOT_FOUND, while evaluating GPE method [_E01]" at
// every hot-plug, the transfer card's removal right after the arrival
// included (AlmaLinux 10, M020f, 10 December 2026). The answerer reads the
// hot-plug registers itself every 200 ms and needs no event, so while it
// answers the kernel is told to leave event 1 alone ("mask": neither taken
// nor enabled again; no ACPI program runs for it), and told to take it again
// when the answerer stops. The kernel compares the whole word, newline
// included (drivers/acpi/sysfs.c, counter_set: "mask\n"): "mask" alone is
// EINVAL, which is how the first build of this failed on Debian 13.8 (M021c).
const pcihpGPE = "gpe01"

// A mask the kernel already holds is refused (ACPICA's acpi_ev_mask_gpe:
// AE_BAD_PARAMETER, EINVAL here), and a moved kernel can hold one it did not
// set here: the earlier move's answerer masked the event on the machine the
// system left, and the image carried it. The machine it arrives on had the
// event switched on in its hardware by the receiver's kernel, which runs
// ACPI; the kernel dispatches from the hardware's bits, so the event fired
// and printed its error while the mask that switches it off was refused
// (M021e, 10 December 2026). So the event is unmasked first, which nothing
// minds when it is not masked, and then masked: the mask clears the
// hardware's bit too.
var gpeWord = func(path, word string) error { return os.WriteFile(path, []byte(word), 0o200) }

// F93 (CentOS 7, 3.10.0-1160, M025f, 10 December 2026): a kernel older than
// the mask (Linux 4.10) has no such word. Its counter_set takes "disable",
// "enable" and "clear", and reads anything else as a number for the event's
// counter: "mask" set the counter to 0 and answered success, the engine said
// "masked while it answers", and the transfer card's removal printed "ACPI
// Exception: AE_NOT_FOUND, while evaluating GPE method [_L01]" 65 seconds
// after the arrival. So the kernel's own reading of the event decides the
// words: a kernel that knows the mask shows "masked" or "unmasked" there.
// Without it the event is switched off ("disable": its reference is taken
// away and, at none left, its bit in the hardware too) and on again at the
// end. What the kernel then shows is read back, and only that is said.
//
// That kernel shows its own record ("enabled" is its runtime mask, not the
// hardware's bit), and the bit can be on with the record off: the receiver's
// kernel switched it on, and the image carried a record that had been
// switched off. "disable" is then refused as nothing to do, so the record is
// switched on first and off again, which clears the bit; at the end it is
// left off, as it was found.

// gpeRead is how the kernel's reading of an event is taken (a stand-in in
// tests).
var gpeRead = func(path string) (string, error) {
	b, err := os.ReadFile(path)
	return string(b), err
}

// gpeHas: the reading has this word ("7  EN     enabled      unmasked").
func gpeHas(read, word string) bool {
	for _, f := range strings.Fields(read) {
		if f == word {
			return true
		}
	}
	return false
}

// maskGPE masks one ACPI event and returns how to unmask it, or why it could
// not (said, never fatal: the event then costs a line in the kernel's log).
func maskGPE(name string) (func(), string) {
	f := filepath.Join(gpeDir, name)
	couldNot := func(why string) (func(), string) {
		return func() {}, fmt.Sprintf("hot-plug: the kernel could not be told to leave ACPI event %s alone (%s), so it "+
			"prints an ACPI error at each hot-plug; the answerer works the same", name, why)
	}
	was, err := gpeRead(f)
	if err != nil {
		return couldNot(err.Error())
	}
	if gpeHas(was, "invalid") {
		return func() {}, fmt.Sprintf("hot-plug: the kernel has no method for ACPI event %s and does not take it; the answerer needs none", name)
	}
	if gpeHas(was, "masked") || gpeHas(was, "unmasked") {
		gpeWord(f, "unmask\n")
		if err := gpeWord(f, "mask\n"); err != nil {
			return couldNot(err.Error())
		}
		if now, _ := gpeRead(f); !gpeHas(now, "masked") {
			return couldNot("it still reads " + strings.Join(strings.Fields(now), " "))
		}
		return func() { gpeWord(f, "unmask\n") },
			fmt.Sprintf("hot-plug: the kernel leaves ACPI event %s to the answerer (masked while it answers)", name)
	}
	on := gpeHas(was, "enabled")
	if !on {
		gpeWord(f, "enable\n") // the record off and the bit maybe on: on, then off, clears the bit
	}
	if err := gpeWord(f, "disable\n"); err != nil {
		return couldNot(err.Error())
	}
	if now, _ := gpeRead(f); !gpeHas(now, "disabled") {
		return couldNot("it still reads " + strings.Join(strings.Fields(now), " "))
	}
	undo := func() {}
	if on {
		undo = func() { gpeWord(f, "enable\n") }
	}
	return undo, fmt.Sprintf("hot-plug: the kernel leaves ACPI event %s to the answerer (switched off while it answers: this kernel has no mask)", name)
}
