package main

import (
	"os"
	"regexp"
	"testing"
)

// M020c: the firmware hand-over goes with every move of a system an earlier
// move left without its ACPI program, not only with -repoint.
func TestSramForAnEarlierCrossMove(t *testing.T) {
	b, err := os.ReadFile("boot.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`if ram := lowRAM\(\); \(cross \|\| acpiOffAlready\(\)\) && ram != "" \{\s+cmdline \+= " envmove\.sram=" \+ ram`).Match(b) {
		t.Error("boot.go: the firmware hand-over is not passed for a system an earlier move left without ACPI")
	}
}
