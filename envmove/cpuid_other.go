//go:build !amd64

package main

// cpuid has no answer off x86-64; hvVendor then reads as no hypervisor and
// the firmware's maker decides, as it did before.
func cpuid(leaf, sub uint32) (a, b, c, d uint32) { return 0, 0, 0, 0 }
