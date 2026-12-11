//go:build linux && amd64

package main

import (
	"os"
	"strings"
	"testing"
)

// On a real virtual machine the processor's answer must be there: the kernel
// prints "hypervisor" among the flags exactly when CPUID says so.
func TestHvVendorOnThisMachine(t *testing.T) {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		t.Skip("no /proc/cpuinfo")
	}
	hv := hvVendor()
	flagged := strings.Contains(string(b), " hypervisor")
	if flagged && hv == "" {
		t.Fatalf("the kernel sees a hypervisor and hvVendor() says none")
	}
	if !flagged && hv != "" {
		t.Fatalf("no hypervisor flag, but hvVendor() = %q", hv)
	}
	t.Logf("hvVendor() = %q, thisPlatform() = %q", hv, thisPlatform())
}
