package main

import (
	"strings"
	"testing"
)

func flags(s string) map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(s) {
		m[f] = true
	}
	return m
}

// What a running VM on real ESXi shows, and what a Proxmox VM offers by default
// (measured 1 December 2026: the receiver refused for these two).
const esxiFlags = "fpu sse2 avx2 aes constant_tsc nonstop_tsc tsc_reliable tsc_deadline_timer hypervisor"
const pveFlags = "fpu sse2 avx2 aes constant_tsc tsc_deadline_timer hypervisor"

func TestFlagVerdict(t *testing.T) {
	sent := strings.Fields(esxiFlags)
	cases := []struct {
		name    string
		mine    string
		sentHz  uint64
		myHz    uint64
		ok      bool
		mustSay string
	}{
		{"same machine", esxiFlags, 2294608000, 2294608000, true, "all 9 features"},
		{"ESXi to Proxmox, same rate", pveFlags, 2294608000, 2294610000, true, "nonstop_tsc tsc_reliable only say"},
		{"ESXi to Proxmox, other rate", pveFlags, 2294608000, 3000000000, false, "ppm apart"},
		{"rate unknown here", pveFlags, 2294608000, 0, false, "could not be read"},
		{"rate unknown there", pveFlags, 0, 2294608000, false, "could not be read"},
		// an instruction set is never excused, whatever the counters do
		{"missing avx2", "fpu sse2 aes constant_tsc nonstop_tsc tsc_reliable tsc_deadline_timer hypervisor", 1, 1, false, "does not offer: avx2"},
		// tsc_deadline_timer is not a clock-trust flag: the APIC timer writes its MSR
		{"missing deadline timer", "fpu sse2 avx2 aes constant_tsc nonstop_tsc tsc_reliable hypervisor", 1, 1, false, "tsc_deadline_timer"},
	}
	for _, c := range cases {
		line, ok := flagVerdict(sent, flags(c.mine), c.sentHz, c.myHz)
		if ok != c.ok || !strings.Contains(line, c.mustSay) {
			t.Errorf("%s: got %v %q, want %v and %q", c.name, ok, line, c.ok, c.mustSay)
		}
		if !strings.HasPrefix(line, "processor: ") {
			t.Errorf("%s: the app reads lines that start with \"processor: \": %q", c.name, line)
		}
	}
	// the edge of the tolerance: 500 ppm passes, 501 does not
	if _, ok := flagVerdict(sent, flags(pveFlags), 1_000_000_000, 1_000_500_000); !ok {
		t.Error("500 ppm apart should pass")
	}
	if _, ok := flagVerdict(sent, flags(pveFlags), 1_000_000_000, 1_000_501_000); ok {
		t.Error("501 ppm apart should refuse")
	}
}

// A Proxmox guest's cpuid_fault (KVM emulates it, VMware does not) is not a
// reason to refuse, and the verdict names what it costs; a real instruction
// set beside it still is (9 December 2026).
func TestControlFlag(t *testing.T) {
	esxi := map[string]bool{"fpu": true, "avx2": true, "constant_tsc": true}
	line, ok := flagVerdict([]string{"fpu", "avx2", "cpuid_fault"}, esxi, 0, 0)
	if !ok || !strings.Contains(line, "cpuid_fault") || !strings.Contains(line, "rr") {
		t.Fatalf("cpuid_fault refused or not named: %v %q", ok, line)
	}
	line, ok = flagVerdict([]string{"fpu", "avx2", "cpuid_fault", "pti"}, esxi, 0, 0)
	if !ok || !strings.Contains(line, "pti: the kernel keeps isolating") {
		t.Fatalf("the kernel's own Meltdown choice refused or not named: %v %q", ok, line)
	}
	if _, ok := flagVerdict([]string{"fpu", "cpuid_fault", "vmx"}, esxi, 0, 0); ok {
		t.Fatal("a missing instruction set passed beside cpuid_fault")
	}
}
