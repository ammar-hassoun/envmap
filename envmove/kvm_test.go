package main

import (
	"os"
	"reflect"
	"regexp"
	"testing"
)

func TestCPUListAndMissing(t *testing.T) {
	if got := cpuList("0-3,5,7-8\n"); !reflect.DeepEqual(got, map[int]bool{0: true, 1: true, 2: true, 3: true, 5: true, 7: true, 8: true}) {
		t.Errorf("cpuList = %v", got)
	}
	if got := cpuList(""); len(got) != 0 {
		t.Errorf("an empty list is no processors: %v", got)
	}
	// 9 December 2026: online 0-1 before the freeze, 0 after it.
	if got := cpusMissing("0-1", "0"); !reflect.DeepEqual(got, []int{1}) {
		t.Errorf("cpusMissing(0-1, 0) = %v, want [1]", got)
	}
	if got := cpusMissing("0-3", "0,2-3"); !reflect.DeepEqual(got, []int{1}) {
		t.Errorf("cpusMissing(0-3, 0,2-3) = %v", got)
	}
	if got := cpusMissing("0-1", "0-1"); got != nil {
		t.Errorf("nothing missing: %v", got)
	}
	states := "  0: offline\n  1: threads:prepare\n233: sched:active\n235: online\n"
	if n, ok := onlineState(states); !ok || n != 235 {
		t.Errorf("onlineState = %d %v, want 235 (EL10 6.12)", n, ok)
	}
	if _, ok := onlineState("0: offline\n"); ok {
		t.Errorf("no online state named: none found")
	}
}

func TestVirtOffered(t *testing.T) {
	for _, c := range []struct {
		m           string
		ecx1, ecx81 uint32
		want        bool
	}{
		{"kvm_intel", 1 << 5, 0, true},
		{"kvm_intel", 0, 1 << 2, false},
		{"kvm_amd", 0, 1 << 2, true},
		{"kvm_amd", 1 << 5, 0, false},
		{"kvm", 1 << 5, 1 << 2, false},
	} {
		if got := virtOffered(c.m, c.ecx1, c.ecx81); got != c.want {
			t.Errorf("virtOffered(%s, %#x, %#x) = %v", c.m, c.ecx1, c.ecx81, got)
		}
	}
}

// The order is the fix: refused before anything freezes; KVM let go of
// before the freeze; the processors brought back before KVM is loaded again
// (deferred later, so run earlier); a processor brought up through its
// hotplug target, never its online file.
func TestKVMWired(t *testing.T) {
	read := func(f string) string { b, _ := os.ReadFile(f); return string(b) }
	snap, kl := read("snap.go"), read("kvm_linux.go")
	for what, re := range map[string]string{
		"refused before the snapshot device is opened": `(?s)if err := kvmRefusal\(\); err != nil \{\s+return err\s+\}.*snap, err := syscall\.Open\("/dev/snapshot"`,
		"let go of after VMCI, before the freeze":      `(?s)defer backVMCI\(\).*backKVM, kerr := quietKVM\(\)\s+defer backKVM\(\)\s+if kerr != nil \{.*return kerr\s+\}\s+guard\.at\(stepCPUs\)\s+defer cpusBack\(cpusOnline\(\)\).*defer quietDisplay\(\)\(\)`,
	} {
		if !regexp.MustCompile(re).MatchString(snap) {
			t.Errorf("KVM: %s", what)
		}
	}
	for what, re := range map[string]string{
		"unloaded by name only":                 `(?s)func quietKVM\(\).*unloadOnly\(m\)`,
		"loaded again only where it is offered": `(?s)return func\(\) \{.*if !virtOffered\(m, ecx1, ecx81\) \{.*continue.*modprobeCmd\(m\)`,
		"brought up through the hotplug target": `cpu%d/hotplug/target`,
		"in use refused":                        `(?s)func kvmRefusal\(\).*if n := kvmUsers\(m\); n > 0 \{\s+return`,
	} {
		if !regexp.MustCompile(re).MatchString(kl) {
			t.Errorf("KVM: %s", what)
		}
	}
	if regexp.MustCompile(`cpu%d/online`).MatchString(kl) {
		t.Errorf("a processor's online file reads 1 after a failed bring-up; writing it does nothing")
	}
}

// A kernel that left KVM never hands its clock back to KVM, so the receiver
// keeps its records on every move after that, KVM or not (10 December 2026:
// ESXi to Proxmox, the clock stopped for good on arrival).
func TestKVMClockFix(t *testing.T) {
	for _, c := range []struct {
		onKVM, left, target, want bool
		why                       string
	}{
		{true, false, false, true, "Proxmox to ESXi: KVM's shortcuts go"},
		{false, true, true, true, "ESXi to Proxmox after an earlier move off KVM"},
		{false, false, true, true, "on ESXi now, the registration not seen: still moved off KVM once"},
		{true, true, true, true, "Proxmox to Proxmox, after a round trip through ESXi"},
		{false, true, false, true, "ESXi to ESXi: the new host's counter means something else"},
		{true, false, true, false, "Proxmox to Proxmox, never moved: KVM takes its clock back on arrival"},
	} {
		if got := kvmClockFix(c.onKVM, c.left, c.target); got != c.want {
			t.Errorf("%s: kvmClockFix(%v, %v, %v) = %v", c.why, c.onKVM, c.left, c.target, got)
		}
	}
	for _, c := range []struct {
		b    []byte
		want bool
	}{
		{[]byte{0xf3, 0x0f, 0x1e, 0xfa, 0x31, 0xc0, 0xc3, 0xcc}, true},
		{[]byte{0x31, 0xc0, 0xc3, 0x90, 0x90}, true},
		{[]byte{0xf3, 0x0f, 0x1e, 0xfa, 0x0f, 0x1f, 0x44, 0x00}, false}, // the routine as built
		{[]byte{0x55, 0x48, 0x89, 0xe5}, false},
		{[]byte{0xf3, 0x0f, 0x1e, 0xfa}, false},
	} {
		if got := stubbedEntry(c.b); got != c.want {
			t.Errorf("stubbedEntry(% x) = %v", c.b, got)
		}
	}
	read := func(f string) string { b, _ := os.ReadFile(f); return string(b) }
	snap, fix := read("snap.go"), read("kvmfix.go")
	if !regexp.MustCompile(`left, err := kvmLeft\(\)\s+if kvmClockFix\(hvVendor\(\) == "KVMKVMKVM", left \|\| err != nil, targetKVM\) \{\s+f = append\(f, "kvm"\)`).MatchString(snap) {
		t.Errorf("chooseFixes must ask kvmClockFix with the hypervisor it is on now and what kvmLeft saw")
	}
	if regexp.MustCompile(`kvmGuest\(\) && !targetKVM`).MatchString(snap) {
		t.Errorf("the old choice is back: a kernel that left KVM arrives on KVM with stale clock records")
	}
	if !regexp.MustCompile(`putPA\("kvm", pa, kvmStub\)`).MatchString(fix) {
		t.Errorf("kvmFix must write kvmStub, the bytes kvmLeft looks for")
	}
	if regexp.MustCompile(`kvmGuest\(\) == targetKVM`).MatchString(read("procfix_linux.go")) {
		t.Errorf("apicRateFix must compare the hypervisor this system is on now")
	}
}
