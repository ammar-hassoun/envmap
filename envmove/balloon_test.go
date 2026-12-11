package main

import "testing"

// Measured on 9 December 2026: AlmaLinux 10.2 on Proxmox VE 9 (stats and
// reporting, no hints) crashed; with hints, or before 6.11, there is no gap.
func TestBalloonRefusal(t *testing.T) {
	pve := "0100010000000000000000000000110010000000100000000000000000000000"
	hints := "0101010000000000000000000000110010000000100000000000000000000000"
	if balloonRefusal("6.12.0-211.7.3.el10_2.x86_64", []string{pve}) == "" {
		t.Error("Proxmox's balloon on 6.12 must be refused")
	}
	if balloonRefusal("6.12.0", []string{hints}) != "" {
		t.Error("with hints no queue is left out before one made")
	}
	if balloonRefusal("6.8.0-49-generic", []string{pve}) != "" || balloonRefusal("5.14.0-427.el9.x86_64", []string{pve}) != "" {
		t.Error("before 6.11 the record and the lookup agree")
	}
	if balloonRefusal("6.12.0", nil) != "" {
		t.Error("no balloon, nothing to refuse")
	}
	if !kernelAtLeast("7.0.1", 6, 11) || kernelAtLeast("6.10.9", 6, 11) || kernelAtLeast("junk", 6, 11) {
		t.Error("kernel numbers compared wrongly")
	}
	// M021a: kernels numbered past the upstream fix move; the same table as
	// vmmove.balloon_trap
	for rel, refused := range map[string]bool{
		"6.12.117+deb13-amd64": false, "6.12.96": false, "6.12.95": true, "6.18.39-200.fc43.x86_64": false,
		"6.18.38": true, "6.17.7-300.fc43.x86_64": true, "7.0.12-arch1-1": true, "7.1.4": false, "7.1.3": true,
		"7.2.1": false, "6.12.0-211.7.3.el10_2.x86_64": true, "6.14.0-37-generic": true, "6.11.11": true, "6.12": true,
	} {
		if got := balloonRefusal(rel, []string{pve}) != ""; got != refused {
			t.Errorf("kernel %s: refused %v, want %v", rel, got, refused)
		}
	}
}
