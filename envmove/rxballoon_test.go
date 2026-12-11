package main

import (
	"os"
	"regexp"
	"testing"
)

// M021b: the receiver leaves the memory balloon without a driver.
func TestReceiverSkipsTheBalloon(t *testing.T) {
	for alias, skip := range map[string]bool{
		"virtio:d00000005v00001AF4":                             true,  // the balloon
		"virtio:d00000008v00001AF4":                             false, // SCSI
		"virtio:d00000001v00001AF4":                             false, // network
		"virtio:d00000002v00001AF4":                             false, // block
		"pci:v00001AF4d00001045sv00001AF4sd00000005bc00scFFi00": false, // the balloon's PCI function: virtio_pci binds it, no queues
	} {
		if receiverSkips(alias) != skip {
			t.Errorf("receiverSkips(%q) = %v", alias, !skip)
		}
	}
	b, err := os.ReadFile("diskcopy.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)func ownDrivers\(\) \{.*err == nil && len\(a\) > 1 && !receiverSkips\(strings\.TrimSpace\(string\(a\)\)\) \{\s+modprobeCmd\("-q", "-b"`).Match(b) {
		t.Error("ownDrivers loads a driver without asking receiverSkips")
	}
}

// M021b: a receiver that never answers is the move's reason on the page
// (vmmove.stopped_first reads "envmove: ...; nothing was frozen").
func TestReceiverSilenceIsAReason(t *testing.T) {
	b, err := os.ReadFile("boot.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)errors\.New\("the receiver did not come up on the target within 10 minutes[^;]*; nothing was frozen"\)`).Match(b) {
		t.Error("boot.go: the receiver's silence does not end with \"; nothing was frozen\"")
	}
}
