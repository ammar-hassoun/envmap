package main

import "testing"

// The tree of a VMware VM in the classic layout, as sysfs shows it: the disk
// controller behind the root port 00:15.0, the network cards behind others.
func TestStaysKeepsTheBridgesToAKeptDevice(t *testing.T) {
	paths := map[string]string{
		"0000:00:0f.0": "/sys/devices/pci0000:00/0000:00:0f.0",
		"0000:00:15.0": "/sys/devices/pci0000:00/0000:00:15.0",
		"0000:03:00.0": "/sys/devices/pci0000:00/0000:00:15.0/0000:03:00.0",
		"0000:00:16.0": "/sys/devices/pci0000:00/0000:00:16.0",
		"0000:0b:00.0": "/sys/devices/pci0000:00/0000:00:16.0/0000:0b:00.0",
		"0000:00:11.0": "/sys/devices/pci0000:00/0000:00:11.0",
		"0000:02:00.0": "/sys/devices/pci0000:00/0000:00:11.0/0000:02:00.0",
	}
	got := stays([]string{"0000:03:00.0"}, paths)
	for _, a := range []string{"0000:03:00.0", "0000:00:15.0"} {
		if !got[a] {
			t.Errorf("%s must stay: the kept disk controller is behind it", a)
		}
	}
	for _, a := range []string{"0000:00:16.0", "0000:0b:00.0", "0000:00:11.0", "0000:02:00.0", "0000:00:0f.0"} {
		if got[a] {
			t.Errorf("%s may go: nothing kept is behind it", a)
		}
	}
	if len(stays(nil, paths)) != 0 {
		t.Error("nothing kept, nothing stays")
	}
}

func TestSomeDevicesAreNeverDetached(t *testing.T) {
	for _, c := range []struct {
		class, driver string
		want          bool
	}{
		{"0x030000\n", "vmwgfx", true}, {"0x030000", "bochs-drm", true}, {"0x038000", "", true},
		{"0x088000", "vmw_vmci", true}, {"0x010700", "vmw_pvscsi", false}, {"0x020000", "vmxnet3", false},
		{"0x060400", "pcieport", false}, {"", "", false},
	} {
		if got := neverDetached(c.class, c.driver) != ""; got != c.want {
			t.Errorf("class %q driver %q: never detached %v, want %v", c.class, c.driver, got, c.want)
		}
	}
}

func TestVMCINeverGoes(t *testing.T) {
	// its removal crashed the kernel even with nothing using it
	if neverDetached("0x088000", "vmw_vmci") == "" {
		t.Error("VMCI must always stay attached")
	}
}
