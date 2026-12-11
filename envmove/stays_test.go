package main

import (
	"os"
	"regexp"
	"testing"
)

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
		{"0x030000\n", "vmwgfx", true}, {"0x038000", "", true}, {"0x030000", "hyperv_drm", true},
		{"0x030000", "bochs-drm", false}, {"0x030000", "virtio-pci", false}, {"0x030000", "qxl", false},
		{"0x030000", "cirrus", false}, {"0x030000", "cirrus-qemu", false},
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

// pcitree.go's neverDetached and core.c's display() decide the same question
// on either side of the freeze (F33): the same drivers stay, the same go.
func TestDisplayRuleSameInTheCore(t *testing.T) {
	b, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?s)static int display\(const char \*addr, const char \*drv\)\n\{(.*?)\n\}`).FindSubmatch(b)
	if fn == nil {
		t.Fatal("display() not found in core.c")
	}
	groups := regexp.MustCompile(`(?s)if \(((?:\s*\|\|\s*)?seq\(drv, "[^"]+"\)(?:\s*\|\|\s*seq\(drv, "[^"]+"\))*)\)\s*return ([01]);`).FindAllSubmatch(fn[1], -1)
	name := regexp.MustCompile(`seq\(drv, "([^"]+)"\)`)
	stay, goes := map[string]bool{}, map[string]bool{}
	for _, g := range groups {
		for _, n := range name.FindAllSubmatch(g[1], -1) {
			if string(g[2]) == "1" {
				stay[string(n[1])] = true
			} else {
				goes[string(n[1])] = true
			}
		}
	}
	if !stay["vmwgfx"] || !stay["vmw_vmci"] {
		t.Errorf("core.c must keep VMware's display and VMCI drivers: %v", stay)
	}
	for d := range detachableDisplays {
		if !goes[d] {
			t.Errorf("core.c's display() keeps %s, which pcitree.go lets go of", d)
		}
	}
	for d := range goes {
		if neverDetached("0x030000", d) != "" {
			t.Errorf("core.c's display() lets go of %s, which pcitree.go keeps", d)
		}
	}
	for d := range stay {
		if neverDetached("0x030000", d) == "" {
			t.Errorf("core.c's display() keeps %s, which pcitree.go lets go of", d)
		}
	}
}
