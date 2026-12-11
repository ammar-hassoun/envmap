package main

// F94 (CentOS 7 from ESXi 8.0.3 to Proxmox, M025f, 10 December 2026): VMware's
// virtual machine has an AC adapter (ACAD, ACPI0003) and QEMU's has none. The
// kernel's ac driver reads the adapter's state through the ACPI program
// (_PSR), and a moved kernel runs that program no more (acpioff: every method
// answers AE_NOT_FOUND). So it printed "ACPI Exception: AE_NOT_FOUND, Error
// reading AC Adapter state" at the arrival, where its resume asks, and again
// at every later read of /sys/class/power_supply/ACAD (one came 68 seconds
// on), for a mains supply whose state nothing could tell any more. Newer
// kernels say the same at info level ("Error reading AC Adapter state:
// AE_NOT_FOUND"). The battery driver reads its device the same way (_STA,
// _BIF, _BST). So when the system will run no ACPI program where it goes, or
// runs none already, such a device is let go of by its driver before the
// freeze; after a thaw at home it is given back; after an arrival it stays
// let go of until the system restarts and finds the machine's own. The driver
// sits on the acpi bus up to Linux 6.6 and on the platform bus after.

import (
	"fmt"
	"os"
	"path/filepath"
)

var drvRoot = "/sys/bus"

var powerDrivers = []string{"ac", "battery"}

// drvWrite asks a driver to let go of a device or take it ("unbind", "bind").
var drvWrite = func(path, dev string) error { return os.WriteFile(path, []byte(dev), 0o200) }

type boundDev struct{ dir, dev string } // the driver's folder, the device's name

func powerDevs() []boundDev {
	var out []boundDev
	for _, bus := range []string{"acpi", "platform"} {
		for _, d := range powerDrivers {
			dir := filepath.Join(drvRoot, bus, "drivers", d)
			es, err := os.ReadDir(dir)
			if err != nil {
				continue
			}
			for _, e := range es {
				if e.Type()&os.ModeSymlink == 0 || e.Name() == "module" {
					continue // bind, unbind, uevent, and the driver's module
				}
				out = append(out, boundDev{dir, e.Name()})
			}
		}
	}
	return out
}

// quietPowerSupplies lets go of the power supplies the ACPI program reports,
// when there will be none to ask. The function it returns gives them back,
// unless the system arrived elsewhere.
func quietPowerSupplies(noACPIThere bool) (func(arrived bool), []string) {
	if !noACPIThere {
		return func(bool) {}, nil
	}
	var gone []boundDev
	var said []string
	for _, b := range powerDevs() {
		drv := filepath.Base(b.dir)
		if err := drvWrite(filepath.Join(b.dir, "unbind"), b.dev); err != nil {
			said = append(said, fmt.Sprintf("power: %s could not be let go of by its driver %s (%v); the kernel prints an ACPI "+
				"error each time its state is asked", b.dev, drv, err))
			continue
		}
		gone = append(gone, b)
		said = append(said, fmt.Sprintf("power: %s let go of by its driver %s: its state is read through the ACPI "+
			"program, which this system will not run where it goes", b.dev, drv))
	}
	return func(arrived bool) {
		for _, b := range gone {
			drv := filepath.Base(b.dir)
			switch {
			case arrived:
				fmt.Printf("power: %s (%s) stays let go of until the system restarts: it was the old machine's\n", b.dev, drv)
			case drvWrite(filepath.Join(b.dir, "bind"), b.dev) != nil:
				fmt.Printf("power: %s could not be given back to its driver %s; it is again after a restart\n", b.dev, drv)
			default:
				fmt.Printf("power: %s given back to its driver %s\n", b.dev, drv)
			}
		}
	}, said
}
