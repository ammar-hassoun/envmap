package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// F94, M025f: the old machine's AC adapter is let go of by its driver before
// the freeze when no ACPI program will run where the system goes; it is given
// back after a thaw at home and stays let go of after an arrival.
func TestPowerSuppliesLetGo(t *testing.T) {
	old, oldW := drvRoot, drvWrite
	defer func() { drvRoot, drvWrite = old, oldW }()
	drvRoot = t.TempDir()
	mk := func(bus, drv string, devs ...string) {
		d := filepath.Join(drvRoot, bus, "drivers", drv)
		os.MkdirAll(d, 0o755)
		for _, f := range []string{"bind", "unbind", "uevent"} {
			os.WriteFile(filepath.Join(d, f), nil, 0o600)
		}
		os.Symlink("../../../../module/"+drv, filepath.Join(d, "module"))
		for _, v := range devs {
			os.Symlink("../../../../devices/LNXSYSTM:00/"+v, filepath.Join(d, v))
		}
	}
	mk("acpi", "ac", "ACPI0003:00")         // up to 6.6 (CentOS 7, Debian 12)
	mk("platform", "battery", "PNP0C0A:00") // after
	mk("platform", "ac")                    // a driver with nothing bound
	mk("acpi", "button", "LNXPWRBN:00")     // not one of them: the power button is a fixed event
	var wrote []string
	drvWrite = func(path, dev string) error {
		wrote = append(wrote, filepath.Base(filepath.Dir(path))+" "+filepath.Base(path)+" "+dev)
		return nil
	}
	back, said := quietPowerSupplies(false)
	back(false)
	if len(wrote) != 0 || len(said) != 0 {
		t.Fatalf("an ACPI program where it goes: wrote %v, said %v", wrote, said)
	}
	back, said = quietPowerSupplies(true)
	if strings.Join(wrote, "|") != "ac unbind ACPI0003:00|battery unbind PNP0C0A:00" || len(said) != 2 ||
		!strings.Contains(said[0], "will not run where it goes") {
		t.Fatalf("let go: wrote %v, said %v", wrote, said)
	}
	wrote = nil
	back(true)
	if len(wrote) != 0 {
		t.Errorf("after an arrival it was given back to the old machine's driver: %v", wrote)
	}
	back(false)
	if strings.Join(wrote, "|") != "ac bind ACPI0003:00|battery bind PNP0C0A:00" {
		t.Errorf("after a thaw at home: wrote %v", wrote)
	}
	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)psBack, psSaid := quietPowerSupplies\(ps\.acpiOff \|\| acpiOffAlready\(\)\).*defer func\(\) \{ psBack\(arrivedElsewhere\) \}\(\).*guard\.freezeNow\(\)`).Match(b) {
		t.Error("send does not let the power supplies go before the freeze, or not give them back by where it thawed")
	}
}
