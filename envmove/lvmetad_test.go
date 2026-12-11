package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// F95, M025e/M025f: once the disks are back, lvmetad reads them all again; a
// pvscan unit that failed meanwhile runs again if its disk is here and has
// its failure cleared if not; what LVM then says is what is reported.
func TestLvmetadAgain(t *testing.T) {
	oldS, oldB := lvmetadSocket, blockDevs
	defer func() { lvmetadSocket, blockDevs = oldS, oldB }()
	dir := t.TempDir()
	lvmetadSocket = filepath.Join(dir, "lvmetad.socket")
	blockDevs = filepath.Join(dir, "block")
	os.MkdirAll(filepath.Join(blockDevs, "8:2"), 0o755)
	var ran []string
	dup := true // lvmetad's state: a disk twice, until a full read
	failed := "● lvm2-pvscan@8:18.service loaded failed failed LVM2 PV scan on device 8:18\n" +
		"lvm2-pvscan@8:2.service  loaded failed failed LVM2 PV scan on device 8:2\n" +
		"kdump.service loaded failed failed Crash recovery kernel arming\n"
	run := func(name string, args ...string) (string, error) {
		c := name + " " + strings.Join(args, " ")
		ran = append(ran, c)
		switch {
		case c == "pvscan --cache":
			dup = false
		case strings.HasPrefix(c, "systemctl list-units --failed"):
			return failed, nil
		case name == "pvs" && dup:
			return "  WARNING: Not using lvmetad because duplicate PVs were found.\n  /dev/sda2\n", nil
		}
		return "", nil
	}
	if out := lvmetadAgain(run); out != nil || len(ran) != 0 {
		t.Fatalf("no lvmetad (LVM2 2.03): ran %v, said %v", ran, out)
	}
	os.WriteFile(lvmetadSocket, nil, 0o600)
	out := lvmetadAgain(run)
	all := strings.Join(ran, "|")
	if !strings.Contains(all, "udevadm settle --timeout=30|pvscan --cache|") {
		t.Errorf("the daemon was not read again after udev: %v", ran)
	}
	if !strings.Contains(all, "systemctl reset-failed lvm2-pvscan@8:18.service") || strings.Contains(all, "restart lvm2-pvscan@8:18") {
		t.Errorf("the unit of a disk that is gone: %v", ran)
	}
	if !strings.Contains(all, "systemctl restart lvm2-pvscan@8:2.service") || strings.Contains(all, "reset-failed lvm2-pvscan@8:2") {
		t.Errorf("the unit of a disk that is here: %v", ran)
	}
	if strings.Contains(all, "kdump") {
		t.Errorf("a unit that is not LVM's was touched: %v", ran)
	}
	if len(out) != 3 || !strings.Contains(out[2], "read the disks again") {
		t.Errorf("said %q", out)
	}
	// a full read that does not clear it is said as that
	dup, ran = true, nil
	run2 := func(name string, args ...string) (string, error) {
		if name == "pvscan" {
			return "", nil
		}
		return run(name, args...)
	}
	if out := lvmetadAgain(run2); !strings.Contains(out[len(out)-1], "still finds a physical volume twice") {
		t.Errorf("still twice: said %q", out)
	}
	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)gone := plan\.letGone \|\| arrivedElsewhere\s+letGoHold\(gone\)\s+if gone \{[^\n]*\n\s+for _, l := range lvmetadAgain\(sysRun\)`).Match(b) {
		t.Error("send does not have lvmetad read the disks again once they are back")
	}
}
