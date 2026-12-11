package main

// F95 (CentOS 7, M025e and M025f, 10 December 2026): LVM2 2.02 keeps what it
// knows of the disks in a daemon, lvmetad, told by udev of each disk that
// comes and goes (lvm2-pvscan@MAJ:MIN.service, started for a disk, and its
// stop, which tells the daemon the disk is gone). The disk controllers are
// let go of before the image and come back after it, and the disks with them,
// under numbers of their own: after the thaw at home the system disk came
// back as 8:18 and was announced before 8:2 was taken away, so lvmetad
// refused it ("Ignore duplicate PV ... To avoid corruption, restart lvmetad")
// and its unit failed. A failed unit has no stop, so when 8:18 went at the
// next move the daemon kept it, and after the arrival the disk, back at 8:2,
// was the same volume twice: "WARNING: Not using lvmetad because duplicate
// PVs were found" at every LVM command from then on, and autoactivation read
// the disks itself. So once the disks are back and udev is done, the daemon
// reads them all again (pvscan --cache), which is what its own warning asks
// for; an lvm2-pvscan unit that failed meanwhile runs again when its disk is
// here, so that its stop is there for the disk's next going, and has its
// failure cleared when its disk is gone. LVM2 2.03 (EL8 and later) has no
// daemon, and nothing is done there.

import (
	"os"
	"path/filepath"
	"strings"
)

var lvmetadSocket = "/run/lvm/lvmetad.socket"

var blockDevs = "/sys/dev/block" // MAJ:MIN of every block device there is

func lvmetadAgain(run runner) []string {
	if _, err := os.Stat(lvmetadSocket); err != nil {
		return nil
	}
	run("udevadm", "settle", "--timeout=30")
	if o, err := run("pvscan", "--cache"); err != nil {
		return []string{"storage: LVM's metadata daemon could not read the disks again: " + firstLine(o)}
	}
	var out []string
	o, _ := run("systemctl", "list-units", "--failed", "--all", "--plain", "--no-legend")
	for _, l := range strings.Split(o, "\n") {
		f := strings.Fields(strings.TrimLeft(strings.TrimSpace(l), "●* "))
		if len(f) == 0 || !strings.HasPrefix(f[0], "lvm2-pvscan@") {
			continue
		}
		u := f[0]
		dev := strings.TrimSuffix(strings.TrimPrefix(u, "lvm2-pvscan@"), ".service")
		if _, err := os.Stat(filepath.Join(blockDevs, dev)); err != nil {
			run("systemctl", "reset-failed", u)
			out = append(out, "storage: "+u+" had failed for a disk that is gone (it came back under another number); its failure is cleared")
			continue
		}
		if o, err := run("systemctl", "restart", u); err != nil {
			out = append(out, "storage: "+u+" fails again with the disks read afresh: "+firstLine(o))
		} else {
			out = append(out, "storage: "+u+" had failed while the disks came back, and ran again")
		}
	}
	o, _ = run("pvs", "--noheadings", "-o", "pv_name")
	if strings.Contains(o, "duplicate") {
		return append(out, "storage: LVM still finds a physical volume twice, so it reads the disks without its metadata daemon: "+firstLine(o))
	}
	return append(out, "storage: LVM's metadata daemon read the disks again, as they are after the move")
}
