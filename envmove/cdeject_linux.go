//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	cdromEject       = 0x5309 // CDROMEJECT
	cdromLockDoor    = 0x5329 // CDROM_LOCKDOOR
	cdromDriveStatus = 0x5326 // CDROM_DRIVE_STATUS: asks the drive (TEST UNIT READY), reads no disc
	cdslCurrent      = 0x7fffffff
	cdsDiscOK        = 4
	blkFlsBuf        = 0x1261 // BLKFLSBUF: the page cache may hold another disc's pages
)

// ejectReceiverCD opens the tray of the drive holding the receiver's disc
// (cdeject.go) and says what it found. The drive may appear a while after the
// arrival, once the kernel has looked at the new machine's devices again, so
// it is looked for for up to 10 s; a drive that answers that it holds no disc
// ends the look (on Proxmox EnvMap may have taken the disc out already). The
// kernel refuses an eject while somebody else has the drive open (udev reading
// the disc it has just found), so that is asked again.
func ejectReceiverCD() {
	if !ejectsHere(hvVendor()) {
		fmt.Println("devices: the receiver's CD is left in the drive here: EnvMap takes it out from the host, " +
			"which answers the door-lock question an eject from inside would leave this VM waiting on")
		return
	}
	seen, settled, late := false, map[string]bool{}, ""
	for t := 0; t < 40; t++ {
		drives, _ := filepath.Glob("/sys/block/sr*")
		empty := 0
		for _, d := range drives {
			seen = true
			dev := "/dev/" + filepath.Base(d)
			if !settled[d] {
				settled[d] = true
				if why := waitUdev(d); why != "" {
					late = " (" + why + ")"
				}
			}
			err := ejectIfReceiver(dev)
			for i := 0; i < 20 && err == syscall.EBUSY; i++ {
				nap(250)
				err = ejectIfReceiver(dev)
			}
			switch {
			case err == errNoDisc:
				empty++
			case err == errNotReceiver:
			case err != nil:
				fmt.Printf("devices: the receiver's CD in %s could not be let go of here (%v); taking it out of the new VM may log read errors for it\n", dev, err)
				return
			default:
				fmt.Printf("devices: the receiver's CD in %s was let go of here before it is taken out of the new VM%s\n", dev, late)
				return
			}
		}
		if seen && empty == len(drives) {
			fmt.Println("devices: no disc in this machine's CD drive: the receiver's CD is out already")
			return
		}
		nap(250)
	}
	if !seen {
		fmt.Println("devices: no CD drive seen here within 10 s of the arrival")
	} else {
		fmt.Println("devices: the receiver's CD was not found in this machine's CD drive")
	}
}

// waitUdev waits, for up to 5 s, until udev has finished with the drive at
// sys (/sys/block/srN) that the arrival brought back (F131, second half: GF43
// and FI1, Debian 12 moved to Proxmox, test hosts, 11 December 2026). udev
// looks at a new CD drive in steps: it locks the door and asks what is in it,
// then opens the disc again to read what is on it. This program's eject came
// between the two (it unlocks the door first), and udev read a drive with no
// disc in it: "Medium not present" and "Buffer I/O error on dev sr0" in the
// system's log a quarter of a second after the arrival, before EnvMap did
// anything on the host. Once udev has written down what it found and its
// queue is empty, nobody reads the disc, and the eject tells the kernel the
// tray is open before the host takes the disc away. "" when it is done.
func waitUdev(sys string) string {
	num, _ := os.ReadFile(sys + "/dev")
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	for i := 0; i < 20; i++ {
		if done, _ := udevDone(exists, strings.TrimSpace(string(num))); done {
			return ""
		}
		nap(250)
	}
	return "udev had not finished with it within 5 s"
}

var (
	errNotReceiver = fmt.Errorf("not the receiver's disc")
	errNoDisc      = fmt.Errorf("no disc")
)

func ejectIfReceiver(dev string) error {
	f, err := os.OpenFile(dev, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return errNotReceiver
	}
	defer f.Close()
	fd := f.Fd()
	// what the drive says now, not what the kernel last believed: a disc taken
	// out from the host side is read as if it were still in until then
	st, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, cdromDriveStatus, cdslCurrent)
	if e != 0 || st != cdsDiscOK {
		return errNoDisc
	}
	syscall.Syscall(syscall.SYS_IOCTL, fd, blkFlsBuf, 0)
	pvd := make([]byte, 2048)
	if n, err := f.ReadAt(pvd, 16*2048); err != nil || n < 72 || !isReceiverDisc(pvd) {
		return errNotReceiver
	}
	syscall.Syscall(syscall.SYS_IOCTL, fd, cdromLockDoor, 0)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, cdromEject, 0); e != 0 {
		return e
	}
	return nil
}
