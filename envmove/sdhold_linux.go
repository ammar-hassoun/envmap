//go:build linux

package main

// Keeping systemd's hands off the plain mounts while their disks go and come
// back (F71, 10 December 2026).
//
// A mount unit stops when the device under it goes away (StopPropagatedFrom=
// on its device unit), and a stop goes on to every unit that requires the
// mount: a service with RequiresMountsFor=/data. The frozen part takes the
// plain mounts off, lets go of their disks and mounts them again from the
// disks that come back, all while systemd is frozen. udev hears of the
// removal only after the thaw, systemd then stops the mount unit, and the
// filesystem the frozen part had just put back is unmounted under a running
// system, together with what needed it. Seen after a "Bring it back" of an
// Ubuntu 24.04 VM: /boot, /boot/efi and /data gone at the thaw, and made
// again in the guest without any move (scratchpad f71a.sh).
//
// A runtime mask takes a unit's dependencies away while it stays active, so
// nothing is stopped. It goes in /run/systemd/system.control, the first
// directory systemd reads units from, so that it wins over a unit file in
// /etc. It lives in /run: a restart takes it away whatever becomes of this
// process, and a later engine takes away one this process left
// (dropStaleHolds). The masks are lifted once udev has set up the devices the
// mounts are on now and systemd follows them there.
//
// systemd before 233 does not read system.control (CentOS 7 and RHEL 7 have
// 219: on 10 December 2026, M025c, the unit read "loaded" with the mask in
// place and the move stopped). For a unit still not masked there the mask
// goes in /run/systemd/system, the directory `systemctl mask --runtime` uses
// on those versions: it outranks the units systemd makes from /etc/fstab, not
// a unit file of the same name in /etc, and a unit it cannot mask is refused
// as before.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	heldDir  = "/run/systemd/system.control"
	heldList = "/run/envmove.held"
)

// heldDirs: where a mask may go, in the order tried.
var heldDirs = []string{heldDir, "/run/systemd/system"}

// heldPath is where a line of heldList names a mask: a bare unit name (what
// an engine before 10 December 2026 wrote) is in heldDir; a path counts only
// in one of heldDirs.
func heldPath(line string) string {
	if !strings.Contains(line, "/") {
		return filepath.Join(heldDir, line)
	}
	for _, d := range heldDirs {
		if filepath.Dir(line) == d {
			return line
		}
	}
	return ""
}

func systemdManages() bool {
	fi, err := os.Stat("/run/systemd/system")
	return err == nil && fi.IsDir()
}

// monoMicros is CLOCK_MONOTONIC in microseconds, the clock udev stamps a
// device with when it has set it up.
func monoMicros() uint64 {
	var ts syscall.Timespec
	syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 1, uintptr(unsafe.Pointer(&ts)), 0)
	return uint64(ts.Sec)*1e6 + uint64(ts.Nsec)/1e3
}

// dropStaleHolds lifts the masks an engine left when it was stopped between
// holding and letting go.
func dropStaleHolds() {
	b, err := os.ReadFile(heldList)
	if err != nil {
		return
	}
	lifted := false
	for _, u := range strings.Fields(string(b)) {
		p := heldPath(u)
		if p == "" {
			continue
		}
		if t, err := os.Readlink(p); err == nil && t == "/dev/null" {
			os.Remove(p)
			lifted = true
		}
	}
	os.Remove(heldList)
	if lifted {
		systemctl("daemon-reload")
		fmt.Println("systemd: masks left by an earlier move lifted")
	}
}

type mountHold struct {
	dirs []string
	made []string // the masks this process wrote (their paths), and only those are lifted
	t0   uint64
}

// holdMounts masks the mount units of the plain mounts. The function it
// returns lifts the masks; gone says the disks were let go of, so it waits
// for them to be set up where they are now first.
func holdMounts(ms []plainMount) (func(gone bool), error) {
	if len(ms) == 0 || !systemdManages() {
		return func(bool) {}, nil
	}
	dropStaleHolds()
	h := &mountHold{t0: monoMicros()}
	seen := map[string]bool{}
	for _, m := range ms {
		u := unitOfPath(m.Dir, ".mount")
		if seen[u] {
			continue
		}
		seen[u] = true
		h.dirs = append(h.dirs, m.Dir)
	}
	todo := h.dirs
	for i, hd := range heldDirs {
		for _, d := range todo {
			if err := h.mask(hd, unitOfPath(d, ".mount")); err != nil {
				h.lift()
				return nil, holdRefusal(d, err.Error())
			}
		}
		if out, err := systemctl("daemon-reload"); err != nil {
			h.lift()
			return nil, holdRefusal(h.dirs[0], "systemctl daemon-reload: "+strings.TrimSpace(out))
		}
		var left []string
		for _, d := range todo {
			if st := unitProp(systemctl, unitOfPath(d, ".mount"), "LoadState"); st != "masked" {
				if i == len(heldDirs)-1 {
					h.lift()
					return nil, holdRefusal(d, unitOfPath(d, ".mount")+" reads "+st+", not masked")
				}
				left = append(left, d)
			}
		}
		if todo = left; len(todo) == 0 {
			break
		}
	}
	fmt.Printf("systemd: %d mount units held while their disks go and come back (%s)\n", len(h.dirs), strings.Join(h.dirs, ", "))
	return h.release, nil
}

// mask writes the unit's mask in dir, unless a file of that name is there
// already (somebody else's: not touched; the unit's state is read after).
func (h *mountHold) mask(dir, u string) error {
	p := filepath.Join(dir, u)
	if _, err := os.Lstat(p); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.Symlink("/dev/null", p); err != nil {
		return err
	}
	h.made = append(h.made, p)
	// written down before systemd reads it, so a later engine can lift it
	os.WriteFile(heldList, []byte(strings.Join(h.made, "\n")+"\n"), 0o600)
	return nil
}

func holdRefusal(dir, why string) error {
	return fmt.Errorf("systemd would unmount %s once its disk comes back after the move, and stop what needs it, and it could not be kept from it here (%s); "+
		"move the VM powered off instead; nothing was frozen", dir, why)
}

// lift takes this process's masks away and has systemd read its units again.
func (h *mountHold) lift() {
	for _, p := range h.made {
		if t, err := os.Readlink(p); err == nil && t == "/dev/null" {
			os.Remove(p)
		}
	}
	os.Remove(heldList)
	if len(h.made) > 0 {
		systemctl("daemon-reload")
	}
}

// thawedAt is when the frozen part returned (send), for the timings below.
var thawedAt time.Time

func since(t time.Time) string { return fmt.Sprintf("%.1f s", time.Since(t).Seconds()) }

func (h *mountHold) release(gone bool) {
	t := time.Now()
	if gone {
		h.settle()
	}
	h.lift()
	for _, d := range h.dirs {
		if dev, _ := mountedFrom(d); dev != "" {
			continue
		}
		u := unitOfPath(d, ".mount")
		if out, err := systemctl("start", u); err != nil {
			fmt.Printf("systemd: %s is not mounted, and %s could not start: %s\n", d, u, strings.TrimSpace(out))
		} else {
			fmt.Printf("systemd: %s was not mounted; %s started it\n", d, u)
		}
	}
	fmt.Printf("systemd: mount units let go, %s after the thaw (%s of it waiting for the disks to be set up again)\n", since(thawedAt), since(t))
}

// settle waits until udev has set up, since the hold, every device a held
// mount is on now, and systemd follows each of them there; at most a minute.
func (h *mountHold) settle() {
	t := time.Now()
	exec.Command("udevadm", "settle", "--timeout=30").Run()
	fmt.Printf("systemd: udev's queue empty after %s\n", since(t))
	end := time.Now().Add(time.Minute)
	for !h.followed() {
		if time.Now().After(end) {
			fmt.Println("systemd: the disks were not all set up again within a minute; the mount units are let go anyway")
			break
		}
		nap(250)
	}
	fmt.Printf("systemd: the disks under the mounts set up again and followed after %s\n", since(t))
	// What udev heard before the new devices (the removals) is done once its
	// queue is empty, and systemd hears udev a moment after.
	exec.Command("udevadm", "settle", "--timeout=30").Run()
	nap(1000)
}

func (h *mountHold) followed() bool {
	for _, d := range h.dirs {
		dev, sys := mountedFrom(d)
		if dev == "" {
			continue // not mounted: release starts it
		}
		db, _ := os.ReadFile("/run/udev/data/b" + dev)
		if udevInitialized(string(db)) <= h.t0 {
			return false
		}
		u := unitOfPath("/dev/"+filepath.Base(sys), ".device")
		if unitProp(systemctl, u, "SysFSPath") != sys {
			return false
		}
	}
	return true
}

// mountedFrom is the device ("major:minor") and its sysfs path that dir is
// mounted from now, or "" when nothing from a device is mounted there.
func mountedFrom(dir string) (string, string) {
	b, _ := os.ReadFile("/proc/self/mountinfo")
	dev := ""
	for _, r := range parseMountinfo(string(b)) {
		var st syscall.Stat_t
		if r.Dir == dir && strings.HasPrefix(r.Source, "/dev/") && syscall.Stat(r.Source, &st) == nil {
			dev = fmt.Sprintf("%d:%d", (st.Rdev>>8)&0xfff, (st.Rdev&0xff)|((st.Rdev>>12)&0xfff00))
		}
	}
	if dev == "" {
		return "", ""
	}
	sys, err := filepath.EvalSymlinks("/sys/dev/block/" + dev)
	if err != nil {
		return "", ""
	}
	return dev, sys
}
