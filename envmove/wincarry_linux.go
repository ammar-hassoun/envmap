//go:build linux

package main

// The taker's step after the copy, for a Windows moved to another
// hypervisor: find the volume Windows starts from on the new VM's disks and
// leave it the carry script (wincarry.go). The copy is confirmed before this
// runs and the original VM is not touched by it, so nothing here can cost
// the move: every way it cannot be done becomes a sentence for the move's
// log, saying what the person does instead.
//
// It writes only to a volume Windows closed (its journal says so,
// ntfsvol.go): a Windows powered off without shutting down replays its
// journal at its next start, and its registry file's own log over the file.
// A volume flagged dirty but closed is written through ntfs3's "force":
// Windows itself runs and writes with that flag set, and ntfs3 leaves it as
// it was. A hibernated Windows (hiberfil.sys starting "hibr") is left alone:
// writing under a system that will resume from memory damages the volume. A
// BitLocker volume cannot be read at all.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	blkRRPart = 0x125F
	winMount  = "/mnt/envmap-windows"
)

// winSettle closes the disks the copy used, has the kernel read their
// partitions, makes the disk drivers in boot start with Windows and leaves
// the carry files on the Windows volume.
func winSettle(t *taker, names []string, cards []winCard, boot []string, say func(string, ...any)) string {
	var want []string
	if len(boot) > 0 {
		want = append(want, "its disk driver ("+strings.Join(boot, ", ")+") was not set to start with it")
	}
	if len(cards) > 0 {
		want = append(want, "its network settings were not carried")
	}
	winSkipped := "Windows: " + strings.Join(want, " and ") + ", "
	winByHand := "set the network settings on the new VM's console after it starts"
	if len(boot) > 0 {
		winByHand = "if it stops at its first start with INACCESSIBLE_BOOT_DEVICE, start the VM on the old host, run " +
			"sc config " + boot[0] + " start= boot in it, shut it down and move it again"
		if len(cards) > 0 {
			winByHand += "; set the network settings on the new VM's console after it starts"
		}
	}
	for i := range t.disks {
		if c, ok := t.disks[i].(interface{ Close() error }); ok {
			c.Close()
		}
		if c, ok := t.read[i].(interface{ Close() error }); ok {
			c.Close()
		}
	}
	syscall.Sync()
	kmodCmd("insmod", "/envmove-mods/ntfs3.ko").Run()
	var parts []string
	for _, n := range names {
		if f, err := os.Open("/dev/" + n); err == nil {
			ioctl(int(f.Fd()), blkRRPart, 0)
			f.Close()
		}
	}
	time.Sleep(2 * time.Second)
	for _, n := range names {
		ps, _ := filepath.Glob("/sys/block/" + n + "/" + n + "*")
		for _, p := range ps {
			parts = append(parts, filepath.Base(p))
		}
		if len(ps) == 0 {
			parts = append(parts, n) // a volume with no partition table
		}
	}
	sort.Strings(parts)
	os.MkdirAll(winMount, 0o755)
	var found []string
	var locked []string
	for _, p := range parts {
		if fveVolume("/dev/" + p) {
			locked = append(locked, p)
			continue
		}
		if syscall.Mount("/dev/"+p, winMount, "ntfs3", syscall.MS_RDONLY, "") != nil {
			continue
		}
		if _, err := ciPath(winMount, "Windows/System32/config/SYSTEM", false); err == nil {
			found = append(found, p)
		}
		syscall.Unmount(winMount, 0)
	}
	switch {
	case len(found) == 0 && len(locked) > 0:
		return winSkipped + "because its volume is encrypted with BitLocker (" + strings.Join(locked, ", ") +
			"). Windows will ask for its recovery key at the first start on the new host (the old host's TPM did " +
			"not come along); after that, " + winByHand
	case len(found) == 0:
		return winSkipped + "because no Windows volume was found on the new VM's disks; " + winByHand
	case len(found) > 1:
		return winSkipped + "because more than one Windows volume was found (" + strings.Join(found, ", ") +
			") and which one starts cannot be told; " + winByHand
	}
	vol := "/dev/" + found[0]
	var st ntfsState
	f, sterr := os.Open(vol)
	if sterr == nil {
		st, sterr = ntfsVolumeState(f)
		f.Close()
	}
	if err := syscall.Mount(vol, winMount, "ntfs3", syscall.MS_RDONLY, ""); err != nil {
		return winSkipped + fmt.Sprintf("because its volume (%s) could not be opened again: %v; %s", found[0], err, winByHand)
	}
	hib := hibernated(winMount)
	var look bootLook
	if sterr == nil && !st.LogClean && !hib && len(boot) > 0 {
		look = winBootLook(winMount, boot)
	}
	syscall.Unmount(winMount, 0)
	if hib {
		return winSkipped + "because Windows was hibernated, not shut down (Fast Startup does this), and writing " +
			"under a system that resumes from memory damages its volume. Start the VM on the old host and shut it " +
			"down with shutdown /s /t 0, then move it again; or " + winByHand
	}
	if sterr != nil {
		return winSkipped + fmt.Sprintf("because whether Windows closed its volume (%s) could not be read (%v); %s",
			found[0], sterr, winByHand)
	}
	if !st.LogClean {
		return winUnclosed(found[0], st.LogWhy, boot, cards, look)
	}
	opts := ""
	if st.Flags&ntfsVolumeDirty != 0 {
		opts = "force"
		say("Windows (%s): closed by Windows, and flagged for a disk check it has not run; written with the flag left as it is", found[0])
	}
	if err := syscall.Mount(vol, winMount, "ntfs3", 0, opts); err != nil {
		return winSkipped + fmt.Sprintf("because its volume (%s) could not be opened for writing (%v); %s", found[0], err, winByHand)
	}
	defer syscall.Unmount(winMount, 0)
	var notes []string
	if len(boot) > 0 {
		notes = append(notes, winBootStart(winMount, boot, say))
	}
	if len(cards) > 0 {
		n, err := winWrite(winMount, cards)
		syscall.Sync()
		if err != nil {
			notes = append(notes, fmt.Sprintf("Windows: its network settings were not carried, because the files could "+
				"not be written on %s: %v; set them on the new VM's console after it starts", found[0], err))
		} else {
			say("Windows (%s): a one-time start-up script left in its local policy (%d files)", found[0], n)
			notes = append(notes, fmt.Sprintf("Windows: at its first start a one-time script puts the static network "+
				"settings of its %d card(s) on the cards with the same address, gives them the old cards' names and "+
				"removes itself (its log: C:\\Windows\\Temp\\envmap-move-network.log)", len(cards)))
		}
	}
	syscall.Sync()
	return strings.Join(notes, ". ")
}

func winBootLook(root string, services []string) bootLook {
	p, err := ciPath(root, "Windows/System32/config/SYSTEM", false)
	if err != nil {
		return bootLook{why: "its SYSTEM registry file was not found"}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return bootLook{why: err.Error()}
	}
	edits, found, err := hiveBootEdits(b, services)
	if err != nil {
		return bootLook{why: err.Error()}
	}
	var missing []string
	for _, s := range services {
		if !found[s] {
			missing = append(missing, s)
		}
	}
	switch {
	case len(missing) > 0:
		return bootLook{state: "missing", why: strings.Join(missing, ", ")}
	case len(edits) > 0:
		return bootLook{state: "needs"}
	}
	return bootLook{state: "starts"}
}

// winBootStart makes each driver start with Windows in its SYSTEM registry
// file (winhive.go), writing only the DWORDs that change.
func winBootStart(root string, services []string, say func(string, ...any)) string {
	way := "if it stops at its first start with INACCESSIBLE_BOOT_DEVICE, start the VM on the old host, run sc config " +
		services[0] + " start= boot in it, shut it down and move it again"
	p, err := ciPath(root, "Windows/System32/config/SYSTEM", false)
	if err != nil {
		return "Windows: its SYSTEM registry file was not found, so its disk driver was not set to start with it; " + way
	}
	f, err := os.OpenFile(p, os.O_RDWR, 0)
	if err != nil {
		return fmt.Sprintf("Windows: its SYSTEM registry file could not be opened (%v); %s", err, way)
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	if err != nil {
		return fmt.Sprintf("Windows: its SYSTEM registry file could not be read (%v); %s", err, way)
	}
	edits, found, err := hiveBootStart(b, services)
	if err != nil {
		return fmt.Sprintf("Windows: its SYSTEM registry file was not changed (%v); %s", err, way)
	}
	var missing []string
	for _, s := range services {
		if !found[s] {
			missing = append(missing, s)
		}
	}
	if len(missing) > 0 {
		return "Windows: it has no " + strings.Join(missing, ", ") + " driver, which its disk on the new host needs; " + way
	}
	for _, e := range edits {
		var v [4]byte
		binary.LittleEndian.PutUint32(v[:], e.Val)
		if _, err := f.WriteAt(v[:], e.At); err != nil {
			return fmt.Sprintf("Windows: its SYSTEM registry file could not be written (%v); %s", err, way)
		}
		say("Windows: %s set to 0 (starts with Windows)", e.What)
	}
	if err := f.Sync(); err != nil {
		return fmt.Sprintf("Windows: its SYSTEM registry file could not be written (%v); %s", err, way)
	}
	if len(edits) == 0 {
		return "Windows: its disk driver (" + strings.Join(services, ", ") + ") already starts with it"
	}
	return "Windows: its disk driver (" + strings.Join(services, ", ") + ") now starts with Windows, so it finds its " +
		"disk on the new VM's controller"
}

// winWrite merges the policy files found and writes the plan, each file
// through a temporary name and a rename, so a file is never half there.
func winWrite(root string, cards []winCard) (int, error) {
	gpDir, err := ciPath(root, "Windows/System32/GroupPolicy", true)
	if err != nil {
		return 0, err
	}
	read := func(rel string) ([]byte, bool, error) {
		p, err := ciPath(gpDir, rel, false)
		if err != nil {
			return nil, false, nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, false, err
		}
		_, kerr := ciPath(gpDir, rel+".envmap-before", false)
		return b, kerr == nil, nil
	}
	gpt, keptG, err := read("gpt.ini")
	if err != nil {
		return 0, err
	}
	scripts, keptS, err := read("Machine/Scripts/scripts.ini")
	if err != nil {
		return 0, err
	}
	plan, err := winCarryFiles(cards, gpt, scripts, keptG, keptS)
	if err != nil {
		return 0, err
	}
	names := make([]string, 0, len(plan.Files))
	for rel := range plan.Files {
		names = append(names, rel)
	}
	sort.Strings(names) // the backups (".envmap-before") before the files that replace them
	sort.SliceStable(names, func(a, b int) bool {
		return strings.HasSuffix(names[a], ".envmap-before") && !strings.HasSuffix(names[b], ".envmap-before")
	})
	for _, rel := range names {
		dir, err := ciPath(gpDir, filepath.Dir(rel), true)
		if err != nil {
			return 0, err
		}
		base := filepath.Base(rel)
		dst := filepath.Join(dir, base)
		if p, err := ciPath(dir, base, false); err == nil {
			dst = p // the name as Windows wrote it
		}
		tmp := filepath.Join(dir, ".envmap-"+base+".part")
		if err := os.WriteFile(tmp, plan.Files[rel], 0o644); err != nil {
			return 0, err
		}
		if err := os.Rename(tmp, dst); err != nil {
			os.Remove(tmp)
			return 0, err
		}
	}
	return len(names), nil
}

// ciPath finds rel under root whatever the case of each name (Windows does
// not mind it, Linux does: an older Windows has WINDOWS\system32). With make,
// a folder that is not there is made with the name given.
func ciPath(root, rel string, mk bool) (string, error) {
	cur := root
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == "" || part == "." {
			continue
		}
		ents, err := os.ReadDir(cur)
		if err != nil {
			return "", err
		}
		next := ""
		for _, e := range ents {
			if strings.EqualFold(e.Name(), part) {
				next = filepath.Join(cur, e.Name())
				break
			}
		}
		if next == "" {
			if !mk {
				return "", os.ErrNotExist
			}
			next = filepath.Join(cur, part)
			if err := os.Mkdir(next, 0o755); err != nil {
				return "", err
			}
		}
		cur = next
	}
	return cur, nil
}

// fveVolume: a BitLocker volume's first sector names "-FVE-FS-" where NTFS says "NTFS    ".
func fveVolume(dev string) bool {
	f, err := os.Open(dev)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 16)
	if _, err := f.ReadAt(b, 0); err != nil {
		return false
	}
	return bytes.Equal(b[3:11], []byte("-FVE-FS-"))
}

// hibernated: Windows writes "hibr" (or "HIBR") at the start of hiberfil.sys
// when it hibernates, and clears it once it has resumed.
func hibernated(root string) bool {
	p, err := ciPath(root, "hiberfil.sys", false)
	if err != nil {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 4)
	if _, err := f.Read(b); err != nil {
		return false
	}
	return strings.EqualFold(string(b), "hibr")
}
