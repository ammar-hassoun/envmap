package main

// How a plain mount is put back after its disk went and came back, and what
// systemd calls it.
//
// F72 (10 December 2026): the frozen part mounted every plain mount again
// with MS_RDONLY at most and no options, so after a move between hypervisors,
// or a "Bring it back", a hardened /tmp or /var lost nosuid, nodev and
// noexec, /boot/efi lost umask=0077 and every file on it became readable by
// everybody, and a bind mount came back as its whole filesystem. The options
// are read from /proc/self/mountinfo, where the kernel splits them the way
// mount(2) takes them: the mount's own flags, and the filesystem's options.
//
// This file has no build tag: its tests run on any machine.

import (
	"fmt"
	"path"
	"strings"
)

// mount(2) flags, by number: the syscall package names them only on Linux.
const (
	msRdonly      = 1
	msNosuid      = 2
	msNodev       = 4
	msNoexec      = 8
	msSynchronous = 16
	msRemount     = 32
	msMandlock    = 64
	msDirsync     = 128
	msNoatime     = 1024
	msNodiratime  = 2048
	msBind        = 4096
	msRelatime    = 1 << 21
	msStrictatime = 1 << 24
	msLazytime    = 1 << 25
)

// The per-mount words mountinfo prints (show_mnt_opts) and the superblock
// words that are flags rather than the filesystem's own options (show_sb_opts).
var perMountFlags = map[string]uintptr{
	"ro": msRdonly, "nosuid": msNosuid, "nodev": msNodev, "noexec": msNoexec,
	"noatime": msNoatime, "nodiratime": msNodiratime, "relatime": msRelatime,
}
var superFlags = map[string]uintptr{
	"ro": msRdonly, "sync": msSynchronous, "dirsync": msDirsync,
	"mand": msMandlock, "lazytime": msLazytime,
}

// maxMountData is what the frozen part keeps of a filesystem's options
// (core.c, struct mnt). Longer options are not sent at all: cut, they would
// be other options.
const maxMountData = 1023

type mountRow struct {
	Root, Dir, Type, Source string
	Flags                   uintptr
	Data                    string
}

// unescapeMount undoes the octal escapes the kernel writes in its mount
// tables (\040 for a space, \011, \012, \134).
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctal(s[i+1]) && isOctal(s[i+2]) && isOctal(s[i+3]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }

// mountFlags turns mountinfo's two option lists into mount(2)'s flags and
// data. No atime word means strictatime: the kernel prints relatime and
// noatime, and nothing for the third.
func mountFlags(per, super string) (uintptr, string) {
	var fl uintptr
	atime := false
	for _, o := range strings.Split(per, ",") {
		if f, ok := perMountFlags[o]; ok {
			fl |= f
			atime = atime || o == "noatime" || o == "relatime"
		}
	}
	if !atime {
		fl |= msStrictatime
	}
	var keep []string
	for _, o := range strings.Split(super, ",") {
		if o == "" || o == "rw" {
			continue
		}
		if f, ok := superFlags[o]; ok {
			fl |= f
			continue
		}
		keep = append(keep, o)
	}
	return fl, strings.Join(keep, ",")
}

// parseMountinfo reads /proc/self/mountinfo:
// id parent major:minor root mountpoint options [optional…] - type source super
func parseMountinfo(text string) []mountRow {
	var rows []mountRow
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if sep < 0 || sep+2 >= len(f) {
			continue
		}
		super := ""
		if sep+3 < len(f) {
			super = f[sep+3]
		}
		fl, data := mountFlags(f[5], super)
		rows = append(rows, mountRow{
			Root: unescapeMount(f[3]), Dir: unescapeMount(f[4]),
			Type: f[sep+1], Source: unescapeMount(f[sep+2]),
			Flags: fl, Data: data,
		})
	}
	return rows
}

// optValue is the value of name=value in a comma list, or "".
func optValue(data, name string) string {
	for _, o := range strings.Split(data, ",") {
		if v, ok := strings.CutPrefix(o, name+"="); ok {
			return v
		}
	}
	return ""
}

// wholeMount: the mount shows its filesystem from the top, or a btrfs
// subvolume named in its own options (subvol= mounts it again as it was).
func wholeMount(r mountRow) bool {
	return r.Root == "/" || (r.Type == "btrfs" && optValue(r.Data, "subvol") == r.Root)
}

// bindSource says where a mount of part of a filesystem (a bind mount) can be
// bound from again: an earlier mount of the same device whose top holds that
// part. "" for a whole mount. ok is false when nothing earlier holds it: a
// mount made again from its device would show the whole filesystem there.
// devs[i] identifies row i's device ("" for none).
func bindSource(rows []mountRow, devs []string, i int) (string, bool) {
	r := rows[i]
	if wholeMount(r) {
		return "", true
	}
	for j := 0; j < i; j++ {
		q := rows[j]
		if devs[j] == "" || devs[j] != devs[i] || !wholeMount(q) {
			continue
		}
		rest, ok := strings.CutPrefix(r.Root, q.Root)
		if !ok || (q.Root != "/" && rest != "" && rest[0] != '/') {
			continue
		}
		if q.Root == "/" {
			rest = r.Root
		}
		return path.Join(q.Dir, rest), true
	}
	return "", false
}

// unitOfPath is systemd's unit name for a path (systemd-escape --path
// --suffix=…): slashes become dashes, and everything but letters, digits,
// ':', '_' and a '.' that does not lead is written \xNN.
func unitOfPath(p, suffix string) string {
	p = strings.Trim(path.Clean("/"+p), "/")
	if p == "" {
		return "-" + suffix
	}
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '/':
			b.WriteByte('-')
		case c == '.' && i == 0:
			fmt.Fprintf(&b, `\x%02x`, c)
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == ':', c == '_', c == '.':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String() + suffix
}

// udevInitialized is the CLOCK_MONOTONIC time in microseconds at which udev
// finished setting a device up (the "I:" line of /run/udev/data/b<maj>:<min>),
// or 0.
func udevInitialized(db string) uint64 {
	for _, line := range strings.Split(db, "\n") {
		if v, ok := strings.CutPrefix(line, "I:"); ok {
			var n uint64
			if _, err := fmt.Sscan(v, &n); err == nil {
				return n
			}
		}
	}
	return 0
}
