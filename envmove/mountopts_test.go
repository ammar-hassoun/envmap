package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Lines read from the lab's guests on 10 December 2026 (AlmaLinux 10 on
// PVE-A, Ubuntu 24.04 on PVE-C), plus the shapes nobody had there: a mount
// point with a space, a hardened /tmp, btrfs subvolumes and bind mounts.
const mountinfoLab = `35 72 8:18 / /boot rw,relatime shared:73 - xfs /dev/sdb2 rw,seclabel,attr2,inode64,logbufs=8,logbsize=32k,noquota
53 35 8:17 / /boot/efi rw,relatime shared:79 - vfat /dev/sdb1 rw,fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=winnt,errors=remount-ro
60 1 8:33 / /tmp rw,nosuid,nodev,noexec,relatime shared:80 master:1 - ext4 /dev/sdc1 rw
61 1 8:49 / /mnt/my\040disk ro,noatime shared:81 - ext4 /dev/sdd1 ro,errors=remount-ro,data=ordered
62 1 8:65 / /data rw shared:82 - ext4 /dev/sde1 rw,lazytime
63 1 8:65 /www /srv/www rw,nosuid shared:83 - ext4 /dev/sde1 rw,lazytime
64 1 0:40 /@/home /home rw,relatime shared:84 - btrfs /dev/sdf2 rw,space_cache=v2,subvolid=257,subvol=/@/home
65 1 0:40 /@/home/pub /srv/pub rw,relatime shared:85 - btrfs /dev/sdf2 rw,space_cache=v2,subvolid=257,subvol=/@/home
66 1 8:97 /x /orphan rw,relatime shared:86 - ext4 /dev/sdg1 rw
`

func TestMountinfoOptions(t *testing.T) {
	rows := parseMountinfo(mountinfoLab)
	if len(rows) != 9 {
		t.Fatalf("%d rows, want 9", len(rows))
	}
	want := []struct {
		dir   string
		flags uintptr
		data  string
	}{
		{"/boot", msRelatime, "seclabel,attr2,inode64,logbufs=8,logbsize=32k,noquota"},
		{"/boot/efi", msRelatime, "fmask=0077,dmask=0077,codepage=437,iocharset=ascii,shortname=winnt,errors=remount-ro"},
		{"/tmp", msNosuid | msNodev | msNoexec | msRelatime, ""},
		{"/mnt/my disk", msRdonly | msNoatime, "errors=remount-ro,data=ordered"},
		{"/data", msStrictatime | msLazytime, ""},
		{"/srv/www", msNosuid | msStrictatime | msLazytime, ""},
		{"/home", msRelatime, "space_cache=v2,subvolid=257,subvol=/@/home"},
	}
	for i, w := range want {
		r := rows[i]
		if r.Dir != w.dir || r.Flags != w.flags || r.Data != w.data {
			t.Errorf("row %d: %q flags %#x data %q; want %q %#x %q", i, r.Dir, r.Flags, r.Data, w.dir, w.flags, w.data)
		}
	}
	if rows[3].Source != "/dev/sdd1" || rows[3].Type != "ext4" || rows[5].Root != "/www" {
		t.Errorf("source/type/root misread: %+v %+v", rows[3], rows[5])
	}
}

func TestBindSource(t *testing.T) {
	rows := parseMountinfo(mountinfoLab)
	devs := []string{"8:18", "8:17", "8:33", "8:49", "8:65", "8:65", "8:82", "8:82", "8:97"}
	cases := map[int]struct {
		src string
		ok  bool
	}{
		0: {"", true},          // whole
		4: {"", true},          // whole
		5: {"/data/www", true}, // a part of /data's filesystem
		6: {"", true},          // a btrfs subvolume named in its options: whole
		7: {"/home/pub", true}, // a part of that subvolume
		8: {"", false},         // a part of a filesystem mounted whole nowhere
	}
	for i, w := range cases {
		src, ok := bindSource(rows, devs, i)
		if src != w.src || ok != w.ok {
			t.Errorf("%s: %q %v, want %q %v", rows[i].Dir, src, ok, w.src, w.ok)
		}
	}
	// a sibling whose name begins with the subvolume's is not inside it
	r := append([]mountRow(nil), rows[:8]...)
	r[7].Root = "/@/home2"
	if src, ok := bindSource(r, devs[:8], 7); ok {
		t.Errorf("/@/home2 taken for a part of /@/home: %q", src)
	}
}

func TestUnitOfPath(t *testing.T) {
	for p, want := range map[string]string{
		"/":              "-.mount",
		"/boot/efi":      "boot-efi.mount",
		"/boot/efi/":     "boot-efi.mount",
		"/var/lib/my-db": `var-lib-my\x2ddb.mount`,
		"/mnt/my disk":   `mnt-my\x20disk.mount`,
		"/.hidden/a.b":   `\x2ehidden-a.b.mount`,
		"/srv/a:b_c":     "srv-a:b_c.mount",
	} {
		if got := unitOfPath(p, ".mount"); got != want {
			t.Errorf("%q: %q, want %q", p, got, want)
		}
	}
	if got := unitOfPath("/dev/sdb2", ".device"); got != "dev-sdb2.device" {
		t.Errorf("device unit %q", got)
	}
}

func TestUdevInitialized(t *testing.T) {
	db := "S:disk/by-uuid/0c47\nI:30436652801\nE:ID_FS_TYPE=ext4\nG:systemd\n"
	if n := udevInitialized(db); n != 30436652801 {
		t.Errorf("%d", n)
	}
	if n := udevInitialized(""); n != 0 {
		t.Errorf("empty: %d", n)
	}
}

func src(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The frozen part and the Go side put a plain mount back with its own flags,
// options and bind source (F72); the plan carries them.
func TestPlainMountsGoBackAsTheyWere(t *testing.T) {
	core := src(t, "core/core.c")
	for what, re := range map[string]string{
		"mountopt is read into the last mount": `seq\(w, "mountopt"\) && P\.nmounts > 0\) \{\s+struct mnt \*m = &P\.mounts\[P\.nmounts - 1\];\s+m->opts = 1;\s+m->flags = pnum\(field\(&s\)\);`,
		"the flags are the mount's own":        `long fl = m->opts \? \(long\)m->flags : 0;`,
		"a bind is bound from its source":      `if \(m->bind\[0\]\) \{\s+r = sys6\(NR_mount, \(long\)m->bind, \(long\)m->dir, 0, MS_BIND, 0, 0\);`,
		"a bind gets its flags back":           `MS_REMOUNT \| MS_BIND \| fl`,
		"the device mount carries the options": `r = sys6\(NR_mount, \(long\)dev, \(long\)m->dir, \(long\)m->type, fl, m->data\[0\] \? \(long\)m->data : 0, 0\);`,
		"refused options are retried without":  `if \(r == -EINVAL && m->data\[0\]\) \{\s+r = sys6\(NR_mount, \(long\)dev, \(long\)m->dir, \(long\)m->type, fl, 0, 0\);`,
	} {
		if !regexp.MustCompile(re).MatchString(core) {
			t.Errorf("core.c: %s", what)
		}
	}
	if regexp.MustCompile(`NR_mount, \(long\)dev, \(long\)m->dir, \(long\)m->type, m->ro \? 1 : 0`).MatchString(core) {
		t.Error("core.c still mounts with MS_RDONLY at most")
	}
	if !regexp.MustCompile(`"mount %s %s %d %s\\n", m\.Was, m\.Type, ro, m\.Dir\)[\s\S]{0,300}"mountopt %d %s %s\\n", m\.Flags, data, m\.Bind\)`).MatchString(src(t, "core.go")) {
		t.Error("core.go: the plan does not carry each mount's flags, options and bind source")
	}
	dm := src(t, "dm.go")
	for what, re := range map[string]string{
		"planStorage reads mountinfo":         `os\.ReadFile\("/proc/self/mountinfo"\)\s+rows := parseMountinfo`,
		"each mount keeps its flags and data": `plainMount\{Was: d, Dir: r\.Dir, Type: r\.Type, ReadOnly: r\.Flags&msRdonly != 0, Flags: r\.Flags, Data: r\.Data\}`,
		"a bind with no source is refused":    `src, ok := bindSource\(rows, devs, i\)\s+if !ok \{\s+return nil,`,
		"the Go way back mounts the same way": `said, err := m\.mountAgain\("/dev/" \+ filepath\.Base\(b\)\)`,
		"mountAgain carries the options":      `syscall\.Mount\(dev, m\.Dir, m\.Type, fl, m\.Data\)`,
	} {
		if !regexp.MustCompile(re).MatchString(dm) {
			t.Errorf("dm.go: %s", what)
		}
	}
}

// systemd's mount units are held from the plan to the end of the move, and
// only this process's masks are lifted (F71).
func TestMountUnitsHeld(t *testing.T) {
	snap := src(t, "snap.go")
	if !regexp.MustCompile(`if plan, err = planStorage\(keep\); err != nil \{\s+return err\s+\}[\s\S]{0,200}letGoHold, herr := holdMounts\(plan\.mounts\)\s+if herr != nil \{\s+return herr\s+\}\s+defer func\(\) \{\s+gone := plan\.letGone \|\| arrivedElsewhere\s+letGoHold\(gone\)`).MatchString(snap) {
		t.Error("snap.go: the mount units are not held right after the plan, until the move is over")
	}
	h := src(t, "sdhold_linux.go")
	for what, re := range map[string]string{
		"the mask outranks /etc":                   `heldDir  = "/run/systemd/system\.control"`,
		"a mask is a link to /dev/null":            `os\.Symlink\("/dev/null", p\)`,
		"somebody else's file is left alone":       `if _, err := os\.Lstat\(p\); err == nil \{\s+return nil`,
		"the list is written before the reload":    `h\.made = append\(h\.made, p\)\s+// [^\n]*\n\s+os\.WriteFile\(heldList`,
		"every unit must read as masked":           `if st := unitProp\(systemctl, unitOfPath\(d, "\.mount"\), "LoadState"\); st != "masked" \{\s+if i == len\(heldDirs\)-1 \{\s+h\.lift\(\)\s+return nil, holdRefusal`,
		"systemd 219 gets its own directory last":  `var heldDirs = \[\]string\{heldDir, "/run/systemd/system"\}`,
		"a left list names only those directories": `for _, d := range heldDirs \{\s+if filepath\.Dir\(line\) == d \{\s+return line`,
		"only own masks pointing at /dev/null go":  `for _, p := range h\.made \{\s+if t, err := os\.Readlink\(p\); err == nil && t == "/dev/null" \{\s+os\.Remove\(p\)`,
		"the wait is for devices set up since":     `udevInitialized\(string\(db\)\) <= h\.t0`,
		"and systemd follows them there":           `if unitProp\(systemctl, u, "SysFSPath"\) != sys`,
		"a missing mount is started":               `systemctl\("start", u\)`,
		"masks an earlier engine left are lifted":  `dropStaleHolds\(\)\s+h := &mountHold`,
	} {
		if !regexp.MustCompile(re).MatchString(h) {
			t.Errorf("sdhold_linux.go: %s", what)
		}
	}
	if strings.Contains(h, "/etc/systemd") {
		t.Error("sdhold_linux.go writes under /etc: a mask must not outlive a restart")
	}
}
