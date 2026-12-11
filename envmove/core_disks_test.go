//go:build linux

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeDisk makes root/sys/block/<name> and root/dev/<name>: 2 MiB, numbered dev.
func fakeDisk(t *testing.T, root, name, dev string, data []byte) {
	t.Helper()
	sb := filepath.Join(root, "sys/block", name)
	if err := os.MkdirAll(sb, 0o755); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(root, "dev"), 0o755)
	os.WriteFile(filepath.Join(sb, "size"), []byte(fmt.Sprintf("%d\n", len(data)/512)), 0o644)
	os.WriteFile(filepath.Join(sb, "dev"), []byte(dev+"\n"), 0o644)
	if err := os.WriteFile(filepath.Join(root, "dev", name), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func fakePart(t *testing.T, root, disk, part string, n, start, size int, dev string) {
	pd := filepath.Join(root, "sys/block", disk, part)
	os.MkdirAll(pd, 0o755)
	for f, v := range map[string]string{"partition": fmt.Sprint(n), "start": fmt.Sprint(start), "size": fmt.Sprint(size), "dev": dev} {
		os.WriteFile(filepath.Join(pd, f), []byte(v+"\n"), 0o644)
	}
}

// runFptest runs the embedded core's fptest over root with plan; it returns
// what it printed and what it handed the Go side on its prints pipe.
func runFptest(t *testing.T, root, plan string) (string, string) {
	t.Helper()
	path, cleanup, err := coreExecutable()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	pf, err := os.CreateTemp(t.TempDir(), "plan")
	if err != nil {
		t.Fatal(err)
	}
	pf.WriteString(plan)
	pf.Seek(0, 0)
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	null, _ := os.Open(os.DevNull)
	defer null.Close()
	cmd := exec.Command(path, "fptest", root)
	cmd.Args[0] = "envmove-core"
	cmd.ExtraFiles = []*os.File{null, pf, null, pw} // fd 3, 4 (the plan), 5, 6 (prints)
	done := make(chan []byte, 1)
	go func() { b, _ := cmd.CombinedOutput(); done <- b }()
	var out []byte
	select {
	case out = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the frozen part's disk test did not end")
	}
	pw.Close()
	syscall.SetNonblock(int(pr.Fd()), true)
	b := make([]byte, 4096)
	n, _ := pr.Read(b)
	if n < 0 {
		n = 0
	}
	return string(out), string(b[:n])
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// A disk is found where it is after its first megabyte changed while frozen.
// Measured on a real Proxmox source on 9 December 2026: unmounting XFS that
// fills a whole 4 GiB disk rewrote that disk's first megabyte, the fingerprint
// taken while the system ran matched nothing any more, and after "Bring it
// back" the system thawed with its storage held. Until a device is let go of,
// nothing is looked for at all.
func TestDisksFoundAfterUnmount(t *testing.T) {
	root := t.TempDir()
	disk := random(2 << 20)
	before := sha256.Sum256(disk[:1<<20])
	copy(disk[:4096], random(4096)) // the unmount writes the superblock
	after := sha256.Sum256(disk[:1<<20])
	fakeDisk(t, root, "vdb", "253:7", disk)
	fakeDisk(t, root, "vdc", "253:9", random(2<<20)) // same size, other content
	fakeDisk(t, root, "vdd", "253:11", random(4<<20))
	fakePart(t, root, "vdd", "vdd1", 1, 2048, 4096, "253:12")
	part := random(4 << 20)
	os.WriteFile(filepath.Join(root, "dev/vdd"), part, 0o644)
	ph := sha256.Sum256(part[:1<<20])
	plan := fmt.Sprintf("leaf 8:16 vdb %d %x 0 0 0\nleaf 8:33 vdd %d %x 1 2048 4096\nprints 6\n",
		len(disk)/512, before, len(part)/512, ph)
	out, said := runFptest(t, root, plan)
	if !strings.Contains(out, "before: in place") {
		t.Errorf("before a let-go a disk was looked for instead of being where it was:\n%s", out)
	}
	if !strings.Contains(out, "refingerprint: 0") {
		t.Errorf("the fingerprints were not taken again:\n%s", out)
	}
	if !strings.Contains(out, "leaf 8:16 now 253:7") {
		t.Errorf("a disk whose first megabyte changed while frozen was not found:\n%s", out)
	}
	if !strings.Contains(out, "leaf 8:33 now 253:12") {
		t.Errorf("a partition was not found:\n%s", out)
	}
	if want := fmt.Sprintf("leaf 8:16 %x\n", after); !strings.Contains(said, want) {
		t.Errorf("the Go side was not told the new fingerprint: %q", said)
	}

	// two disks of one size that cannot be told apart: nothing is let go of
	os.WriteFile(filepath.Join(root, "dev/vdc"), disk, 0o644)
	out, _ = runFptest(t, root, plan)
	if !strings.Contains(out, "refingerprint: -22") || !strings.Contains(out, "cannot be told apart") {
		t.Errorf("two disks alike were not refused:\n%s", out)
	}
}

// leave() takes the fingerprints again right after holding the storage, marks
// the let-go before the first device goes, and release() places the disks
// through placeall, which leaves them where they were until then.
func TestDisksWired(t *testing.T) {
	src, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	c := string(src)
	body := func(sig string) string {
		i := strings.Index(c, sig)
		if i < 0 {
			t.Fatalf("%s is gone", sig)
		}
		j := strings.Index(c[i:], "\n}\n")
		return c[i : i+j]
	}
	leave := body("static int leave(")
	if !regexp.MustCompile(`unmountplain\(\) < 0 \|\| hold\(\) < 0 \|\| refingerprint\(\) < 0`).MatchString(leave) {
		t.Error("leave() does not take the fingerprints again once the storage is held")
	}
	if i, j := strings.Index(leave, "letgone = 1;"), strings.Index(leave, "letgo_timed("); i < 0 || j < 0 || i > j {
		t.Error("leave() does not mark the let-go before letting go")
	}
	if !strings.Contains(body("static long release("), "placeall()") {
		t.Error("release() does not place the disks through placeall")
	}
	if !regexp.MustCompile(`if \(!letgone\)\n\t+scpy\(l->now, l->was`).MatchString(body("static const char *placeall(")) {
		t.Error("placeall() looks for disks that were never let go of")
	}
	if !strings.Contains(body("static int hashdisk("), "0x4000") {
		t.Error("hashdisk() reads through the page cache")
	}
	snap, _ := os.ReadFile("snap.go")
	s := string(snap)
	if i, j := strings.Index(s, "plan.heard("), strings.Index(s, "plan.release()"); i < 0 || j < 0 || i > j {
		t.Error("the Go side does not hear the frozen part before its own way back")
	}
	if !strings.Contains(s, `"prints %d\n"`) {
		t.Error("the frozen part is not given the prints pipe")
	}
}

// The Go side's own way back (the frozen part died) finds every disk where it
// was until the frozen part said it let go, and takes its new fingerprints.
func TestHeardWayBack(t *testing.T) {
	l := &leaf{Was: "8:16", Disk: "nosuchdisk", DiskSectors: 123456789}
	p := &storagePlan{leaves: map[string]*leaf{"8:16": l}}
	done := make(chan error, 1)
	go func() { done <- p.release() }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("nothing was let go of, and still: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("nothing was let go of, and the disk was looked for (and not found)")
	}
	h := sha256.Sum256([]byte("x"))
	p.heard(fmt.Sprintf("leaf 8:16 %x\nletgo\nleaf 9:9 %x\n", h, h))
	if l.DiskHash != h || !p.letGone {
		t.Errorf("not heard: hash %x, let go %v", l.DiskHash, p.letGone)
	}
}
