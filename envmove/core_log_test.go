//go:build linux

package main

import (
	"os"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The frozen part's lines never wait on its log. Measured on a real Proxmox
// host on 9 December 2026: the log (on tmpfs) had a page in swap on the held
// storage, and the first line after the image waited for good, until the
// guest's watchdog reset it. Here the log is a pipe that takes no more bytes,
// which waits the same way.
func TestLogAside(t *testing.T) {
	path, cleanup, err := coreExecutable()
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	var logp, gate, said [2]int
	for _, p := range []*[2]int{&logp, &gate, &said} {
		if err := syscall.Pipe2(p[:], syscall.O_CLOEXEC); err != nil {
			t.Fatal(err)
		}
	}
	// fill the log: one more byte would wait
	syscall.SetNonblock(logp[1], true)
	for {
		if _, err := syscall.Write(logp[1], make([]byte, 4096)); err != nil {
			break
		}
	}
	syscall.SetNonblock(logp[1], false)
	null, _ := os.Open(os.DevNull)
	defer null.Close()
	files := []uintptr{null.Fd(), uintptr(logp[1]), uintptr(logp[1]), null.Fd(), null.Fd(), uintptr(gate[0]), uintptr(said[1])}
	pid, err := syscall.ForkExec(path, []string{"envmove-core", "logtest"}, &syscall.ProcAttr{Files: files})
	syscall.Close(logp[1])
	syscall.Close(gate[0])
	syscall.Close(said[1])
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Kill(pid, syscall.SIGKILL)
	ok := make(chan bool, 1)
	go func() {
		b := make([]byte, 1)
		n, _ := syscall.Read(said[0], b)
		ok <- n == 1
	}()
	select {
	case got := <-ok:
		if !got {
			t.Fatal("the frozen part ended without saying its lines")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a line waited on the log: it was not set aside")
	}
	// make room, let it put the log back, and read what it said
	syscall.SetNonblock(logp[0], true)
	buf := make([]byte, 1<<16)
	for {
		if n, err := syscall.Read(logp[0], buf); err != nil || n <= 0 {
			break
		}
	}
	syscall.SetNonblock(logp[0], false)
	syscall.Write(gate[1], []byte("g"))
	var out []byte
	for {
		n, err := syscall.Read(logp[0], buf)
		if n <= 0 || err != nil {
			break
		}
		out = append(out, buf[:n]...)
	}
	var st syscall.WaitStatus
	syscall.Wait4(pid, &st, 0, nil)
	if got := string(out); !strings.Contains(got, "aside: one\naside: two\nback: three\n") {
		t.Errorf("the log after it came back: %q", got)
	}
}

// The real path does what logtest does: the log is set aside as soon as the
// system is frozen, and comes back on every way the storage is running again.
func TestLogAsideWired(t *testing.T) {
	b, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	body := func(sig string) string {
		i := strings.Index(src, sig)
		if i < 0 {
			t.Fatalf("%s not found", sig)
		}
		j := strings.Index(src[i:], "\n}\n")
		return src[i : i+j]
	}
	if !regexp.MustCompile(`SNAP_FREEZE, 0\);\n\tif \(r < 0\) \{\n[^}]*\}\n\tlogaside\(\);`).MatchString(body("static int leave(")) {
		t.Error("leave() does not set the log aside right after the freeze")
	}
	if !strings.Contains(body("static long hold("), "storageheld = 1;") {
		t.Error("hold() does not mark the storage held")
	}
	if !strings.Contains(body("static long release("), "storageheld = 0;") {
		t.Error("release() does not mark the storage running again")
	}
	if !regexp.MustCompile(`\n\tlogback\(\);$`).MatchString(body("static void back(")) {
		t.Error("back() does not bring the log back at its end")
	}
	// on arrival the log stays aside until the thaw, after the old copy is told
	if strings.Contains(body("static long release("), "logback()") {
		t.Error("release() brings the log back while the disks may still be being reset")
	}
	if !strings.Contains(body("static long unfreeze("), "logback();") {
		t.Error("unfreeze() does not bring the log back")
	}
}
