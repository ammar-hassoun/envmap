//go:build linux

package main

import (
	"io"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// After outputTo, fds 1 and 2 stay this program's own: the frozen part is
// started with them as its output. Without heldStd the collector closed them,
// the next connection took fd 1, and the frozen part's log went into it (a
// real ESXi host, 9 December 2026). Run in a child, which owns its output.
func TestOutputKeepsStdFds(t *testing.T) {
	if os.Getenv("ENVMOVE_HELDSTD_CHILD") == "1" {
		if err := outputTo(io.Discard); err != nil {
			os.Exit(3)
		}
		for i := 0; i < 5; i++ {
			runtime.GC()
			time.Sleep(20 * time.Millisecond)
		}
		f, err := os.Open(os.DevNull)
		if err != nil {
			os.Exit(4)
		}
		if f.Fd() <= 2 {
			os.Exit(5) // fd 1 or 2 was closed and handed out again
		}
		for _, fd := range []int{1, 2} {
			if _, err := fcntlGetfd(fd); err != nil {
				os.Exit(6)
			}
		}
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run", "^TestOutputKeepsStdFds$")
	cmd.Env = append(os.Environ(), "ENVMOVE_HELDSTD_CHILD=1")
	err := cmd.Run()
	if e, ok := err.(*exec.ExitError); ok {
		t.Fatalf("fds 1 and 2 did not survive the switch of output (child exit %d)", e.ExitCode())
	} else if err != nil {
		t.Fatal(err)
	}
}

func fcntlGetfd(fd int) (int, error) {
	r, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}
