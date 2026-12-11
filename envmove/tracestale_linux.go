//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// takeDownTrace stops and removes the write trace on /dev/name. A kernel of
// the 3.10 line removes only a trace that is not running, hence the stop.
func takeDownTrace(name string) error {
	f, err := os.OpenFile("/dev/"+name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), blkTraceStop, 0)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), blkTraceTeardown, 0); e != 0 {
		return e
	}
	return nil
}

// dropAbandonedTraces takes down every disk's write trace that no process
// reads: the come-back helper's last step, once this program has ended before
// the freeze, so the system is left as it was before the move.
func dropAbandonedTraces(say func(string)) {
	ens, _ := filepath.Glob("/sys/block/*/trace/enable")
	for _, en := range ens {
		b, err := os.ReadFile(en)
		if err != nil || strings.TrimSpace(string(b)) != "1" {
			continue
		}
		name := filepath.Base(filepath.Dir(filepath.Dir(en)))
		if who := traceReaders("/proc", name, os.Getpid()); len(who) > 0 {
			continue // somebody else's, and in use
		}
		if err := takeDownTrace(name); err != nil {
			say(fmt.Sprintf("disks: the write trace on %s that nobody reads could not be taken down (%v)", name, err))
			continue
		}
		say(fmt.Sprintf("disks: the write trace on %s that nobody reads any more is taken down", name))
	}
}
