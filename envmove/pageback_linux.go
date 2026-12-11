//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

const (
	debugFS      = "/sys/kernel/debug"
	unpoisonFile = debugFS + "/hwpoison/unpoison-pfn"
)

// pageBack returns what gives one page back into use, through the kernel's own
// memory-fault injector (hwpoison_inject, its unpoison-pfn file in debugfs),
// and what puts the injector and debugfs back as they were found: loaded and
// mounted only for the moment they are needed.
func pageBack() (func(uint64) error, func()) {
	mounted, loaded := false, false
	if _, err := os.Stat(unpoisonFile); err != nil {
		if b, _ := os.ReadFile("/proc/mounts"); !strings.Contains(string(b), " "+debugFS+" debugfs ") {
			mounted = syscall.Mount("debugfs", debugFS, "debugfs", 0, "") == nil
		}
		if _, err := os.Stat(unpoisonFile); err != nil {
			loaded = modprobeCmd("-q", "hwpoison_inject").Run() == nil
		}
	}
	done := func() {
		if loaded {
			unloadOnly("hwpoison_inject")
		}
		if mounted {
			syscall.Unmount(debugFS, 0)
		}
	}
	if _, err := os.Stat(unpoisonFile); err != nil {
		return func(uint64) error {
			return errors.New("this kernel has no way to give a page back (no hwpoison_inject)")
		}, done
	}
	return func(a uint64) error {
		return os.WriteFile(unpoisonFile, []byte(fmt.Sprintf("%#x", a/page)), 0o200)
	}, done
}
