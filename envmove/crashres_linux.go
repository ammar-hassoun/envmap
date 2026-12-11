//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const (
	crashSizeFile   = "/sys/kernel/kexec_crash_size"
	crashLoadedFile = "/sys/kernel/kexec_crash_loaded"
	sysKexecLoad    = 246 // x86-64
	sysKexecFile    = 320
	kexecFileUnload = 0x1
	kexecFileCrash  = 0x2
	kexecOnCrash    = 0x1
)

// crashOutOfTheWay cuts the crash kernel's reservation so that it holds no
// page of gaps (crashres.go), with the crash kernel unloaded while it is cut.
// It returns what loads the crash kernel again, for once the pages given back
// are out of use; on a refusal it has loaded it again itself.
func crashOutOfTheWay(gaps []region) (func(), error) {
	none := func() {}
	iomem, err := os.ReadFile("/proc/iomem")
	if err != nil {
		return none, nil
	}
	before := crashRegionsIn(string(iomem))
	b, _ := os.ReadFile(crashSizeFile)
	reported, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	size, need, err := crashShrink(before, reported, spansOf(gaps))
	if err != nil {
		return none, fmt.Errorf("kdump: %v; restart the system with a smaller or no crashkernel= reservation, or move it powered off", err)
	}
	if !need {
		return none, nil
	}
	loaded := readTrim(crashLoadedFile) == "1"
	if loaded {
		if err := unloadCrash(); err != nil {
			return none, fmt.Errorf("kdump: the crash kernel's reservation holds memory the receiver does not have, and the crash kernel could not be unloaded to cut it (%v); stop the kdump service and move again", err)
		}
	}
	werr := os.WriteFile(crashSizeFile, []byte(strconv.FormatUint(size, 10)), 0o200)
	iomem, _ = os.ReadFile("/proc/iomem")
	after := crashRegionsIn(string(iomem))
	if werr == nil {
		if _, still, _ := crashShrink(after, size, spansOf(gaps)); still {
			werr = errors.New("the kernel kept it whole")
		}
	}
	reload := none
	if loaded {
		reload = reloadCrash
	}
	if werr != nil {
		reload()
		return none, fmt.Errorf("kdump: the crash kernel's reservation holds memory the receiver does not have and could not be cut (%v); stop the kdump service and move again", werr)
	}
	fmt.Println(crashSaid(before, after, spansOf(gaps), size))
	return reload, nil
}

// unloadCrash unloads the crash kernel, however it was loaded.
func unloadCrash() error {
	_, _, e1 := syscall.Syscall6(sysKexecFile, ^uintptr(0), ^uintptr(0), 0, 0, kexecFileUnload|kexecFileCrash, 0)
	if readTrim(crashLoadedFile) == "0" {
		return nil
	}
	_, _, e2 := syscall.Syscall6(sysKexecLoad, 0, 0, 0, kexecOnCrash, 0, 0)
	if readTrim(crashLoadedFile) == "0" {
		return nil
	}
	return fmt.Errorf("kexec_file_load: %v, kexec_load: %v", e1, e2)
}

// reloadCrash has the system's own kdump service load the crash kernel again,
// into the reservation as it now is, and says when it did not.
func reloadCrash() {
	for _, unit := range []string{"kdump.service", "kdump-tools.service"} {
		if _, err := systemctl("is-active", "--quiet", unit); err != nil {
			continue
		}
		out, err := systemctl("restart", unit)
		if err == nil && readTrim(crashLoadedFile) == "1" {
			fmt.Printf("kdump: the crash kernel is loaded again (%s)\n", unit)
			return
		}
		fmt.Printf("kdump: the crash kernel could not be loaded again in the smaller reservation (%s: %s); kdump is off until it is\n", unit, lastLine(out))
		return
	}
	fmt.Println("kdump: the crash kernel was unloaded to cut its reservation and no kdump service is running to load it again; kdump is off until it is")
}
