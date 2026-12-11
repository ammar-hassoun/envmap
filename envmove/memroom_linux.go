//go:build linux

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// roomForImage makes sure the frozen system's image fits in free memory
// (memroom.go), while the disks still work: a move that holds the storage
// calls it before anything is held.
func roomForImage() error {
	os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0)
	total, free, used, err := memUse()
	if err != nil {
		return err
	}
	// as large as memory allows: the kernel caps it itself at what fits
	os.WriteFile("/sys/power/image_size", []byte(strconv.FormatUint(total*1024, 10)), 0o644)
	short := imageShortfall(total, free, used)
	if short > 0 {
		// cgroup v2's proactive reclaim, system-wide: it swaps out and writes back now, while it can
		if err := os.WriteFile("/sys/fs/cgroup/memory.reclaim", []byte(fmt.Sprintf("%dK", short+short/8)), 0o200); err != nil {
			fmt.Printf("memory: asking the kernel to reclaim %d MiB: %v\n", short>>10, err)
		}
		if total, free, used, err = memUse(); err != nil {
			return err
		}
		short = imageShortfall(total, free, used)
	}
	fmt.Printf("memory: %d MiB to copy while frozen, %d MiB free to copy it into\n", used>>10, free>>10)
	if short > 0 {
		return fmt.Errorf("this system uses %d MiB of its %d MiB, and a move between ESXi and Proxmox copies all of it "+
			"into free memory while its disks are held: %d MiB more must be free first (stop some of what runs in it, "+
			"or give it swap), or move it powered off; nothing was frozen", used>>10, total>>10, short>>10)
	}
	return nil
}

// memUse is all memory, free memory and what an image would copy (KiB): what
// is in use, and what the kernel reserved for itself at boot.
func memUse() (total, free, used uint64, err error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, _ := strconv.ParseUint(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			total = v
		case "MemFree:":
			free = v
		}
	}
	if total == 0 || free > total {
		return 0, 0, 0, fmt.Errorf("cannot read /proc/meminfo")
	}
	used = total - free
	if m, err := readMemmap(); err == nil {
		var ram uint64
		for _, r := range m {
			if r.Type == 1 {
				ram += (r.End - r.Start + 1) >> 10
			}
		}
		if ram > total {
			used += ram - total
		}
	}
	return total, free, used, nil
}
