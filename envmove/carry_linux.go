//go:build linux

package main

// The Linux half of F105 (carry.go): the probes that read the pages a kernel
// leaves out of its image, set before the freeze and taken away afterwards,
// on whichever machine the system then runs.

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// carrySplitPages sets the probes for the pages /proc/iomem shows split, and
// returns the lines for the frozen part and what takes the probes away again.
// No split page: nothing is set and nothing is said. A split page that cannot
// be read: the move stops here, before anything was frozen, because the system
// would arrive with records of its own missing.
func carrySplitPages() ([]byte, func(), error) {
	none := func() {}
	io, err := os.ReadFile("/proc/iomem")
	if err != nil {
		return nil, none, fmt.Errorf("memory: cannot read /proc/iomem: %w", err)
	}
	pfns := splitPages(string(io))
	if len(pfns) == 0 {
		return nil, none, nil
	}
	refuse := func(why string, a ...any) error {
		return fmt.Errorf("memory: %d page(s) of this system's memory are shared with the firmware's boot data, and its kernel "+
			"(before Linux 6.15) leaves such pages out of the memory image although they are in use; they could not be "+
			"read for the move (%s), so it would arrive with some of its kernel's own records missing. Move it powered "+
			"off instead; nothing was frozen", len(pfns), fmt.Sprintf(why, a...))
	}
	if len(pfns) > carryMaxPages {
		return nil, none, refuse("%d is more than the %d this engine carries", len(pfns), carryMaxPages)
	}
	syms, _, err := allSymbols()
	if err != nil {
		return nil, none, refuse("%v", err)
	}
	if _, ok := syms[carryFn]; !ok {
		return nil, none, refuse("the kernel lists no %s", carryFn)
	}
	k, err := openKernel(syms)
	if err != nil {
		return nil, none, refuse("%v", err)
	}
	pageOffset := k.pageOffset
	k.close()
	root, mounted, err := traceRoot()
	if err != nil {
		return nil, none, refuse("%v", err)
	}
	unmount := func() {
		if mounted {
			syscall.Unmount(root, 0)
		}
	}
	readme, _ := os.ReadFile(root + "/README")
	lines := carryProbes(pfns, pageOffset, strings.Contains(string(readme), "x8/16/32/64"))
	inst := root + "/instances/" + carryInstance
	dropCarryProbes(root) // what a move stopped outright left behind
	back := func() {
		os.WriteFile(inst+"/events/"+carryGroup+"/enable", []byte("0"), 0)
		os.Remove(inst) // an instance goes with rmdir, and its events with it
		dropCarryProbes(root)
		unmount()
	}
	if err := os.Mkdir(inst, 0o700); err != nil {
		back()
		return nil, none, refuse("a trace instance of its own: %v", err)
	}
	f, err := os.OpenFile(root+"/kprobe_events", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		back()
		return nil, none, refuse("kprobe_events: %v", err)
	}
	for _, l := range lines {
		// one command per write: the kernel reads a line at a time
		if _, err := f.Write([]byte(l + "\n")); err != nil {
			f.Close()
			back()
			return nil, none, refuse("the kernel refused a probe: %v", err)
		}
	}
	f.Close()
	if err := os.WriteFile(inst+"/events/"+carryGroup+"/enable", []byte("1"), 0); err != nil {
		back()
		return nil, none, refuse("the probes could not be switched on: %v", err)
	}
	plan := fmt.Sprintf("carrytrace %s/trace\n", inst)
	var at []string
	for _, p := range pfns {
		plan += fmt.Sprintf("carry %d\n", p)
		at = append(at, fmt.Sprintf("0x%x", p*framePage))
	}
	fmt.Printf("memory: %d page(s) in use share their place with the firmware's boot data (at %s); a kernel before Linux 6.15 "+
		"leaves such pages out of its memory image, so they are read when the image is taken and travel in it\n",
		len(pfns), strings.Join(at, ", "))
	return []byte(plan), back, nil
}

// traceRoot is where the kernel's tracing files are, mounted for the move if
// nothing has mounted them yet.
func traceRoot() (string, bool, error) {
	for _, d := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		if _, err := os.Stat(d + "/kprobe_events"); err == nil {
			return d, false, nil
		}
	}
	d := "/sys/kernel/tracing"
	if err := syscall.Mount("nodev", d, "tracefs", 0, ""); err == nil {
		if _, err := os.Stat(d + "/kprobe_events"); err == nil {
			return d, true, nil
		}
		syscall.Unmount(d, 0)
	}
	return "", false, errors.New("this kernel offers no probe events (kprobe_events)")
}

// dropCarryProbes takes away every probe of this engine's group.
func dropCarryProbes(root string) {
	b, err := os.ReadFile(root + "/kprobe_events")
	if err != nil {
		return
	}
	f, err := os.OpenFile(root+"/kprobe_events", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return
	}
	defer f.Close()
	for _, l := range strings.Split(string(b), "\n") {
		// "r:envmove/c0_0 swsusp_save a0=..." (some kernels write "r16:")
		name, _, _ := strings.Cut(l, " ")
		_, ev, ok := strings.Cut(name, ":")
		if ok && strings.HasPrefix(ev, carryGroup+"/") {
			f.Write([]byte("-:" + ev + "\n"))
		}
	}
}
