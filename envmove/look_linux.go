//go:build linux

package main

// "look": what this machine's devices are, as a receiver would find them.
//
// A receiver starts twice: the CD's own kernel first, then, after it has let
// go of every device, the moving system's kernel. The moving system keeps its
// disk controller through the move only if that controller is at the same
// place on the new machine, as the second kernel sees it. On the first real
// ESXi hosts it was not (28 November 2026: "the disk controller 15ad:07c0 the
// system keeps through the move is not at 0000:03:00.0 here"), and the lab,
// which has no ESXi, could not say why.
//
// So this role does what a receiver does and reports instead of receiving:
//
//	stage 1   the devices as the CD's kernel finds them
//	          then: let go of every device, start this same kernel afresh
//	stage 2   the devices as a kernel started that way finds them
//
// It writes to the console (a serial port that is a file, on ESXi) and waits.
// It touches no disk and brings up no network card.

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// lookLines is this machine's PCI devices, one line each: where, what, what
// it is driven by, and for a bridge the buses behind it.
func lookLines() []string {
	devs, _ := pciList()
	var out []string
	for _, d := range devs {
		rd := func(f string) string {
			b, _ := os.ReadFile(pciRoot + "/" + d.Addr + "/" + f)
			return strings.TrimPrefix(strings.TrimSpace(string(b)), "0x")
		}
		line := fmt.Sprintf("%s %s class %s", d.Addr, d.Live, rd("class"))
		if d.Driver != "" {
			line += " driver " + d.Driver
		}
		if c, err := os.ReadFile(pciRoot + "/" + d.Addr + "/config"); err == nil && len(c) > 0x1a && strings.HasPrefix(rd("class"), "0604") {
			line += fmt.Sprintf(" bridge to bus %02x-%02x", c[0x19], c[0x1a])
			if len(c) > 0x45 {
				line += fmt.Sprintf(" command %02x%02x", c[5], c[4])
			}
		}
		if p, err := os.ReadFile(pciRoot + "/" + d.Addr + "/power_state"); err == nil {
			line += " " + strings.TrimSpace(string(p))
		}
		out = append(out, line)
	}
	sort.Strings(out)
	return out
}

func lookSay(stage int, lines []string) {
	for _, l := range lines {
		fmt.Printf("envlook%d: %s\n", stage, l)
	}
}

// lookKernel is what the kernel itself said about buses and bridges.
func lookKernel() []string {
	k, err := readKmsg()
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(k, "\n") {
		low := strings.ToLower(line)
		if strings.Contains(low, "pci bridge to") || strings.Contains(low, "pciehp") || strings.Contains(low, "mmconfig") ||
			strings.Contains(low, "bus configuration") || strings.Contains(low, "acpi: rsdp") || strings.Contains(low, "pvscsi") ||
			strings.Contains(low, "pci host bridge to bus") || strings.Contains(low, "no bus number") {
			if i := strings.Index(line, ";"); i >= 0 {
				line = line[i+1:]
			}
			out = append(out, strings.TrimSpace(line))
		}
	}
	if len(out) > 80 {
		out = out[:80]
	}
	return out
}

func lookInit(cd string) {
	stage := 1
	if cmdlineArgs()["envmove.look"] == "2" {
		stage = 2
	}
	time.Sleep(2 * time.Second) // a slot that is brought up late has come up by now
	fmt.Printf("envlook%d: kernel %s, started with: %s\n", stage, release(), strings.TrimSpace(readFileString("/proc/cmdline")))
	lookSay(stage, lookLines())
	// the processor features this system was given: what a feature mask takes away is gone from here
	for _, l := range strings.Split(readFileString("/proc/cpuinfo"), "\n") {
		if strings.HasPrefix(l, "flags") {
			fmt.Printf("envlook%d: cpu %s\n", stage, strings.TrimSpace(l))
			break
		}
	}
	for _, l := range lookKernel() {
		fmt.Printf("envlook%d: kernel: %s\n", stage, l)
	}
	if stage == 2 {
		// once more a little later: what shows up after the first look is news too
		time.Sleep(8 * time.Second)
		fmt.Println("envlook2: ten seconds on:")
		lookSay(2, lookLines())
		fmt.Println("envlook2: END")
		halt()
	}
	// the next kernel and its two start-up images, taken off the CD before its controller is let go of
	var files []string
	for _, n := range []string{"vmlinuz", "initrd", "envboot.img"} {
		b, err := os.ReadFile(cd + "/boot/" + n)
		if err != nil {
			fmt.Printf("envlook1: END (cannot read %s from the CD: %v)\n", n, err)
			halt()
		}
		p := "/run/look-" + n
		if err := os.WriteFile(p, b, 0o600); err != nil {
			fmt.Printf("envlook1: END (%v)\n", err)
			halt()
		}
		files = append(files, p)
	}
	cmdline := "rdinit=/envmove envmove.role=boot envmove.look=2 kexec_load_disabled=0 console=tty0 console=ttyS0,115200 loglevel=6 panic=0"
	if rsdp := acpiRSDP(); rsdp != "" {
		cmdline += " acpi_rsdp=" + rsdp
	}
	here, _ := readMemmap()
	if os.Getenv("ENVLOOK_KEEP") == "" && cmdlineArgs()["envmove.lookkeep"] != "1" {
		if err := letGo(nil); err != nil {
			fmt.Printf("envlook1: letting go of the devices: %v\n", err)
		}
	}
	fmt.Println("envlook1: END, starting the same kernel afresh")
	time.Sleep(500 * time.Millisecond)
	if err := rekexec(formatMap(here), files[0], cmdline, files[1:], false); err != nil {
		fmt.Printf("envlook1: the kernel could not be started afresh: %v\n", err)
	}
	halt()
}

func readFileString(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}
