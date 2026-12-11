package main

// Which drivers the moving system's own receiver gets (F65).
//
// The receiver initramfs is built by the moving system's own tool, and the
// tool decides what goes in. dracut 049 (AlmaLinux 8, 10 December 2026) takes
// --add-drivers as one list for dracut-install, which stops at the first name
// it cannot install as a file, and dracut still exits 0: virtio_pci is built
// into that kernel, so virtio_net and everything after it was left out, the
// receiver on Proxmox found no network card, and the sender waited ten minutes
// for a receiver that could never answer. initramfs-tools follows the system's
// own MODULES= setting, and with MODULES=dep it keeps only this machine's
// drivers, which on ESXi are not Proxmox's. So: only the names this kernel has
// as files are asked for, the image is listed afterwards and every one of them
// must be in it, and the generic receiver is told which network drivers the
// next kernel will have, so it refuses at once, saying why, when its own card
// needs another.

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"
)

// rxNetDrivers are the drivers of the network cards ESXi and Proxmox give a
// VM; the receiver needs the one its transfer card uses.
var rxNetDrivers = []string{"vmxnet3", "virtio_net", "e1000", "e1000e"}

// netsKey carries those of them the next kernel will have, to the generic
// receiver, which takes it off the command line.
const netsKey = "envmove.nets="

// modName is a module's name as the kernel compares it: the file's name without
// .ko and its compression, with dashes as underscores.
func modName(p string) string {
	b := path.Base(strings.TrimSpace(p))
	i := strings.Index(b, ".ko")
	if i <= 0 {
		return ""
	}
	return strings.ReplaceAll(b[:i], "-", "_")
}

// kernelModules reads modules.dep (the modules this kernel has as files) and
// modules.builtin (the ones compiled into it).
func kernelModules(dep, builtin string) (files, inKernel map[string]bool) {
	files, inKernel = map[string]bool{}, map[string]bool{}
	for _, line := range strings.Split(dep, "\n") {
		f, _, ok := strings.Cut(line, ":")
		if n := modName(f); ok && n != "" {
			files[n] = true
		}
	}
	for _, line := range strings.Split(builtin, "\n") {
		if n := modName(line); n != "" {
			inKernel[n] = true
		}
	}
	return files, inKernel
}

// rxPlan splits the wanted drivers into those to put in the image (this kernel
// has them as files), those it has built in (nothing to add), and those it
// does not have at all.
func rxPlan(want []string, files, inKernel map[string]bool) (add, builtIn, lacking []string) {
	for _, w := range want {
		n := strings.ReplaceAll(w, "-", "_")
		switch {
		case files[n]:
			add = append(add, n)
		case inKernel[n]:
			builtIn = append(builtIn, n)
		default:
			lacking = append(lacking, n)
		}
	}
	return add, builtIn, lacking
}

// imageModules are the modules an initramfs listing names (lsinitrd's long
// lines or lsinitramfs's paths: the last field of each line).
func imageModules(listing string) map[string]bool {
	got := map[string]bool{}
	for _, line := range strings.Split(listing, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		last := f[len(f)-1]
		if strings.Contains(last, "/modules/") || strings.HasPrefix(last, "lib/modules/") {
			if n := modName(last); n != "" {
				got[n] = true
			}
		}
	}
	return got
}

// missingFrom are the names of add that the image does not hold.
func missingFrom(add []string, img map[string]bool) []string {
	var out []string
	for _, n := range add {
		if !img[n] {
			out = append(out, n)
		}
	}
	return out
}

// netsWord is the command-line word naming the network drivers the next
// kernel will have: in its image or built into it. "" when it has none.
func netsWord(img map[string]bool, builtIn []string) string {
	have := map[string]bool{}
	for _, n := range builtIn {
		have[n] = true
	}
	var nets []string
	for _, n := range rxNetDrivers {
		if img[n] || have[n] {
			nets = append(nets, n)
		}
	}
	if len(nets) == 0 {
		return ""
	}
	return netsKey + strings.Join(nets, ",")
}

// takeNets takes the word off a command line: the drivers it names, whether it
// was there at all (an older sender gives none, and is not judged), and the rest.
func takeNets(cmdline string) (nets []string, given bool, rest string) {
	var keep []string
	for _, f := range strings.Fields(cmdline) {
		v, ok := strings.CutPrefix(f, netsKey)
		if !ok {
			keep = append(keep, f)
			continue
		}
		given = true
		for _, n := range strings.Split(v, ",") {
			if n != "" {
				nets = append(nets, n)
			}
		}
	}
	return nets, given, strings.Join(keep, " ")
}

// netRefusal is the generic receiver's reason to refuse a hand-over whose
// kernel has no driver for the card the receiver uses; "" when it has one, or
// when the sender said nothing (given false) or the card's driver is unknown.
func netRefusal(driver string, nets []string, given bool) string {
	driver = strings.ReplaceAll(driver, "-", "_")
	if !given || driver == "" {
		return ""
	}
	for _, n := range nets {
		if n == driver {
			return ""
		}
	}
	have := "none of them"
	if len(nets) > 0 {
		s := append([]string(nil), nets...)
		sort.Strings(s)
		have = strings.Join(s, ", ")
	}
	return "kernel: this machine's transfer card needs " + driver + ", and the moving system's own receiver has " +
		"no such driver (it has " + have + "): install its kernel's " + driver + " module, or move the VM powered off"
}

// handRefused is the generic receiver's reason for refusing a hand-over.
type handRefused string

func (h handRefused) Error() string { return string(h) }

// handOverStop decides whether the sender stops handing its kernel over after
// a try that failed: nil to try again. A refusal with a reason stops at once,
// since trying again hands over the same kernel, and its line is the one the
// portal reads the reason from (vmmove.refusal).
func handOverStop(err error, heard bool, waited time.Duration, ip string) (stop error, line string) {
	var why handRefused
	if errors.As(err, &why) {
		return fmt.Errorf("the receiver refuses this system: %s; nothing was frozen", string(why)), "receiver: " + string(why)
	}
	if !heard && waited > NoNeighbour {
		return fmt.Errorf("the receiver's card never answered on the transfer network in %.0f s (no ARP reply "+
			"from %s): the two VMs are not on one network, or a switch between them drops one side's frames "+
			"(a port group carrying a nested hypervisor's guests needs promiscuous mode and forged transmits)",
			waited.Seconds(), ip), ""
	}
	if waited > 10*time.Minute {
		return err, ""
	}
	return nil, ""
}
