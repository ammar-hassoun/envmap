package main

// Which devices a move must leave attached: plain logic, tested on any system.

import (
	"sort"
	"strings"
)

// isPCIAddr says whether a path part is a PCI address, 0000:00:15.0.
func isPCIAddr(s string) bool {
	return len(s) == 12 && s[4] == ':' && s[7] == ':' && s[10] == '.'
}

// stays is every device that must not be detached because of the ones kept:
// the kept devices themselves and every bridge on the way to them. `paths`
// holds each device's place in the PCI tree (its sysfs path). Detaching a
// bridge detaches everything behind it: on VMware the disk controller sits
// behind one (00:15.0, bus 03), and a "let go" that took the bridge took the
// controller the system keeps, with its root filesystem (first seen on real
// ESXi 8.0.3 hosts, 29 November 2026; the lab's machines had no bridge there).
func stays(keep []string, paths map[string]string) map[string]bool {
	out := map[string]bool{}
	for _, k := range keep {
		out[k] = true
		for _, part := range strings.Split(paths[k], "/") {
			if isPCIAddr(part) {
				out[part] = true
			}
		}
	}
	return out
}

// neverDetached says why a device is left attached whatever the move, or "".
// VMware's display driver (vmwgfx) and its VMCI driver (vmw_vmci) take the
// kernel down when their device is removed (NULL pointers in vmw_du_cleanup
// and qp_guest_endpoint_destroy, AlmaLinux 10.2 on ESXi 8.0.3, 29 November
// 2026; the lab's emulated machines never loaded either). A display controller
// of any make holds nothing a move must carry over; one whose driver is not
// known to let go of its device safely stays, the others go like any device.
//
// They went before 9 December 2026 (F33), because a display left attached is
// not left alone: the kernel's own restore writes the configuration saved at
// the freeze into whatever device is at its slot on arrival, and nothing a
// program does stops it. Proxmox's display, kept from Proxmox to ESXi, had
// its settings written into VMware's AGP bridge, which ESXi has at the same
// slot (00:01.0), and that bridge's settings, saved on ESXi, came back into
// Proxmox's display on the way back: its frame buffer was no longer mapped,
// the driver kept copying the screen there, and every copy trapped into the
// hypervisor, about 20 seconds a screen. The arrival crawled for an hour and
// was brought back. Let go of before the freeze, nothing of it is saved, and
// the new machine's own display is found on arrival, with its own addresses.
func neverDetached(class, driver string) string {
	switch driver {
	case "vmwgfx":
		return "VMware's display driver cannot be unloaded safely"
	case "vmw_vmci":
		// Never, not even when nothing holds it: taking the device away runs
		// the driver's queue-pair cleanup, which crashed the kernel (a NULL
		// pointer in qp_guest_endpoint_destroy) on real ESXi 8.0.3 hosts on
		// 29 November 2026, once with the device let go of and once when the
		// driver was unloaded; six other moves got through by luck.
		return "VMware's VMCI driver cannot be detached safely"
	}
	if detachableDisplays[driver] {
		return ""
	}
	if strings.HasPrefix(strings.TrimPrefix(strings.TrimSpace(class), "0x"), "03") {
		return "a display controller"
	}
	return ""
}

// detachableDisplays are QEMU's display adapters, whose drivers let go of
// their device as of any hot-unplugged one: Proxmox's Default and Standard VGA
// (bochs-drm), VirtIO-GPU (virtio-pci), SPICE (qxl) and Cirrus (cirrus, named
// cirrus-qemu after Linux 6.12). core.c's display() names the same.
var detachableDisplays = map[string]bool{"bochs-drm": true, "virtio-pci": true, "qxl": true, "cirrus": true, "cirrus-qemu": true}

// comeBackPlan says where the kernel must look again to find the devices
// that were let go of. `where` is every device's place in the tree, its path
// under /sys/devices (pci0000:00/0000:00:1e.0/0000:05:02.0/0000:07:1a.0),
// taken before anything left; `only`, when not empty, is the one device
// wanted back. For each device no longer there it names the deepest bus
// still there on the device's way down, deepest first, and says whether the
// whole tree must be looked at too: for a device on a root bus, or one whose
// bridges all left with it. core.c's comeback does the same while frozen.
//
// It was the whole tree every time. A whole-tree rescan sizes the bridge
// windows again for every device it finds without addresses, and a bridge
// behind one that says it passes on whatever nothing else claims
// ("subtractive decode": QEMU's i82801b11, 00:1e.0 on Proxmox's q35 machines)
// is then given a window from the root's, which QEMU's bridge does not pass
// on. The device's registers read as zeros there (virtio_net: "device uses
// modern interface but does not have VIRTIO_F_VERSION_1"): the transfer card
// did not come back after the image and the move was undone, and the bridge
// kept that window, so the next card added on that bus failed the same way
// (real Proxmox VE 9.3 host, 9 December 2026). Looked for on its own bus, a
// device gets addresses inside the windows already there, where it was.
func comeBackPlan(where []string, only string, present, busThere func(string) bool) (buses []string, whole bool) {
	depth := map[string]int{}
	for _, w := range where {
		parts := strings.Split(strings.Trim(w, "/"), "/")
		addr := parts[len(parts)-1]
		if len(parts) < 2 || !strings.HasPrefix(parts[0], "pci") || (only != "" && addr != only) || present(addr) {
			continue
		}
		found := false
		// parts[j] sits on bus parts[j][:7], which is there while parts[j-1] is;
		// a path this does not read (a domain behind another, Intel VMD) finds
		// nothing, and the whole tree is looked at, as before
		for j := len(parts) - 1; j >= 2 && isPCIAddr(parts[j]); j-- {
			if bus := parts[j][:7]; busThere(bus) {
				depth[bus] = j
				found = true
				break
			}
		}
		if !found {
			whole = true
		}
	}
	for b := range depth {
		buses = append(buses, b)
	}
	sort.Slice(buses, func(i, k int) bool {
		if depth[buses[i]] != depth[buses[k]] {
			return depth[buses[i]] > depth[buses[k]]
		}
		return buses[i] < buses[k]
	})
	return buses, whole
}
