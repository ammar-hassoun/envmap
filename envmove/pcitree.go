package main

// Which devices a move must leave attached: plain logic, tested on any system.

import "strings"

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
// of any make holds nothing a move must carry over.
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
	if strings.HasPrefix(strings.TrimPrefix(strings.TrimSpace(class), "0x"), "03") {
		return "a display controller"
	}
	return ""
}

