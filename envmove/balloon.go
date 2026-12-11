package main

// Proxmox's memory balloon on a kernel that crashes when it is taken down.
//
// Linux 6.11 changed virtio_pci to file each queue's record under the
// driver's own number for it while looking it up by the queue's index, which
// counts only the queues made (CVE-2026-64457). The balloon asks for inflate,
// deflate, then stats, free page hints and free page reporting, each only
// when both sides agreed to it (feature bits 1, 3 and 5); one left out before
// one made leaves an empty record where the lookup lands, and taking the
// device down follows it. Proxmox offers stats and reporting, never hints, so
// every Proxmox VM with its default balloon has the gap. Measured on 9
// December 2026 on AlmaLinux 10.2 (6.12): letting go of the device crashed
// the kernel, and so did the device freeze of a hibernation alone. A move
// does one or the other, so the sender refuses before anything is frozen.
// Fixed upstream in 6.12.96, 6.18.39 and 7.1.4 and every later series; a
// kernel numbered with Linux's own patch level carries the fixes up to it
// (Debian 13.8's 6.12.117, M021a, 10 December 2026). A distribution's own
// numbering (EL10's 6.12.0-211) is taken as affected: a refusal costs one
// restart, a crash costs the system. vmmove.balloon_trap is the same rule.

import (
	"fmt"
	"strings"
)

// balloonGap says whether a balloon with these negotiated features (sysfs's
// string of 0s and 1s, bit 0 first) left a queue out before one it made.
func balloonGap(features string) bool {
	bit := func(n int) bool { return len(features) > n && features[n] == '1' }
	stats, hint, report := bit(1), bit(3), bit(5)
	return (!stats && (hint || report)) || (!hint && report)
}

// kernelAtLeast compares a kernel release's first two numbers.
func kernelAtLeast(rel string, major, minor int) bool {
	var a, b int
	if n, _ := fmt.Sscanf(strings.TrimSpace(rel), "%d.%d", &a, &b); n != 2 {
		return false
	}
	return a > major || (a == major && b >= minor)
}

// balloonFixed is the first stable release of each series with the fix; a
// series not named from 6.11 to 7.1 ended without it.
var balloonFixed = map[[2]int]int{{6, 12}: 96, {6, 18}: 39, {7, 1}: 4}

// balloonAffected says whether a kernel release may have the gap.
func balloonAffected(rel string) bool {
	var a, b, c int
	n, _ := fmt.Sscanf(strings.TrimSpace(rel), "%d.%d.%d", &a, &b, &c)
	if n < 2 || !kernelAtLeast(rel, 6, 11) {
		return false
	}
	if n < 3 || c == 0 {
		return true // a distribution's own numbering says nothing about the fix
	}
	if a > 7 || (a == 7 && b > 1) {
		return false
	}
	f, ok := balloonFixed[[2]int{a, b}]
	return !ok || c < f
}

// balloonRefusal is the sender's refusal, or "", for these balloons.
func balloonRefusal(release string, features []string) string {
	if !balloonAffected(release) {
		return ""
	}
	for _, f := range features {
		if balloonGap(strings.TrimSpace(f)) {
			return "this kernel crashes when its memory balloon (virtio_balloon) is taken down, and a move takes it " +
				"down as the system is frozen (Linux 6.11 and later, CVE-2026-64457): switch the VM's balloon device " +
				"off and restart it once, or move it powered off"
		}
	}
	return ""
}

// receiverSkips says which devices a receiver leaves without a driver: the
// virtio memory balloon. A receiver has no use for it, and it lets go of every
// device before the next kernel starts (letGo), which on Linux 6.11 to 6.12.95
// crashes in the balloon's removal (CVE-2026-64457, balloon.go): the receiver
// CD's own pinned kernel, 6.12.51, stopped there on a new Proxmox VM with the
// default balloon (Debian 13.8 moved between Proxmox clusters, M021b, 10
// December 2026: "BUG: kernel NULL pointer dereference" in vp_del_vq under
// virtballoon_remove, read off its screen). A device without a driver is
// taken away without touching its queues.
func receiverSkips(modalias string) bool {
	return strings.HasPrefix(modalias, "virtio:d00000005v")
}
