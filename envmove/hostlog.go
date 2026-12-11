package main

// The arrival's lines, in the VM's own log on a VMware host.
//
// EnvMap reads the engine's lines on the new VM through the guest's tools.
// On ESXi that needs a sign-in in the guest, and a system that came from
// Proxmox gave EnvMap none: after a move from Proxmox to ESXi (M022a, 10
// December 2026) the move's log said nothing of what the engine did on
// arrival, so a card it could not set up again would have gone unsaid.
// VMware Tools' "log" call writes a line into the VM's own log beside its
// files ("Guest: envmove: ..." in vmware.log, seen on ESXi 8.0.3 that day),
// and EnvMap reads that file through the host's file service with no
// sign-in in the guest (moveside.Esxi.host_log).

import (
	"regexp"
	"strings"
)

// hostLogMark begins each line the engine writes there.
const hostLogMark = "envmove: "

// arrivalKinds are the lines EnvMap shows after an arrival (vmmove.ARRIVAL_LINES).
var arrivalKinds = regexp.MustCompile(`disks: |memory: |OLD COPY|ARRIVED|network: |firewall: |devices: .*(CD|disc)`)

// arrivalLines picks those lines out of the engine's log, the last 40.
func arrivalLines(log string) []string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if l = strings.TrimSpace(l); l != "" && arrivalKinds.MatchString(l) {
			out = append(out, l)
		}
	}
	if len(out) > 40 {
		out = out[len(out)-40:]
	}
	return out
}

// toHostLog writes them into the VM's log through VMware Tools, and says how
// many went. A line is cut where the host's log would cut it.
func toHostLog(lines []string, run runner) int {
	n := 0
	for _, l := range lines {
		if len(l) > 900 {
			l = l[:900]
		}
		if _, err := run("vmware-rpctool", "log "+hostLogMark+l); err == nil {
			n++
		}
	}
	return n
}
