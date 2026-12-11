package main

// F100 (CentOS 7, 10 December 2026): the move's set-up lets its transfer card
// through the guest's firewall (app/vmmove.py, let_through), and those rules
// stayed: the moved system carried "accept everything on ens192", "on eth0"
// and "on ens224" from three moves, and the next card VMware or the kernel
// gave one of those names would have been open to everything. The set-up
// writes the commands that take each of its rules away again to fwUndo; they
// run here when the move ends, wherever the system then runs (on the new
// machine, or here after a thaw), because only this program is sure to run
// there: a guest EnvMap cannot sign in to after the move (one that came from
// Proxmox to ESXi) is never reached by EnvMap's own clean-up. A rule the
// guest had already was never added, so it is not taken away.

import (
	"fmt"
	"os"
	"strings"
)

var fwUndo = "/run/envmove.fw"

func fwBack(run runner) []string {
	b, err := os.ReadFile(fwUndo)
	if err != nil {
		return nil
	}
	var cmds []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			cmds = append(cmds, l)
		}
	}
	failed := 0
	var why string
	for _, c := range cmds {
		if o, err := run("sh", "-c", c); err != nil {
			failed++
			if why == "" {
				why = strings.TrimSpace(c)
				if f := firstLine(o); f != "" {
					why += ": " + f
				}
			}
		}
	}
	os.Remove(fwUndo)
	switch {
	case len(cmds) == 0:
		return nil
	case failed == 0:
		return []string{fmt.Sprintf("firewall: the %d rule(s) the move added for its transfer card taken out of this system's firewall", len(cmds))}
	default:
		return []string{fmt.Sprintf("firewall: %d of the %d rule(s) the move added for its transfer card could not be taken out of this system's firewall (%s); "+
			"they name only the move's card and addresses: look for them with iptables -S INPUT, nft -a list ruleset and firewall-cmd --zone=trusted --list-all", failed, len(cmds), why)}
	}
}
