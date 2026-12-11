package main

// Processors outside every scheduling domain, and why a move cannot stop them
// (found on a real host on 9 December 2026: AlmaLinux 10.2, 6.12.0-211, moved
// Proxmox to ESXi and then back).
//
// When a processor does not come back after a freeze (F27), the kernel's
// resume never reaches its last step, where the scheduling domains are built
// again. Brought online later by hand, the processor passes through a path
// that sees nothing changed (cpuset's own copy of the online processors never
// lost it), so no domain is built: /proc/schedstat shows none at all, the
// scheduler does not balance work onto that processor, and the deadline
// scheduler's books leave it alone in a domain that does not count its own
// server's bandwidth. Taking it down then reads as an overflow, and the kernel
// refuses ("Error taking CPU1 down: -16"), by hand and for the image alike:
// the system could not be moved again, and the kernel answered the image
// ioctl as if restored (F28, core.c whereabouts).
//
// A rebuild of the domains mends it (measured on the same system: both
// processors in one domain again, the books 104856 on each, CPU1 down and up
// by hand). The kernel rebuilds them when a cpuset partition changes, so the
// engine makes one for a moment and takes it away again; on cgroup v1 it
// switches the root cpuset's load balancing off and on. Before a freeze a
// processor in no domain is mended or refused, and after a processor is
// brought back by hand the domains are rebuilt at once.

import (
	"sort"
	"strconv"
	"strings"
)

// domainless lists the processors, of those given, that /proc/schedstat shows
// in no scheduling domain ("cpuN" lines, each followed by its "domainM" lines).
func domainless(schedstat string, cpus map[int]bool) []int {
	in := map[int]bool{}
	cur := -1
	for _, l := range strings.Split(schedstat, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		switch {
		case strings.HasPrefix(f[0], "cpu"):
			n, err := strconv.Atoi(f[0][3:])
			if err != nil {
				cur = -1
				continue
			}
			cur = n
		case strings.HasPrefix(f[0], "domain") && cur >= 0:
			in[cur] = true
		}
	}
	var out []int
	for c := range cpus {
		if !in[c] {
			out = append(out, c)
		}
	}
	sort.Ints(out)
	return out
}

// shouldBeInDomains is the set of online processors that belong in the
// scheduler's domains: those the root cpuset balances (its effective CPUs on
// cgroup v2; all online ones when that is unknown), less the ones isolated
// (isolcpus, an isolated partition), which have no domain by design. A single
// processor never has one either, so fewer than two means none.
func shouldBeInDomains(online, rootEffective, isolated string) map[int]bool {
	set := cpuList(online)
	if strings.TrimSpace(rootEffective) != "" {
		eff := cpuList(rootEffective)
		for c := range set {
			if !eff[c] {
				delete(set, c)
			}
		}
	}
	for c := range cpuList(isolated) {
		delete(set, c)
	}
	if len(set) < 2 {
		return map[int]bool{}
	}
	return set
}

// partitionCPU is the processor lent to the moment's partition: the highest
// of those the root cpuset balances, so the root keeps the others.
func partitionCPU(set map[int]bool) (int, bool) {
	best := -1
	for c := range set {
		if c > best {
			best = c
		}
	}
	return best, best >= 0 && len(set) >= 2
}

func cpuNames(cs []int) string {
	var s []string
	for _, c := range cs {
		s = append(s, "CPU"+strconv.Itoa(c))
	}
	return strings.Join(s, ", ")
}
