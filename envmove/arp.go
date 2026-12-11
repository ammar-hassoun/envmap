package main

import (
	"os"
	"strings"
	"time"
)

// NoNeighbour is how long a receiver may stay silent at the network's lowest
// level (no ARP reply) before the move says the two VMs cannot reach each
// other. A receiver's card answers within seconds of its start (9 s on ESXi
// 8.0.3, measured); its kernel's hand-over may take longer, and that wait
// keeps the full ten minutes.
var NoNeighbour = 3 * time.Minute

// arpSeen says whether this system's neighbour table holds a complete entry
// for ip: its card answered at least once.
func arpSeen(ip string) bool {
	b, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return true // cannot tell: never claim silence
	}
	return arpComplete(string(b), ip)
}

func arpComplete(table, ip string) bool {
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(l)
		// IP address, HW type, Flags, HW address, Mask, Device
		if len(f) >= 4 && f[0] == ip && f[2] != "0x0" && f[3] != "00:00:00:00:00:00" {
			return true
		}
	}
	return false
}
