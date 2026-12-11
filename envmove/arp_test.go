package main

import "testing"

// The receiver's card answering at all is what tells "still starting" from
// "not on one network" (9 December 2026).
func TestArpComplete(t *testing.T) {
	table := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"169.254.217.234  0x1         0x0         00:00:00:00:00:00     *        ens26\n" +
		"192.168.250.1    0x1         0x2         00:0c:29:44:1d:ac     *        ens18\n"
	if arpComplete(table, "169.254.217.234") {
		t.Fatal("an incomplete entry (no reply) counted as an answer")
	}
	if !arpComplete(table, "192.168.250.1") {
		t.Fatal("a complete entry not seen")
	}
	if arpComplete(table, "10.0.0.9") {
		t.Fatal("an address with no entry counted as an answer")
	}
	if arpComplete(table, "169.254.217.23") {
		t.Fatal("a prefix of an address matched")
	}
}
