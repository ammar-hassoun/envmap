package main

import (
	"net"
	"testing"
)

func cidr(t *testing.T, s string) *net.IPNet {
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	n.IP = ip
	return n
}

// F46: the guest gave the transfer card its own address first; the move's
// address is the one facing the receiver.
func TestCardAddrFacesTheReceiver(t *testing.T) {
	nets := []*net.IPNet{cidr(t, "192.168.250.33/24"), cidr(t, "169.254.85.53/30")}
	ip, mask, ok := cardAddr(nets, net.ParseIP("169.254.85.54"))
	if !ok || ip != [4]byte{169, 254, 85, 53} || mask != [4]byte{255, 255, 255, 252} {
		t.Fatalf("got %v %v %v, want 169.254.85.53/30", ip, mask, ok)
	}
}

func TestCardAddrFallsBackToTheFirst(t *testing.T) {
	// a routed transfer network: the receiver is in no network of the card
	nets := []*net.IPNet{cidr(t, "fe80::1/64"), cidr(t, "10.20.0.5/24"), cidr(t, "10.30.0.5/24")}
	ip, mask, ok := cardAddr(nets, net.ParseIP("10.99.0.7"))
	if !ok || ip != [4]byte{10, 20, 0, 5} || mask != [4]byte{255, 255, 255, 0} {
		t.Fatalf("got %v %v %v, want 10.20.0.5/24", ip, mask, ok)
	}
	if _, _, ok := cardAddr([]*net.IPNet{cidr(t, "fe80::1/64")}, nil); ok {
		t.Fatal("a card with only IPv6 has no address for the move")
	}
}
