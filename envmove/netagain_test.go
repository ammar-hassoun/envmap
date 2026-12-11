package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A stand-in system for netagain.go: a /sys tree, and ip, ifquery, ifup and
// ifdown acting on it. "Its manager" reacts to an "add" written to a card's
// uevent the way Debian's ifupdown-hotplug does, for the stanzas marked so.
type fakeLink struct {
	up      bool
	vlan    int
	card    string
	addrs   []string // "192.168.250.32/24" or "dyn 10.0.0.9/24"
	routes4 []string
	routes6 []string
}

type stanza struct {
	hotplug bool
	addrs   []string
	routes4 []string
}

type netSys struct {
	t        *testing.T
	sys      string
	links    map[string]*fakeLink
	stanzas  map[string]stanza
	ifupdown bool
	ran      []string
}

func newNetSys(t *testing.T) *netSys {
	return &netSys{t: t, sys: t.TempDir(), links: map[string]*fakeLink{}, stanzas: map[string]stanza{}}
}

func (f *netSys) add(name string, l *fakeLink) {
	f.links[name] = l
	d := filepath.Join(f.sys, "class/net", name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		f.t.Fatal(err)
	}
	os.WriteFile(d+"/uevent", []byte(""), 0o644)
	if l.card != "" {
		os.Symlink("../"+name, filepath.Join(f.sys, "class/net", l.card, "upper_"+name))
	}
}

func (f *netSys) drop(name string) {
	delete(f.links, name)
	os.RemoveAll(filepath.Join(f.sys, "class/net", name))
	for n, l := range f.links {
		if l.card == name {
			f.drop(n) // a VLAN goes with its card
		}
	}
}

func (f *netSys) setMaster(name, master string) {
	p := filepath.Join(f.sys, "class/net", name, "master")
	os.Remove(p)
	if master != "" {
		os.Symlink("../"+master, p)
	}
}

func (f *netSys) apply(name string, s stanza) {
	l := f.links[name]
	l.up, l.addrs, l.routes4 = true, append([]string{}, s.addrs...), append([]string{}, s.routes4...)
}

// manager: what the system does with the uevents written since it last looked
func (f *netSys) manager(time.Duration) {
	for name := range f.links {
		p := filepath.Join(f.sys, "class/net", name, "uevent")
		if b, _ := os.ReadFile(p); string(b) == "add" {
			os.WriteFile(p, nil, 0o644)
			if s, ok := f.stanzas[name]; ok && s.hotplug {
				f.apply(name, s)
			}
		}
	}
}

func (f *netSys) run(name string, args ...string) (string, error) {
	cmd := name + " " + strings.Join(args, " ")
	f.ran = append(f.ran, cmd)
	no := errors.New("exit status 1")
	link := func(n string) (*fakeLink, error) {
		if l, ok := f.links[n]; ok {
			return l, nil
		}
		return nil, no
	}
	switch {
	case cmd == "ip -V":
		return "ip utility, iproute2-6.15.0", nil
	case name == "ip" && len(args) == 6 && args[0] == "-d" && args[2] == "link":
		l, err := link(args[5])
		if err != nil {
			return "", err
		}
		if l.vlan > 0 {
			return fmt.Sprintf("7: %s@%s: <UP> mtu 1500\\    vlan protocol 802.1Q id %d <REORDER_HDR>", args[5], l.card, l.vlan), nil
		}
		return "5: " + args[5] + ": <UP> mtu 1500\\    bridge_slave state forwarding", nil
	case name == "ip" && len(args) == 5 && args[0] == "-o" && args[1] == "link":
		l, err := link(args[4])
		if err != nil {
			return "", err
		}
		flags := "BROADCAST,MULTICAST"
		if l.up {
			flags += ",UP,LOWER_UP"
		}
		return "5: " + args[4] + ": <" + flags + "> mtu 1500", nil
	case name == "ip" && len(args) == 7 && args[1] == "addr":
		l, err := link(args[4])
		if err != nil {
			return "", err
		}
		var out []string
		for _, a := range l.addrs {
			fam, dyn := "inet", ""
			if strings.HasPrefix(a, "dyn ") {
				a, dyn = strings.TrimPrefix(a, "dyn "), " dynamic"
			}
			if strings.Contains(a, ":") {
				fam = "inet6"
			}
			out = append(out, "5: "+args[4]+"    "+fam+" "+a+" scope global"+dyn+" "+args[4]+`\       valid_lft forever`)
		}
		return strings.Join(out, "\n"), nil
	case name == "ip" && len(args) == 7 && args[1] == "route" && args[2] == "show":
		l, err := link(args[6])
		if err != nil {
			return "", err
		}
		r := l.routes4
		if args[0] == "-6" {
			r = l.routes6
		}
		// what the kernel adds itself, which is never given back
		extra := []string{"local 10.0.0.1 table local proto kernel scope host src 10.0.0.1"}
		return strings.Join(append(append([]string{}, r...), extra...), "\n"), nil
	case name == "ip" && len(args) >= 4 && args[0] == "link" && args[1] == "add":
		// ip link add link CARD name NAME type vlan protocol P id N
		var id int
		fmt.Sscanf(args[len(args)-1], "%d", &id)
		f.add(args[5], &fakeLink{vlan: id, card: args[3]})
		return "", nil
	case name == "ip" && len(args) == 5 && args[0] == "link" && args[1] == "set" && args[4] == "up":
		l, err := link(args[3])
		if err != nil {
			return "", err
		}
		l.up = true
		return "", nil
	case name == "ip" && len(args) == 6 && args[0] == "link" && args[4] == "master":
		f.setMaster(args[3], args[5])
		return "", nil
	case name == "ip" && args[0] == "addr" && args[1] == "add":
		l, err := link(args[4])
		if err != nil {
			return "", err
		}
		l.addrs = append(l.addrs, args[2])
		return "", nil
	case name == "ip" && len(args) > 3 && args[1] == "route" && args[2] == "add":
		dev := args[len(args)-1]
		l, err := link(dev)
		if err != nil {
			return "", err
		}
		route := strings.Join(args[3:len(args)-2], " ")
		if args[0] == "-6" {
			l.routes6 = append(l.routes6, route)
		} else {
			l.routes4 = append(l.routes4, route)
		}
		return "", nil
	case name == "ifquery" && !f.ifupdown:
		return "", errors.New("exec: \"ifquery\": executable file not found in $PATH")
	case cmd == "ifquery --version":
		return "ifup version 0.8.44", nil
	case name == "ifquery":
		if _, ok := f.stanzas[args[0]]; ok {
			return "address: x", nil
		}
		return "ifquery: unknown interface " + args[0], no
	case name == "ifdown":
		return "", nil
	case name == "ifup":
		s, ok := f.stanzas[args[0]]
		if !ok {
			return "", no
		}
		f.apply(args[0], s)
		return "", nil
	}
	f.t.Fatalf("the stand-in does not know %q", cmd)
	return "", nil
}

func moved(names ...string) []netID {
	var out []netID
	for _, n := range names {
		out = append(out, netID{Name: n})
	}
	return out
}

// arrive: the card comes back bare under its name, its VLANs gone, out of its bridge
func (f *netSys) arrive(card string) {
	f.drop(card)
	f.add(card, &fakeLink{})
	f.setMaster(card, "")
}

func joined(lines []string) string { return strings.Join(lines, "\n") }

// M021c: Debian 13's allow-hotplug stanza is brought up again by the
// announcement alone, by the system's own tools.
func TestNetAgainHotplug(t *testing.T) {
	f := newNetSys(t)
	st := stanza{hotplug: true, addrs: []string{"192.168.250.32/24"}, routes4: []string{"default via 192.168.250.1 onlink"}}
	f.stanzas["ens18"] = st
	f.add("ens18", &fakeLink{})
	f.apply("ens18", st)
	before := netBefore(f.sys, moved("ens18"), f.run)
	if len(before) != 1 || !inList(before[0].Addrs, "192.168.250.32/24") || len(before[0].Routes) != 1 || !before[0].Up {
		t.Fatalf("recorded %+v", before)
	}
	f.arrive("ens18")
	f.ifupdown = true
	got := joined(netAgain(f.sys, moved("ens18"), before, f.run, f.manager, 2*time.Second))
	if !strings.Contains(got, "ens18 announced to the system again") {
		t.Errorf("no announcement:\n%s", got)
	}
	if strings.Contains(got, "given back") || strings.Contains(got, "ifupdown set") || strings.Contains(got, "NOTE") {
		t.Errorf("the system's own tools should have done it:\n%s", got)
	}
	if !inList(f.links["ens18"].addrs, "192.168.250.32/24") {
		t.Error("ens18 is bare")
	}
}

// An "auto" stanza: ifupdown's hotplug does not answer; ifdown --force and
// ifup do (measured on Debian 13.8, 10 December 2026).
func TestNetAgainIfupdownAuto(t *testing.T) {
	f := newNetSys(t)
	st := stanza{addrs: []string{"192.168.250.32/24"}, routes4: []string{"default via 192.168.250.1 onlink"}}
	f.stanzas["ens18"] = st
	f.add("ens18", &fakeLink{})
	f.apply("ens18", st)
	f.ifupdown = true
	before := netBefore(f.sys, moved("ens18"), f.run)
	f.arrive("ens18")
	got := joined(netAgain(f.sys, moved("ens18"), before, f.run, f.manager, 2*time.Second))
	if !strings.Contains(got, "ifupdown set ens18 up again") || strings.Contains(got, "given back") || strings.Contains(got, "NOTE") {
		t.Errorf("ifupdown should have set it up:\n%s", got)
	}
	if !strings.Contains(strings.Join(f.ran, "\n"), "ifdown --force ens18\nifup ens18") {
		t.Errorf("ifdown --force before ifup:\n%s", strings.Join(f.ran, "\n"))
	}
}

// Set up by hand, nothing to set it up again: a bridge port, a VLAN on the
// card with its address and a route, given back from the record.
func TestNetAgainByHand(t *testing.T) {
	f := newNetSys(t)
	f.add("br0", &fakeLink{up: true, addrs: []string{"192.168.250.32/24"}})
	f.add("ens18", &fakeLink{up: true})
	f.setMaster("ens18", "br0")
	f.add("ens18.77", &fakeLink{up: true, vlan: 77, card: "ens18", addrs: []string{"10.77.0.5/24", "2001:db8:77::5/64"},
		routes4: []string{"10.88.0.0/16 via 10.77.0.1", "10.77.0.0/24 proto kernel scope link src 10.77.0.5"},
		routes6: []string{"2001:db8:88::/48 via 2001:db8:77::1 metric 1024 pref medium", "default via fe80::1 proto ra metric 1024 expires 1790sec pref medium"}})
	before := netBefore(f.sys, moved("ens18"), f.run)
	if len(before) != 2 || before[0].Master != "br0" || before[1].VLAN != 77 || len(before[1].Routes) != 2 {
		t.Fatalf("recorded %+v", before)
	}
	f.arrive("ens18")
	if _, ok := f.links["ens18.77"]; ok {
		t.Fatal("the stand-in must take the VLAN with its card")
	}
	got := joined(netAgain(f.sys, moved("ens18"), before, f.run, f.manager, time.Second))
	if strings.Contains(got, "NOTE") {
		t.Errorf("everything could be given back:\n%s", got)
	}
	v := f.links["ens18.77"]
	if v == nil || !v.up || !inList(v.addrs, "10.77.0.5/24") || !inList(v.addrs, "2001:db8:77::5/64") ||
		!inList(v.routes4, "10.88.0.0/16 via 10.77.0.1") || !inList(v.routes6, "2001:db8:88::/48 via 2001:db8:77::1 metric 1024 pref medium") {
		t.Errorf("the VLAN is not as it was: %+v\n%s", v, got)
	}
	if l, _ := os.Readlink(filepath.Join(f.sys, "class/net/ens18/master")); filepath.Base(l) != "br0" || !f.links["ens18"].up {
		t.Errorf("ens18 is not back in br0 and up:\n%s", got)
	}
	for _, r := range v.routes4 {
		if strings.Contains(r, "proto kernel") {
			t.Error("a route the kernel makes was written by hand")
		}
	}
}

// A lease is its client's: never written by hand, and said when it is missing.
func TestNetAgainLease(t *testing.T) {
	f := newNetSys(t)
	f.add("ens18", &fakeLink{up: true, addrs: []string{"dyn 10.0.0.9/24"}, routes4: []string{"default via 10.0.0.1 proto dhcp src 10.0.0.9 metric 100"}})
	before := netBefore(f.sys, moved("ens18"), f.run)
	if len(before[0].Addrs) != 0 || !inList(before[0].Dynamic, "4") || len(before[0].Routes) != 0 {
		t.Fatalf("recorded %+v", before)
	}
	f.arrive("ens18")
	got := joined(netAgain(f.sys, moved("ens18"), before, f.run, f.manager, time.Second))
	if !strings.Contains(got, "NOTE network: ens18 is still without") || !strings.Contains(got, "an IPv4 address from its lease") {
		t.Errorf("a missing lease must be said:\n%s", got)
	}
	if len(f.links["ens18"].addrs) != 0 {
		t.Error("a leased address was written by hand")
	}
}

func TestOwnRoute(t *testing.T) {
	for line, want := range map[string]string{
		"default via 192.168.250.1 onlink":                                       "default via 192.168.250.1 onlink",
		"192.168.250.0/24 proto kernel scope link src 192.168.250.32":            "",
		"default via fe80::1 proto ra metric 1024 expires 1790sec pref medium":   "",
		"default via 10.0.0.1 proto dhcp src 10.0.0.9 metric 100":                "",
		"local 192.168.250.32 table local proto kernel scope host":               "",
		"broadcast 192.168.250.255 table local proto kernel scope link":          "",
		"10.9.0.0/16 via 192.168.250.9 linkdown":                                 "10.9.0.0/16 via 192.168.250.9",
		"10.8.0.0/16 via 192.168.250.8 table 100":                                "10.8.0.0/16 via 192.168.250.8 table 100",
		"2001:db8::/48 via 2001:db8:1::1 metric 1024 expires 300sec pref medium": "2001:db8::/48 via 2001:db8:1::1 metric 1024 pref medium",
	} {
		if got := ownRoute(line); got != want {
			t.Errorf("ownRoute(%q) = %q, want %q", line, got, want)
		}
	}
}

// Recorded before anything is let go of; handed back after the answerer and
// waited for before the engine ends.
func TestNetAgainWired(t *testing.T) {
	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`movedCards = movingCards\(cards\(\), id\)\n\tmovedNet = netBefore\("/sys", movedCards, sysRun\)`).Match(b) {
		t.Error("snap.go: the moved cards' set-up is not recorded with them")
	}
	if !regexp.MustCompile(`(?s)func afterArrival\(\) \{.*startPCIHP\(\).*cardsBack := netBack\(\).*<-cardsBack\n(\t[^\n]*\n)?\}`).Match(b) {
		t.Error("snap.go: afterArrival does not hand the cards back after the answerer and wait for it")
	}
}
