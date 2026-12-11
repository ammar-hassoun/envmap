package main

// The moved cards, handed back to the system that owns them.
//
// Measured on 10 December 2026 (M021c, Debian 13.8 moved between Proxmox
// clusters): the system arrived and its card ens18 had no address. The
// engine lets go of every card before the image, the kernel finds the new
// machine's card on arrival as eth0, and core.c gives it its old name while
// the system, udev included, is still frozen. So what udev reads after the
// thaw is "remove ens18", "add eth0", "move eth0 to ens18". Debian's ifupdown
// brings a card up on "add" by the name in that event (ifupdown-hotplug starts
// ifup@<name>), systemd stops ifup@ens18 when ens18 goes away, and nothing
// answers "move": the card stayed bare. Writing "add" to the card's uevent
// once it has its name again is the event it would have had at boot; by hand
// on that system it brought back the address, the default route and
// ifup@ens18. udev sends "add" for every device at boot (udevadm trigger), so
// NetworkManager, systemd-networkd and wicked take it for what it is.
//
// ifupdown's "auto" stanza has no hotplug answer (ifup -a at boot is what
// brings it up), and ifupdown still has the card as configured after it went
// away: "ifup ens18" says "already configured" and does nothing (measured on
// the same system). For a stanza still bare after the announcement the engine
// does what ifupdown does at a replug: ifdown --force, then ifup.
//
// What no tool of the system puts back (an address or a route added by hand,
// a VLAN made with ip link, a port taken out of its bridge or bond) is put
// back from what the card had before the freeze, and the move's log says so.
// A VLAN on a card is deleted by the kernel with the card, so it is recorded
// with it. A DHCP lease (a "dynamic" address, a "proto dhcp" route) or a
// router's advertisement is its client's: counted as back when the card has
// an address of that family again, never written by hand.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// netThing is one interface whose set-up rides on a moved card: the card, or
// a VLAN made on it.
type netThing struct {
	Name    string
	Card    string // the moved card a VLAN is made on; "" for the card itself
	VLAN    int    // the VLAN's number
	Proto   string // the VLAN's protocol, 802.1Q or 802.1ad
	Master  string // the bridge or bond it was a port of
	Up      bool
	Addrs   []string // static global addresses, CIDR
	Dynamic []string // families ("4", "6") that had an address from a lease or an advertisement
	Routes  []string // "4 <route>" or "6 <route>", as ip shows it for the device, without dev
}

// runner runs a program of the system and returns what it printed.
type runner func(name string, args ...string) (string, error)

func sysRun(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

// movedNet is what the moved cards had before the freeze (snap.go).
var movedNet []netThing

var vlanOf = regexp.MustCompile(`\bvlan protocol (802\.1[Qq]|802\.1ad) id (\d+)\b`)

// netBefore records the moved cards and the VLANs on them. Nothing when the
// system has no ip program: the announcement still goes out.
func netBefore(sys string, moved []netID, run runner) []netThing {
	if _, err := run("ip", "-V"); err != nil {
		return nil
	}
	var out []netThing
	for _, c := range moved {
		t := netThing{Name: c.Name}
		netRead(sys, &t, run)
		out = append(out, t)
		ups, _ := filepath.Glob(sys + "/class/net/" + c.Name + "/upper_*")
		for _, u := range ups {
			name := strings.TrimPrefix(filepath.Base(u), "upper_")
			d, _ := run("ip", "-d", "-o", "link", "show", "dev", name)
			m := vlanOf.FindStringSubmatch(d)
			if m == nil {
				continue // a bridge or a bond: it stays, the card's Master names it
			}
			id, _ := strconv.Atoi(m[2])
			v := netThing{Name: name, Card: c.Name, VLAN: id, Proto: m[1]}
			netRead(sys, &v, run)
			out = append(out, v)
		}
	}
	return out
}

// netRead fills in what an interface has now.
func netRead(sys string, t *netThing, run runner) {
	t.Master = ""
	if l, err := os.Readlink(sys + "/class/net/" + t.Name + "/master"); err == nil {
		t.Master = filepath.Base(l)
	}
	l, _ := run("ip", "-o", "link", "show", "dev", t.Name)
	if i, j := strings.Index(l, "<"), strings.Index(l, ">"); i >= 0 && j > i {
		for _, f := range strings.Split(l[i+1:j], ",") {
			if f == "UP" {
				t.Up = true
			}
		}
	}
	t.Addrs, t.Dynamic = nil, nil
	a, _ := run("ip", "-o", "addr", "show", "dev", t.Name, "scope", "global")
	for _, line := range strings.Split(a, "\n") {
		f := strings.Fields(strings.Split(line, `\`)[0])
		for i := 0; i+1 < len(f); i++ {
			if f[i] != "inet" && f[i] != "inet6" {
				continue
			}
			fam := map[string]string{"inet": "4", "inet6": "6"}[f[i]]
			if strings.Contains(line, " dynamic") {
				if !inList(t.Dynamic, fam) {
					t.Dynamic = append(t.Dynamic, fam)
				}
			} else {
				t.Addrs = append(t.Addrs, f[i+1])
			}
			break
		}
	}
	t.Routes = nil
	for _, fam := range []string{"4", "6"} {
		r, _ := run("ip", "-"+fam, "route", "show", "table", "all", "dev", t.Name)
		for _, line := range strings.Split(r, "\n") {
			if route := ownRoute(line); route != "" {
				t.Routes = append(t.Routes, fam+" "+route)
			}
		}
	}
}

// ownRoute is a route line as it can be given back, or "" for a route the
// kernel makes itself (with an address, a link's own, a local or broadcast
// entry) or that a lease or a router gave.
func ownRoute(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return ""
	}
	switch f[0] {
	case "local", "broadcast", "multicast", "anycast", "nat":
		return ""
	}
	var keep []string
	for i := 0; i < len(f); i++ {
		switch f[i] {
		case "proto":
			if i+1 < len(f) && (f[i+1] == "kernel" || f[i+1] == "ra" || f[i+1] == "dhcp") {
				return ""
			}
		case "linkdown", "dead", "offload", "trap", "rt_offload", "rt_trap", "rt_offload_failed":
			continue // states, not settings
		case "expires":
			i++ // a lifetime counting down
			continue
		}
		keep = append(keep, f[i])
	}
	return strings.Join(keep, " ")
}

func inList(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// missing says what of before the interface lacks now, in words; nil when
// it has everything back.
func missing(sys string, before netThing, run runner) []string {
	if _, err := os.Stat(sys + "/class/net/" + before.Name); err != nil {
		return []string{"the interface"}
	}
	now := netThing{Name: before.Name}
	netRead(sys, &now, run)
	var out []string
	if before.Master != "" && now.Master != before.Master {
		out = append(out, "its place in "+before.Master)
	}
	if before.Up && !now.Up {
		out = append(out, "its link up")
	}
	for _, a := range before.Addrs {
		if !inList(now.Addrs, a) {
			out = append(out, a)
		}
	}
	for _, fam := range before.Dynamic {
		if !inList(now.Dynamic, fam) && !famIn(now.Addrs, fam) {
			out = append(out, "an IPv"+fam+" address from its lease")
		}
	}
	for _, r := range before.Routes {
		if !inList(now.Routes, r) {
			out = append(out, "the route "+strings.TrimPrefix(strings.TrimPrefix(r, "4 "), "6 "))
		}
	}
	return out
}

func famIn(addrs []string, fam string) bool {
	for _, a := range addrs {
		if strings.Contains(a, ":") == (fam == "6") {
			return true
		}
	}
	return false
}

// netAgain hands the moved cards back to the system after an arrival, and
// says what it did. wait sleeps; settle is how long the system's own tools
// get at each step.
func netAgain(sys string, moved []netID, before []netThing, run runner, wait func(time.Duration), settle time.Duration) []string {
	var lines, said []string
	for _, c := range moved {
		if os.WriteFile(sys+"/class/net/"+c.Name+"/uevent", []byte("add"), 0o644) == nil {
			said = append(said, c.Name)
		}
	}
	if len(said) > 0 {
		lines = append(lines, "network: "+strings.Join(said, ", ")+" announced to the system again under the name it has, as at boot")
	}
	if len(before) == 0 {
		return lines
	}
	bare := func() []netThing {
		var out []netThing
		for _, t := range before {
			if len(missing(sys, t, run)) > 0 {
				out = append(out, t)
			}
		}
		return out
	}
	until := func(d time.Duration) []netThing {
		for spent := time.Duration(0); ; spent += 250 * time.Millisecond {
			b := bare()
			if len(b) == 0 || spent >= d {
				return b
			}
			wait(250 * time.Millisecond)
		}
	}
	left := until(settle)
	// ifupdown: a stanza for it, and it is still bare
	if _, err := run("ifquery", "--version"); err == nil && len(left) > 0 {
		var again []string
		for _, t := range left {
			if out, err := run("ifquery", t.Name); err != nil || strings.TrimSpace(out) == "" {
				continue // no stanza for it
			}
			run("ifdown", "--force", t.Name)
			if out, err := run("ifup", t.Name); err != nil {
				lines = append(lines, "network: ifup "+t.Name+" failed: "+firstLine(out))
				continue
			}
			again = append(again, t.Name)
		}
		if len(again) > 0 {
			lines = append(lines, "network: ifupdown set "+strings.Join(again, ", ")+" up again (ifdown --force, then ifup: a stanza its hotplug does not answer)")
			left = until(settle)
		}
	}
	for _, t := range left {
		lines = append(lines, netGiveBack(sys, t, run)...)
	}
	for _, t := range before {
		if m := missing(sys, t, run); len(m) > 0 {
			lines = append(lines, "NOTE network: "+t.Name+" is still without "+strings.Join(m, ", ")+" after the move")
		}
	}
	return lines
}

// netGiveBack puts back by hand what an interface had before the freeze and
// lacks now.
func netGiveBack(sys string, t netThing, run runner) []string {
	var did []string
	if _, err := os.Stat(sys + "/class/net/" + t.Name); err != nil {
		if t.Card == "" {
			return []string{"NOTE network: " + t.Name + " did not come back under its name"}
		}
		if out, err := run("ip", "link", "add", "link", t.Card, "name", t.Name, "type", "vlan", "protocol", t.Proto, "id", strconv.Itoa(t.VLAN)); err != nil {
			return []string{"NOTE network: the VLAN " + t.Name + " on " + t.Card + " could not be made again: " + firstLine(out)}
		}
		did = append(did, "made again")
	}
	now := netThing{Name: t.Name}
	netRead(sys, &now, run)
	if t.Master != "" && now.Master != t.Master {
		if _, err := run("ip", "link", "set", "dev", t.Name, "master", t.Master); err == nil {
			did = append(did, "back in "+t.Master)
		}
	}
	if t.Up && !now.Up {
		if _, err := run("ip", "link", "set", "dev", t.Name, "up"); err == nil {
			did = append(did, "up")
		}
	}
	for _, a := range t.Addrs {
		if !inList(now.Addrs, a) {
			if _, err := run("ip", "addr", "add", a, "dev", t.Name); err == nil {
				did = append(did, a)
			}
		}
	}
	for _, r := range t.Routes {
		if inList(now.Routes, r) {
			continue
		}
		fam, route, _ := strings.Cut(r, " ")
		if _, err := run("ip", append([]string{"-" + fam, "route", "add"}, append(strings.Fields(route), "dev", t.Name)...)...); err == nil {
			did = append(did, "the route "+route)
		}
	}
	if len(did) == 0 {
		return nil
	}
	return []string{"network: nothing on this system set " + t.Name + " up again; given back what it had before the move: " + strings.Join(did, ", ")}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "no reason given"
	}
	return s
}

// netBack is the step afterArrival takes. It runs beside the guest tools'
// start, which EnvMap waits for, and afterArrival waits for it.
func netBack() chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, l := range netAgain("/sys", movedCards, movedNet, sysRun, time.Sleep, 8*time.Second) {
			fmt.Println(l)
		}
	}()
	return done
}
