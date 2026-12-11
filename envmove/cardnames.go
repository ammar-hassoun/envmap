package main

// A moved card's name after the system's next restart.
//
// Found on a real host on 9 December 2026 (Proxmox to ESXi, AlmaLinux 10):
// the engine gives each card its old name when the system arrives (core.c),
// so the network settings that name the card (NetworkManager's
// interface-name=ens18, ifupdown's "iface ens18", netplan, a firewall zone)
// go on working. That lasts until the system restarts. udev then names the
// card from where it sits on the new machine (ens192 on that ESXi VM), no
// setting names that, and the system comes up with no network: it reached its
// login prompt and answered nobody.
//
// So after an arrival every card that moved gets a systemd .link file that
// keeps the name it has: matched by its address, which the move keeps, and by
// the driver it has here, so a card of another kind put in later with the same
// address is named the usual way. Proven by hand on that VM before this was
// written: with the file, the restarted system came up as ens18 with its
// address. The first matching .link file is the one udev uses, hence 10-.
//
// Not pinned: a name of the kernel's own (eth0, with net.ifnames=0), which
// udev must not be asked to take (two cards can race for it), and which the
// kernel gives again in the order it finds the cards.

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var kernelName = regexp.MustCompile(`^eth[0-9]+$`)

type netID struct {
	Name, MAC    string
	IP, Mask, GW [4]byte
}

// viaCard, when set, is the address of the card that carries the move (a
// transfer card of its own) instead of the card of the default route.
var viaCard string

// movingCards are the cards that go with the system: all but the transfer
// card, which stays behind with the old copy.
func movingCards(all []netID, id netID) []netID {
	var out []netID
	for _, c := range all {
		if viaCard == "" || c.MAC != id.MAC {
			out = append(out, c)
		}
	}
	return out
}

// movedCards are the moving cards as they were before the freeze, kept for
// after the arrival.
var movedCards []netID

func cardLinkName(name, driver string) string {
	return "10-envmap-move-" + name + "-" + driver + ".link"
}

func cardLink(name, mac, driver string) string {
	return "# EnvMap Move: this system moved here while running. Its network card keeps the\n" +
		"# name it had, which its network settings use; without this file a restart names\n" +
		"# the card by where it sits on this machine.\n" +
		"[Match]\nMACAddress=" + mac + "\nDriver=" + driver + "\n[Link]\nName=" + name + "\n"
}

// keepCardNames writes the .link files under etc for the cards in moved, as
// sys shows them now, and says what it did. udev says whether this system's
// device manager is systemd's (the only one that reads .link files).
func keepCardNames(sys, etc string, moved []netID, udev bool) (lines []string, wrote []string) {
	if len(moved) == 0 {
		return nil, nil
	}
	if !udev {
		var names []string
		for _, c := range moved {
			names = append(names, c.Name)
		}
		return []string{fmt.Sprintf("network: this system's device manager is not systemd's udev, so the name of %s after a restart here is not kept by EnvMap; check that its network settings do not name the card", strings.Join(names, ", "))}, nil
	}
	dir := filepath.Join(etc, "systemd", "network")
	for _, c := range moved {
		if kernelName.MatchString(c.Name) {
			lines = append(lines, fmt.Sprintf("network: %s is a name the kernel gives in the order it finds cards, and is left to it", c.Name))
			continue
		}
		here := cardNamed(sys, c)
		if here == "" {
			lines = append(lines, fmt.Sprintf("network: the card %s (%s) is not here, so its name after a restart could not be kept", c.Name, c.MAC))
			continue
		}
		link, err := os.Readlink(filepath.Join(sys, "class", "net", here, "device", "driver"))
		drv := filepath.Base(link)
		if err != nil || drv == "" || drv == "." {
			lines = append(lines, fmt.Sprintf("network: the driver of %s here could not be read, so its name after a restart could not be kept", here))
			continue
		}
		f := filepath.Join(dir, cardLinkName(c.Name, drv))
		body := cardLink(c.Name, c.MAC, drv)
		if old, err := os.ReadFile(f); err == nil && string(old) == body {
			lines = append(lines, fmt.Sprintf("network: %s keeps its name after a restart here (%s, already there)", c.Name, f))
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			lines = append(lines, fmt.Sprintf("network: %s may come up under another name after a restart here: %s could not be made (%v)", c.Name, dir, err))
			continue
		}
		if err := os.WriteFile(f, []byte(body), 0o644); err != nil {
			lines = append(lines, fmt.Sprintf("network: %s may come up under another name after a restart here: %s could not be written (%v)", c.Name, f, err))
			continue
		}
		wrote = append(wrote, f)
		lines = append(lines, fmt.Sprintf("network: %s keeps its name after a restart here (%s: the card with %s and driver %s); without it the card would be named by its place on this machine and the settings that name %s would not apply", c.Name, f, c.MAC, drv, c.Name))
	}
	return lines, wrote
}

// cardNamed is the card's name here: its old one, which core.c gave it back,
// or whatever carries its address.
func cardNamed(sys string, c netID) string {
	addr := func(n string) string {
		b, _ := os.ReadFile(filepath.Join(sys, "class", "net", n, "address"))
		return strings.TrimSpace(string(b))
	}
	if addr(c.Name) == c.MAC {
		return c.Name
	}
	ds, _ := filepath.Glob(filepath.Join(sys, "class", "net", "*"))
	for _, d := range ds {
		if n := filepath.Base(d); addr(n) == c.MAC {
			return n
		}
	}
	return ""
}

// cardAddr is the transfer card's IPv4 address for the move: the one whose
// network holds peer (the receiver), else its first. The guest's own network
// settings can give the card addresses too: on 10 December 2026 an Ubuntu
// 24.04 VM's netplan matched every card by name, so the card carried the
// VM's own address first, and the receiver was handed that one and could not
// reach it (F46). DHCP on the transfer network would do the same.
func cardAddr(nets []*net.IPNet, peer net.IP) (ip, mask [4]byte, ok bool) {
	var first *net.IPNet
	for _, n := range nets {
		if n.IP.To4() == nil || len(n.Mask) != net.IPv4len && len(n.Mask) != net.IPv6len {
			continue
		}
		if first == nil {
			first = n
		}
		if peer != nil && n.Contains(peer) {
			first = n
			break
		}
	}
	if first == nil {
		return ip, mask, false
	}
	copy(ip[:], first.IP.To4())
	m := first.Mask
	if len(m) == net.IPv6len {
		m = m[12:]
	}
	copy(mask[:], m)
	return ip, mask, true
}
