package main

import (
	"os"
	"regexp"
	"testing"
)

// F99 (CentOS 7 on Proxmox, M025h and M025j, 10 December 2026): in the old
// copy the transfer card came back by a rescan of bus 0000:05 together with
// the system's own card (0000:06:12.0), which was probed first and took eth0,
// the transfer card's name. Read from the old copy's memory:
//
//	devices: looked again at bus 0000:05
//	network: the card came back as eth1 and could not be given its name eth0 again: file exists
//
// and every call to its verdict port was turned away by the firewall rule
// naming eth0. core.c lets go again of a card that holds the name only when
// this program let go of it before the image, never the transfer card itself.
func TestCardNameHeldByAccident(t *testing.T) {
	b, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	core := string(b)
	fn := regexp.MustCompile(`(?s)static int letgoagain\(const char \*nm\)\n\{(.*?)\n\}\n`).FindStringSubmatch(core)
	if fn == nil {
		t.Fatal("core.c has no letgoagain")
	}
	body := fn[1]
	for what, re := range map[string]string{
		"reads where the name's card sits":      `rlink\(join\(p, sizeof p, "/sys/class/net/", nm, 0, 0\), l, sizeof l\)`,
		"takes the last PCI address on its way": `if \(pciaddr\(c\)\)\s+scpy\(a, c, sizeof a\);`,
		"never the transfer card":               `P\.cardpci\[0\] && seq\(a, P\.cardpci\)\)\)\s+return 0;`,
		"only a card this program let go of":    `for \(int i = 0; i < P\.nwhere && !ours; i\+\+\)\s+ours = seq\(base\(P\.where\[i\]\), a\);\s+if \(!ours\)\s+return 0;`,
		"lets it go again":                      `long r = pciremove\(a\);`,
		"waits for the name to be free":         `exists\(join\(p, sizeof p, "/sys/class/net/", nm, 0, 0\)\); i\+\+\)\s+nap\(100\);`,
		"a name still taken is not called free": `if \(r >= 0 && exists\(p\)\)\s+r = -EEXIST;\s+if \(r < 0\) \{[^}]*return 0;`,
	} {
		if !regexp.MustCompile(re).MatchString(body) {
			t.Errorf("letgoagain: %s: lacks %s", what, re)
		}
	}
	if !regexp.MustCompile(`long rn = ifrename\(s, name, P\.id\.name\);\s+if \(rn == -EEXIST && letgoagain\(P\.id\.name\)\)\s+rn = ifrename\(s, name, P\.id\.name\);`).MatchString(core) {
		t.Error("the card's return does not free its name when another card holds it")
	}
}
