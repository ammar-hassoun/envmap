package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// fakeSys is a /sys with the given cards: name -> (address, driver).
func fakeSys(t *testing.T, cards map[string][2]string) string {
	sys := t.TempDir()
	for n, c := range cards {
		d := filepath.Join(sys, "class", "net", n)
		os.MkdirAll(filepath.Join(d, "device"), 0o755)
		os.WriteFile(filepath.Join(d, "address"), []byte(c[0]+"\n"), 0o644)
		drv := filepath.Join(sys, "bus", "pci", "drivers", c[1])
		os.MkdirAll(drv, 0o755)
		if err := os.Symlink(drv, filepath.Join(d, "device", "driver")); err != nil {
			t.Fatal(err)
		}
	}
	return sys
}

// The 9 December 2026 case: ens18 (virtio on Proxmox) arrives on ESXi as a
// vmxnet3 card, given its old name by core.c.
func TestAMovedCardKeepsItsNameAfterARestart(t *testing.T) {
	sys := fakeSys(t, map[string][2]string{"ens18": {"bc:24:11:07:15:f9", "vmxnet3"}})
	etc := t.TempDir()
	lines, wrote := keepCardNames(sys, etc, []netID{{Name: "ens18", MAC: "bc:24:11:07:15:f9"}}, true)
	f := filepath.Join(etc, "systemd", "network", "10-envmap-move-ens18-vmxnet3.link")
	if len(wrote) != 1 || wrote[0] != f {
		t.Fatalf("wrote %v, want %s; said %v", wrote, f, lines)
	}
	b, _ := os.ReadFile(f)
	want := "[Match]\nMACAddress=bc:24:11:07:15:f9\nDriver=vmxnet3\n[Link]\nName=ens18\n"
	if !strings.HasSuffix(string(b), want) {
		t.Errorf("the file must match the card by address and driver and name it:\n%s", b)
	}
	if strings.Contains(string(b), "NamePolicy") {
		t.Errorf("a NamePolicy would win over Name= and the card would be renamed:\n%s", b)
	}
	// udev uses the first matching file: it must sort before 99-default.link
	if filepath.Base(f) >= "99-default.link" {
		t.Errorf("%s sorts after 99-default.link", filepath.Base(f))
	}
	// a second arrival writes nothing new
	if _, again := keepCardNames(sys, etc, []netID{{Name: "ens18", MAC: "bc:24:11:07:15:f9"}}, true); len(again) != 0 {
		t.Errorf("the same file written again: %v", again)
	}
}

func TestCardFoundByAddressWhenItsOldNameWasNotGiven(t *testing.T) {
	sys := fakeSys(t, map[string][2]string{"eth1": {"bc:24:11:07:15:f9", "vmxnet3"}})
	_, wrote := keepCardNames(sys, t.TempDir(), []netID{{Name: "ens18", MAC: "bc:24:11:07:15:f9"}}, true)
	if len(wrote) != 1 || !strings.HasSuffix(wrote[0], "10-envmap-move-ens18-vmxnet3.link") {
		t.Errorf("the card is found by its address and keeps its OLD name: %v", wrote)
	}
}

func TestWhatIsNotPinned(t *testing.T) {
	sys := fakeSys(t, map[string][2]string{"eth0": {"00:50:56:01:02:03", "vmxnet3"}})
	etc := t.TempDir()
	lines, wrote := keepCardNames(sys, etc, []netID{{Name: "eth0", MAC: "00:50:56:01:02:03"}}, true)
	if len(wrote) != 0 || len(lines) != 1 || !strings.Contains(lines[0], "kernel") {
		t.Errorf("a kernel name is left to the kernel: %v %v", wrote, lines)
	}
	lines, wrote = keepCardNames(sys, etc, []netID{{Name: "ens18", MAC: "bc:24:11:07:15:f9"}}, true)
	if len(wrote) != 0 || !strings.Contains(lines[0], "not here") {
		t.Errorf("a card that is not here: %v %v", wrote, lines)
	}
	lines, wrote = keepCardNames(sys, etc, []netID{{Name: "ens18", MAC: "00:50:56:01:02:03"}}, false)
	if len(wrote) != 0 || !strings.Contains(lines[0], "not systemd") {
		t.Errorf("no systemd udev: nothing written, and said: %v %v", wrote, lines)
	}
}

// The transfer card stays behind; every other card goes, and the list kept for
// after the arrival is the one the core is given.
func TestMovingCardsLeaveTheTransferCard(t *testing.T) {
	defer func(v string) { viaCard = v }(viaCard)
	all := []netID{{Name: "ens18", MAC: "a"}, {Name: "ens26", MAC: "b"}, {Name: "ens19", MAC: "c"}}
	viaCard = "b"
	got := movingCards(all, netID{Name: "ens26", MAC: "b"})
	if len(got) != 2 || got[0].Name != "ens18" || got[1].Name != "ens19" {
		t.Errorf("moving cards: %v", got)
	}
	for f, re := range map[string]string{
		"core.go":           `range movingCards\(cards\(\), id\)`,
		"snap.go":           `movedCards = movingCards\(cards\(\), id\)\n\s*(movedNet = netBefore[^\n]*\n\s*)?core := leavePlan|func afterArrival\(\) \{\n\s*keepNames\(\)`,
		"platform_linux.go": `keepCardNames\("/sys", "/etc", movedCards, udev\)`,
	} {
		src, _ := os.ReadFile(f)
		for _, r := range strings.Split(re, "|") {
			if !regexp.MustCompile(r).Match(src) {
				t.Errorf("%s: missing %s", f, r)
			}
		}
	}
}
