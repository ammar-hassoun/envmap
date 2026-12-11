package main

import (
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
)

// /proc/iomem of the lab's EL10 guest started on ESXi with 2 GiB
// (crashkernel=2G-64G:256M), 10 December 2026, abridged.
const esxIomem = `00000000-00000fff : Reserved
00001000-00001fff : Reserved
00002000-0009ffff : System RAM
00100000-0e9fffff : System RAM
0fbff000-7fffffff : System RAM
  48000000-48ffffff : Kernel code
  6f000000-7effffff : Crash kernel
c0000000-febfffff : PCI Bus 0000:00
`

func TestCrashRegionsIn(t *testing.T) {
	if got := crashRegionsIn(esxIomem); len(got) != 1 || got[0] != (span{0x6f000000, 0x7effffff, 0}) {
		t.Errorf("%+v", got)
	}
	two := "  100000000-10fffffff : Crash kernel\n  5f000000-6effffff : Crash kernel\n"
	if got := crashRegionsIn(two); len(got) != 2 || got[0].Start != 0x5f000000 || got[1].Start != 0x100000000 {
		t.Errorf("not in address order: %+v", got)
	}
	// read without privilege, the kernel shows zeros: no reservation known
	if got := crashRegionsIn("  00000000-00000000 : Crash kernel\n"); len(got) != 0 {
		t.Errorf("zeros taken: %+v", got)
	}
}

func TestCrashShrink(t *testing.T) {
	esx := []span{{0x6f000000, 0x7effffff, 0}}
	pveTop := []span{{0x7c000000, 0x7fffffff, 1}} // Proxmox's OVMF keeps this for itself
	for _, c := range []struct {
		name     string
		regions  []span
		reported uint64
		gaps     []span
		size     uint64
		need     bool
		err      string
	}{
		{"M006b: the end goes", esx, 256 << 20, pveTop, 208 << 20, true, ""},
		{"no overlap", esx, 256 << 20, []span{{0x9f000, 0x9ffff, 1}}, 0, false, ""},
		{"the receiver lacks its start: given up", esx, 256 << 20, []span{{0x6f000000, 0x6f000fff, 1}}, 0, true, ""},
		{"a gap starting mid-page keeps whole pages below it", esx, 256 << 20, []span{{0x70000800, 0x70000fff, 1}}, 0x1000000, true, ""},
		{"low and main, the main one's end", []span{{0x5f000000, 0x6effffff, 0}, {0x100000000, 0x10fffffff, 0}}, 512 << 20,
			[]span{{0x10c000000, 0x10fffffff, 1}}, (256 << 20) + (192 << 20), true, ""},
		{"low and main, nothing in the way", []span{{0x5f000000, 0x6effffff, 0}, {0x100000000, 0x10fffffff, 0}}, 512 << 20,
			pveTop[:0:0], 0, false, ""},
		{"low and main, the low one's end", []span{{0x5f000000, 0x6effffff, 0}, {0x100000000, 0x10fffffff, 0}}, 512 << 20,
			[]span{{0x6c000000, 0x6fffffff, 1}}, 0x6c000000 - 0x5f000000, true, ""},
		{"an older kernel shrinks only the main one", []span{{0x5f000000, 0x6effffff, 0}, {0x100000000, 0x10fffffff, 0}}, 256 << 20,
			[]span{{0x10c000000, 0x10fffffff, 1}}, 192 << 20, true, ""},
		{"an older kernel cannot cut the low one", []span{{0x5f000000, 0x6effffff, 0}, {0x100000000, 0x10fffffff, 0}}, 256 << 20,
			[]span{{0x6c000000, 0x6fffffff, 1}}, 0, false, "gives back only the end of its main one"},
		{"the kernel says another size", esx, 128 << 20, pveTop, 0, false, "says its crash reservation is"},
	} {
		size, need, err := crashShrink(c.regions, c.reported, c.gaps)
		if size != c.size || need != c.need || (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%s: %#x %v %v", c.name, size, need, err)
		}
	}
	// after the cut, nothing is left to do
	if _, need, _ := crashShrink([]span{{0x6f000000, 0x7bffffff, 0}}, 208<<20, pveTop); need {
		t.Error("the cut reservation still needs cutting")
	}
}

func TestCrashSaid(t *testing.T) {
	esx := []span{{0x6f000000, 0x7effffff, 0}}
	pveTop := []span{{0x7c000000, 0x7fffffff, 1}}
	s := crashSaid(esx, []span{{0x6f000000, 0x7bffffff, 0}}, pveTop, 208<<20)
	for _, w := range []string{"0x6f000000-0x7effffff", "(0x7c000000-0x7effffff)", "208 MiB at 0x6f000000-0x7bffffff", "until the system next restarts"} {
		if !strings.Contains(s, w) {
			t.Errorf("lacks %q: %s", w, s)
		}
	}
	if s := crashSaid(esx, nil, pveTop, 0); !strings.Contains(s, "kdump stays off until the system next restarts") {
		t.Errorf("given up: %s", s)
	}
}

// The reservation is cut before pages are taken out of use, with the crash
// kernel unloaded first and loaded again after.
func TestCrashOutOfTheWayWired(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	snap, cr := read("snap.go"), read("crashres_linux.go")
	if !regexp.MustCompile(`(?s)g, ok := err\.\(errGaps\).*?reload, err := crashOutOfTheWay\(g\.gaps\)\s+if err != nil \{[^}]*\}\s+took, err := takeOutOfUse\(g\.gaps\)\s+reload\(\)\s+(//[^\n]*\s+)*defer`).MatchString(snap) {
		t.Error("the reservation is not cut before the pages are taken out of use, with the crash kernel loaded again after, whatever the take-out did")
	}
	if !regexp.MustCompile(`(?s)func takeOutOfUse\(gaps \[\]region\) \(\[\]uint64, error\) \{\s+return takeOut\(spansOf\(gaps\), func\(a uint64\) error \{\s+return os\.WriteFile\("/sys/devices/system/memory/soft_offline_page".*?\}, func\(err error\) bool \{\s+return errors\.Is\(err, syscall\.EBUSY\)`).MatchString(snap) {
		t.Error("the kernel's busy answer is not what makes the take-out ask again")
	}
	if !regexp.MustCompile(`(?s)if loaded \{\s+if err := unloadCrash\(\).*?os\.WriteFile\(crashSizeFile.*?reload := none\s+if loaded \{\s+reload = reloadCrash\s+\}\s+if werr != nil \{\s+reload\(\)\s+return none,.*?return reload, nil`).MatchString(cr) {
		t.Error("the crash kernel is not unloaded before the cut, loaded again at once when the cut fails, and handed back otherwise")
	}
}

func TestTakeOutAsksAgainWhenBusy(t *testing.T) {
	busyErr, ioErr := errors.New("device or resource busy"), errors.New("input/output error")
	busy := func(err error) bool { return err == busyErr }
	asked := map[uint64]int{}
	pauses := 0
	offline := func(left map[uint64]int, hard map[uint64]bool) func(uint64) error {
		return func(a uint64) error {
			asked[a]++
			if hard[a] {
				return ioErr
			}
			if left[a] > 0 {
				left[a]--
				return busyErr
			}
			return nil
		}
	}
	gaps := []span{{0x7c000000, 0x7c002fff, 1}}
	if took, err := takeOut(gaps, offline(map[uint64]int{0x7c001000: busyTries - 1}, nil), busy, func() { pauses++ }); err != nil || len(took) != 3 {
		t.Fatalf("a page busy for a moment: %v, took %#x", err, took)
	}
	if asked[0x7c001000] != busyTries || pauses != busyTries-1 || asked[0x7c002000] != 1 {
		t.Errorf("asked %v, paused %d", asked, pauses)
	}
	asked = map[uint64]int{}
	took, err := takeOut(gaps, offline(map[uint64]int{0x7c001000: busyTries}, nil), busy, func() {})
	if err == nil || !strings.Contains(err.Error(), "0x7c001000") || asked[0x7c002000] != 0 || len(took) != 1 || took[0] != 0x7c000000 {
		t.Errorf("a page busy for good: %v, asked %v, took %#x (what was taken before it goes back)", err, asked, took)
	}
	asked = map[uint64]int{}
	_, err = takeOut(gaps, offline(nil, map[uint64]bool{0x7c000000: true}), busy, func() { t.Error("paused for a page the kernel cannot handle") })
	if err == nil || asked[0x7c000000] != 1 {
		t.Errorf("an unhandlable page: %v, asked %v", err, asked)
	}
}

func TestGiveBack(t *testing.T) {
	if s := giveBack(nil, func(uint64) error { t.Error("asked to give back nothing"); return nil }); s != "" {
		t.Errorf("nothing taken: %q", s)
	}
	var asked []uint64
	took := []uint64{0x7c000000, 0x7c001000, 0x7c002000}
	s := giveBack(took, func(a uint64) error { asked = append(asked, a); return nil })
	if len(asked) != 3 || asked[2] != 0x7c002000 || !strings.Contains(s, "the 12 KiB taken out of use for the move are in use again") {
		t.Errorf("all back: %q, asked %#x", s, asked)
	}
	s = giveBack(took, func(a uint64) error {
		if a == 0x7c001000 {
			return errors.New("Device or resource busy")
		}
		return nil
	})
	for _, w := range []string{"8 KiB taken out of use for the move are in use again", "4 KiB stay out of use until the system next restarts", "0x7c001000: Device or resource busy"} {
		if !strings.Contains(s, w) {
			t.Errorf("one refused, lacks %q: %s", w, s)
		}
	}
}

// What was taken out goes back only where the system carries on: on the new
// machine those addresses are not memory.
func TestGiveBackWired(t *testing.T) {
	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	snap := string(b)
	if !regexp.MustCompile(`(?s)took, err := takeOutOfUse\(g\.gaps\)\s+reload\(\).*?defer func\(\) \{\s+if !arrivedElsewhere && len\(took\) > 0 \{\s+unpoison, done := pageBack\(\)\s+fmt\.Println\(giveBack\(took, unpoison\)\)\s+done\(\)`).MatchString(snap) {
		t.Error("the pages taken out are not given back, deferred, when the system did not arrive elsewhere")
	}
	if !strings.Contains(snap, "arrivedElsewhere = err == nil") {
		t.Error("arrivedElsewhere no longer says whether the frozen part ended on the other machine")
	}
	pb, _ := os.ReadFile("pageback_linux.go")
	if !regexp.MustCompile(`unpoisonFile, \[\]byte\(fmt\.Sprintf\("%#x", a/page\)\)`).Match(pb) {
		t.Error("the kernel's unpoison file is not given the page's frame number")
	}
}
