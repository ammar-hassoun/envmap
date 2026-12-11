package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestStatStart(t *testing.T) {
	line := "4242 (envmove (x) y) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 3 0 987654 1000 10 0 0 0"
	if got := statStart(line); got != "987654" {
		t.Errorf("start time read as %q, not 987654 (a name with spaces and brackets)", got)
	}
	if statStart("4242 (short) S 1") != "" || statStart("garbage") != "" {
		t.Error("a short or broken stat line gave a start time")
	}
}

func TestComeBackWatch(t *testing.T) {
	var said []string
	rescans, looks := 0, 0
	alive := 3
	startOf := func(int) string {
		looks++
		if alive > 0 {
			alive--
			return "1000"
		}
		return ""
	}
	comeBackWatch(77, "1000", startOf, func() { rescans++ }, func(l string) { said = append(said, l) }, func() {})
	if rescans != 1 || looks != 4 {
		t.Errorf("the devices came back %d times after %d looks (want once, after the program was gone)", rescans, looks)
	}
	if len(said) != 2 || !strings.Contains(said[0], "ended before the system froze") || !strings.HasPrefix(said[1], "THAWED: carrying on here: ") {
		t.Errorf("not said: %q", said)
	}
	// another process later given the same number is not the move's program
	rescans, looks = 0, 0
	other := func(int) string {
		if looks++; looks > 20 {
			t.Fatal("still watching after the move's program was gone (another process has its number)")
		}
		return "2000"
	}
	comeBackWatch(77, "1000", other, func() { rescans++ }, func(string) {}, func() {})
	if rescans != 1 {
		t.Error("a process with the same number and another start time was taken for the move's program")
	}
	// no start time: nothing is watched, nothing is brought back early
	rescans, looks = 0, 0
	none := func(int) string {
		if looks++; looks > 20 {
			t.Fatal("a watch with no start time never ends")
		}
		return ""
	}
	comeBackWatch(77, "", none, func() { rescans++ }, func(string) {}, func() {})
	if rescans != 0 || looks != 0 {
		t.Errorf("a watch with no start time looked %d times and brought the devices back %d times", looks, rescans)
	}
}

func TestComeBackWiring(t *testing.T) {
	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\nfunc send\(.*?\n}\n`).FindString(string(b))
	w, d, l := strings.Index(m, "stopWatch := watchComeBack()"), strings.Index(m, "defer stopWatch()"), strings.Index(m, "letGo(keep)")
	if w < 0 || d < w || l < d {
		t.Errorf("the helper is not watching before the devices are let go of (at %d, its stop at %d, letGo at %d)", w, d, l)
	}
	// stopped right after the frozen part returns, before anything else runs
	if !regexp.MustCompile(`err = runCore\("leave", [^\n]*\n\s+stopWatch\(\)`).MatchString(m) {
		t.Error("the helper is still watching after the frozen part returned")
	}
	mb, _ := os.ReadFile("main.go")
	if !regexp.MustCompile(`case "comeback-watch":[^\n]*\n\s+err = runComeBackWatch\(os.Args\[2:\]\)`).Match(mb) {
		t.Error("the engine has no comeback-watch command to start the helper with")
	}
}
