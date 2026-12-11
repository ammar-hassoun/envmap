package main

import (
	"os"
	"regexp"
	"testing"
)

// F32 (9 December 2026): with CPU1 refused in the restore, the arrival said
// "every processor answers" about CPU0 alone. Only the processors the kernel
// counts as online are asked; the rest are named.
func TestArrivalNamesProcessorsNotUp(t *testing.T) {
	b, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)static void soundorback\(int s, const char \*when\)\s*\{(.*?)\n\}`).FindSubmatch(b)
	if m == nil {
		t.Fatal("soundorback not found")
	}
	body := m[1]
	for what, re := range map[string]string{
		"reads the processors online":    `readfile\("/sys/devices/system/cpu/online"`,
		"reads the processors present":   `readfile\("/sys/devices/system/cpu/present"`,
		"compares the two":               `scmp\(on, pres\) != 0\)\s+pr\("arrival: the processors online \(%s\) answer`,
		"says every one only when equal": `else\s+pr\("arrival: every processor answers`,
	} {
		if !regexp.MustCompile(re).Match(body) {
			t.Errorf("soundorback %s: lacks %s", what, re)
		}
	}
}
