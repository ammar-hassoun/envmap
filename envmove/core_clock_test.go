package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// F66: the kernel's thaw after the image can set the wall clock to the host's
// (rtc_resume with nothing recorded at suspend); the frozen part reads the
// clock before the image and sets it back after, by the processor's counter.
// clockwant is pure C; it is compiled here on its own and run.
func TestClockWant(t *testing.T) {
	b, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	i, j := strings.Index(src, "/* BEGIN clockwant */"), strings.Index(src, "/* END clockwant */")
	if i < 0 || j < i {
		t.Fatal("clockwant's markers are gone from core.c")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler here")
	}
	dir := t.TempDir()
	harness := `#include <stdio.h>
typedef unsigned long long u64;
` + src[i:j] + `
int main(void) {
	u64 R = 1796885365000000000ULL, M = 842000000000ULL, T = 1000000000000ULL;
	u64 hz = 2300000000ULL; /* 2.3 GHz, the test hosts' */
	int by;
	/* 1: the image took 300 ms of suspended time, 50 ms ran outside it; rate over 1 s */
	u64 w = clockwant(R, M, T, 1000000000ULL, hz, M + 50000000ULL, T + hz * 35 / 100, &by);
	printf("%lld %d\n", (long long)(w - R), by);
	/* 2: the counter says less than the monotonic clock: not believed */
	w = clockwant(R, M, T, 1000000000ULL, hz, M + 500000000ULL, T + hz / 10, &by);
	printf("%lld %d\n", (long long)(w - R), by);
	/* 3: the counter says more than a minute beyond: not believed */
	w = clockwant(R, M, T, 1000000000ULL, hz, M + 50000000ULL, T + hz * 70, &by);
	printf("%lld %d\n", (long long)(w - R), by);
	/* 4: its rate measured over 10 ms only: not believed */
	w = clockwant(R, M, T, 10000000ULL, hz / 100, M + 50000000ULL, T + hz * 35 / 100, &by);
	printf("%lld %d\n", (long long)(w - R), by);
	/* 5: the rate measured over 100 s (scaled down inside): still to the microsecond */
	w = clockwant(R, M, T, 100000000000ULL, hz * 100, M + 50000000ULL, T + hz * 35 / 100, &by);
	printf("%lld %d\n", (long long)(w - R), by);
	/* 6: a counter that went back */
	w = clockwant(R, M, T, 1000000000ULL, hz, M + 50000000ULL, T - 5, &by);
	printf("%lld %d\n", (long long)(w - R), by);
	return 0;
}
`
	if err := os.WriteFile(filepath.Join(dir, "h.c"), []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "h")
	if out, err := exec.Command(cc, "-O2", "-Wall", "-Werror", "-o", bin, filepath.Join(dir, "h.c")).CombinedOutput(); err != nil {
		t.Fatalf("compiling clockwant: %v\n%s", err, out)
	}
	out, err := exec.Command(bin).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(out)), "\n")
	near := func(line string, ns int64, by string, slack int64) bool {
		var v int64
		var b string
		f := strings.Fields(line)
		if len(f) != 2 {
			return false
		}
		b = f[1]
		for _, c := range f[0] {
			v = v*10 + int64(c-'0')
		}
		return b == by && v >= ns-slack && v <= ns+slack
	}
	cases := []struct {
		ns    int64
		by    string
		slack int64
		what  string
	}{
		{350000000, "1", 1000, "the image's 300 ms counted by the counter"},
		{500000000, "0", 0, "a counter saying less than the monotonic clock is not believed"},
		{50000000, "0", 0, "a counter saying more than a minute beyond is not believed"},
		{50000000, "0", 0, "a rate measured over less than 20 ms is not believed"},
		{350000000, "1", 1000, "a rate measured over 100 s keeps its precision"},
		{50000000, "0", 0, "a counter that went back is not believed"},
	}
	if len(got) != len(cases) {
		t.Fatalf("output: %q", got)
	}
	for k, c := range cases {
		if !near(got[k], c.ns, c.by, c.slack) {
			t.Errorf("%s: got %q, want %d ns (±%d) by %s", c.what, got[k], c.ns, c.slack, c.by)
		}
	}
}

// Where it runs: read before the image, set back after it on the machine it
// was read on (never on the new one), the rate measured from the start.
func TestClockKeepWired(t *testing.T) {
	b, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	lv := src[strings.Index(src, "static int leave(char **envp)"):]
	lv = lv[:strings.Index(lv, "\n}\n")]
	mark := strings.Index(lv, "clockmark();")
	first := strings.Index(lv, "r = sioctl(SNAP, SNAP_CREATE_IMAGE, &onsource);")
	keep := strings.Index(lv, "if (whereabouts[1] != WHERE_MOVED)\n\t\tclockkeep();")
	refused := strings.Index(lv, "if (r < 0) {\n\t\tback();")
	moved := strings.Index(lv, "if (whereabouts[1] == WHERE_MOVED) {\n\t\tsaidsource")
	if mark < 0 || first < mark || strings.Count(lv, "clockmark();") != 1 {
		t.Error("the clock must be read once, right before the first image ioctl (a retry must not read a clock the kernel may have moved)")
	}
	if keep < first || refused < keep || moved < keep {
		t.Error("the clock must be set back after the image ioctl, before the failure and arrival paths, and only on the machine it was read on")
	}
	cm := src[strings.Index(src, "static int cmain("):]
	if a, r := strings.Index(cm, "CK.tsc0 = rdtsc();"), strings.Index(cm, "readplan(PLAN)"); a < 0 || r < a {
		t.Error("the counter's rate must be measured from the start of the program")
	}
	ck := src[strings.Index(src, "static void clockkeep(void)"):]
	ck = ck[:strings.Index(ck, "\n}\n")]
	for _, want := range []string{"if (off <= 50 && off >= -50)", "set_real_ns(want + (now_mono_ns() - monow))", "CK.mono - CK.mono0, CK.tsc - CK.tsc0"} {
		if !strings.Contains(ck, want) {
			t.Errorf("clockkeep no longer has %s", want)
		}
	}
}

// The old copy's answer says what its kernel did to its clock, and the moved
// system's log says it: the old copy's own lines after the image are lost
// with it, so this is the only place a person can read it afterwards.
func TestClockMovedTold(t *testing.T) {
	b, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	ck := src[strings.Index(src, "static void clockkeep(void)"):]
	ck = ck[:strings.Index(ck, "\n}\n")]
	if !strings.Contains(ck, "CK.moved = off;") || !strings.Contains(ck, "CK.setback = sr >= 0;") {
		t.Error("clockkeep must record what the kernel did and whether it was set back")
	}
	tk := src[strings.Index(src, `char tk[48] = "TAKEN "`):]
	tk = tk[:strings.Index(tk, "wrall((int)c, (const u8 *)tk")]
	for _, want := range []string{"if (CK.moved && !CK.setback)\n\t\t\t\t\tns -= (u64)(CK.moved * 1000000L);", "if (CK.moved) {", "tk[at++] = CK.moved < 0 ? '-' : '+';"} {
		if !strings.Contains(tk, want) {
			t.Errorf("the TAKEN answer no longer has %s", want)
		}
	}
	if strings.Index(tk, "ns -= ") > strings.Index(tk, "dg[nd++] = (char)('0' + ns % 10);") {
		t.Error("a clock that could not be set back must be corrected before it is written out")
	}
	rd := src[strings.Index(src, "u64 theirs = pnum(ans + 6)"):]
	rd = rd[:strings.Index(rd, "ans[5] = 0;")]
	if !strings.Contains(rd, "the old copy's kernel moved its clock %s by %U ms") || !strings.Contains(rd, "mv[1] == '+' || mv[1] == '-'") {
		t.Error("the moved system must say what the old copy's kernel did to its clock")
	}
	// "TAKEN " + 19 digits + " +" + 13 digits + newline fits the reader's 47
	if n := len("TAKEN ") + 19 + 2 + 13; n > 47 {
		t.Errorf("the longest answer is %d bytes, the reader takes 47", n)
	}
	if !strings.Contains(src, "char ans[48];") {
		t.Error("the reader's buffer changed; check the longest answer still fits")
	}
}
