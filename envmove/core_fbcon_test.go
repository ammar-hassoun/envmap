package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// F69 (real hosts, 10 December 2026, Ubuntu 24.04 on 6.8, Proxmox to ESXi):
// the old machine's display is let go of with its frame buffer (F33), and the
// arrival bound the text console to the frame buffer all the same. With no
// frame buffer, fbcon_init warns and returns, and the first redraw follows a
// NULL pointer (hide_cursor): the oops killed the frozen part with the storage
// held and the system half arrived. Bound only while /proc/fb names one.

var fbCases = []struct {
	procfb string
	want   bool
}{
	{"", false},
	{"0 bochs-drmdrmfb\n", true},
	{"1 vmwgfxdrmfb", true},
	{"\n2 simpledrmdrmfb\n", true},
	{"no frame buffer here\n", false},
	{"x0 not at a line's start\n", false},
}

func TestFbListed(t *testing.T) {
	for _, c := range fbCases {
		if got := fbListed(c.procfb); got != c.want {
			t.Errorf("fbListed(%q) = %v, want %v", c.procfb, got, c.want)
		}
	}
}

// fbany is pure C; compiled here on its own and run on the same cases.
func TestFbAny(t *testing.T) {
	b, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	i, j := strings.Index(src, "/* BEGIN fbany */"), strings.Index(src, "/* END fbany */")
	if i < 0 || j < i {
		t.Fatal("fbany's markers are gone from core.c")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler here")
	}
	var calls strings.Builder
	for _, c := range fbCases {
		calls.WriteString("\tprintf(\"%d\\n\", fbany(\"" + strings.ReplaceAll(c.procfb, "\n", "\\n") + "\"));\n")
	}
	harness := "#include <stdio.h>\n" + src[i:j] + "\nint main(void) {\n" + calls.String() + "\treturn 0;\n}\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "h.c"), []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "h")
	if out, err := exec.Command(cc, "-O2", "-Wall", "-Werror", "-o", bin, filepath.Join(dir, "h.c")).CombinedOutput(); err != nil {
		t.Fatalf("compiling fbany: %v\n%s", err, out)
	}
	out, err := exec.Command(bin).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(out)), "\n")
	for k, c := range fbCases {
		want := "0"
		if c.want {
			want = "1"
		}
		if k >= len(got) || got[k] != want {
			t.Errorf("fbany(%q): got %v, want %s", c.procfb, got, want)
		}
	}
}

// Every place that binds the text console to the frame buffer asks first.
func TestFbconBindAsksFirst(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	core, dev, disp := read("core/core.c"), read("devices.go"), read("display_linux.go")
	for what, re := range map[string]*regexp.Regexp{
		"the arrival reads /proc/fb before the vtconsole loop": regexp.MustCompile(
			`(?s)static int arrive\(.*\} else if \(readfile\("/proc/fb", fbs, sizeof fbs\) <= 0 \|\| !fbany\(fbs\)\) \{\s+(/\*.*?\*/\s+)?pr\("[^"]*"\);\s+\} else \{\s+char \*\*vt;\s+int nv = dirlist\("/sys/class/vtconsole"`),
		"quietConsole's give-back asks before binding": regexp.MustCompile(
			`(?s)func quietConsole\(\) func\(\) \{.*if len\(off\) > 0 && !fbRegistered\(\) \{.*?return\s+\}\s+for _, v := range off \{\s+os\.WriteFile\(filepath\.Join\(v, "bind"\), \[\]byte\("1"\)`),
		"quietDisplay's give-back asks before binding": regexp.MustCompile(
			`(?s)func quietDisplay\(\) func\(\) \{.*if !fbRegistered\(\) \{\s+bound = nil[^\n]*\n\s+\}\s+for _, v := range bound \{`),
		"fbRegistered reads /proc/fb": regexp.MustCompile(
			`func fbRegistered\(\) bool \{\s+b, err := os\.ReadFile\("/proc/fb"\)\s+return err == nil && fbListed\(string\(b\)\)`),
	} {
		if !re.MatchString(core + dev + disp) {
			t.Errorf("F69: %s", what)
		}
	}
	// No other writer of a vtconsole's bind: a new one must ask too.
	writes := regexp.MustCompile(`(?m)^.*(writefile\(p, "1"\)|WriteFile\([^\n]*bind[^\n]*\[\]byte\("1"\)).*$`)
	if n := len(writes.FindAllString(core+dev+disp, -1)); n != 3 {
		t.Errorf("F69: %d places bind the text console, this test knows 3; make the new one ask fbRegistered/fbany and count it here", n)
	}
}
