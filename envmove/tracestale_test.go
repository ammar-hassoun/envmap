package main

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"
)

// F135: a trace is somebody's only while a process reads it.
func TestTraceReaders(t *testing.T) {
	root := t.TempDir()
	proc := func(pid, comm string, links ...string) {
		fd := filepath.Join(root, pid, "fd")
		if err := os.MkdirAll(fd, 0o755); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(root, pid, "comm"), []byte(comm+"\n"), 0o644)
		for i, l := range links {
			if err := os.Symlink(l, filepath.Join(fd, string(rune('3'+i)))); err != nil {
				t.Fatal(err)
			}
		}
	}
	proc("10", "blktrace", "/dev/null", "/sys/kernel/debug/block/sda/trace0", "/sys/kernel/debug/block/sda/trace1")
	proc("11", "other", "/sys/kernel/debug/block/sda1/trace0")    // another disk's trace
	proc("12", "watcher", "/debug/block/sdb/dropped")             // debugfs mounted elsewhere, its counter file
	proc("13", "envmove", "/sys/kernel/debug/block/sda/trace2")   // this program itself
	proc("14", "lookalike", "/sys/kernel/debug/block/sda/tracer") // not a trace file
	proc("15", "lookalike", "/var/log/block/sda/trace0.txt")      // not a trace file
	os.MkdirAll(filepath.Join(root, "self"), 0o755)               // not a process number
	for _, c := range []struct {
		name string
		want []string
	}{
		{"sda", []string{"blktrace (process 10)"}},
		{"sdb", []string{"watcher (process 12)"}},
		{"sda1", []string{"other (process 11)"}},
		{"sdc", nil},
	} {
		if got := traceReaders(root, c.name, 13); !reflect.DeepEqual(got, c.want) {
			t.Errorf("F135: readers of %s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// F135: the tracer takes down a trace nobody reads and refuses one that is
// read; the helper takes the move's own down once this program has ended; a
// stop before the freeze says that nothing was frozen.
func TestStaleTraceWired(t *testing.T) {
	read := func(f string) []byte {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	dc, cb, ts, mn, sn := read("diskcopy.go"), read("comeback_linux.go"), read("tracestale_linux.go"), read("main.go"), read("snap.go")
	for _, c := range []struct {
		src  []byte
		re   string
		what string
	}{
		{dc, `func startTracer\(d copyDisk, idx int\) \(\*tracer, error\) \{\s+return setupTracer\(d, idx, true\)`, "the first try may take a trace down"},
		{dc, `(?s)if e == syscall\.EBUSY \{.*?if who := traceReaders\("/proc", d\.Name, os\.Getpid\(\)\); len\(who\) > 0 \{\s+return nil, fmt\.Errorf\([^;]*; nothing was frozen"`, "a read trace is refused with its reader"},
		{dc, `(?s)if !retry \{\s+return nil, fmt\.Errorf.*?if err := takeDownTrace\(d\.Name\); err != nil \{.*?return setupTracer\(d, idx, false\)`, "one taken down, then one more try"},
		{cb, `dropAbandonedTraces\(say\) \}, say,`, "the helper takes the move's traces down"},
		{ts, `(?s)func dropAbandonedTraces\(say func\(string\)\) \{.*?if who := traceReaders\("/proc", name, os\.Getpid\(\)\); len\(who\) > 0 \{\s+continue`, "the helper leaves a read trace alone"},
		{ts, `(?s)func takeDownTrace\(name string\) error \{.*?blkTraceStop.*?blkTraceTeardown`, "stopped, then removed"},
		{mn, `\} else if err != errSaid && err != errDied && !froze && !strings\.Contains\(err\.Error\(\), "nothing was frozen"\) \{[^}]*err = fmt\.Errorf\("%v; nothing was frozen", err\)`, "a stop before the freeze says so"},
		{sn, `froze = true\s+err = runCore\("leave", snap, core, extra\.\.\.\)`, "froze is set as the frozen part starts"},
	} {
		if !regexp.MustCompile(c.re).Match(c.src) {
			t.Error("F135: " + c.what)
		}
	}
}
