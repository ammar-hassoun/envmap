package main

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"testing"
)

func TestIRQBalancers(t *testing.T) {
	root := t.TempDir()
	for pid, comm := range map[string]string{"1": "systemd", "77": "irqbalance\n", "812": "irqbalance", "900": "bash", "901": "irqbalanced"} {
		os.MkdirAll(filepath.Join(root, pid), 0o755)
		os.WriteFile(filepath.Join(root, pid, "comm"), []byte(comm), 0o644)
	}
	os.MkdirAll(filepath.Join(root, "irq"), 0o755)
	if got := irqBalancers(root); !reflect.DeepEqual(got, []int{77, 812}) {
		t.Errorf("irqbalance processes: %v", got)
	}
	if got := irqBalancers(filepath.Join(root, "none")); len(got) != 0 {
		t.Errorf("no /proc, nobody: %v", got)
	}
}

// F134's wiring, read from the Linux-only files: irqbalance is held still
// after the helper starts and before any device is let go of, runs again as
// soon as the system runs (here or there), and the helper lets it run if
// this program ends before the freeze.
func TestIRQPauseWired(t *testing.T) {
	read := func(f string) []byte {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	snap, cb, ip := read("snap.go"), read("comeback_linux.go"), read("irqpause_linux.go")
	for _, c := range []struct {
		src  []byte
		re   string
		what string
	}{
		{snap, `(?s)stopWatch := watchComeBack\(\)\s+defer stopWatch\(\)\s+(//[^\n]*\n\s+)*irqBack := pauseIRQBalance\(\)\s+defer irqBack\(\)\s+if err := letGo\(keep\); err != nil`,
			"held still after the helper starts, before the let-go"},
		{snap, `err = runCore\("leave", snap, core, extra\.\.\.\)\s+stopWatch\(\)[^\n]*\n\s+irqBack\(\)`, "runs again as soon as the system runs"},
		{cb, `comeBackWatch\(pid, args\[1\], procStart, func\(\) \{ pciRescan\(\); continueIRQBalance\(\)(; [^}\n]*)? \}, say,`, "the helper lets it run again"},
		{ip, `(?s)func pauseIRQBalance\(\) func\(\) \{.*syscall\.Kill\(pid, syscall\.SIGSTOP\).*time\.Sleep\(irqSettle\).*syscall\.Kill\(pid, syscall\.SIGCONT\)`, "stop, settle, continue"},
		{ip, `(?s)func continueIRQBalance\(\) \{\s+for _, pid := range irqBalancers\("/proc"\) \{\s+syscall\.Kill\(pid, syscall\.SIGCONT\)`, "the helper's way back"},
	} {
		if !regexp.MustCompile(c.re).Match(c.src) {
			t.Error("F134: " + c.what)
		}
	}
}
