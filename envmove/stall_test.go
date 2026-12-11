package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

type fakeTimer struct {
	f       func()
	stopped bool
}

func (t *fakeTimer) Stop() bool { t.stopped = true; return true }

// F91 (M025d, 10 December 2026): a step between stopping VMware Tools and the
// freeze never returned, and EnvMap took the quiet VM for a frozen one.
func TestStallGuard(t *testing.T) {
	var tm *fakeTimer
	after := func(d time.Duration, f func()) interface{ Stop() bool } {
		if d != stallLimit {
			t.Errorf("watched for %s, want %s", d, stallLimit)
		}
		tm = &fakeTimer{f: f}
		return tm
	}
	backs, said := 0, []string{}
	back := onceFunc(func() { backs++ })
	g := guardFreeze(stallLimit, "169.254.75.186:8000", true, back, func(l string) { said = append(said, l) }, after)
	g.at(stepDisplay)
	tm.f() // the step did not return in time
	if backs != 1 {
		t.Errorf("the tools were given back %d times, want 1", backs)
	}
	if len(said) != 1 || !strings.HasPrefix(said[0], "STALLED (to 169.254.75.186:8000): the move stopped before anything was frozen: "+stepDisplay+
		" did not return in 5m0s, so VMware Tools run again") || !strings.Contains(said[0], "display driver did not answer") ||
		!strings.Contains(said[0], "until the system restarts") {
		t.Errorf("said %q", said)
	}
	if err := g.freezeNow(); err == nil || !strings.Contains(err.Error(), "before anything was frozen") {
		t.Errorf("after a stall the freeze must be refused, got %v", err)
	}
	back() // the move's own deferred give-back, later
	if backs != 1 {
		t.Errorf("the tools were given back %d times, want 1", backs)
	}

	backs, said = 0, nil
	g = guardFreeze(stallLimit, "169.254.75.186:8000", false, onceFunc(func() { backs++ }), func(l string) { said = append(said, l) }, after)
	g.at(stepLetGo)
	if err := g.freezeNow(); err != nil {
		t.Fatalf("reached in time: %v", err)
	}
	if !tm.stopped {
		t.Error("reaching the freeze must stop the watch")
	}
	tm.f() // a timer that fired as it was stopped
	if backs != 0 || len(said) != 0 {
		t.Errorf("reached in time, yet the guard acted: %d %q", backs, said)
	}
	g = guardFreeze(stallLimit, "169.254.75.186:8000", false, func() {}, func(l string) { said = append(said, l) }, after)
	g.at(stepMemory)
	tm.f()
	if len(said) != 1 || !strings.Contains(said[0], stepMemory+" did not return in 5m0s, so nothing more is done") ||
		strings.Contains(said[0], "VMware Tools") || strings.Contains(said[0], "display driver") {
		t.Errorf("without VMware Tools: %q", said)
	}
}

// F90 (M025d): the snapshot device is opened only at the hand-over, after the
// screen is switched off, and the steps after the tools stop are watched.
func TestSnapshotOpenedLast(t *testing.T) {
	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "func send(")
	j := strings.Index(s[i:], "\nfunc ") + i
	send := s[i:j]
	at := func(re string) int {
		m := regexp.MustCompile(re).FindStringIndex(send)
		if m == nil {
			t.Fatalf("send: no %s", re)
		}
		return m[0]
	}
	probe := at(`if probe, err := syscall\.Open\("/dev/snapshot", syscall\.O_RDONLY\|syscall\.O_CLOEXEC, 0\); err != nil \{[^}]+\} else \{\s+syscall\.Close\(probe\)\s+\}`)
	tools := at(`backVMCI0, verr := quietVMCI\(\)\s+backVMCI := onceFunc\(backVMCI0\)`)
	guard := at(`guard := guardFreeze\(stallLimit, to, hadTools == nil, backVMCI,`)
	disp := at(`guard\.at\(stepDisplay\)\s+defer quietDisplay\(\)\(\)`)
	now := at(`if err := guard\.freezeNow\(\); err != nil \{`)
	open := at(`snap, err := syscall\.Open\("/dev/snapshot", syscall\.O_RDONLY\|syscall\.O_CLOEXEC, 0\)`)
	core := at(`err = runCore\("leave", snap, core, extra\.\.\.\)`)
	if !(probe < tools && tools < guard && guard < disp && disp < now && now < open && open < core) {
		t.Errorf("order: probe %d, tools %d, guard %d, display %d, freezeNow %d, open %d, core %d", probe, tools, guard, disp, now, open, core)
	}
	if n := strings.Count(send, `syscall.Open("/dev/snapshot"`); n != 2 {
		t.Errorf("the snapshot device is opened %d times in send, want the probe and the one held", n)
	}
	for _, st := range []string{"stepKVM", "stepCPUs", "stepConsole", "stepMemory", "stepLetGo", "stepHandOff"} {
		if !strings.Contains(send, "guard.at("+st+")") {
			t.Errorf("send does not name %s to the guard", st)
		}
	}
}
