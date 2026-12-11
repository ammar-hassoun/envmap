package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// M021d: a second move stops the first move's answerer before it starts its
// own, whether systemd runs it or it runs on its own.
func TestEarlierAnswererStopped(t *testing.T) {
	dir := t.TempDir()
	oldProc, oldPid := procDir, pcihpPidFile
	procDir, pcihpPidFile = dir+"/proc", dir+"/envmove-pcihp.pid"
	defer func() { procDir, pcihpPidFile = oldProc, oldPid }()
	proc := func(pid int, cmd ...string) {
		d := filepath.Join(procDir, strconv.Itoa(pid))
		os.MkdirAll(d, 0o755)
		os.WriteFile(d+"/cmdline", []byte(strings.Join(cmd, "\x00")+"\x00"), 0o644)
	}
	gone := func(pid int) error { return os.RemoveAll(filepath.Join(procDir, strconv.Itoa(pid))) }
	nowait := func(time.Duration) {}

	// under systemd: the unit is stopped, and a failed one's name freed
	var ran []string
	active := true
	run := func(name string, args ...string) (string, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		if len(args) > 0 && args[0] == "is-active" && !active {
			return "", errors.New("exit status 3")
		}
		return "", nil
	}
	got := strings.Join(stopEarlierPCIHP(run, gone, nowait), "\n")
	if !strings.Contains(strings.Join(ran, "\n"), "systemctl stop "+pcihpUnit) || !strings.Contains(got, "earlier move stopped") {
		t.Errorf("the unit was not stopped: %v\n%s", ran, got)
	}
	if !strings.Contains(strings.Join(ran, "\n"), "systemctl reset-failed "+pcihpUnit) {
		t.Error("a failed unit's name is not freed for systemd-run")
	}

	// on its own: by the process number it keeps, and only if that process is an answerer
	active, ran = false, nil
	proc(4242, "/dev/shm/envmove-pcihp-1/envmove-pcihp", "pcihp", "ae00", "1=05.0")
	os.WriteFile(pcihpPidFile, []byte("4242\n"), 0o600)
	var termed []int
	term := func(pid int) error { termed = append(termed, pid); return gone(pid) }
	got = strings.Join(stopEarlierPCIHP(run, term, nowait), "\n")
	if len(termed) != 1 || termed[0] != 4242 || !strings.Contains(got, "earlier move stopped") {
		t.Errorf("the answerer on its own was not stopped: %v\n%s", termed, got)
	}
	// a number given out again to another program is left alone
	proc(4243, "/usr/sbin/sshd", "-D")
	os.WriteFile(pcihpPidFile, []byte("4243\n"), 0o600)
	termed = nil
	if got := stopEarlierPCIHP(run, term, nowait); len(termed) != 0 || len(got) != 0 {
		t.Errorf("another program was stopped: %v %v", termed, got)
	}
	// M022c: a number that names no answerer (an older engine's answerer ended
	// without taking it away) is taken away, and nothing is said
	if _, err := os.Stat(pcihpPidFile); err == nil {
		t.Error("a process number naming another program was kept")
	}
	os.WriteFile(pcihpPidFile, []byte("70627\n"), 0o600)
	if got := stopEarlierPCIHP(run, term, nowait); len(termed) != 0 || len(got) != 0 {
		t.Errorf("a process gone was stopped or said: %v %v", termed, got)
	}
	if _, err := os.Stat(pcihpPidFile); err == nil {
		t.Error("a process number naming a process gone was kept")
	}
	// one that does not stop is said
	proc(4244, "/run/envmove-pcihp-2/envmove-pcihp", "pcihp", "ae00")
	os.WriteFile(pcihpPidFile, []byte("4244\n"), 0o600)
	if got := strings.Join(stopEarlierPCIHP(run, func(int) error { return nil }, nowait), "\n"); !strings.Contains(got, "did not stop; two answer now") {
		t.Errorf("a stop that failed is not said: %s", got)
	}
}

func TestEarlierAnswererWired(t *testing.T) {
	b, err := os.ReadFile("pcihp_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)func startPCIHP\(\) \{\s+if pcihpStarted \{\s+return\s+\}\s+pcihpStarted = true\s+(//[^\n]*\n\s+)*for _, l := range stopEarlierPCIHP\(.*?if targetPCIHP == "" \|\| !movedNoACPI \{\s+return`).Match(b) {
		t.Error("startPCIHP does not stop an earlier answerer before it decides whether to start one")
	}
	if !regexp.MustCompile(`(?s)func runPCIHP\(.*os\.WriteFile\(pcihpPidFile, \[\]byte\(mine\+"\\n"\), 0o600\)\s+leave := func\(\) \{\s+unmask\(\)\s+if b, _ := os\.ReadFile\(pcihpPidFile\); strings\.TrimSpace\(string\(b\)\) == mine \{\s+os\.Remove\(pcihpPidFile\)\s+\}\s+\}\s+defer leave\(\).*signal\.Notify\(stop, syscall\.SIGTERM.*<-stop\s+leave\(\)\s+os\.Exit\(0\).*for \{\s+out, ok := hotplugPass`).Match(b) {
		t.Error("runPCIHP does not keep its process number, or one of its endings does not give the event back and take the number away")
	}
	if regexp.MustCompile(`(?s)func runPCIHP\(.*defer unmask\(\)`).Match(b) {
		t.Error("runPCIHP's own ending gives the event back but keeps its process number (M022c)")
	}
}
