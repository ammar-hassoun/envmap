package main

// An earlier move's answerer, stopped before this move's starts.
//
// Measured on 10 December 2026 (M021d): Debian 13.8 moved between Proxmox
// clusters a second time. The answerer started after its first arrival runs
// until the next restart, so it was frozen and thawed with the system and
// went on answering on the new machine with the first machine's map of its
// buses. systemd-run refused the new one's unit name ("already loaded"), the
// engine started the new answerer on its own beside it, and both answered
// the transfer card's removal: the earlier one said it "could not let go".
// It answers for the machine it was started on, so on arrival it is stopped,
// by its unit or by the process number it keeps, and only then is this
// move's answerer started. Up to the freeze it is needed: it answers the
// transfer card's hot-add on the machine the system is leaving.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const pcihpUnit = "envmove-pcihp.service"

// pcihpPidFile is where a running answerer keeps its process number;
// procDir is the kernel's process list (folders in tests).
var pcihpPidFile = "/run/envmove-pcihp.pid"
var procDir = "/proc"

// isAnswerer says whether a process is an answerer, by its command line.
func isAnswerer(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("%s/%d/cmdline", procDir, pid))
	if err != nil {
		return false
	}
	f := strings.Split(string(b), "\x00")
	return len(f) > 1 && strings.HasPrefix(filepath.Base(f[0]), "envmove") && f[1] == "pcihp"
}

// stopEarlierPCIHP stops an answerer left by an earlier move, and says so.
func stopEarlierPCIHP(run runner, term func(int) error, wait func(time.Duration)) []string {
	var out []string
	stopped := "hot-plug: the answerer of an earlier move stopped (it answered for the machine it was started on)"
	if _, err := run("systemctl", "is-active", "--quiet", pcihpUnit); err == nil {
		if o, err := run("systemctl", "stop", pcihpUnit); err != nil {
			out = append(out, "hot-plug: the answerer of an earlier move could not be stopped: "+firstLine(o))
		} else {
			out = append(out, stopped)
		}
	}
	run("systemctl", "reset-failed", pcihpUnit) // a failed unit keeps its name, which systemd-run then refuses
	b, _ := os.ReadFile(pcihpPidFile)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if pid > 1 && pid != os.Getpid() && isAnswerer(pid) {
		term(pid)
		for i := 0; i < 30 && isAnswerer(pid); i++ {
			wait(100 * time.Millisecond)
		}
		if isAnswerer(pid) {
			out = append(out, fmt.Sprintf("hot-plug: the answerer of an earlier move (process %d) did not stop; two answer now", pid))
		} else {
			out = append(out, stopped)
		}
	}
	if len(b) > 0 && (pid <= 1 || !isAnswerer(pid)) {
		os.Remove(pcihpPidFile) // names no answerer: an older engine's answerer ended without taking it away
	}
	return out
}
