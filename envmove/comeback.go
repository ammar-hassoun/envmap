package main

// The devices let go of come back if this program ends before the freeze
// (F130, second half, 11 December 2026).
//
// Before the freeze the move lets go of the system's devices: its network
// cards, the guest agent's port, its USB and sound. If this program then ends
// before the system freezes, killed with a service (F130), by the kernel's
// out-of-memory killer, or by a fault of its own, nothing brings them back:
// the system runs on with no network and no agent, and on Proxmox EnvMap
// cannot tell it from a frozen one. So from just before the devices are let
// go of, a small helper of this program watches it. If it is gone, the helper
// brings the devices back and says so in the kernel's log and in the move's
// own; the agent then answers again, and EnvMap sees the system running where
// it was. The helper freezes and wakes with the system like everything else,
// and is stopped the moment the frozen part returns, wherever the system then
// runs: from there this program brings the devices back itself, and a helper
// still watching on the new VM would take a program ending there for a move
// that never happened.

import (
	"fmt"
	"os"
	"strings"
)

// statStart is the start time in a /proc/PID/stat line (field 22), which
// tells a process from a later one given the same number; "" if unreadable.
func statStart(stat string) string {
	i := strings.LastIndexByte(stat, ')') // the name may hold spaces and brackets
	if i < 0 {
		return ""
	}
	f := strings.Fields(stat[i+1:])
	if len(f) < 20 { // f[0] is field 3, the state
		return ""
	}
	return f[19]
}

func procStart(pid int) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return ""
	}
	return statStart(string(b))
}

// comeBackWatch waits while process pid, started at start, lives, then
// brings the devices back. A watch with no start time watches nothing.
func comeBackWatch(pid int, start string, startOf func(int) string, rescan func(), say func(string), tick func()) {
	if start == "" {
		return
	}
	for startOf(pid) == start {
		tick()
	}
	say("envmove: the move's program ended before the system froze, with devices let go of; they are brought back now")
	rescan()
	// EnvMap reads this line as the old copy's own (vmmove.came_back): the
	// move is undone, with this reason on the page
	say("THAWED: carrying on here: the move's program ended before the system froze, and the devices it had " +
		"let go of were brought back")
}
