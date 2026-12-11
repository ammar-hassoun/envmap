package main

// A write trace that nobody reads is taken down (F135, FI4, 11 December 2026).
//
// The disk copy follows the system's writes through the kernel's block-I/O
// tracer (diskcopy.go). The kernel keeps a trace on a disk until somebody
// takes it down: it does not end with the process that set it up. FI3 killed
// this program on purpose once it had let go of the devices (the come-back
// helper brought them back, as it should), and the traces it had set up on
// sda and sdb stayed. The next move of that system, Debian 12 between two
// Proxmox hosts, stopped at the copy with "sda is already being traced by
// something else", and the page said only "the move did not happen", because
// the line did not say that nothing was frozen (main.go now adds it to every
// stop before the freeze).
//
// A trace is read through its files in the kernel's debug filesystem
// (block/NAME/trace0, trace1, ..., dropped, msg). A trace no process has open
// is read by nobody: it was left behind, by a move or by a blktrace that was
// killed, and taking it down costs nobody anything. A trace that a process
// reads is that process's: the move is refused with the process named.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// traceFile is a file of a block-I/O trace, wherever the debug filesystem is
// mounted; the first group is the disk's name.
var traceFile = regexp.MustCompile(`/block/([^/]+)/(trace\d+|dropped|msg)$`)

// traceReaders names the processes other than self that have a file of disk
// name's trace open, as "comm (process N)", out of procRoot (/proc).
func traceReaders(procRoot, name string, self int) []string {
	ents, _ := os.ReadDir(procRoot)
	var out []string
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		fds, _ := os.ReadDir(filepath.Join(procRoot, e.Name(), "fd"))
		for _, fd := range fds {
			t, err := os.Readlink(filepath.Join(procRoot, e.Name(), "fd", fd.Name()))
			if m := traceFile.FindStringSubmatch(t); err == nil && m != nil && m[1] == name {
				comm, _ := os.ReadFile(filepath.Join(procRoot, e.Name(), "comm"))
				out = append(out, fmt.Sprintf("%s (process %d)", strings.TrimSpace(string(comm)), pid))
				break
			}
		}
	}
	sort.Strings(out)
	return out
}
