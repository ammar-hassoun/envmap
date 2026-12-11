package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// F130: the move leaves the service it was started from before anything else.
func TestOwnGroupLayouts(t *testing.T) {
	procs := func(root, where string) string {
		f := filepath.Join(root, where, "envmove", "cgroup.procs")
		os.Chmod(f, 0o600) // written write-only, as the kernel's own files are
		b, _ := os.ReadFile(f)
		return string(b)
	}
	mk := func(files ...string) string {
		root := t.TempDir()
		for _, f := range files {
			os.MkdirAll(filepath.Dir(filepath.Join(root, f)), 0o755)
			os.WriteFile(filepath.Join(root, f), nil, 0o644)
		}
		return root
	}
	// the unified hierarchy alone (EL9, Debian 12 and later)
	root := mk("cgroup.controllers", "cgroup.procs")
	if err := ownGroupAt(root, 4242); err != nil || procs(root, "") != "4242" {
		t.Errorf("unified: not moved (%v, %q)", err, procs(root, ""))
	}
	// systemd's own hierarchy (CentOS 7, EL8)
	root = mk("systemd/cgroup.procs", "cpu/cgroup.procs")
	if err := ownGroupAt(root, 4242); err != nil || procs(root, "systemd") != "4242" {
		t.Errorf("legacy: not moved in systemd's hierarchy (%v, %q)", err, procs(root, "systemd"))
	}
	if procs(root, "cpu") != "" {
		t.Error("legacy: moved in a controller's hierarchy, which systemd does not track services by")
	}
	// hybrid: systemd tells its services apart in the unified hierarchy beside its own
	root = mk("systemd/cgroup.procs", "unified/cgroup.procs", "unified/cgroup.controllers")
	if err := ownGroupAt(root, 4242); err != nil || procs(root, "systemd") != "4242" || procs(root, "unified") != "4242" {
		t.Errorf("hybrid: not moved in both (%v, %q, %q)", err, procs(root, "systemd"), procs(root, "unified"))
	}
	// no service manager's hierarchy at all: nothing to leave, and the move goes on
	root = mk()
	if err := ownGroupAt(root, 4242); err != nil {
		t.Errorf("no hierarchy: refused (%v)", err)
	}
	// a hierarchy it cannot move in is said, not passed over
	root = mk("systemd/cgroup.procs", "systemd/envmove")
	if err := ownGroupAt(root, 4242); err == nil {
		t.Error("a move that failed in systemd's hierarchy was taken for done")
	}
}

func TestOwnGroupFirst(t *testing.T) {
	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\nfunc send\(.*?\n}\n`).FindString(string(b))
	if m == "" {
		t.Fatal("send not found in snap.go")
	}
	own := strings.Index(m, "if err := ownGroup(); err != nil {")
	if own < 0 {
		t.Fatal("send does not leave the service it was started from")
	}
	for _, later := range []string{"balloonRefusal(", "quietVMCI()", "letGo(", "quietKVM()", "runCore("} {
		if i := strings.Index(m, later); i >= 0 && i < own {
			t.Errorf("%s comes before the move leaves the agent's service", later)
		}
	}
	if !strings.Contains(m, "letGo(") {
		t.Error("send no longer lets go of the devices: this test no longer looks at the right function")
	}
}
