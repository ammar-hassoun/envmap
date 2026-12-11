package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// ownGroupAt is ownGroup under root. With the unified hierarchy alone the
// process moves there. Otherwise it moves in systemd's own hierarchy and, in
// the hybrid layout, in the unified one mounted beside it as well, which is
// where systemd then tells its services' processes apart. A system with
// neither has no service manager that could stop it: there is nothing to
// leave.
func ownGroupAt(root string, pid int) error {
	p := []byte(strconv.Itoa(pid))
	if _, err := os.Stat(filepath.Join(root, "cgroup.controllers")); err == nil {
		d := filepath.Join(root, "envmove")
		os.Mkdir(d, 0o755)
		return os.WriteFile(filepath.Join(d, "cgroup.procs"), p, 0o200)
	}
	for _, h := range []string{"systemd", "unified"} {
		if _, err := os.Stat(filepath.Join(root, h, "cgroup.procs")); err != nil {
			continue
		}
		d := filepath.Join(root, h, "envmove")
		os.Mkdir(d, 0o755)
		if err := os.WriteFile(filepath.Join(d, "cgroup.procs"), p, 0o200); err != nil {
			return fmt.Errorf("%s hierarchy: %w", h, err)
		}
	}
	return nil
}
