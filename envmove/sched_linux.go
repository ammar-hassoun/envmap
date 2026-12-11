package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Why: sched.go.

func readTrim(p string) string {
	b, _ := os.ReadFile(p)
	return strings.TrimSpace(string(b))
}

func hasWord(s, w string) bool {
	for _, f := range strings.Fields(strings.ReplaceAll(s, ",", " ")) {
		if f == w {
			return true
		}
	}
	return false
}

// cgroupMounts: where cgroup v2 is mounted, and cgroup v1's cpuset hierarchy
// if there is one (a hybrid system keeps cpuset on v1).
func cgroupMounts() (v2, v1cpuset string) {
	b, _ := os.ReadFile("/proc/mounts")
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		if f[2] == "cgroup2" && v2 == "" {
			v2 = f[1]
		}
		if f[2] == "cgroup" && hasWord(f[3], "cpuset") && v1cpuset == "" {
			v1cpuset = f[1]
		}
	}
	return v2, v1cpuset
}

// domainSet: the online processors that belong in the scheduling domains.
func domainSet() map[int]bool {
	v2, v1 := cgroupMounts()
	eff := ""
	if v1 == "" && v2 != "" {
		eff = readTrim(v2 + "/cpuset.cpus.effective")
	}
	isolated := readTrim("/sys/devices/system/cpu/isolated")
	if v2 != "" {
		if i := readTrim(v2 + "/cpuset.cpus.isolated"); i != "" {
			isolated += "," + i
		}
	}
	return shouldBeInDomains(cpusOnline(), eff, isolated)
}

// schedHoles: the processors that belong in a scheduling domain and are in
// none. Nothing when it cannot be told (no /proc/schedstat).
func schedHoles() []int {
	set := domainSet()
	if len(set) == 0 {
		return nil
	}
	b, err := os.ReadFile("/proc/schedstat")
	if err != nil {
		return nil
	}
	return domainless(string(b), set)
}

// rebuildDomains has the kernel build the scheduling domains again (sched.go).
func rebuildDomains() (err error) {
	v2, v1 := cgroupMounts()
	if v1 != "" {
		f := v1 + "/cpuset.sched_load_balance"
		if err := os.WriteFile(f, []byte("0"), 0o200); err != nil {
			return fmt.Errorf("the root cpuset's load balancing could not be switched off for a moment: %w", err)
		}
		if err := os.WriteFile(f, []byte("1"), 0o200); err != nil {
			return fmt.Errorf("the root cpuset's load balancing could not be switched back on (%v); it is off, and the scheduler does not "+
				"balance work between processors until it is on again (%s)", err, f)
		}
		return nil
	}
	if v2 == "" {
		return errors.New("no cpuset hierarchy is mounted")
	}
	if !hasWord(readTrim(v2+"/cgroup.controllers"), "cpuset") {
		return errors.New("the cpuset controller is not available")
	}
	cpu, ok := partitionCPU(domainSet())
	if !ok {
		return errors.New("fewer than two processors are balanced by the root cpuset")
	}
	if !hasWord(readTrim(v2+"/cgroup.subtree_control"), "cpuset") {
		if err := os.WriteFile(v2+"/cgroup.subtree_control", []byte("+cpuset"), 0o200); err != nil {
			return fmt.Errorf("the cpuset controller could not be switched on for a moment: %w", err)
		}
		defer func() {
			if e := os.WriteFile(v2+"/cgroup.subtree_control", []byte("-cpuset"), 0o200); e != nil {
				fmt.Printf("processors: the cpuset controller, switched on for a moment, stays on (%v); with no limits set it changes nothing\n", e)
			}
		}()
	}
	dir := fmt.Sprintf("%s/envmove-sched-%d", v2, os.Getpid())
	if err := os.Mkdir(dir, 0o755); err != nil {
		return fmt.Errorf("a cgroup for the moment's partition could not be made: %w", err)
	}
	defer func() {
		if e := os.Remove(dir); e != nil {
			fmt.Printf("processors: the cgroup %s, made for a moment, could not be removed (%v)\n", dir, e)
		}
	}()
	part := dir + "/cpuset.cpus.partition"
	if err := os.WriteFile(dir+"/cpuset.cpus", []byte(strconv.Itoa(cpu)), 0o200); err != nil {
		return fmt.Errorf("CPU%d could not be given to the moment's partition: %w", cpu, err)
	}
	if err := os.WriteFile(part, []byte("root"), 0o200); err != nil {
		return fmt.Errorf("the kernel refused the moment's partition: %w", err)
	}
	state := readTrim(part)
	if err := os.WriteFile(part, []byte("member"), 0o200); err != nil {
		return fmt.Errorf("the moment's partition could not be ended: %w", err)
	}
	if !strings.HasPrefix(state, "root") {
		return fmt.Errorf("the kernel did not make the moment's partition (%s)", state)
	}
	return nil
}

// schedReady mends, before a freeze, the processors in no scheduling domain;
// an error means the kernel could not stop them for the image.
func schedReady() error {
	holes := schedHoles()
	if len(holes) == 0 {
		return nil
	}
	err := rebuildDomains()
	if left := schedHoles(); len(left) > 0 {
		why := "they are still in none"
		if err != nil {
			why = err.Error()
		}
		return fmt.Errorf("processors: %s in no scheduling domain (brought online outside a resume, after an earlier move or by hand), "+
			"so the kernel cannot stop it for the image, and rebuilding the domains did not mend it (%s). Move this VM powered off "+
			"(shut down, then move), which needs no processor to stop; nothing was frozen", isIn(left), why)
	}
	fmt.Printf("processors: %s in no scheduling domain (brought online outside a resume, after an earlier move or by hand), so the "+
		"kernel could not have stopped it for the image; the domains were rebuilt and every processor is in one again\n", isIn(holes))
	return nil
}

// schedMend rebuilds the domains after a processor was brought back by hand.
func schedMend() {
	holes := schedHoles()
	if len(holes) == 0 {
		return
	}
	err := rebuildDomains()
	if left := schedHoles(); len(left) > 0 {
		why := "they are still in none"
		if err != nil {
			why = err.Error()
		}
		fmt.Printf("processors: %s in no scheduling domain after being brought back, and rebuilding the domains did not mend it (%s): "+
			"the scheduler does not balance work onto it, and the kernel cannot stop it to move this system again\n", isIn(left), why)
		return
	}
	fmt.Printf("processors: the scheduling domains were rebuilt for %s, brought back by hand (without that the scheduler does not "+
		"balance work onto it, and the kernel cannot stop it to move this system again)\n", cpuNames(holes))
}

func isIn(cs []int) string {
	if len(cs) == 1 {
		return cpuNames(cs) + " is"
	}
	return cpuNames(cs) + " are"
}
