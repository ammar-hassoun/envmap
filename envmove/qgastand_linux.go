package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// qgaPaths: where a distribution puts qemu-ga. The engine runs under the
// guest tools' service, whose PATH may be short.
var qgaPaths = []string{"/usr/bin/qemu-ga", "/usr/sbin/qemu-ga", "/usr/local/bin/qemu-ga", "/usr/local/sbin/qemu-ga"}

// noAgentHere: none of the agent's units is installed and no qemu-ga program
// is. A unit that is installed but switched off is the owner's choice, and
// the stand-in does not answer for it either.
func noAgentHere(units []string) bool {
	for _, u := range units {
		if unitProp(systemctl, u, "LoadState") == "loaded" {
			return false
		}
	}
	if has("qemu-ga") {
		return false
	}
	for _, p := range qgaPaths {
		if _, err := os.Stat(p); err == nil {
			return false
		}
	}
	return true
}

const standInDir = "envmove-qga-"

// startStandIn starts the stand-in as a unit of its own, from a copy of this
// program (the engine's own file may be removed after the move, and the
// engine ends now), with this engine's log and process number.
func startStandIn() {
	self, err := os.Executable()
	if err != nil {
		fmt.Println("tools: cannot find this program to answer the agent's port:", err)
		return
	}
	logPath, _ := os.Readlink("/proc/self/fd/1")
	if !strings.HasPrefix(logPath, "/") {
		logPath = "" // not a file: the stand-in answers the ping and reads nothing
	}
	dir, err := privateExecDir(standInDir)
	if err != nil {
		fmt.Println("tools: cannot answer the agent's port:", err)
		return
	}
	keep := filepath.Join(dir, "envmove-qga")
	if b, err := os.ReadFile(self); err != nil || os.WriteFile(keep, b, 0o700) != nil {
		os.RemoveAll(dir)
		fmt.Println("tools: cannot keep a copy of this program to answer the agent's port in", dir)
		return
	}
	args := []string{keep, "qga", logPath, strconv.Itoa(os.Getpid())}
	what := fmt.Sprintf("tools: this system has no QEMU guest agent: EnvMap Move answers its port in its place "+
		"until EnvMap has read this log (at most %s), with a ping and this log and nothing else", standInFor)
	if p, err := exec.LookPath("systemd-run"); err == nil {
		systemctl("reset-failed", "envmove-qga.service")
		out, err := exec.Command(p, append([]string{"--unit=envmove-qga", "--collect",
			"--description=EnvMap Move: answers the QEMU guest agent's port while the move ends"}, args...)...).CombinedOutput()
		if err == nil {
			fmt.Println(what + " (unit envmove-qga)")
			return
		}
		fmt.Printf("tools: systemd-run refused the agent's stand-in (%s); starting it on its own\n", strings.TrimSpace(string(out)))
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		os.RemoveAll(dir)
		fmt.Println("tools: cannot answer the agent's port:", err)
		return
	}
	fmt.Println(what)
}

// runQGA is the stand-in: envmove qga LOG ENGINEPID.
func runQGA(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("qga: expected LOG ENGINEPID, got %q", strings.Join(args, " "))
	}
	if self, err := os.Executable(); err == nil && strings.HasPrefix(filepath.Base(filepath.Dir(self)), standInDir) {
		os.RemoveAll(filepath.Dir(self)) // the copy startStandIn wrote, and only it
	}
	pid, _ := strconv.Atoi(args[1])
	engine := func() bool { return pid > 1 && syscall.Kill(pid, 0) == nil }
	dev := ""
	for i := 0; i < 150 && dev == ""; i++ {
		if dev = qgaPort(); dev == "" {
			time.Sleep(200 * time.Millisecond)
		}
	}
	if dev == "" {
		return fmt.Errorf("qga: the agent's port is not there")
	}
	f, err := os.OpenFile(dev, os.O_RDWR, 0)
	if err != nil {
		// EBUSY: something opened it first, a qemu-ga after all
		fmt.Printf("qga: the agent's port %s is not free (%v): nothing to answer for\n", dev, err)
		return nil
	}
	defer f.Close()
	lines := make(chan string)
	go func() {
		r := bufio.NewReaderSize(f, 1<<16)
		for {
			l, err := r.ReadString('\n')
			if l != "" && err == nil {
				lines <- l
				continue
			}
			if err != nil {
				time.Sleep(200 * time.Millisecond) // nobody is connected on the host's side
			}
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	s := newStandIn(args[0], engine, shutdownAs)
	fmt.Printf("qga: answering the agent's port %s in its place\n", dev)
	why := serveStandIn(s, lines, f, time.Now().Add(standInFor), time.Now, tick.C)
	fmt.Println("qga: the port is let go:", why)
	return nil
}

// shutdownAs is qemu-ga's guest-shutdown: the system's own shutdown.
func shutdownAs(mode string) error {
	flag := map[string]string{"powerdown": "-P", "halt": "-H", "reboot": "-r"}[mode]
	if flag == "" {
		return fmt.Errorf("unknown shutdown mode %q", mode)
	}
	for _, p := range []string{"/sbin/shutdown", "/usr/sbin/shutdown", "/bin/shutdown", "/usr/bin/shutdown"} {
		if _, err := os.Stat(p); err == nil {
			return exec.Command(p, flag, "+0", "hypervisor initiated shutdown").Start()
		}
	}
	return fmt.Errorf("this system has no shutdown program")
}
