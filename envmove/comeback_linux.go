//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// runComeBackWatch is the helper: envmove comeback-watch PID START.
func runComeBackWatch(args []string) error {
	if len(args) != 2 {
		return fmt.Errorf("comeback-watch needs PID START")
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	kmsg, _ := os.OpenFile("/dev/kmsg", os.O_WRONLY, 0)
	say := func(l string) {
		fmt.Println(l)
		if kmsg != nil {
			kmsg.WriteString("<5>" + l + "\n")
		}
	}
	// the devices, irqbalance (F134) and the disks' write traces, which the
	// kernel keeps after the program that set them up has ended (F135)
	comeBackWatch(pid, args[1], procStart, func() { pciRescan(); continueIRQBalance(); dropAbandonedTraces(say) }, say,
		func() { time.Sleep(time.Second) })
	return nil
}

// watchComeBack starts the helper and returns what stops it, once however
// often it is called.
func watchComeBack() func() {
	start := procStart(os.Getpid())
	self, err := os.Executable()
	if err == nil && start == "" {
		err = fmt.Errorf("its own start time cannot be read")
	}
	var c *exec.Cmd
	if err == nil {
		c = exec.Command(self, "comeback-watch", strconv.Itoa(os.Getpid()), start)
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // not ended with this program's session
		err = c.Start()
	}
	if err != nil {
		fmt.Printf("devices: no helper watches this move (%v): if it ended before the freeze, the devices let go of "+
			"would come back only at the next restart\n", err)
		return func() {}
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			c.Process.Kill()
			c.Wait()
		})
	}
}
