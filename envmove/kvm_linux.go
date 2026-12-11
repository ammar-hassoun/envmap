package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Why: kvm.go.

func kvmLoaded() []string {
	var out []string
	for _, m := range kvmVendors {
		if b, err := os.ReadFile("/sys/module/" + m + "/initstate"); err == nil && strings.TrimSpace(string(b)) == "live" {
			out = append(out, m)
		}
	}
	return out
}

func kvmUsers(m string) int {
	b, _ := os.ReadFile("/sys/module/" + m + "/refcnt")
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// kvmRefusal is said before anything freezes, for a system that runs virtual
// machines of its own.
func kvmRefusal() error {
	for _, m := range kvmLoaded() {
		if n := kvmUsers(m); n > 0 {
			return fmt.Errorf("KVM: this system runs virtual machines of its own (%s is in use, %d holder%s); their processor "+
				"state cannot cross to another machine's virtualization, and KVM must be let go of for the move. Stop them "+
				"for the move and start them after, or move this VM powered off; nothing was frozen", m, n, plural(n))
		}
	}
	return nil
}

// quietKVM unloads the KVM vendor module nothing uses; its give-back loads it
// again, on whichever machine the system then runs.
func quietKVM() (func(), error) {
	var unloaded []string
	for _, m := range kvmLoaded() {
		if err := unloadOnly(m); err != nil {
			for i := len(unloaded) - 1; i >= 0; i-- {
				modprobeCmd(unloaded[i]).Run()
			}
			return func() {}, fmt.Errorf("KVM: %s could not be let go of for the move (%v): something started using it; "+
				"stop the virtual machines this system runs, or move this VM powered off; nothing was frozen", m, err)
		}
		unloaded = append(unloaded, m)
	}
	if len(unloaded) > 0 {
		fmt.Printf("KVM: %s unloaded for the move (nothing used it); it is loaded again afterwards, for the processors it then finds\n",
			strings.Join(unloaded, ", "))
	}
	return func() {
		_, _, ecx1, _ := cpuid(1, 0)
		_, _, ecx81, _ := cpuid(0x80000001, 0)
		for _, m := range unloaded {
			if !virtOffered(m, ecx1, ecx81) {
				fmt.Printf("KVM: this machine does not offer its processors' virtualization to the system, so %s stays unloaded; "+
					"virtual machines inside this system cannot start here (on VMware: Expose hardware assisted virtualization; "+
					"on Proxmox: a processor type with vmx or svm)\n", m)
				continue
			}
			if out, err := modprobeCmd(m).CombinedOutput(); err != nil {
				fmt.Printf("KVM: %s could not be loaded again (%v: %s); virtual machines inside this system cannot start "+
					"until it is (modprobe %s)\n", m, err, strings.TrimSpace(string(out)), m)
				continue
			}
			fmt.Printf("KVM: %s loaded again\n", m)
		}
	}, nil
}

func cpusOnline() string {
	b, _ := os.ReadFile("/sys/devices/system/cpu/online")
	return strings.TrimSpace(string(b))
}

// cpusBack brings up every processor that was online before the freeze and
// is not now. Through its hotplug target, never its online file: after a
// failed bring-up that file still reads 1 and writing it does nothing.
func cpusBack(before string) {
	missing := cpusMissing(before, cpusOnline())
	if len(missing) == 0 {
		return
	}
	states, _ := os.ReadFile("/sys/devices/system/cpu/hotplug/states")
	online, ok := onlineState(string(states))
	back := false
	defer func() {
		if back {
			schedMend() // brought up by hand, the processor is in no scheduling domain (sched.go)
		}
	}()
	for _, c := range missing {
		err := fmt.Errorf("the kernel names no hotplug state \"online\"")
		if ok {
			err = os.WriteFile(fmt.Sprintf("/sys/devices/system/cpu/cpu%d/hotplug/target", c), []byte(strconv.Itoa(online)), 0o200)
		}
		if err == nil && cpuList(cpusOnline())[c] {
			fmt.Printf("processors: CPU%d did not come back after the freeze (it was online before); brought online again\n", c)
			back = true
			continue
		}
		if err == nil {
			err = fmt.Errorf("the kernel did not start it")
		}
		fmt.Printf("processors: CPU%d did not come back after the freeze and could not be brought online (%v); "+
			"the system runs on %d of %d processors until it restarts\n", c, err, len(cpuList(cpusOnline())), len(cpuList(before)))
	}
}
