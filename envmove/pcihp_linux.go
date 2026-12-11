//go:build linux

package main

// The Linux half of pcihp.go: what the receiver reads for it, and the
// answerer that does QEMU's PCI hot-plug for a system that arrived without
// running the new machine's ACPI program.

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// What the receiver said (preflight), and whether the moved kernel runs no
// ACPI program (the acpioff fix was applied to it).
var (
	targetPCIHP    string // QEMU's hot-plug registers and bus selectors (hotplugSpec), "" for none
	targetIRQRoute string // the routing plan for core.c (routeSpec), "" for none
	movedNoACPI    bool
)

// pciHello is what the receiver says for pcihp.go.
func pciHello() []string {
	var out []string // PCIHP= is one of the ACPI facts (acpifacts.go)
	l, why := irqRouteLine()
	if l != "" {
		out = append(out, l)
	}
	if why != "" {
		out = append(out, "interrupts: "+why)
	}
	return out
}

func pciConfig(addr string, n int) []byte {
	f, err := os.Open(filepath.Join(pciRoot, addr, "config"))
	if err != nil {
		return nil
	}
	defer f.Close()
	b := make([]byte, n)
	k, _ := f.ReadAt(b, 0)
	return b[:k]
}

func cfgID(c []byte) string {
	return fmt.Sprintf("%04x:%04x", binary.LittleEndian.Uint16(c[0:]), binary.LittleEndian.Uint16(c[2:]))
}

// irqRouteLine is the receiver's routing plan, "IRQROUTE=" and routeSpec, or
// why there is none worth saying ("" when this is not a QEMU machine).
func irqRouteLine() (string, string) {
	host := pciConfig("0000:00:00.0", 0x30)
	if len(host) < 0x30 || binary.LittleEndian.Uint16(host[0x2c:]) != 0x1af4 || binary.LittleEndian.Uint16(host[0x2e:]) != 0x1100 {
		return "", "" // not QEMU's host bridge: its wiring is not one EnvMap knows
	}
	var chip, isa, want string
	switch cfgID(host) {
	case "8086:29c0": // q35
		chip, isa, want = "ich9", "0000:00:1f.0", "8086:2918"
	case "8086:1237": // i440fx
		chip, isa, want = "piix", "0000:00:01.0", "8086:7000"
	default:
		return "", "QEMU's host bridge " + cfgID(host) + " is not one EnvMap knows the interrupt wiring of; devices found on arrival that use a PCI interrupt pin may get no interrupts"
	}
	c := pciConfig(isa, 0x70)
	if len(c) < 0x70 || cfgID(c) != want {
		return "", "the chipset is not at " + isa + " where QEMU puts it; devices found on arrival that use a PCI interrupt pin may get no interrupts"
	}
	route := map[byte]byte{}
	for r := byte(0x60); r <= 0x63; r++ {
		route[r] = c[r]
	}
	if chip == "ich9" {
		for r := byte(0x68); r <= 0x6b; r++ {
			route[r] = c[r]
		}
	}
	plan, notes, err := irqRoutePlan(chip, irqDevices(), route)
	if err != nil {
		return "", err.Error() + "; devices found on arrival that use a PCI interrupt pin may get no interrupts"
	}
	if len(plan) == 0 {
		return "", "the firmware gave the PCI interrupt lines no interrupt; devices found on arrival that use a PCI interrupt pin may get no interrupts"
	}
	why := ""
	if len(notes) > 0 {
		why = "the routing is switched on with the firmware's own lines; noted: " + strings.Join(notes, "; ")
	}
	return "IRQROUTE=" + routeSpec(isa, want, plan), why
}

// devfnSteps reads the devfn of each PCI device in a sysfs path, from the root bus down.
func devfnSteps(p string) []int {
	var out []int
	for _, c := range strings.Split(p, "/") {
		if len(c) != 12 || c[4] != ':' || c[7] != ':' || c[10] != '.' {
			continue
		}
		s, e1 := strconv.ParseUint(c[8:10], 16, 8)
		f, e2 := strconv.ParseUint(c[11:], 16, 8)
		if e1 != nil || e2 != nil || s > 31 || f > 7 {
			return nil
		}
		out = append(out, int(s)<<3|int(f))
	}
	return out
}

func irqDevices() []irqDev {
	ents, _ := os.ReadDir(pciRoot)
	var out []irqDev
	for _, e := range ents {
		c := pciConfig(e.Name(), 0x40)
		if len(c) < 0x40 {
			continue
		}
		p, err := filepath.EvalSymlinks(filepath.Join(pciRoot, e.Name()))
		if err != nil {
			continue
		}
		irq, _ := strconv.Atoi(readTrim(filepath.Join(pciRoot, e.Name(), "irq")))
		out = append(out, irqDev{addr: e.Name(), id: cfgID(c), pin: c[0x3d], line: c[0x3c], irq: irq, path: devfnSteps(p)})
	}
	return out
}

// pcihpDir begins the name of the answerer's own directory (privateExecDir).
const pcihpDir = "envmove-pcihp-"

// pcihpStarted: the answerer is started once, right after the thaw (send);
// afterArrival's call is for an arrival that did not come through send.
var pcihpStarted bool

// startPCIHP starts the answerer once the system has arrived, as a unit of
// its own: the engine runs under the guest tools' service, which the tools
// that come next restart. Without systemd it runs in a session of its own.
func startPCIHP() {
	if pcihpStarted {
		return
	}
	pcihpStarted = true
	// whatever this machine needs: an earlier move's answerer answers for
	// another machine (pcihpstop.go)
	for _, l := range stopEarlierPCIHP(sysRun, func(pid int) error { return syscall.Kill(pid, syscall.SIGTERM) }, time.Sleep) {
		fmt.Println(l)
	}
	if targetPCIHP == "" || !movedNoACPI {
		return
	}
	self, err := os.Executable()
	if err != nil {
		fmt.Println("hot-plug: cannot find this program to start the answerer:", err)
		return
	}
	// The program may be removed after the move: the answerer runs from a
	// copy, written where a program may run (F62: /run is noexec on Ubuntu
	// and Debian), and removes it once started (runPCIHP).
	dir, err := privateExecDir(pcihpDir)
	if err != nil {
		fmt.Println("hot-plug: cannot start the answerer:", err)
		return
	}
	keep := filepath.Join(dir, "envmove-pcihp")
	if b, err := os.ReadFile(self); err != nil || os.WriteFile(keep, b, 0o700) != nil {
		os.RemoveAll(dir)
		fmt.Println("hot-plug: cannot keep a copy of this program for the answerer in", dir)
		return
	}
	args := append([]string{keep, "pcihp"}, strings.Fields(targetPCIHP)...)
	if p, err := exec.LookPath("systemd-run"); err == nil {
		out, err := exec.Command(p, append([]string{"--unit=envmove-pcihp", "--collect",
			"--description=EnvMap Move: answers Proxmox's PCI hot-plug until the next restart"}, args...)...).CombinedOutput()
		if err == nil {
			fmt.Println("hot-plug: the answerer runs (unit envmove-pcihp): Proxmox can add and remove devices again")
			return
		}
		fmt.Printf("hot-plug: systemd-run refused (%s); starting it on its own\n", strings.TrimSpace(string(out)))
	}
	log, err := os.OpenFile("/run/envmove-pcihp.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		fmt.Println("hot-plug: cannot start the answerer:", err)
		return
	}
	defer log.Close()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdout, cmd.Stderr = log, log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		os.RemoveAll(dir)
		fmt.Println("hot-plug: cannot start the answerer:", err)
		return
	}
	fmt.Println("hot-plug: the answerer runs (its log: /run/envmove-pcihp.log): Proxmox can add and remove devices again")
}

// portIO is QEMU's hot-plug registers through the processor's I/O ports.
type portIO struct{ base uint16 }

func (p portIO) read(off uint16) uint32     { return inl(p.base + off) }
func (p portIO) write(off uint16, v uint32) { outl(p.base+off, v) }

func inl(port uint16) uint32
func outl(port uint16, v uint32)

// sysHP is the kernel's PCI devices through sysfs.
type sysHP struct{}

func (sysHP) bus(path string) (string, bool) {
	bus := "0000:00"
	if path == "" {
		return bus, true
	}
	for _, step := range strings.Split(path, "/") {
		dev := bus + ":" + step
		ents, err := os.ReadDir(filepath.Join(pciRoot, dev, "pci_bus"))
		if err != nil || len(ents) != 1 {
			return "", false
		}
		bus = ents[0].Name()
	}
	return bus, true
}

func (sysHP) slotDevices(bus string, slot int) []string {
	m, _ := filepath.Glob(filepath.Join(pciRoot, fmt.Sprintf("%s:%02x.*", bus, slot)))
	var out []string
	for _, p := range m {
		out = append(out, filepath.Base(p))
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out))) // the other functions before function 0, as the kernel's own removal does
	return out
}

func (sysHP) remove(addr string) bool {
	p := filepath.Join(pciRoot, addr)
	if err := os.WriteFile(filepath.Join(p, "remove"), []byte("1"), 0o200); err != nil {
		if _, e := os.Stat(p); os.IsNotExist(e) {
			return true
		}
		return false
	}
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(p); os.IsNotExist(err) {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}

func (sysHP) added(bus string) []string {
	before := map[string]bool{}
	ents, _ := os.ReadDir(pciRoot)
	for _, e := range ents {
		before[e.Name()] = true
	}
	scan := "/sys/bus/pci/rescan"
	if bus != "" {
		scan = filepath.Join("/sys/class/pci_bus", bus, "rescan")
	}
	os.WriteFile(scan, []byte("1"), 0o200)
	var out []string
	ents, _ = os.ReadDir(pciRoot)
	for _, e := range ents {
		if !before[e.Name()] {
			out = append(out, e.Name())
		}
	}
	return out
}

// runPCIHP is `envmove pcihp BASE SEL=PATH...`: it answers QEMU's PCI
// hot-plug every 200 ms until the system restarts, or until the registers
// read as nothing there (the system was moved on to another machine).
func runPCIHP(args []string) error {
	base, sel, ok := parseHotplug(strings.Join(args, " "))
	if !ok {
		return fmt.Errorf("pcihp: expected BASE SEL=PATH..., got %q", strings.Join(args, " "))
	}
	runtime.LockOSThread() // the ports are opened for this thread only
	if _, _, e := syscall.RawSyscall(syscall.SYS_IOPERM, uintptr(base), 0x18, 1); e != 0 {
		return fmt.Errorf("pcihp: the hot-plug registers at %#x cannot be opened: %v", base, e)
	}
	fmt.Printf("hot-plug: answering QEMU's PCI hot-plug at %#x for %d buses\n", base, len(sel))
	unmask, note := maskGPE(pcihpGPE) // the kernel has no program for the event (gpe.go)
	fmt.Println(note)
	// The process number, for the next move's engine (pcihpstop.go). Both
	// endings, a stop and the end of the loop on another machine, give the
	// event back to the kernel and take the number away: on 10 December 2026
	// (M022c) the loop ended on ESXi and left the file naming a process gone.
	mine := strconv.Itoa(os.Getpid())
	os.WriteFile(pcihpPidFile, []byte(mine+"\n"), 0o600)
	leave := func() {
		unmask()
		if b, _ := os.ReadFile(pcihpPidFile); strings.TrimSpace(string(b)) == mine {
			os.Remove(pcihpPidFile)
		}
	}
	defer leave()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-stop
		leave()
		os.Exit(0)
	}()
	// The copy startPCIHP wrote is not needed once running: nothing is left
	// behind, wherever it had to be written. Only that copy is removed.
	if self, err := os.Executable(); err == nil && strings.HasPrefix(filepath.Base(filepath.Dir(self)), pcihpDir) {
		os.RemoveAll(filepath.Dir(self))
	}
	said := map[[2]int]bool{}
	for {
		out, ok := hotplugPass(portIO{base}, sysHP{}, sel, said)
		for _, l := range out {
			fmt.Println(l)
		}
		if !ok {
			fmt.Println("hot-plug: the registers read as nothing there (not QEMU's machine any more); the answerer stops")
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
}
