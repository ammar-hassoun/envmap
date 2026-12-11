//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

// A PCI device as the kernel remembers it and as the hardware answers now.
// After a move the two differ wherever the new hypervisor put something else
// (or nothing) at that address.
type pciDev struct {
	Addr       string
	Remembered string // vendor:device the kernel holds
	Live       string // vendor:device read from the device's configuration space now
	Driver     string
}

func (d pciDev) Stale() bool { return d.Remembered != d.Live }

const pciRoot = "/sys/bus/pci/devices"

func pciList() ([]pciDev, error) {
	dirs, err := filepath.Glob(pciRoot + "/*")
	if err != nil {
		return nil, err
	}
	sort.Strings(dirs)
	var out []pciDev
	for _, d := range dirs {
		rd := func(f string) string {
			b, _ := os.ReadFile(filepath.Join(d, f))
			return strings.TrimPrefix(strings.TrimSpace(string(b)), "0x")
		}
		dev := pciDev{Addr: filepath.Base(d), Remembered: rd("vendor") + ":" + rd("device"), Live: "none"}
		if f, err := os.Open(filepath.Join(d, "config")); err == nil {
			var id [4]byte
			if n, _ := f.Read(id[:]); n == 4 {
				dev.Live = fmt.Sprintf("%02x%02x:%02x%02x", id[1], id[0], id[3], id[2])
			}
			f.Close()
		}
		if l, err := os.Readlink(filepath.Join(d, "driver")); err == nil {
			dev.Driver = filepath.Base(l)
		}
		out = append(out, dev)
	}
	return out, nil
}

func pciPrint(devs []pciDev) {
	for _, d := range devs {
		mark := ""
		if d.Stale() {
			mark = "  <- changed"
		}
		fmt.Printf("%s %s %s %s%s\n", d.Addr, d.Remembered, d.Live, d.Driver, mark)
	}
}

func pciRemove(addr string) error {
	return os.WriteFile(filepath.Join(pciRoot, addr, "remove"), []byte("1"), 0)
}

// pciWhere is every PCI device's place in the tree, taken before anything is
// let go of (pciPlaces), for bringing them back where they were (pciComeBack).
var pciWhere []string

// pciPlaces returns each device's path under /sys/devices.
func pciPlaces() []string {
	ents, err := os.ReadDir(pciRoot)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		p, err := filepath.EvalSymlinks(filepath.Join(pciRoot, e.Name()))
		if i := strings.Index(p, "/devices/"); err == nil && i >= 0 {
			out = append(out, p[i+len("/devices/"):])
		}
	}
	return out
}

// pciComeBack has the kernel find again the devices let go of where they were: on the deepest bus still there for each,
// deepest first, the whole tree last and only when needed (comeBackPlan says
// why). A device still missing after that is looked for in the whole tree.
func pciComeBack() {
	rescan := func(p string) { os.WriteFile(p, []byte("1"), 0o200) }
	if len(pciWhere) == 0 {
		rescan("/sys/bus/pci/rescan")
		return
	}
	present := func(a string) bool { _, err := os.Stat(filepath.Join(pciRoot, a)); return err == nil }
	busThere := func(b string) bool { _, err := os.Stat("/sys/class/pci_bus/" + b); return err == nil }
	buses, whole := comeBackPlan(pciWhere, "", present, busThere)
	for _, b := range buses {
		rescan("/sys/class/pci_bus/" + b + "/rescan")
	}
	if !whole {
		left, w := comeBackPlan(pciWhere, "", present, busThere)
		whole = w || len(left) > 0
	}
	if whole {
		rescan("/sys/bus/pci/rescan")
	}
}

// letGo detaches every device that has a driver, except the ones to keep, the
// bridges that lead to them, and display controllers. A device that is
// detached holds no driver state that could meet different hardware after the
// move.
func letGo(keep []string) error {
	devs, err := pciList()
	if err != nil {
		return err
	}
	paths := map[string]string{}
	for _, d := range devs {
		if p, err := filepath.EvalSymlinks(filepath.Join(pciRoot, d.Addr)); err == nil {
			paths[d.Addr] = p
		}
	}
	kept := stays(keep, paths)
	var gone []string
	for i := len(devs) - 1; i >= 0; i-- {
		d := devs[i]
		if d.Driver == "" || kept[d.Addr] {
			continue
		}
		cls, _ := os.ReadFile(filepath.Join(pciRoot, d.Addr, "class"))
		if why := neverDetached(string(cls), d.Driver); why != "" {
			fmt.Printf("left attached: %s (%s), %s\n", d.Addr, d.Driver, why)
			continue
		}
		if err := pciRemove(d.Addr); err != nil && !errors.Is(err, syscall.EAGAIN) { // EAGAIN: already on its way
			return fmt.Errorf("%s (%s): %w", d.Addr, d.Driver, err)
		}
		gone = append(gone, d.Addr+" "+d.Driver)
	}
	// Kernels before 3.14 remove a PCI device later, in a worker: wait until
	// every one is really gone, so nothing is half removed when the image is taken.
	for waited := 0; ; waited++ {
		left := 0
		for _, g := range gone {
			if _, err := os.Stat(filepath.Join(pciRoot, strings.Fields(g)[0])); err == nil {
				left++
			}
		}
		if left == 0 {
			break
		}
		if waited >= 200 {
			return fmt.Errorf("%d device(s) did not finish leaving in 20 s", left)
		}
		nap(100)
	}
	fmt.Println("let go of:", strings.Join(gone, ", "))
	return nil
}

// refresh drops every device that is no longer what the kernel remembers,
// then asks the kernel to look at the bus again.
func refresh() error {
	devs, err := pciList()
	if err != nil {
		return err
	}
	for i := len(devs) - 1; i >= 0; i-- {
		if d := devs[i]; d.Stale() {
			if c, err := os.ReadFile(pciRoot + "/" + d.Addr + "/config"); err == nil && len(c) > 0x0b && c[0x0b] == 1 &&
				((d.Driver == "nvme" && c[0x0a] == 8) || (d.Driver == "ahci" && c[0x0a] == 6)) {
				// NVMe and SATA drivers talk to a standard interface, whoever made
				// the controller. Another maker's controller of the same kind at
				// the same address is still theirs to drive.
				fmt.Printf("kept %s (%s, now %s): %s drives it by its standard interface\n", d.Addr, d.Remembered, d.Live, d.Driver)
				continue
			}
			cls, _ := os.ReadFile(pciRoot + "/" + d.Addr + "/class")
			if why := neverDetached(string(cls), d.Driver); why != "" && d.Driver != "" {
				// left attached on purpose before the move: its teardown is the danger, not the device
				fmt.Printf("left as it is: %s (%s, now %s, %s): %s\n", d.Addr, d.Remembered, d.Live, d.Driver, why)
				continue
			}
			if d.Driver != "" {
				// A driver still attached to hardware that changed under it may
				// never return from its own teardown. Say so instead of hanging.
				return fmt.Errorf("%s changed from %s to %s while %s is still attached; detach it before the move",
					d.Addr, d.Remembered, d.Live, d.Driver)
			}
			if err := pciRemove(d.Addr); err != nil {
				return fmt.Errorf("%s: %w", d.Addr, err)
			}
			fmt.Printf("forgot %s (%s, now %s)\n", d.Addr, d.Remembered, d.Live)
		}
	}
	if err := os.WriteFile("/sys/bus/pci/rescan", []byte("1"), 0); err != nil {
		return err
	}
	devs, err = pciList()
	if err == nil {
		pciPrint(devs)
	}
	return err
}

// pciOf returns the PCI address a sysfs device hangs off, for example
// /sys/class/net/eth0/device or /sys/block/sda/device.
func pciOf(sysfs string) (string, error) {
	p, err := filepath.EvalSymlinks(sysfs)
	if err != nil {
		return "", err
	}
	addr := ""
	for _, c := range strings.Split(p, "/") {
		if len(c) == 12 && c[4] == ':' && c[7] == ':' && c[10] == '.' {
			addr = c
		}
	}
	if addr == "" {
		return "", fmt.Errorf("%s is not on a PCI device", sysfs)
	}
	return addr, nil
}

// kick tells every disk controller that is still attached to reset itself and
// set its queues up again. A controller kept attached through a move is, on
// the new machine, a fresh device that knows nothing of the queues the driver
// believes it has. Without this the driver finds out only when a command times
// out (30 seconds by default) and error handling works its way up to a reset.
//
// Nothing here touches a filesystem: the tool is started from memory and talks
// to the kernel only, so it works while the root disk is still silent.
func kick() error {
	const sgScsiReset, resetHost = 0x2284, 3
	hosts, _ := filepath.Glob("/sys/class/scsi_host/host*")
	sort.Strings(hosts)
	n := 0
	for _, h := range hosts {
		disks, _ := filepath.Glob(filepath.Join(h, "device/target*/*/block/*"))
		if len(disks) == 0 {
			continue
		}
		name := filepath.Base(disks[0])
		drv, _ := os.ReadFile(filepath.Join(h, "proc_name"))
		fd, err := syscall.Open("/dev/"+name, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			fmt.Printf("%s (%s, %s): cannot open: %v\n", filepath.Base(h), strings.TrimSpace(string(drv)), name, err)
			continue
		}
		val := int32(resetHost)
		_, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), sgScsiReset, uintptr(unsafe.Pointer(&val)))
		syscall.Close(fd)
		if e != 0 {
			fmt.Printf("%s (%s, %s): reset not done: %v\n", filepath.Base(h), strings.TrimSpace(string(drv)), name, e)
			continue
		}
		fmt.Printf("%s (%s, %s): controller reset and set up again\n", filepath.Base(h), strings.TrimSpace(string(drv)), name)
		n++
	}
	// NVMe controllers have their own switch for the same thing.
	ctrls, _ := filepath.Glob("/sys/class/nvme/nvme*")
	sort.Strings(ctrls)
	for _, c := range ctrls {
		if err := os.WriteFile(filepath.Join(c, "reset_controller"), []byte("1"), 0o200); err != nil {
			fmt.Printf("%s (nvme): reset not done: %v\n", filepath.Base(c), err)
			continue
		}
		fmt.Printf("%s (nvme): controller reset and set up again\n", filepath.Base(c))
		n++
	}
	if n == 0 {
		fmt.Println("no disk controller was reset")
	}
	return nil
}

// autoKeep is the PCI address of every disk controller that a mounted
// filesystem or swap space rests on, following device-mapper (LVM) down to the
// real disks. Those stay attached through the move: the same type of
// controller waits on the other side.
func autoKeep() []string {
	var devs []string
	if b, err := os.ReadFile("/proc/self/mounts"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if f := strings.Fields(line); len(f) > 1 && strings.HasPrefix(f[0], "/dev/") {
				devs = append(devs, f[0])
			}
		}
	}
	if b, err := os.ReadFile("/proc/swaps"); err == nil {
		for _, line := range strings.Split(string(b), "\n")[1:] {
			if f := strings.Fields(line); len(f) > 0 && strings.HasPrefix(f[0], "/dev/") {
				devs = append(devs, f[0])
			}
		}
	}
	seen := map[string]bool{}
	var out []string
	var walk func(name string, depth int)
	walk = func(name string, depth int) {
		if depth > 8 {
			return
		}
		dir := "/sys/class/block/" + name
		if slaves, _ := os.ReadDir(dir + "/slaves"); len(slaves) > 0 {
			for _, sl := range slaves {
				walk(sl.Name(), depth+1)
			}
			return
		}
		if _, err := os.Stat(dir + "/partition"); err == nil { // a partition: its disk
			if p, err := filepath.EvalSymlinks(dir); err == nil {
				name = filepath.Base(filepath.Dir(p))
			}
		}
		if a, err := pciOf("/sys/block/" + name + "/device"); err == nil && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, d := range devs {
		p, err := filepath.EvalSymlinks(d)
		if err != nil {
			continue
		}
		walk(filepath.Base(p), 0)
	}
	sort.Strings(out)
	return out
}

// quietSlots releases the PCIe port driver (and with it the hot-plug driver)
// from every bridge on the way to a kept device, and turns the bridge's
// forwarding straight back on; it returns what to undo. During the restore on
// the new VM the slot's link drops for about a second, and a hot-plug driver
// watching the slot takes that for an unplug and removes the kept disk
// controller under the arriving system (real ESXi 8.0.3 hosts, 29 November
// 2026: "pciehp: Slot(160): Card not present", then "Link Up" a second later,
// with the root filesystem gone in between). The bridge itself stays.
func quietSlots(keep []string) func() {
	devs, _ := pciList()
	paths := map[string]string{}
	for _, d := range devs {
		if p, err := filepath.EvalSymlinks(filepath.Join(pciRoot, d.Addr)); err == nil {
			paths[d.Addr] = p
		}
	}
	kept := map[string]bool{}
	for _, k := range keep {
		kept[k] = true
	}
	var done []string
	// Runtime power management stays out of the way on these devices: a
	// bridge without its driver may be put to sleep, and reading its
	// devices' settings on arrival then waits for a power-management worker
	// that is still frozen (real ESXi hosts, 29 November 2026: the arrival
	// stopped there, its disk controller never reset).
	var powered [][2]string
	for _, a := range sortedKeys(stays(keep, paths)) {
		pc := filepath.Join(pciRoot, a, "power", "control")
		if was, err := os.ReadFile(pc); err == nil && strings.TrimSpace(string(was)) != "on" {
			if os.WriteFile(pc, []byte("on"), 0o200) == nil {
				powered = append(powered, [2]string{pc, strings.TrimSpace(string(was))})
			}
		}
	}
	for _, a := range sortedKeys(stays(keep, paths)) {
		if kept[a] {
			continue
		}
		drv, _ := os.Readlink(filepath.Join(pciRoot, a, "driver"))
		if filepath.Base(drv) != "pcieport" {
			continue
		}
		if err := os.WriteFile("/sys/bus/pci/drivers/pcieport/unbind", []byte(a), 0o200); err != nil {
			fmt.Printf("the hot-plug driver of %s could not be released: %v\n", a, err)
			continue
		}
		dmaOn(a)
		done = append(done, a)
	}
	if len(done) > 0 {
		fmt.Printf("hot-plug watch released for the move on: %s\n", strings.Join(done, ", "))
	}
	return func() {
		for _, a := range done {
			os.WriteFile("/sys/bus/pci/drivers/pcieport/bind", []byte(a), 0o200)
		}
		for _, w := range powered {
			os.WriteFile(w[0], []byte(w[1]), 0o200)
		}
	}
}

// dmaOn turns a device's memory decoding and bus mastering on (PCI command register).
func dmaOn(addr string) {
	f, err := os.OpenFile(filepath.Join(pciRoot, addr, "config"), os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer f.Close()
	var c [2]byte
	if n, _ := f.ReadAt(c[:], 4); n == 2 && c[0]&0x06 != 0x06 {
		c[0] |= 0x06
		f.WriteAt(c[:], 4)
	}
}

func sortedKeys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// unloadOnly unloads one module by name and nothing else. "modprobe -r"
// also unloads the modules it used once nothing else does: unloading the
// VMCI socket module that way took VMware's VMCI driver with it, and that
// driver's exit crashed the kernel (real ESXi 8.0.3 hosts, 29 November 2026).
func unloadOnly(name string) error {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	if _, _, e := syscall.Syscall(syscall.SYS_DELETE_MODULE, uintptr(unsafe.Pointer(p)), syscall.O_NONBLOCK, 0); e != 0 {
		return e
	}
	return nil
}

// quietVMCI stops what uses VMware's VMCI device before the freeze, and
// returns what puts it all back. VMware Tools hold a VMCI socket, so they are
// stopped for the moment of the move (they are frozen during it anyway) and
// started again afterwards; the balloon and the VMCI socket modules are
// unloaded and loaded again afterwards.
//
// On the new VM the VMCI driver still holds the old VM's device set-up: the
// new device was never told where the driver's buffers are. The first thing
// to send it a datagram spins for ever with interrupts off (vmci_write_data
// waits for a "busy" flag only the device clears). That was the balloon
// driver, loaded again after the move: its first work creates a doorbell. A
// processor spinning with interrupts off answers no other processor, so the
// next module load waited on it for ever and the system ran nowhere (test
// hosts, 30 November 2026, three moves in three; the old copy had already
// powered itself off). The driver cannot set the device up again without a
// restart: letting go of the device dereferences a queue pair that is never
// there (qp_guest_endpoint_destroy, even with nothing using VMCI: test VM, 30
// November 2026), and on a new device the same teardown would spin too. So on
// the new VM the balloon and the VMCI socket modules stay unloaded until the
// system restarts, and nothing may load them before that (keepOff). VMware
// Tools work without them, through their own channel. Where the move is undone
// and the system carries on where it was, its own VMCI device is the one the
// driver set up, and everything comes back as it was.
//
// A user that cannot be unloaded is a hang carried to the new VM, so the move
// stops here, before anything is frozen.
func quietVMCI() (func(), error) {
	none := func() {}
	if _, err := os.Stat("/sys/module/vmw_vmci"); err != nil {
		return none, nil
	}
	var stopped, unloaded []string
	// This program was started through VMware Tools and sits in their
	// service's group: stopping the tools would stop it too (seen on the test
	// host, 29 November 2026). It moves to a group of its own first.
	if err := ownGroup(); err != nil {
		return none, fmt.Errorf("VMCI: this program cannot leave VMware Tools' service group (%v), so the tools "+
			"cannot be stopped for the move; on the new VM they would wait for ever on the old VM's VMCI device", err)
	}
	for _, svc := range []string{"vmtoolsd", "open-vm-tools"} {
		if exec.Command("systemctl", "is-active", "--quiet", svc).Run() == nil &&
			exec.Command("systemctl", "stop", svc).Run() == nil {
			stopped = append(stopped, svc)
		}
	}
	for _, m := range []string{"vmw_balloon", "vmw_vsock_vmci_transport"} {
		if _, err := os.Stat("/sys/module/" + m); err != nil {
			continue
		}
		for try := 0; try < 20; try++ { // sockets of the stopped tools close a moment later
			if unloadOnly(m) == nil {
				unloaded = append(unloaded, m)
				break
			}
			nap(250)
		}
	}
	back := func() {
		if arrivedElsewhere && len(unloaded) > 0 {
			if err := keepOff(unloaded); err != nil {
				fmt.Printf("VMCI: %v\n", err)
			}
			fmt.Printf("VMCI: %v stay unloaded on this machine until the system restarts: VMware's VMCI "+
				"driver still holds the old VM's set-up and cannot be set up again without a restart. VMware "+
				"Tools work without them\n", unloaded)
			unloaded = nil
		}
		for i := len(unloaded) - 1; i >= 0; i-- {
			modprobeCmd(unloaded[i]).Run()
		}
		if arrivedElsewhere && targetPlatform != "" && targetPlatform != "vmware" && len(stopped) > 0 {
			fmt.Printf("VMware Tools (%s) stay stopped: this machine is %s, not VMware; on VMware they start by themselves\n",
				strings.Join(stopped, ", "), targetPlatform)
			stopped = nil
		}
		for _, svc := range stopped {
			exec.Command("systemctl", "start", svc).Run()
		}
	}
	if users := vmciUsers(); users != "" {
		back()
		return none, fmt.Errorf("VMCI: %s; on the new VM it would wait for ever on the old VM's VMCI device, "+
			"so nothing was frozen", users)
	}
	fmt.Printf("VMCI: tools stopped %v, modules unloaded %v; the VMCI device itself stays attached\n", stopped, unloaded)
	return back, nil
}

// vmciUsers says what still uses the VMCI driver, or "": a module that holds
// it, or a program that has its device file open (the driver's count).
func vmciUsers() string {
	holders, _ := os.ReadDir("/sys/module/vmw_vmci/holders")
	if len(holders) > 0 {
		var names []string
		for _, h := range holders {
			names = append(names, h.Name())
		}
		return fmt.Sprintf("%s still use%s VMware's VMCI driver and could not be unloaded",
			strings.Join(names, ", "), map[bool]string{true: "s", false: ""}[len(names) == 1])
	}
	if b, err := os.ReadFile("/sys/module/vmw_vmci/refcnt"); err == nil && strings.TrimSpace(string(b)) != "0" {
		return fmt.Sprintf("a program holds VMware's VMCI device open (%s users)", strings.TrimSpace(string(b)))
	}
	return ""
}

// arrivedElsewhere is set once the frozen part says the system runs on the
// other machine.
var arrivedElsewhere bool

// keepOff stops the modules named from being loaded until the system
// restarts: a rule in /run, which is memory. Anything may ask for them (the
// balloon answers to the machine's make, the VMCI sockets to the first socket
// of their kind), and either one loaded now would spin as above.
func keepOff(mods []string) error {
	var b strings.Builder
	b.WriteString("# EnvMap Move: VMware's VMCI driver keeps the old VM's set-up until this system restarts,\n" +
		"# and these modules would wait on it for ever. This file is in memory and goes with the restart.\n")
	for _, m := range mods {
		fmt.Fprintf(&b, "install %s /bin/false\n", m)
	}
	if err := os.MkdirAll("/run/modprobe.d", 0o755); err != nil {
		return err
	}
	return os.WriteFile("/run/modprobe.d/envmove-vmci.conf", []byte(b.String()), 0o644)
}

// quietConsole takes the console off the frame buffer for the move, and
// returns what puts it back, so that nothing draws while the system is frozen.
// It was once taken for the cure of VMware's display driver refusing the
// memory image ("Can't hibernate while 3D resources are active"). It is not:
// a screen that shows anything at all keeps the buffer the driver can pass
// by, console or no console. See quietDisplay.
func quietConsole() func() {
	var off []string
	vts, _ := filepath.Glob("/sys/class/vtconsole/vtcon*")
	for _, v := range vts {
		name, _ := os.ReadFile(filepath.Join(v, "name"))
		bind, _ := os.ReadFile(filepath.Join(v, "bind"))
		if strings.Contains(string(name), "frame buffer") && strings.TrimSpace(string(bind)) == "1" {
			if os.WriteFile(filepath.Join(v, "bind"), []byte("0"), 0o200) == nil {
				off = append(off, v)
			}
		}
	}
	return func() {
		for _, c := range vmwCards() {
			if c.dead() {
				return // its frame buffer is VMware's absent screen (display_linux.go, leaveDead, consoleOnOwnScreen)
			}
		}
		if len(off) > 0 && !fbRegistered() {
			// The old machine's display left with its frame buffer (F33), and the
			// frame buffer console bound to none faults the kernel (F69).
			fmt.Println("display: no frame buffer on this machine yet; the text console goes onto the screen when the display driver starts")
			return
		}
		for _, v := range off {
			os.WriteFile(filepath.Join(v, "bind"), []byte("1"), 0o200)
		}
	}
}

// ownGroup moves this process into a control group of its own, out of the
// systemd service it was started from, so that stopping that service leaves it
// running. Its later children (the frozen part) start there too.
//
// F130 (CentOS 7 started on Proxmox, test hosts, 11 December 2026): EnvMap
// starts the move through the QEMU guest agent, so this program sat in the
// agent's service group. That service is bound to the agent's port, a device
// the move lets go of before the freeze: systemd stopped the service and
// killed its whole group, this program with it, three seconds after its last
// line. Nothing froze; the system ran on with its network cards and its agent
// let go of, and EnvMap took it for frozen. This was done only for VMware
// Tools; it is now the first thing a move does, on every machine (send).
func ownGroup() error { return ownGroupAt("/sys/fs/cgroup", os.Getpid()) }
