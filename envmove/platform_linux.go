//go:build linux

package main

// The steps of platform.go on this running system.

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// thisPlatform is the hypervisor this system started on. Right only on a
// system started here (the receiver): a moved system keeps the firmware
// tables and the clock list of the machine it started on. The processor's
// answer (hvVendor) would be right on a moved system too, but nothing there
// asks: the receiver's answer is what the moving system is told.
func thisPlatform() string {
	b, _ := os.ReadFile("/sys/class/dmi/id/sys_vendor")
	return platformOf(hvVendor(), strings.TrimSpace(string(b)), kvmGuest())
}

// keepNames pins the moved cards' names for the next restart (cardnames.go),
// and gives the files the label the system's policy wants for them.
func keepNames() {
	udev := false
	for _, p := range []string{"/usr/lib/systemd/systemd-udevd", "/lib/systemd/systemd-udevd"} {
		if _, err := os.Stat(p); err == nil {
			udev = true
		}
	}
	lines, wrote := keepCardNames("/sys", "/etc", movedCards, udev)
	if len(wrote) > 0 {
		if _, err := exec.LookPath("restorecon"); err == nil {
			exec.Command("restorecon", append([]string{"-F"}, wrote...)...).Run()
		}
	}
	for _, l := range lines {
		fmt.Println(l)
	}
}

// arrivalToHost puts the arrival's lines into the VM's own log on a VMware
// host (hostlog.go). The engine's output is the log EnvMap started it with.
func arrivalToHost() {
	if thisPlatform() != "vmware" || !has("vmware-rpctool") {
		return
	}
	at, err := os.Readlink("/proc/self/fd/1")
	if err != nil || !strings.HasPrefix(at, "/") {
		return
	}
	b, err := os.ReadFile(at)
	if err != nil {
		return
	}
	if n := toHostLog(arrivalLines(string(b)), sysRun); n > 0 {
		fmt.Printf("log: %d line(s) of this arrival copied into the VM's own log on the host, where EnvMap reads them\n", n)
	}
}

// nativeHotplug: this kernel drives PCIe hot-plug itself (pciehp holds a port).
func nativeHotplug() bool {
	es, _ := os.ReadDir("/sys/bus/pci_express/drivers/pciehp")
	for _, e := range es {
		if strings.Contains(e.Name(), ":pcie") {
			return true
		}
	}
	return false
}

// pciehpFix has the kernel drive the receiver's PCIe hot-plug slots, as it
// does when started there. Whether a port's hot-plug is the kernel's or the
// firmware's is decided once, at boot, from ACPI _OSC, and kept per host
// bridge; on the moved kernel that is the old machine's answer, so the ports
// found on arrival get no hot-plug service. pcie_ports_native says "the
// kernel's, whatever the firmware said" (the pcie_ports=native option). It is
// read when a port is set up, and the new machine's ports are set up on
// arrival. It also covers AER, PME and LTR; the old machine's answer already
// gave the kernel AER and PME here, so hot-plug is what changes.
func pciehpFix(putPA func(string, uint64, []byte), rx bool) string {
	if !rx {
		return "pciehp: nothing to do (the receiver's kernel does not drive PCIe hot-plug itself)"
	}
	if nativeHotplug() {
		return "pciehp: nothing to do (this kernel drives PCIe hot-plug itself already)"
	}
	syms, _, err := allSymbols()
	if err != nil {
		return "pciehp: skipped, " + err.Error()
	}
	s, ok := syms["pcie_ports_native"]
	if !ok || s.module != "" {
		return "pciehp: skipped, this kernel does not name pcie_ports_native; on the new VM a card can be added or taken out only after a restart"
	}
	k, err := openKernel(syms)
	if err != nil {
		return "pciehp: skipped, " + err.Error()
	}
	defer k.close()
	b := make([]byte, 1)
	if err := k.read(s.addr, b); err != nil {
		return "pciehp: skipped, " + err.Error()
	}
	if b[0] != 0 {
		return "pciehp: nothing to do (pcie_ports_native is set already)"
	}
	pa, err := k.verified(s.addr, 1)
	if err != nil {
		return "pciehp: skipped, " + err.Error()
	}
	putPA("pciehp", pa, []byte{1})
	return "pciehp: the kernel will drive the receiver's PCIe hot-plug slots itself, as when started there (cards can be added and taken out on the new VM)"
}

// panicOnWarn: the kernel is set to stop at its first warning.
func panicOnWarn() bool {
	b, _ := os.ReadFile("/proc/sys/kernel/panic_on_warn")
	return strings.TrimSpace(string(b)) == "1"
}

func systemctl(args ...string) (string, error) {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// platformTools starts, on arrival, the guest tools of the hypervisor the
// system now runs on, when they are installed, not switched off, and not
// running. Their conditions are lifted until the next restart (platform.go).
func platformTools(platform string) {
	units := toolUnits(platform)
	if len(units) == 0 {
		return
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		fmt.Println("tools: this system has no systemd; the new hypervisor's guest tools were not started")
		return
	}
	if platform == "kvm" {
		if !appears(agentPort, agentPortWait, 250*time.Millisecond) {
			fmt.Printf("tools: the new VM offers no guest agent channel (none appeared in %s)\n", agentPortWait)
			return
		}
		if noAgentHere(units) {
			startStandIn() // EnvMap sees the arrival only through that port (qgastand.go)
			return
		}
	}
	var todo []string
	for _, u := range units {
		if unitProp(systemctl, u, "LoadState") != "loaded" {
			continue
		}
		if en, _ := systemctl("is-enabled", u); en == "disabled" || en == "masked" || strings.HasPrefix(en, "masked") {
			fmt.Printf("tools: %s is switched off here and stays so\n", u)
			continue
		}
		if _, err := systemctl("is-active", "--quiet", u); err == nil {
			continue
		}
		todo = append(todo, u)
	}
	if len(todo) == 0 {
		return
	}
	reload := false
	for _, u := range todo {
		if txt, _ := systemctl("cat", u); !strings.Contains(txt, "ConditionVirtualization") {
			continue
		}
		dir := "/run/systemd/system/" + u + ".d"
		if os.MkdirAll(dir, 0o755) == nil && os.WriteFile(dir+"/envmap-move.conf", []byte(toolsDropIn), 0o644) == nil {
			reload = true
		}
	}
	if reload {
		systemctl("daemon-reload")
	}
	var started, failed []string
	for _, u := range todo {
		systemctl("start", u)
		if _, err := systemctl("is-active", "--quiet", u); err == nil {
			started = append(started, u)
		} else {
			out, _ := systemctl("status", "--no-pager", "-n", "3", u)
			failed = append(failed, u+" ("+lastLine(out)+")")
		}
	}
	if len(started) > 0 {
		fmt.Printf("tools: started %s; this machine is %s, which this system had not run on since it started\n",
			strings.Join(started, ", "), platform)
	}
	if len(failed) > 0 {
		fmt.Printf("tools: could not start %s\n", strings.Join(failed, "; "))
	}
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}

// kdumpAfter rebuilds and reloads the crash kernel's start-up image on the
// new machine. Its image is built for the disks it saves a dump to, and they
// now sit on another controller.
func kdumpAfter() {
	if _, err := exec.LookPath("kdumpctl"); err != nil {
		return
	}
	if _, err := systemctl("is-active", "--quiet", "kdump"); err != nil {
		return
	}
	out, err := exec.Command("kdumpctl", "rebuild").CombinedOutput()
	if err == nil {
		out, err = exec.Command("kdumpctl", "reload").CombinedOutput()
	}
	if err != nil {
		fmt.Printf("kdump: the crash kernel could not be set up again for this machine (%s); \"kdumpctl restart\" does it\n", lastLine(string(out)))
		return
	}
	fmt.Println("kdump: the crash kernel's start-up image was rebuilt and loaded for this machine's disks")
}

// storageModules are this kernel's drivers for the receiver's disk controllers.
func storageModules(aliases []string) []string {
	var mods []string
	for _, a := range storageAliases(aliases) {
		out, err := modprobeCmd("-R", a).Output()
		if err != nil {
			continue
		}
		for _, l := range strings.Fields(string(out)) {
			mods = append(mods, strings.ReplaceAll(l, "-", "_"))
		}
	}
	return uniq(mods)
}

// moduleDir is where a kernel version's modules are.
func moduleDir(kver string) string {
	for _, d := range []string{"/lib/modules/", "/usr/lib/modules/"} {
		if _, err := os.Stat(d + kver + "/modules.dep"); err == nil {
			return d + kver
		}
	}
	return ""
}

// installedKernels are the kernel versions with modules on this system.
func installedKernels() []string {
	var out []string
	for _, d := range []string{"/lib/modules", "/usr/lib/modules"} {
		es, _ := os.ReadDir(d)
		for _, e := range es {
			if moduleDir(e.Name()) != "" {
				out = append(out, e.Name())
			}
		}
	}
	return uniq(out)
}

// kernelNeeds is what a kernel version must carry in its image: the modules
// it has as files (built-in ones are in the kernel), and those it has not at all.
func kernelNeeds(kver string, mods []string) (need, absent []string) {
	dir := moduleDir(kver)
	bi, _ := os.ReadFile(dir + "/modules.builtin")
	builtin := builtinSet(string(bi))
	dep, _ := os.ReadFile(dir + "/modules.dep")
	have := map[string]bool{}
	for _, l := range strings.Split(string(dep), "\n") {
		if i := strings.IndexByte(l, ':'); i > 0 {
			have[moduleBase(l[:i])] = true
		}
	}
	for _, m := range mods {
		switch {
		case builtin[m]:
		case have[m]:
			need = append(need, m)
		default:
			absent = append(absent, m)
		}
	}
	return need, absent
}

type bootImage struct {
	kver, path, backup string
}

// prepareBootImages makes every installed kernel's start-up image carry the
// drivers of the receiver's disk controllers, before anything freezes, and
// checks each image afterwards. back puts the images as they were (the move
// did not happen); done drops the copies kept for that (it did).
func prepareBootImages(aliases []string) (back, done func(), err error) {
	none := func() {}
	mods := storageModules(aliases)
	if len(mods) == 0 {
		return none, none, nil
	}
	type tool struct{ list, build string }
	var t tool
	switch {
	case has("lsinitrd") && has("dracut"):
		t = tool{"lsinitrd", "dracut"}
	case has("lsinitramfs") && has("update-initramfs"):
		t = tool{"lsinitramfs", "update-initramfs"}
	default:
		fmt.Printf("start-up image: this system builds it with a tool EnvMap does not know; make sure it carries %s, "+
			"or the system's next restart on the new VM will not find its disks\n", strings.Join(mods, ", "))
		return none, none, nil
	}
	var made []bootImage
	hook := ""
	back = func() {
		for _, b := range made {
			if b.backup != "" {
				os.Rename(b.backup, b.path)
			}
		}
		if hook != "" {
			os.Remove(hook)
		}
		if len(made) > 0 {
			fmt.Println("start-up image: put back as it was")
		}
	}
	done = func() {
		for _, b := range made {
			if b.backup != "" {
				os.Remove(b.backup)
			}
		}
	}
	fail := func(e error) (func(), func(), error) {
		back()
		return none, none, e
	}
	for _, kver := range installedKernels() {
		need, absent := kernelNeeds(kver, mods)
		if len(absent) > 0 {
			fmt.Printf("start-up image: kernel %s has no driver for %s and cannot start on the new VM; choose another kernel there\n",
				kver, strings.Join(absent, ", "))
		}
		if len(need) == 0 {
			continue
		}
		path := ""
		listing := ""
		if t.list == "lsinitrd" {
			out, err := exec.Command("lsinitrd", "--kver", kver).CombinedOutput()
			if err != nil {
				continue // no image for this kernel
			}
			listing, path = string(out), lsinitrdImage(string(out))
		} else {
			path = "/boot/initrd.img-" + kver
			if _, err := os.Stat(path); err != nil {
				continue
			}
			out, err := exec.Command("lsinitramfs", path).CombinedOutput()
			if err != nil {
				continue
			}
			listing = string(out)
		}
		lack := imageLacks(need, listing)
		if len(lack) == 0 || path == "" {
			continue
		}
		fi, err := os.Stat(path)
		if err != nil {
			return fail(fmt.Errorf("start-up image: %v; nothing was frozen", err))
		}
		var st syscall.Statfs_t
		if syscall.Statfs(filepath.Dir(path), &st) == nil {
			free := st.Bavail * uint64(st.Bsize)
			if free < uint64(fi.Size())*2+16<<20 {
				return fail(fmt.Errorf("start-up image: %s has %d MiB free; rebuilding the image for kernel %s (to carry %s, "+
					"which the new VM's disks need) takes %d MiB; nothing was frozen",
					filepath.Dir(path), free>>20, kver, strings.Join(lack, ", "), (uint64(fi.Size())*2+16<<20)>>20))
			}
		}
		b := bootImage{kver: kver, path: path, backup: path + ".envmap-before"}
		if err := copyFile(path, b.backup, fi.Mode()); err != nil {
			return fail(fmt.Errorf("start-up image: cannot keep a copy of %s (%v); nothing was frozen", path, err))
		}
		made = append(made, b)
		var cmd *exec.Cmd
		if t.build == "dracut" {
			cmd = exec.Command("dracut", "--force", "--add-drivers", strings.Join(need, " "), path, kver)
		} else {
			if hook == "" {
				h := "/etc/initramfs-tools/hooks/envmap-move-drivers"
				if err := os.WriteFile(h, []byte(initramfsHook(mods)), 0o755); err != nil {
					return fail(fmt.Errorf("start-up image: %v; nothing was frozen", err))
				}
				hook = h
			}
			cmd = exec.Command("update-initramfs", "-u", "-k", kver)
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			return fail(fmt.Errorf("start-up image: %s for kernel %s failed (%s); the image was put back and nothing was frozen",
				t.build, kver, lastLine(string(out))))
		}
		var out []byte
		if t.list == "lsinitrd" {
			out, _ = exec.Command("lsinitrd", path).CombinedOutput()
		} else {
			out, _ = exec.Command("lsinitramfs", path).CombinedOutput()
		}
		if still := imageLacks(need, string(out)); len(still) > 0 {
			return fail(fmt.Errorf("start-up image: rebuilt for kernel %s and still without %s; the image was put back and nothing was frozen",
				kver, strings.Join(still, ", ")))
		}
		fmt.Printf("start-up image: kernel %s now carries %s, which the new VM's disks need (checked in %s)\n",
			kver, strings.Join(need, ", "), path)
	}
	return back, done, nil
}

func has(prog string) bool {
	_, err := exec.LookPath(prog)
	return err == nil
}

func copyFile(from, to string, mode os.FileMode) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode.Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(to)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(to)
		return err
	}
	return out.Close()
}

// noexecMount says whether the mount holding dir refuses to start programs
// (ST_NOEXEC in statfs's flags, Linux 2.6.36 on).
func noexecMount(dir string) (bool, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return false, err
	}
	return st.Flags&0x8 != 0, nil
}

// privateExecDir makes a directory only root can enter, on a mount that lets
// a program run (execDirs, F62).
func privateExecDir(prefix string) (string, error) {
	for _, d := range execCandidates(execDirs, noexecMount) {
		if p, err := os.MkdirTemp(d, prefix); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("no directory here lets a program run (%s are all noexec or not writable)", strings.Join(execDirs, ", "))
}
