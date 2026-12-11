//go:build linux

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// quietDisplay switches the screens of VMware's display driver (vmwgfx) off
// for the move, through the kernel's own display interface, and returns what
// gives them back.
//
// The driver refuses a memory image ("Can't hibernate while 3D resources are
// active") while any of its buffers is still bound in the host's memory, and
// before an image it unbinds them by walking the buffer manager's lists. In
// AlmaLinux 10.2's kernel (6.12.0-211.7.3) the record of a bound buffer comes
// from kmalloc, which does not clear memory, and nothing sets the mark that
// tells the walk "a buffer" from "a bookmark": whatever the memory held before
// stays there (vmw_gmrid_man_get_node, ttm_resource_init). With a mark that is
// not 0 the walk passes the buffer by, it stays bound, and every image is
// refused until the buffer gets a new record. Measured on a test VM, 30
// November 2026: freezes passed with the mark 0, the next record held
// -2112298976 and every freeze after it was refused; retrying cannot help,
// since a refused freeze never replaces the record.
//
// On a server the only such buffer is the screen the console is shown on: the
// driver draws the console into a surface of its own, kept for as long as the
// screen shows something. A screen switched off has no surface, so nothing is
// left to be passed by. Switching it off takes the display from the console's
// own client, the way a desktop's display server takes it, and holding it
// keeps the console from switching it back on while the system is frozen.
//
// Giving it back does not by itself put the console back on the screen. The
// kernel hands the display to the console only when the last program using
// the card lets go of it, and VMware Tools keep its render node open; this
// kernel has no frame buffer device (/dev/fb0) to unblank either. The console
// takes the screen back whenever it is bound to the frame buffer again, so the
// text console bound now is unbound and bound once the display is let go of
// (a black screen after a move until then: test VM, 30 November 2026). That
// is why this runs before quietConsole, which unbinds it for the move.
//
// Where another program already drives the screen (a desktop), the display is
// not taken: the console's surface is not shown then, and the desktop's own
// buffers are the desktop's.
func quietDisplay() func() {
	type held struct {
		card string
		fd   int
		off  int
	}
	var hold []held
	var bound []string // text consoles on the frame buffer now
	vts, _ := filepath.Glob("/sys/class/vtconsole/vtcon*")
	for _, v := range vts {
		name, _ := os.ReadFile(filepath.Join(v, "name"))
		bind, _ := os.ReadFile(filepath.Join(v, "bind"))
		if strings.Contains(string(name), "frame buffer") && strings.TrimSpace(string(bind)) == "1" {
			bound = append(bound, v)
		}
	}
	cards, _ := filepath.Glob("/sys/class/drm/card*")
	for _, c := range cards {
		name := filepath.Base(c)
		if !drmCardName(name) {
			continue
		}
		drv, _ := filepath.EvalSymlinks(filepath.Join(c, "device", "driver"))
		if filepath.Base(drv) != "vmwgfx" {
			continue
		}
		if dev, err := filepath.EvalSymlinks(filepath.Join(c, "device")); err == nil && (vmwCard{name, dev}).dead() {
			// a mode set on it faults the kernel (F53): its screen is left as it is
			fmt.Printf("display: %s's device is not on this machine or its driver no longer wakes it; its screen is left alone\n", name)
			continue
		}
		fd, err := syscall.Open("/dev/dri/"+name, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
		if err != nil {
			fmt.Printf("display: %s cannot be opened (%v); its screen stays on\n", name, err)
			continue
		}
		if err := ioctl(fd, drmSetMaster, 0); err != nil {
			syscall.Close(fd)
			fmt.Printf("display: another program drives the screen of %s (%v); it stays on\n", name, err)
			continue
		}
		off, err := screensOff(fd)
		if err != nil {
			fmt.Printf("display: the screen of %s could not be switched off (%v)\n", name, err)
		} else {
			fmt.Printf("display: the screen of %s is off for the move (%d output%s), so VMware's display "+
				"driver has no console surface to keep; the console comes back after the move\n", name, off, plural(off))
		}
		hold = append(hold, held{name, fd, off})
	}
	return func() {
		dead := false
		for _, c := range vmwCards() {
			if !c.dead() {
				continue
			}
			dead = true
			fd := -1
			for i, h := range hold {
				if h.card == c.name {
					fd, hold[i].fd = h.fd, -1
				}
			}
			leaveDead(c, fd)
		}
		if dead {
			for _, h := range hold {
				if h.fd >= 0 {
					ioctl(h.fd, drmDropMaster, 0)
					syscall.Close(h.fd)
				}
			}
			fmt.Println(consoleOnOwnScreen()) // never back onto the absent card's frame buffer
			return
		}
		if len(hold) == 0 {
			return
		}
		for _, h := range hold {
			ioctl(h.fd, drmDropMaster, 0)
			syscall.Close(h.fd)
		}
		if !fbRegistered() {
			bound = nil // no frame buffer to bind the console to (F69)
		}
		for _, v := range bound {
			bind := filepath.Join(v, "bind")
			os.WriteFile(bind, []byte("0"), 0o200)
			os.WriteFile(bind, []byte("1"), 0o200)
		}
		for _, h := range hold {
			if h.off > 0 && len(bound) > 0 {
				fmt.Printf("display: the screen of %s is given back to the console\n", h.card)
			} else if h.off > 0 {
				fmt.Printf("display: the screen of %s is let go of; no text console was on it, so it stays dark until a program draws on it\n", h.card)
			}
		}
	}
}

// A VMware display card that is no longer on the machine (found on a real
// host on 9 December 2026, ESXi to Proxmox, AlmaLinux 10).
//
// VMware's display driver is never let go of (it crashes the kernel on
// removal), so after a move to another hypervisor it stays bound to a device
// that is not there. Half a second after the arrival the engine closed the
// card it had held to keep the screen off; that was the last open file of the
// card, and the kernel gave the screen back to the console: a mode set, which
// vmwgfx carried out on its absent device and faulted on
// (vmw_cmdbuf_reserve, "unable to handle page fault"). EL10 stops at an oops
// (panic_on_oops), the VM restarted, its receiver CD started again, and the
// old copy had already been told to power off: the running system was lost.
// That is the "reset after the arrival" of the 1 December ESXi to Proxmox
// runs.
//
// So once the card's device is gone: the kernel's switch that gives a card's
// screen back to the console (fbdev_emulation) is turned off before the card
// is closed, so no last close ever sets a mode on it again; its device files
// are removed, so no program (plymouth at shutdown, a display server) opens
// it; and the text console is not bound back to its frame buffer. The driver
// stays loaded, idle, until the system restarts, when the new machine's own
// display driver takes the screen and the console comes back on it.

// vmwCard is a card of VMware's display driver: its name under /dev/dri and
// its PCI device's directory.
type vmwCard struct{ name, dev string }

func vmwCards() []vmwCard {
	var out []vmwCard
	cs, _ := filepath.Glob("/sys/class/drm/card*")
	for _, c := range cs {
		if !drmCardName(filepath.Base(c)) {
			continue
		}
		if drv, _ := filepath.EvalSymlinks(filepath.Join(c, "device", "driver")); filepath.Base(drv) != "vmwgfx" {
			continue
		}
		dev, err := filepath.EvalSymlinks(filepath.Join(c, "device"))
		if err == nil {
			out = append(out, vmwCard{filepath.Base(c), dev})
		}
	}
	return out
}

// gone: the card's device is not on this machine any more, or does not answer
// where its driver reaches it (decodesElsewhere). VMware's display driver
// cannot be let go of, so it can come back to VMware with the settings the
// kernel saved at the freeze where its device was not, and a mode set on a
// device that answers elsewhere faults the kernel as on an absent one.
func (c vmwCard) gone() bool { return c.goneFor(targetPlatform) }

// dead: the card is gone, or its driver no longer wakes it (its power table
// was emptied when the system left VMware, F52, and stays so until the system
// restarts, wherever it moves). Either way the driver must not be asked to
// draw on it again (F53).
func (c vmwCard) dead() bool { return c.gone() || vmwIdle() }

// vmwIdle: VMware's display driver takes no part in freezing and waking any
// more (F52).
func vmwIdle() bool {
	k, _, _, plan, _, ok := pmTable()
	if k != nil {
		k.close()
	}
	return ok && plan == pmAlready
}

// consoleWaits is consoleWaitsFor for this system before the freeze (F53).
func consoleWaits(platform string) bool {
	cards := vmwCards()
	dead := false
	for _, c := range cards {
		dead = dead || c.goneFor("")
	}
	if len(cards) > 0 && !dead {
		dead = vmwIdle()
	}
	return consoleWaitsFor(platform, len(cards), dead)
}

// pciHere: dev is a PCI device that is on this machine: its configuration
// space, read now, names the vendor and device the kernel found.
func pciHere(dev string) bool {
	id := func(f string) uint16 {
		b, _ := os.ReadFile(filepath.Join(dev, f))
		v, _ := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(string(b)), "0x"), 16, 16)
		return uint16(v)
	}
	f, err := os.Open(filepath.Join(dev, "config"))
	if err != nil {
		return false
	}
	cfg := make([]byte, 4)
	n, _ := io.ReadFull(f, cfg)
	f.Close()
	return n == 4 && !deviceGone(cfg, id("vendor"), id("device"), "")
}

// consoleOnOwnScreen puts the text console on this machine's own screen after
// a move that left VMware's behind (F53), and says what it did.
func consoleOnOwnScreen() string {
	var fbs []fbScreen
	ps, _ := filepath.Glob("/sys/class/graphics/fb[0-9]*")
	for _, p := range ps {
		n, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(p), "fb"))
		if err != nil {
			continue
		}
		f := fbScreen{n: n}
		if drv, err := filepath.EvalSymlinks(filepath.Join(p, "device", "driver")); err == nil {
			f.drv = filepath.Base(drv)
		}
		if dev, err := filepath.EvalSymlinks(filepath.Join(p, "device")); err == nil {
			f.present = pciHere(dev)
		}
		fbs = append(fbs, f)
	}
	if len(ps) == 0 {
		// A kernel without frame buffer device files (RHEL 10): the kernel put the
		// console on the new screen itself when that screen's driver started
		// (conMapFix), or nothing did. Nothing else binds it after the move.
		if fbconBound() {
			return "display: the text console is on this machine's own screen (the kernel put it there when the screen's driver started, as set in transit)"
		}
		return "display: the text console is on no screen (this kernel has no frame buffer device files to move it with, and no new screen took it); " +
			"it stays off every screen until the system restarts. The serial console and the network work now"
	}
	sort.Slice(fbs, func(i, j int) bool { return fbs[i].n < fbs[j].n })
	n := ownScreen(fbs)
	if n < 0 {
		return "display: this machine has no screen with a driver running yet; the text console stays off every screen until the " +
			"system restarts. The serial console and the network work now"
	}
	drv := ""
	for _, f := range fbs {
		if f.n == n {
			drv = f.drv
		}
	}
	fd, err := syscall.Open(fmt.Sprintf("/dev/fb%d", n), syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err == nil {
		m := fbCon2FBMap{Console: 1, Framebuffer: uint32(n)}
		err = drmIoctl(fd, fbioPutCon2FBMap, unsafe.Pointer(&m))
		syscall.Close(fd)
	}
	if err != nil {
		return fmt.Sprintf("display: the text console could not be put on this machine's own screen (fb%d, %s: %v); it stays off "+
			"every screen until the system restarts. The serial console and the network work now", n, drv, err)
	}
	return fmt.Sprintf("display: the text console is on this machine's own screen (fb%d, %s)", n, drv)
}

// fbRegistered: the kernel holds a frame buffer now (fbListed).
func fbRegistered() bool {
	b, err := os.ReadFile("/proc/fb")
	return err == nil && fbListed(string(b))
}

// fbconBound: the text console is shown on a frame buffer.
func fbconBound() bool {
	vts, _ := filepath.Glob("/sys/class/vtconsole/vtcon*")
	for _, v := range vts {
		name, _ := os.ReadFile(filepath.Join(v, "name"))
		bind, _ := os.ReadFile(filepath.Join(v, "bind"))
		if strings.Contains(string(name), "frame buffer") && strings.TrimSpace(string(bind)) == "1" {
			return true
		}
	}
	return false
}

// goneFor is gone with the platform the device is judged for when its
// configuration space cannot be read; "" never guesses, for the machine the
// system is on now.
func (c vmwCard) goneFor(platform string) bool {
	id := func(f string) uint16 {
		b, _ := os.ReadFile(filepath.Join(c.dev, f))
		v, _ := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(string(b)), "0x"), 16, 16)
		return uint16(v)
	}
	cfg := make([]byte, 64)
	f, err := os.Open(filepath.Join(c.dev, "config"))
	if err == nil {
		n, _ := io.ReadFull(f, cfg)
		f.Close()
		cfg = cfg[:n]
	} else {
		cfg = nil
	}
	if deviceGone(cfg, id("vendor"), id("device"), platform) {
		return true
	}
	res, err := os.ReadFile(filepath.Join(c.dev, "resource"))
	return cfg != nil && err == nil && decodesElsewhere(cfg, string(res))
}

// fbdevSwitch is the first of the kernel's console switches this kernel has.
func fbdevSwitch() string {
	for _, p := range fbdevSwitches {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// A VMware display driver that cannot wake its device (F52, real hosts, 10
// December 2026, AlmaLinux 10.2).
//
// A freeze before a move asks every driver to put its device away, and the
// arrival asks it to wake the device again. VMware's display driver, arriving
// on another hypervisor, finds no device to wake ("Unsupported SVGA ID
// 0xffffffff"; the restore returns -ENXIO) and gives up half-way: it has
// already handed its object tables back at the freeze and does not take them
// again, while it still counts on them. The system runs on. At the next freeze
// (the next move, or a hibernation) the driver hands back the tables it no
// longer has (vmw_otables_takedown, a NULL table): the kernel faults, kdump
// restarts the VM, and a running move becomes a restarted system. Seen when a
// system moved from ESXi to Proxmox was moved on to ESXi three hours later.
//
// So when the system leaves VMware for another platform, the image it arrives
// with holds the driver's power table (vmw_pm_ops) emptied: the kernel then
// neither asks the driver to wake its absent device on arrival nor to put it
// away at any later freeze. Nothing else of the driver is called by power
// changes, and the driver stays idle until the system restarts, as leaveDead
// already keeps it. A system that arrived with the table as it was (moved
// before this) is refused before anything freezes, with the powered-off way.

// pmTable reads VMware's display driver's power table from the running kernel:
// where it is, its bytes, and the plan for it. A kernel without the driver's
// table gives ok false.
func pmTable() (k *kernelMem, at uint64, ops []byte, plan pmPlan, why string, ok bool) {
	syms, addrs, err := allSymbols()
	if err != nil {
		return nil, 0, nil, pmUnknown, err.Error(), true
	}
	s, found := syms["vmw_pm_ops"]
	if !found || (s.module != "vmwgfx" && s.module != "") {
		return nil, 0, nil, pmUnknown, "", false
	}
	fns := map[uint64]bool{}
	for n, o := range syms {
		if o.module == s.module && strings.HasPrefix(n, "vmw_") && n != "vmw_pm_ops" {
			fns[o.addr] = true
		}
	}
	k, err = openKernel(syms)
	if err != nil {
		return nil, 0, nil, pmUnknown, err.Error(), true
	}
	ops = make([]byte, pmOpsSize)
	if err := k.read(s.addr, ops); err != nil {
		k.close()
		return nil, 0, nil, pmUnknown, err.Error(), true
	}
	room := uint64(0)
	if end := symbolEnd(addrs, s.addr); end > s.addr {
		room = end - s.addr
	}
	plan, why = pmOpsPlan(ops, fns, room)
	return k, s.addr, ops, plan, why, true
}

// displayPMFix empties VMware's display driver's power table in the image of
// a system that leaves VMware (F52, above).
func displayPMFix(putPA func(string, uint64, []byte), platform string) string {
	if platform == "" || platform == "vmware" {
		return "display: nothing to do (the receiver is VMware, where its display driver wakes its device again)"
	}
	if len(vmwCards()) == 0 {
		return "display: nothing to do (VMware's display driver drives no device here)"
	}
	k, at, _, plan, why, ok := pmTable()
	if !ok {
		return "display: nothing to do (this kernel's VMware display driver has no power table)"
	}
	if k == nil {
		return "display: skipped, " + why + "; the next freeze after this move (another running move) will be refused, and the VM moved powered off"
	}
	defer k.close()
	switch plan {
	case pmAlready:
		return "display: VMware's display driver already takes no part in freezing and waking (a move before this one made it so)"
	case pmUnknown:
		return "display: skipped, " + why + "; the next freeze after this move (another running move) will be refused, and the VM moved powered off"
	}
	type part struct {
		pa uint64
		n  int
	}
	var parts []part
	for off := 0; off < pmOpsSize; {
		va := at + uint64(off)
		n := min(page-int(va%page), pmOpsSize-off) // a page at a time: a module's pages need not be next to each other
		pa, err := k.verified(va, n)
		if err != nil {
			return "display: skipped, " + err.Error() + "; the next freeze after this move (another running move) will be refused, and the VM moved powered off"
		}
		parts = append(parts, part{pa, n})
		off += n
	}
	for _, p := range parts {
		putPA("display", p.pa, make([]byte, p.n))
	}
	return fmt.Sprintf("display: VMware's display driver takes no part in freezing and waking on %s, where its device is not: "+
		"waking it there fails half-way, and the next freeze (another move, or a hibernation) would then crash the kernel. "+
		"It stays idle until the system restarts", platform)
}

// The text console onto the new machine's screen (F53, real hosts, 10
// December 2026, ESXi to Proxmox, AlmaLinux 10.2).
//
// The console's frame buffer console (fbcon) shows each console on one frame
// buffer, and VMware's display driver keeps its frame buffer after a move, on
// a device that is not there: the console must never go back onto it. The new
// machine's display driver registers a frame buffer of its own on arrival,
// and the console goes onto it by itself only if it is the start-up choice
// (con2fb_map_boot) or the primary display; it is neither, both still name
// VMware's. consoleOnOwnScreen asks the kernel to move it through
// /dev/fbN (FBIOPUT_CON2FBMAP), and kernels without frame buffer device files
// (CONFIG_FB_DEVICE off: RHEL 10) have none: the screen stayed dark until the
// system restarted. So in transit the start-up choice becomes the number the
// new machine's frame buffer will get, the first free one: when it
// registers, the kernel itself puts the console on it.

// conMapFix makes the new machine's frame buffer the console's start-up
// choice in the image of a system whose console waits for it (above).
func conMapFix(putPA func(string, uint64, []byte), platform string) string {
	if !consoleWaits(platform) {
		return ""
	}
	syms, addrs, err := allSymbols()
	if err != nil {
		return "console: skipped, " + err.Error() + "; the text console stays off every screen until the system restarts"
	}
	m, ok1 := syms["con2fb_map_boot"]
	r, ok2 := syms["registered_fb"]
	if !ok1 || !ok2 || m.module != "" || r.module != "" {
		return "console: skipped, this kernel does not name its console's start-up choice; the text console goes onto the new screen only through /dev/fbN"
	}
	if end := symbolEnd(addrs, m.addr); end < m.addr+nrConsoles {
		return "console: skipped, the console's start-up choice is not the size this code knows; the text console goes onto the new screen only through /dev/fbN"
	}
	k, err := openKernel(syms)
	if err != nil {
		return "console: skipped, " + err.Error()
	}
	defer k.close()
	list := make([]byte, fbMax*8)
	if err := k.read(r.addr, list); err != nil {
		return "console: skipped, " + err.Error()
	}
	n := nextFBSlot(list)
	if n < 0 {
		return "console: skipped, the kernel holds as many frame buffers as it can"
	}
	pa, err := k.verified(m.addr, nrConsoles)
	if err != nil || pa/page != (pa+nrConsoles-1)/page {
		return "console: skipped, the console's start-up choice could not be found in memory; the text console goes onto the new screen only through /dev/fbN"
	}
	b := make([]byte, nrConsoles)
	for i := range b {
		b[i] = byte(n)
	}
	putPA("display", pa, b)
	return fmt.Sprintf("console: the text console goes onto the new machine's screen (frame buffer %d) when its display driver starts there; "+
		"VMware's frame buffer stays without it", n)
}

// displayRefusal is said before anything freezes, when the system leaves
// VMware with VMware's display driver in use: the move goes ahead only where
// the driver can be kept from its absent device afterwards. It also refuses
// a system whose driver holds a device this machine does not have and would
// still be asked to put it away (F52).
func displayRefusal(platform string) error {
	cards := vmwCards()
	for _, c := range cards {
		if !c.goneFor("") {
			continue
		}
		k, _, ops, _, _, ok := pmTable()
		if k != nil {
			k.close()
		}
		if ok && pmFreezes(ops) {
			return fmt.Errorf("display: VMware's display device is not on this machine and its driver (vmwgfx) still holds it: the system " +
				"came here from VMware while running, and has not restarted since. The freeze before a running move asks that driver to " +
				"put its device away, and on a device it could not wake here it hands back tables it no longer has and crashes the kernel. " +
				"Move the VM powered off; nothing was frozen")
		}
	}
	if len(cards) == 0 || platform == "" || platform == "vmware" {
		return nil
	}
	if fbdevSwitch() == "" {
		return fmt.Errorf("display: this kernel has no switch (fbdev_emulation) to keep VMware's display driver, which cannot be unloaded, "+
			"from the screen it loses on %s, and giving that screen back faults the kernel; move the VM powered off; nothing was frozen", platform)
	}
	for _, c := range cards {
		fd, err := syscall.Open("/dev/dri/"+c.name, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
		if err != nil {
			continue // quietDisplay says so; nothing will hold the card open
		}
		err = ioctl(fd, drmSetMaster, 0)
		if err == nil {
			ioctl(fd, drmDropMaster, 0)
		}
		syscall.Close(fd)
		if err != nil {
			return fmt.Errorf("display: a program draws on VMware's screen (%s: a desktop or display server); on %s that screen is not there, "+
				"and VMware's display driver faults the kernel the moment the program draws again. Stop it for the move "+
				"(systemctl isolate multi-user.target) and start it after, or move the VM powered off; nothing was frozen", c.name, platform)
		}
	}
	return nil
}

// leaveDead is the give-back for a card whose device is gone: nothing that
// would make the driver touch it again. fd is the card as quietDisplay holds
// it, or -1.
func leaveDead(c vmwCard, fd int) {
	sw := fbdevSwitch()
	switched := sw != "" && os.WriteFile(sw, []byte("N"), 0o600) == nil
	if fd >= 0 {
		if !switched {
			// Closing it now would give the screen back and fault the kernel; the
			// card stays open in this process, whose end closes it.
			fmt.Printf("display: %s's device is not on this machine and the console switch could not be turned off; it stays held\n", c.name)
			return
		}
		ioctl(fd, drmDropMaster, 0)
		syscall.Close(fd)
	}
	var gone []string
	nodes := []string{c.name}
	rs, _ := filepath.Glob("/sys/class/drm/renderD*")
	for _, r := range rs {
		if d, _ := filepath.EvalSymlinks(filepath.Join(r, "device")); d == c.dev {
			nodes = append(nodes, filepath.Base(r))
		}
	}
	for _, n := range nodes {
		if os.Remove("/dev/dri/"+n) == nil {
			gone = append(gone, "/dev/dri/"+n)
		}
	}
	fbs, _ := filepath.Glob("/sys/class/graphics/fb[0-9]*")
	for _, f := range fbs {
		if d, _ := filepath.EvalSymlinks(filepath.Join(f, "device")); d == c.dev && os.Remove("/dev/"+filepath.Base(f)) == nil {
			gone = append(gone, "/dev/"+filepath.Base(f))
		}
	}
	links, _ := filepath.Glob("/dev/dri/by-path/*")
	for _, l := range links {
		if t, err := os.Readlink(l); err == nil {
			for _, n := range nodes {
				if filepath.Base(t) == n {
					os.Remove(l)
				}
			}
		}
	}
	fmt.Printf("display: VMware's display device is not on this machine; its driver (vmwgfx) cannot be unloaded and stays idle until "+
		"the system restarts: the console no longer takes its screen (fbdev_emulation off: %v), its device files were removed (%s) "+
		"so no program opens it, and the text console stays off it\n", switched, strings.Join(gone, ", "))
}

// screensOff switches off every output of the card that shows something and
// says how many it switched off.
func screensOff(fd int) (int, error) {
	var res drmCardRes
	if err := drmIoctl(fd, drmGetRes, unsafe.Pointer(&res)); err != nil {
		return 0, err
	}
	if res.CountCrtcs == 0 {
		return 0, nil
	}
	ids := make([]uint32, res.CountCrtcs)
	res = drmCardRes{CrtcIDPtr: uint64(uintptr(unsafe.Pointer(&ids[0]))), CountCrtcs: uint32(len(ids))}
	err := drmIoctl(fd, drmGetRes, unsafe.Pointer(&res))
	runtime.KeepAlive(ids)
	if err != nil {
		return 0, err
	}
	off := 0
	for _, id := range ids[:min(len(ids), int(res.CountCrtcs))] {
		cr := drmModeCrtc{CrtcID: id}
		if drmIoctl(fd, drmGetCrtc, unsafe.Pointer(&cr)) != nil || (cr.FbID == 0 && cr.ModeValid == 0) {
			continue
		}
		// No frame buffer and no outputs: the output is switched off.
		if err := drmIoctl(fd, drmSetCrtc, unsafe.Pointer(&drmModeCrtc{CrtcID: id})); err != nil {
			return off, err
		}
		off++
	}
	return off, nil
}

// drmIoctl hands the kernel a struct it fills. The address goes to the system
// call as a pointer up to the call itself, so the struct cannot move (a
// goroutine's stack is copied when it grows) between taking it and using it.
func drmIoctl(fd int, req uintptr, p unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(p)); e != 0 {
		return e
	}
	return nil
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
