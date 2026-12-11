package main

// The kernel's display interface (DRM), as much of it as a move needs to
// switch a screen off and give it back: plain layouts, tested on any system.
// What it is for, and why, is in display_linux.go.

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unsafe"
)

// drmCardRes is struct drm_mode_card_res (include/uapi/drm/drm_mode.h).
type drmCardRes struct {
	FbIDPtr, CrtcIDPtr, ConnectorIDPtr, EncoderIDPtr     uint64
	CountFbs, CountCrtcs, CountConnectors, CountEncoders uint32
	MinWidth, MaxWidth, MinHeight, MaxHeight             uint32
}

// drmModeCrtc is struct drm_mode_crtc, its mode (struct drm_mode_modeinfo,
// 68 bytes) kept as bytes: a screen is only ever switched off here.
type drmModeCrtc struct {
	SetConnectorsPtr                                          uint64
	CountConnectors, CrtcID, FbID, X, Y, GammaSize, ModeValid uint32
	Mode                                                      [68]byte
}

// drmIOWR is the kernel's DRM_IOWR(nr, type): read and write, type 'd'.
func drmIOWR(nr, size uintptr) uintptr {
	return 3<<30 | size<<16 | 'd'<<8 | nr
}

var (
	drmSetMaster  = uintptr('d'<<8 | 0x1e) // DRM_IOCTL_SET_MASTER
	drmDropMaster = uintptr('d'<<8 | 0x1f) // DRM_IOCTL_DROP_MASTER
	drmGetRes     = drmIOWR(0xA0, unsafe.Sizeof(drmCardRes{}))
	drmGetCrtc    = drmIOWR(0xA1, unsafe.Sizeof(drmModeCrtc{}))
	drmSetCrtc    = drmIOWR(0xA2, unsafe.Sizeof(drmModeCrtc{}))
)

// drmCardName says whether a name under /sys/class/drm is a card itself
// (card0), not one of its outputs (card0-Virtual-1).
var drmCardName = regexp.MustCompile(`^card[0-9]+$`).MatchString

// deviceGone says whether a PCI device is no longer on this machine: its
// configuration space, read now, no longer names the vendor and device the
// kernel found when it started (a slot with nothing in it reads as all ones).
// When it could not be read, the platform decides: VMware's display device is
// only ever on VMware.
func deviceGone(cfg []byte, vendor, device uint16, platform string) bool {
	if len(cfg) >= 4 {
		return binary.LittleEndian.Uint16(cfg[0:]) != vendor || binary.LittleEndian.Uint16(cfg[2:]) != device
	}
	return platform != "" && platform != "vmware"
}

// A driver's power steps (struct dev_pm_ops, include/linux/pm.h): 23 function
// pointers in this order since Linux 2.6.32, from prepare to runtime_idle.
const pmOpsSize = 23 * 8

// The steps a hibernation's freeze calls: prepare, freeze, freeze_late and
// freeze_noirq.
var pmFreezeSteps = []int{0, 4, 10, 16}

type pmPlan int

const (
	pmEmpty   pmPlan = iota // the table can be emptied
	pmAlready               // a move before this one emptied it
	pmUnknown               // not the table expected: left as it is
)

// pmOpsPlan decides whether VMware's display driver's power table, as read
// from the running kernel, is the table it is taken for (F52): every step set
// points at one of the driver's own symbols (fns), and nothing else starts
// inside the 184 bytes (room is the distance to the next symbol). Anything
// else is said and left alone.
func pmOpsPlan(ops []byte, fns map[uint64]bool, room uint64) (pmPlan, string) {
	if len(ops) != pmOpsSize {
		return pmUnknown, "its power table could not be read whole"
	}
	if room < pmOpsSize {
		return pmUnknown, fmt.Sprintf("its power table is %d bytes in this kernel, not the %d of a struct dev_pm_ops", room, pmOpsSize)
	}
	set := 0
	for i := 0; i < pmOpsSize/8; i++ {
		p := binary.LittleEndian.Uint64(ops[8*i:])
		if p == 0 {
			continue
		}
		if !fns[p] {
			return pmUnknown, fmt.Sprintf("step %d of its power table points outside the driver (%#x)", i, p)
		}
		set++
	}
	if set == 0 {
		return pmAlready, ""
	}
	return pmEmpty, ""
}

// pmFreezes says whether a hibernation's freeze would call the driver: any of
// its freeze steps is set, or the table could not be read (then it is
// assumed to).
func pmFreezes(ops []byte) bool {
	if len(ops) != pmOpsSize {
		return true
	}
	for _, i := range pmFreezeSteps {
		if binary.LittleEndian.Uint64(ops[8*i:]) != 0 {
			return true
		}
	}
	return false
}

// decodesElsewhere says whether a PCI device answers at other addresses than
// the kernel has for it: a memory BAR the kernel placed (its sysfs resource
// file: start, end, flags per line, BARs 0 to 5 first) that the device's
// configuration space (cfg, from offset 0) does not hold, or memory decoding
// switched off. A display device kept through a move is then not there for its
// driver: the new machine's firmware placed it anew, or the resume wrote back
// what another device at its slot had held (9 December 2026, F33).
func decodesElsewhere(cfg []byte, resource string) bool {
	const ioMem, ioMem64, ioUnset, ioDisabled = 0x200, 0x100000, 0x20000000, 0x10000000
	lines := strings.Split(strings.TrimSpace(resource), "\n")
	mem := false
	for i := 0; i < 6 && i < len(lines); i++ {
		f := strings.Fields(lines[i])
		if len(f) < 3 {
			continue
		}
		start, e1 := strconv.ParseUint(strings.TrimPrefix(f[0], "0x"), 16, 64)
		flags, e2 := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 64)
		if e1 != nil || e2 != nil || start == 0 || flags&ioMem == 0 || flags&(ioUnset|ioDisabled) != 0 {
			continue
		}
		at := 0x10 + 4*i
		if len(cfg) < at+4 {
			return true // a configuration space too short to hold the BAR is not this device's
		}
		bar := uint64(binary.LittleEndian.Uint32(cfg[at:]))
		if flags&ioMem64 != 0 {
			if len(cfg) < at+8 {
				return true
			}
			bar |= uint64(binary.LittleEndian.Uint32(cfg[at+4:])) << 32
		}
		if bar&^0xf != start {
			return true
		}
		mem = true
	}
	return mem && (len(cfg) < 6 || cfg[4]&0x2 == 0)
}

// fbdevSwitches are where the kernel's switch for giving a DRM card's screen
// back to the console lives (drm_kms_helper on 6.12; drm on later kernels).
var fbdevSwitches = []string{
	"/sys/module/drm_kms_helper/parameters/fbdev_emulation",
	"/sys/module/drm/parameters/fbdev_emulation",
}

// A text console put back on a screen that is not there (F53, real hosts, 10
// December 2026, ESXi to Proxmox, AlmaLinux 10.2).
//
// leaveDead keeps the text console off VMware's absent screen, but the frozen
// part had put it back there already: on arrival it bound the console to the
// frame buffer at once, so that what the arrival says is seen, before the Go
// part could look at the cards. The system ran on with nothing drawn until
// somebody signed in on the VM's console three minutes later; the screen was
// cleared and redrawn (fbcon_switch), a mode set on the absent device, the
// fault of the 1 December runs (vmw_cmdbuf_reserve), and kdump restarted the
// VM. F52's emptied power table made it reachable: before it, the driver's
// failed wake left its frame buffer suspended, and nothing is drawn on a
// suspended frame buffer.
//
// So the frozen part puts the console back at once only where VMware's
// display driver will surely drive its screen: no such card, or a move to
// VMware of a card whose driver still wakes it. Otherwise the console stays
// off every screen until the system runs, and the Go part decides: a card
// that is gone or idle gets nothing (leaveDead), and the console goes onto
// this machine's own screen, the frame buffer of a driver that is not
// VMware's on a device that is here (Proxmox's display adapter). With no such
// screen it stays off until the system restarts; the serial console and the
// network work.

// fbioPutCon2FBMap is the frame buffer's FBIOPUT_CON2FBMAP: which frame
// buffer a console is shown on (struct fb_con2fbmap, include/uapi/linux/fb.h).
// With the console bound to no frame buffer, one call binds every console to
// the one named (fbcon.c, set_con2fb_map, do_fbcon_takeover).
const fbioPutCon2FBMap = 0x4610

type fbCon2FBMap struct{ Console, Framebuffer uint32 }

// consoleWaitsFor says whether the frozen part must leave the text console
// off the screen on arrival: cards is how many cards VMware's display driver
// drives, dead whether one of them is gone or idle already.
func consoleWaitsFor(platform string, cards int, dead bool) bool {
	return cards > 0 && (platform != "vmware" || dead)
}

// fbListed: /proc/fb's text names a frame buffer ("0 bochs-drmdrmfb", one per
// line). The text console is bound to the frame buffer only then: with none,
// the frame buffer console faults the kernel at its first redraw (F69, core.c's
// arrive and fbany say the same). The kernel binds it by itself when a display
// driver registers one.
func fbListed(procfb string) bool {
	for _, l := range strings.Split(procfb, "\n") {
		if l != "" && l[0] >= '0' && l[0] <= '9' {
			return true
		}
	}
	return false
}

// fbScreen is a frame buffer as /sys/class/graphics shows it: its number, its
// device's driver, and whether that device is a PCI device on this machine.
type fbScreen struct {
	n       int
	drv     string
	present bool
}

// ownScreen picks the frame buffer the text console goes onto after a move
// that left VMware's screen behind: the first whose driver is not VMware's,
// on a device that is here. A frame buffer of no PCI device (the firmware's,
// simpledrm) was set up by the old machine's firmware and does not count.
// -1 when there is none.
func ownScreen(fbs []fbScreen) int {
	for _, f := range fbs {
		if f.drv != "" && f.drv != "vmwgfx" && f.present {
			return f.n
		}
	}
	return -1
}

// fbMax is FB_MAX, how many frame buffers the kernel can hold; nrConsoles is
// MAX_NR_CONSOLES, the length of con2fb_map_boot.
const (
	fbMax      = 32
	nrConsoles = 63
)

// nextFBSlot is the number the next frame buffer registered gets: the first
// free place in the kernel's list (registered_fb, fbMax pointers), -1 if none.
func nextFBSlot(list []byte) int {
	for i := 0; i+8 <= len(list) && i/8 < fbMax; i += 8 {
		if binary.LittleEndian.Uint64(list[i:]) == 0 {
			return i / 8
		}
	}
	return -1
}
