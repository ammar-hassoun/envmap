package main

import (
	"encoding/binary"
	"os"
	"regexp"
	"strings"
	"testing"
	"unsafe"
)

// The layouts and request numbers are the kernel's ABI: a wrong size is a
// request the kernel does not know, or one that writes past the struct.
func TestDRMLayout(t *testing.T) {
	if s := unsafe.Sizeof(drmCardRes{}); s != 64 {
		t.Errorf("drm_mode_card_res is 64 bytes, not %d", s)
	}
	if s := unsafe.Sizeof(drmModeCrtc{}); s != 104 {
		t.Errorf("drm_mode_crtc is 104 bytes, not %d", s)
	}
	for name, got := range map[string][2]uintptr{
		"DRM_IOCTL_SET_MASTER":        {drmSetMaster, 0x641e},
		"DRM_IOCTL_DROP_MASTER":       {drmDropMaster, 0x641f},
		"DRM_IOCTL_MODE_GETRESOURCES": {drmGetRes, 0xC04064A0},
		"DRM_IOCTL_MODE_GETCRTC":      {drmGetCrtc, 0xC06864A1},
		"DRM_IOCTL_MODE_SETCRTC":      {drmSetCrtc, 0xC06864A2},
	} {
		if got[0] != got[1] {
			t.Errorf("%s is %#x, the kernel's is %#x", name, got[0], got[1])
		}
	}
}

func TestDRMCardName(t *testing.T) {
	for name, want := range map[string]bool{
		"card0": true, "card12": true, "card0-Virtual-1": false, "renderD128": false, "version": false, "card": false,
	} {
		if drmCardName(name) != want {
			t.Errorf("%s: a card is %v", name, want)
		}
	}
}

// 9 December 2026: VMware's display device (15ad:0405) after a move to
// Proxmox, where its slot is empty, reads as all ones.
func TestDeviceGone(t *testing.T) {
	cfg := func(v, d uint16) []byte { return []byte{byte(v), byte(v >> 8), byte(d), byte(d >> 8)} }
	for _, c := range []struct {
		cfg      []byte
		platform string
		want     bool
	}{
		{cfg(0xffff, 0xffff), "", true},       // nothing in the slot
		{cfg(0x15ad, 0x0405), "kvm", false},   // still there, whatever the platform says
		{cfg(0x1234, 0x1111), "vmware", true}, // another device in its place
		{cfg(0x0405, 0x15ad), "", true},       // the bytes in the wrong order are not the device
		{nil, "kvm", true},                    // could not read: VMware's display is only on VMware
		{nil, "vmware", false},
		{nil, "", false},
	} {
		if g := deviceGone(c.cfg, 0x15ad, 0x0405, c.platform); g != c.want {
			t.Errorf("deviceGone(% x, %q) = %v, want %v", c.cfg, c.platform, g, c.want)
		}
	}
	if fbdevSwitches[0] != "/sys/module/drm_kms_helper/parameters/fbdev_emulation" {
		t.Errorf("6.12's switch is drm_kms_helper's: %v", fbdevSwitches)
	}
}

// The order is the fix: refused before the freeze; at the give-back the
// console switch goes off before the card is closed, and the text console is
// not bound back onto an absent card.
func TestDeadDisplayWired(t *testing.T) {
	read := func(f string) string { b, _ := os.ReadFile(f); return string(b) }
	snap, disp, dev := read("snap.go"), read("display_linux.go"), read("devices.go")
	for what, re := range map[string]string{
		"refused before the snapshot device is opened": `(?s)if err := displayRefusal\(targetPlatform\); err != nil \{\s+return err\s+\}.*snap, err := syscall\.Open\("/dev/snapshot"`,
		"the switch goes off before the close":         `(?s)func leaveDead\(.*os\.WriteFile\(sw, \[\]byte\("N"\).*if !switched \{.*return\s+\}\s+ioctl\(fd, drmDropMaster, 0\)\s+syscall\.Close\(fd\)`,
		"absent cards first, no console rebind":        `(?s)return func\(\) \{\s+dead := false\s+for _, c := range vmwCards\(\) \{\s+if !c\.dead\(\).*leaveDead\(c, fd\).*if dead \{.*fmt\.Println\(consoleOnOwnScreen\(\)\)[^\n]*\n\s+return\s+\}`,
		"device files removed":                         `os\.Remove\("/dev/dri/"\+n\)`,
	} {
		if !regexp.MustCompile(re).MatchString(snap + disp) {
			t.Errorf("display: %s", what)
		}
	}
	if !regexp.MustCompile(`(?s)func \(c vmwCard\) gone\(\) bool \{ return c\.goneFor\(targetPlatform\) \}.*func \(c vmwCard\) goneFor\(platform string\) bool \{.*if deviceGone\(cfg, id\("vendor"\), id\("device"\), platform\) \{\s+return true\s+\}.*return cfg != nil && err == nil && decodesElsewhere\(cfg, string\(res\)\)\s+\}`).MatchString(disp) {
		t.Errorf("display: a VMware card whose device answers elsewhere must count as gone (F33)")
	}
	if !regexp.MustCompile(`(?s)func quietConsole\(\).*return func\(\) \{\s+for _, c := range vmwCards\(\) \{\s+if c\.dead\(\) \{\s+return`).MatchString(dev) {
		t.Errorf("quietConsole must not bind the console back onto an absent VMware screen")
	}
}

// cfgOf lays out configuration-space dwords as the device answers them.
func cfgOf(dwords ...uint32) []byte {
	b := make([]byte, 4*len(dwords))
	for i, d := range dwords {
		binary.LittleEndian.PutUint32(b[4*i:], d)
	}
	return b
}

// Read from real systems on 9 December 2026 (F33). ESXi's display device as
// the kernel holds it and as it answers, and Proxmox's display as a system
// that started on Proxmox holds it, before and after its settings came back
// from ESXi's AGP bridge (BAR0 unmapped, BAR2 at the bridge's bus numbers).
const (
	svgaResource = "0x000000000000f050 0x000000000000f05f 0x0000000000040101\n" +
		"0x0000000088000000 0x000000008fffffff 0x0000000000042208\n" +
		"0x0000000081000000 0x00000000817fffff 0x0000000000040200\n" +
		"0x0000000000000000 0x0000000000000000 0x0000000000000000\n" +
		"0x0000000000000000 0x0000000000000000 0x0000000000000000\n" +
		"0x0000000000000000 0x0000000000000000 0x0000000000000000\n" +
		"0x00000000000c0000 0x00000000000dffff 0x0000000000000212\n"
	bochsResource = "0x0000000080000000 0x0000000080ffffff 0x0000000000042208\n" +
		"0x0000000000000000 0x0000000000000000 0x0000000000000000\n" +
		"0x000000008244b000 0x000000008244bfff 0x0000000000040200\n" +
		"0x0000000000000000 0x0000000000000000 0x0000000000000000\n"
)

func TestDecodesElsewhere(t *testing.T) {
	svga := cfgOf(0x040515ad, 0x02900003, 0x03000000, 0x00004008, 0x0000f051, 0x88000008, 0x81000000, 0, 0, 0, 0, 0x040515ad, 0xffff8000, 0x40, 0, 0x1ff)
	svgaMemOff := cfgOf(0x040515ad, 0x02900001, 0x03000000, 0x00004008, 0x0000f051, 0x88000008, 0x81000000)
	ones := cfgOf(0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff)
	bochs := cfgOf(0x11111234, 0x00000003, 0x03000002, 0, 0x80000008, 0, 0x8244b000, 0, 0, 0, 0, 0x11001af4)
	bochsBack := cfgOf(0x11111234, 0x00000007, 0x03000002, 0, 0x00000008, 0, 0x8044b000, 0, 0, 0, 0, 0x11001af4)
	// a 64-bit BAR at 0x8_0000_0000: the high half is in the next dword
	wide := "0x0000000800000000 0x0000000800ffffff 0x000000000014220c\n0x0000000000000000 0x0000000000000000 0x0000000000000000\n"
	for _, c := range []struct {
		what     string
		cfg      []byte
		resource string
		want     bool
	}{
		{"ESXi's display where the kernel has it (the ROM line and the I/O BAR are not compared)", svga, svgaResource, false},
		{"its memory decoding switched off", svgaMemOff, svgaResource, true},
		{"an empty slot (all ones)", ones, svgaResource, true},
		{"Proxmox's display where the kernel has it", bochs, bochsResource, false},
		{"Proxmox's display with ESXi's AGP bridge's settings in it", bochsBack, bochsResource, true},
		{"too short to hold the BARs", svga[:0x14], svgaResource, true},
		{"a 64-bit BAR where the kernel has it", cfgOf(0x11111234, 3, 0x03000000, 0, 0x0000000c, 0x8), wide, false},
		{"a 64-bit BAR with another high half", cfgOf(0x11111234, 3, 0x03000000, 0, 0x0000000c, 0x9), wide, true},
		{"no memory BARs: nothing to compare", svga, "0x000000000000f050 0x000000000000f05f 0x0000000000040101\n", false},
		{"nothing the kernel placed", svga, "", false},
	} {
		if got := decodesElsewhere(c.cfg, c.resource); got != c.want {
			t.Errorf("%s: decodesElsewhere = %v, want %v", c.what, got, c.want)
		}
	}
}

// vmwgfx's power table as AlmaLinux 10.2 and Ubuntu 24.04 hold it (read on a
// real guest, 10 December 2026, Ubuntu 6.8.0-139): suspend, resume, freeze,
// thaw and restore set, thaw being the restore function.
func ubuntuPMOps() ([]byte, map[uint64]bool) {
	const suspend, resume, freeze, restore = 0xffffffffc07e7650, 0xffffffffc07e6bf0, 0xffffffffc07e7b50, 0xffffffffc07e8310
	ops := make([]byte, pmOpsSize)
	for i, p := range map[int]uint64{2: suspend, 3: resume, 4: freeze, 5: restore, 7: restore} {
		binary.LittleEndian.PutUint64(ops[8*i:], p)
	}
	return ops, map[uint64]bool{suspend: true, resume: true, freeze: true, restore: true, 0xffffffffc080fe90: true}
}

// F52: a VMware display driver arriving on another platform cannot wake its
// device, and the next freeze then crashes the kernel; its power table is
// emptied in transit, only when it is the table it is taken for.
func TestPMOpsPlan(t *testing.T) {
	ops, fns := ubuntuPMOps()
	if p, why := pmOpsPlan(ops, fns, 0xc0); p != pmEmpty {
		t.Fatalf("the real table must be emptied: %v %s", p, why)
	}
	if !pmFreezes(ops) {
		t.Errorf("the real table freezes the driver")
	}
	if p, _ := pmOpsPlan(make([]byte, pmOpsSize), fns, 0xc0); p != pmAlready || pmFreezes(make([]byte, pmOpsSize)) {
		t.Errorf("an emptied table is already done, and freezes nothing")
	}
	if p, _ := pmOpsPlan(ops, fns, pmOpsSize-8); p != pmUnknown {
		t.Errorf("a symbol inside the 184 bytes: not the table expected")
	}
	odd := append([]byte(nil), ops...)
	binary.LittleEndian.PutUint64(odd[8*6:], 0xffffffff81000000) // poweroff into the kernel
	if p, why := pmOpsPlan(odd, fns, 0xc0); p != pmUnknown || !strings.Contains(why, "step 6") {
		t.Errorf("a step outside the driver must leave the table alone: %v %s", p, why)
	}
	if p, _ := pmOpsPlan(ops[:100], fns, 0xc0); p != pmUnknown || !pmFreezes(ops[:100]) {
		t.Errorf("a table not read whole is left alone, and assumed to freeze")
	}
	only := make([]byte, pmOpsSize)
	binary.LittleEndian.PutUint64(only[8*16:], 0xffffffffc07e7b50) // freeze_noirq alone
	if !pmFreezes(only) {
		t.Errorf("freeze_noirq is a freeze step")
	}
	resumeOnly := make([]byte, pmOpsSize)
	binary.LittleEndian.PutUint64(resumeOnly[8*3:], 0xffffffffc07e6bf0)
	if pmFreezes(resumeOnly) {
		t.Errorf("resume is not called by a freeze")
	}
}

func TestDisplayPMWired(t *testing.T) {
	read := func(f string) string { b, _ := os.ReadFile(f); return string(b) }
	snap, patch, disp := read("snap.go"), read("patch.go"), read("display_linux.go")
	for what, ok := range map[string]bool{
		"every move asks for the display fix": regexp.MustCompile(`(?s)func chooseFixes\(.*return append\(f, [^)]*"display"(, "gfpcount")?\)`).MatchString(snap),
		"the fix is made for the receiver's platform": strings.Contains(patch, `case "display":
			fs.notes = append(fs.notes, displayPMFix(putPA, targetPlatform))`),
		"the edit is the table's bytes, emptied, page by page": regexp.MustCompile(`(?s)func displayPMFix\(.*if platform == "" \|\| platform == "vmware" \{\s+return.*case pmAlready:.*case pmUnknown:.*k\.verified\(va, n\).*putPA\("display", p\.pa, make\(\[\]byte, p\.n\)\)`).MatchString(disp),
		// a held device on this machine is judged before the platform says
		// "nothing to check": the crash came on a move TO VMware
		"an absent device still frozen is refused first": regexp.MustCompile(`(?s)func displayRefusal\(platform string\) error \{\s+cards := vmwCards\(\)\s+for _, c := range cards \{\s+if !c\.goneFor\(""\) \{\s+continue\s+\}.*if ok && pmFreezes\(ops\) \{\s+return fmt\.Errorf.*\}\s+\}\s+if len\(cards\) == 0 \|\| platform == "" \|\| platform == "vmware" \{`).MatchString(disp),
	} {
		if !ok {
			t.Errorf("display (F52): %s", what)
		}
	}
}

// F53: the console is never put back on VMware's screen where it cannot be
// shown, neither by the frozen part on arrival nor by the Go part after it,
// and it goes onto this machine's own screen instead.
func TestConsoleWaits(t *testing.T) {
	for _, c := range []struct {
		platform string
		cards    int
		dead     bool
		want     bool
	}{
		{"kvm", 1, false, true},     // ESXi to Proxmox: VMware's screen stays behind
		{"vmware", 1, false, false}, // ESXi to ESXi: the driver wakes its device there
		{"vmware", 1, true, true},   // a card already idle (moved on from Proxmox) is not woken on VMware either
		{"", 1, false, true},        // a platform not known: not taken for VMware
		{"kvm", 0, false, false},    // no VMware card: the console goes back at once, as before
		{"vmware", 0, true, false},
	} {
		if got := consoleWaitsFor(c.platform, c.cards, c.dead); got != c.want {
			t.Errorf("consoleWaitsFor(%q, %d, %v) = %v, want %v", c.platform, c.cards, c.dead, got, c.want)
		}
	}
	for _, c := range []struct {
		fbs  []fbScreen
		want int
	}{
		{[]fbScreen{{0, "vmwgfx", false}, {1, "bochs-drm", true}}, 1}, // the run of 10 December 2026
		{[]fbScreen{{0, "vmwgfx", true}}, -1},                         // VMware's own, present but not woken
		{[]fbScreen{{0, "simple-framebuffer", false}, {1, "virtio-pci", true}}, 1},
		{[]fbScreen{{0, "bochs-drm", false}}, -1}, // a display adapter that is not here
		{[]fbScreen{{0, "", true}}, -1},           // no driver: nothing draws it
		{nil, -1},
	} {
		if got := ownScreen(c.fbs); got != c.want {
			t.Errorf("ownScreen(%v) = %d, want %d", c.fbs, got, c.want)
		}
	}
	if s := unsafe.Sizeof(fbCon2FBMap{}); s != 8 || fbioPutCon2FBMap != 0x4610 {
		t.Errorf("struct fb_con2fbmap is 8 bytes (%d) and FBIOPUT_CON2FBMAP is 0x4610 (%#x)", s, fbioPutCon2FBMap)
	}
}

func TestConsoleWaitsWired(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	snap, disp, core := read("snap.go"), read("display_linux.go"), read("core/core.c")
	for what, re := range map[string]*regexp.Regexp{
		"the plan says so before the freeze": regexp.MustCompile(`(?s)core := leavePlan\(.*\)\s+if consoleWaits\(targetPlatform\) \{\s+core = append\(core, "console wait\\n"\.\.\.\).*quietDisplay\(\)\(\).*syscall\.Open\("/dev/snapshot"|core := leavePlan\(.*\)\s+if consoleWaits\(targetPlatform\) \{\s+core = append\(core, "console wait\\n"\.\.\.\)`),
		"the core reads it":                  regexp.MustCompile(`\} else if \(seq\(w, "console"\)\) \{\s+P\.conwait = seq\(field\(&s\), "wait"\);`),
		"the core binds only without it":     regexp.MustCompile(`(?s)static int arrive\(.*if \(P\.conwait\) \{\s+pr\([^;]*\);\s+\}( else if \(readfile\("/proc/fb"[^{]*\{.*?\})? else \{\s+char \*\*vt;\s+int nv = dirlist\("/sys/class/vtconsole"`),
		"a dead card is never opened":        regexp.MustCompile(`(?s)func quietDisplay\(\).*\(vmwCard\{name, dev\}\)\.dead\(\) \{[^}]*continue\s+\}\s+fd, err := syscall\.Open\("/dev/dri/"\+name`),
		"an idle driver counts as dead":      regexp.MustCompile(`func \(c vmwCard\) dead\(\) bool \{ return c\.gone\(\) \|\| vmwIdle\(\) \}`),
		"its frame buffer file goes too":     regexp.MustCompile(`(?s)func leaveDead\(.*d == c\.dev && os\.Remove\("/dev/"\+filepath\.Base\(f\)\) == nil`),
		"the console is mapped, not bound":   regexp.MustCompile(`(?s)func consoleOnOwnScreen\(\) string \{.*n := ownScreen\(fbs\).*fbCon2FBMap\{Console: 1, Framebuffer: uint32\(n\)\}.*drmIoctl\(fd, fbioPutCon2FBMap`),
		"waits counts an idle driver":        regexp.MustCompile(`(?s)func consoleWaits\(platform string\) bool \{.*c\.goneFor\(""\).*dead = vmwIdle\(\).*return consoleWaitsFor\(platform, len\(cards\), dead\)`),
	} {
		if !re.MatchString(snap + disp + core) {
			t.Errorf("F53: %s", what)
		}
	}
	if strings.Contains(disp, "comes back at the next \"+\n\t\t\"restart") {
		t.Errorf("leaveDead must not promise the console only at the next restart")
	}
}
