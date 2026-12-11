package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func pvdOf(kind byte, magic, name string) []byte {
	p := make([]byte, 2048)
	p[0] = kind
	copy(p[1:6], magic)
	copy(p[40:72], name+strings.Repeat(" ", 32-len(name)))
	return p
}

func TestReceiverDisc(t *testing.T) {
	if !isReceiverDisc(pvdOf(1, "CD001", "ENVMAP_RX")) {
		t.Error("the receiver's disc is not recognised")
	}
	nul := pvdOf(1, "CD001", "ENVMAP_RX")
	for i := 49; i < 72; i++ {
		nul[i] = 0
	}
	if !isReceiverDisc(nul) {
		t.Error("a volume name padded with zeros is not recognised")
	}
	for name, p := range map[string][]byte{
		"somebody's install disc":    pvdOf(1, "CD001", "AlmaLinux-8-9-x86_64-dvd"),
		"a name that only begins so": pvdOf(1, "CD001", "ENVMAP_RX2"),
		"the cold helpers' disc":     pvdOf(1, "CD001", "ENVMAP"),
		"not a primary descriptor":   pvdOf(2, "CD001", "ENVMAP_RX"),
		"not ISO 9660":               pvdOf(1, "BEA01", "ENVMAP_RX"),
		"too short":                  pvdOf(1, "CD001", "ENVMAP_RX")[:60],
	} {
		if isReceiverDisc(p) {
			t.Errorf("%s would be ejected", name)
		}
	}
}

// TestReceiverLabelAgrees reads the label the portal writes on the receiver's
// disc: a different one and the engine never finds its disc again.
func TestReceiverLabelAgrees(t *testing.T) {
	b, err := os.ReadFile("../app/moveiso.py")
	if err != nil {
		t.Skip("app/moveiso.py is not beside the engine here")
	}
	m := regexp.MustCompile(`def receiver_iso[\s\S]*?label="([^"]+)"`).FindSubmatch(b)
	if m == nil || string(m[1]) != receiverLabel {
		t.Fatalf("app/moveiso.py labels the receiver's disc %q, the engine looks for %q", m, receiverLabel)
	}
}

// TestCDLetGoBeforeTools: EnvMap takes the disc out once the guest tools
// answer, so the disc is let go of before they are started here.
func TestCDLetGoBeforeTools(t *testing.T) {
	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	f := s[strings.Index(s, "func afterArrival() {"):]
	f = f[:strings.Index(f, "\n}\n")]
	start, wait, tools := strings.Index(f, "go func() { ejectReceiverCD(); close(cdGone) }()"), strings.Index(f, "<-cdGone"), strings.Index(f, "platformTools(")
	if start < 0 || wait < 0 || tools < 0 || !(start < wait && wait < tools) {
		t.Error("afterArrival must start letting go of the receiver's disc first and wait for it before the guest tools")
	}
}

// TestEjectsOnlyOnKVM: an eject from inside a VMware VM leaves the whole VM
// waiting on the host's door-lock question (F110).
func TestEjectsOnlyOnKVM(t *testing.T) {
	for hv, want := range map[string]bool{"KVMKVMKVM": true, "VMwareVMware": false, "": false, "Microsoft Hv": false} {
		if ejectsHere(hv) != want {
			t.Errorf("on %q the disc is ejected from inside: %v, want %v", hv, !want, want)
		}
	}
	b, err := os.ReadFile("cdeject_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	gate := strings.Index(src, "if !ejectsHere(hvVendor()) {")
	first := strings.Index(src, "ejectIfReceiver(dev)")
	if gate < 0 || first < 0 || gate > first || !regexp.MustCompile(`if !ejectsHere\(hvVendor\(\)\) \{[^}]*return\s*\}`).MatchString(src) {
		t.Error("ejectReceiverCD must ask ejectsHere(hvVendor()) and return before it opens any drive")
	}
}

// F131, second half: the disc is let go of only once udev has finished with
// the drive, never between udev's door lock and its read of the disc.
func TestEjectAfterUdev(t *testing.T) {
	files := map[string]bool{}
	exists := func(p string) bool { return files[p] }
	if done, none := udevDone(exists, "11:0"); !done || !none {
		t.Error("with no udev running, the drive is not taken as free")
	}
	files["/run/udev/control"] = true
	files["/run/udev/queue"] = true
	if done, _ := udevDone(exists, "11:0"); done {
		t.Error("taken as done before udev has written down the drive")
	}
	files["/run/udev/data/b11:0"] = true
	if done, _ := udevDone(exists, "11:0"); done {
		t.Error("taken as done with udev's queue not empty")
	}
	delete(files, "/run/udev/queue")
	if done, none := udevDone(exists, "11:0"); !done || none {
		t.Error("not taken as done once udev has written the drive down and its queue is empty")
	}
	if done, _ := udevDone(exists, "11:1"); done {
		t.Error("another drive's entry taken for this one's")
	}
	b, err := os.ReadFile("cdeject_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	f := src[strings.Index(src, "func ejectReceiverCD() {"):]
	w, e := strings.Index(f, "waitUdev(d)"), strings.Index(f, "ejectIfReceiver(dev)")
	if w < 0 || e < 0 || w > e {
		t.Error("ejectReceiverCD must wait for udev before it first ejects a drive")
	}
}
