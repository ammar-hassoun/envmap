package main

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// VMware's \_S5 is Name(_S5_, Package{Zero, Zero}) in the last bytes of its
// DSDT (ESXi 8.0.3, EFI, measured 9 December 2026); QEMU's are early on.
func TestPowerOffCodesInEveryDSDT(t *testing.T) {
	for _, f := range []string{"vmware-efi-dsdt.bin", "qemu-q35-dsdt.bin", "qemu-i440fx-dsdt.bin"} {
		if a, b, ok := powerOffIn(fixture(t, f)); !ok || a != 0 || b != 0 {
			t.Errorf("%s: %d %d %v", f, a, b, ok)
		}
	}
	// byte constants, the root prefix, and a name that is not the package
	aml := []byte("\x70\x5f\x53\x35\x5f\x60" + "\x08\x5c\x5f\x53\x35\x5f\x12\x06\x02\x0a\x05\x0a\x07\x00\x00\x00")
	if a, b, ok := powerOffIn(aml); !ok || a != 5 || b != 7 {
		t.Errorf("synthetic: %d %d %v", a, b, ok)
	}
}

// What the moving system's own kernel saw on ESXi: the table's last page
// written over by its own start (the pages were its memory). The CD's
// receiver reads the intact table and the next kernel answers with that.
func TestACPIFactsHandedToTheNextKernel(t *testing.T) {
	dsdt, facp := fixture(t, "vmware-efi-dsdt.bin"), fixture(t, "vmware-efi-facp.bin")
	seen := append([]byte(nil), dsdt...)
	for i := len(seen) &^ 0xfff; i < len(seen); i++ { // the page the DSDT ends on
		seen[i] = 0xc0
	}
	if _, _, ok := powerOffIn(seen); ok {
		t.Fatal("the fixture does not show the fault: \\_S5 is not on the last page")
	}
	intact := acpiFactLines(dsdt, facp, 0)
	want := []string{"S5=0,0", "FDC=0"}
	for _, w := range want {
		if !contains(intact, w) {
			t.Errorf("VMware's facts lack %s: %q", w, intact)
		}
	}
	if !strings.HasPrefix(intact[0], "DSDT=") || !strings.HasPrefix(intact[len(intact)-2], "FADT=") {
		t.Errorf("VMware's facts: %q", intact)
	}
	for _, l := range intact {
		if strings.HasPrefix(l, "PCIHP=") {
			t.Errorf("VMware has no QEMU hot-plug registers: %s", l)
		}
	}
	q35 := acpiFactLines(fixture(t, "qemu-q35-dsdt.bin"), nil, 0)
	if !contains(q35, "PCIHP=0cc0 0=1e.0 1=1e.0/04.0 2=1e.0/03.0 3=1e.0/02.0 4=1e.0/02.0/1c.0 5=1e.0/01.0 6=1c.3 7=1c.2 8=1c.1 9=1c.0") {
		t.Errorf("q35's facts lack its hot-plug line: %q", q35)
	}
	file := strings.Join(append(intact, "MAP=0-fff 1", "MOVE=everything"), "\n") + "\n"
	got := handedACPI([]byte(file))
	if strings.Join(got, "\n") != strings.Join(intact, "\n") {
		t.Errorf("handed over %q, want %q", got, intact)
	}
	// the archive the next kernel unpacks: one file, by that name, with those lines
	arc := cpioNewc(strings.TrimPrefix(handedACPIPath, "/"), 0o100644, []byte(file))
	if !bytes.Contains(arc, []byte("envmove-acpi\x00")) || !bytes.Contains(arc, []byte("S5=0,0\n")) || len(arc)%4 != 0 {
		t.Errorf("archive: %q", arc[:120])
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// The hello answers with the handed-over facts, the CD's receiver writes
// them, and the next kernel is started with them.
func TestACPIFactsWired(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	snap, boot, hp := read("snap.go"), read("boot.go"), read("pcihp_linux.go")
	for _, c := range []struct{ src, re, what string }{
		{snap, `(?s)func judge\(.*?facts := acpiHere\(\)\s+lines = append\(lines, facts\.\.\.\)`, "the hello answers with acpiHere"},
		{snap, `(?s)func acpiHere\(\) \[\]string \{\s+if b, err := os\.ReadFile\(handedACPIPath\); err == nil \{\s+if l := handedACPI\(b\); len\(l\) > 0 \{\s+return l`, "acpiHere takes the handed-over facts first"},
		{boot, `(?s)facts := cpioNewc\(strings\.TrimPrefix\(handedACPIPath, "/"\), 0o100644, \[\]byte\(strings\.Join\(acpiFacts\(\).*?initrds = append\(initrds, p\).*?rekexec\(formatMap\(here\), kernel, cmdline, initrds, false\)`, "the CD's receiver hands its facts to the next kernel"},
	} {
		if !regexp.MustCompile(c.re).MatchString(c.src) {
			t.Errorf("not wired: %s", c.what)
		}
	}
	for _, bad := range []string{`ReadFile("/sys/firmware/acpi/tables/DSDT")`} {
		if strings.Contains(hp, bad) {
			t.Errorf("pcihp_linux.go reads its own DSDT again: the hot-plug line is one of the handed-over facts")
		}
	}
	body := regexp.MustCompile(`(?s)func judge\(.*?\n}\n`).FindString(snap)
	if body == "" || strings.Contains(body, `/sys/firmware/acpi/tables/`) || strings.Contains(body, "floppyControllers()") {
		t.Error("judge reads its own ACPI tables")
	}
}
