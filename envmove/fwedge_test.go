package main

import (
	"encoding/hex"
	"os"
	"regexp"
	"strings"
	"testing"
)

// Measured on 11 December 2026 in the Debian 12 guest of F133 (Proxmox VE
// 9.3.1, q35, SeaBIOS 1.17.0, 2 GiB, vmgenid on): its kernel's table list,
// its SMBIOS entry point and its VM generation ID table, byte for byte.
const f133Log = `[    0.011001] ACPI: RSDP 0x00000000000F5290 000014 (v00 BOCHS )
[    0.011007] ACPI: RSDT 0x000000007FFE6754 000038 (v01 BOCHS  BXPC     00000001 BXPC 00000001)
[    0.011051] ACPI: FACP 0x000000007FFE64B2 0000F4 (v03 BOCHS  BXPC     00000001 BXPC 00000001)
[    0.011087] ACPI: DSDT 0x000000007FFDF040 007472 (v01 BOCHS  BXPC     00000001 BXPC 00000001)
[    0.011091] ACPI: FACS 0x000000007FFDF000 000040
[    0.011095] ACPI: APIC 0x000000007FFE65A6 000080 (v03 BOCHS  BXPC     00000001 BXPC 00000001)
[    0.011099] ACPI: SSDT 0x000000007FFE6626 0000CA (v01 BOCHS  VMGENID  00000001 BXPC 00000001)
[    0.011103] ACPI: MCFG 0x000000007FFE66F0 00003C (v01 BOCHS  BXPC     00000001 BXPC 00000001)
[    0.011106] ACPI: WAET 0x000000007FFE672C 000028 (v01 BOCHS  BXPC     00000001 BXPC 00000001)
[    0.500000] ACPI: Reserving FACP table memory at [mem 0x7ffe64b2-0x7ffe65a5]
`

const f133SMBIOS = "5f534d5f201f020859000000000000005f444d495f749101d0520f00090028"

const f133SSDT = "53534454ca00000001d3424f43485320564d47454e49440001000000425850430100000008564749410c00f0ff7f1041085c" +
	"5f53425f5b8248075647454e085f4849440d51454d555647494400085f4349440d564d5f47656e5f436f756e74657200085f" +
	"44444e0d564d5f47656e5f436f756e7465720014175f53544100700a0f60a00a935647494100700060a46014204144445200" +
	"70120202607072564749410a280088600000700088600100a46014195c2e5f4750455f45303500865c2e5f53425f5647454e" +
	"0a80"

func f133Used(t *testing.T) []span {
	t.Helper()
	used := acpiTableSpans(f133Log)
	ep, _ := hex.DecodeString(f133SMBIOS)
	if s, ok := smbiosTable(ep); ok {
		used = append(used, s)
	}
	ssdt, _ := hex.DecodeString(f133SSDT)
	return append(used, amlPointers(ssdt)...)
}

// The new VM of FI2: three CD drives, so SeaBIOS's block starts a page lower
// than in the VM the system started in (measured: 0x7ffcf000 against
// 0x7ffd0000).
var f133Receiver = []span{
	{0x0, 0x9fbff, 1}, {0x9fc00, 0x9ffff, 2}, {0xf0000, 0xfffff, 2},
	{0x100000, 0x7ffcefff, 1}, {0x7ffcf000, 0x7fffffff, 2},
	{0xb0000000, 0xbfffffff, 2}, {0xfed1c000, 0xfed1ffff, 2}, {0xfeffc000, 0xfeffffff, 2}, {0xfffc0000, 0xffffffff, 2},
}

func TestFirmwareEdgeFor(t *testing.T) {
	used := f133Used(t)
	need := []span{{0x0, 0x9fbff, 1}, {0x100000, 0x7ffcffff, 1}}
	got, given, why := firmwareEdgeFor(f133Receiver, need, used)
	if why != "" || len(given) != 1 || given[0] != (span{0x7ffcf000, 0x7ffcffff, 1}) {
		t.Fatalf("FI2's page is the bottom of the block, below every table: given %v, why %q", given, why)
	}
	if !isMem(got, 0x7ffcf000) || isMem(got, 0x7ffd0000) || isMem(got, 0x7ffdf000) || isMem(got, 0x7ffff000) {
		t.Errorf("only the page the system needs becomes memory: %v", got)
	}
	for _, a := range []uint64{0xb0000000, 0xfed1c000, 0xfffc0000, 0xf0000, 0x9fc00} {
		if isMem(got, a) {
			t.Errorf("%#x is not memory", a)
		}
	}
	// a system whose memory reached the tables: nothing given, and why
	deep := []span{{0x100000, 0x7ffdffff, 1}}
	if got2, given, why := firmwareEdgeFor(f133Receiver, deep, used); len(given) != 0 || isMem(got2, 0x7ffcf000) ||
		!strings.Contains(why, "0x7ffdf000") {
		t.Errorf("memory reaching the FACS at 0x7ffdf000 must not be given: %v %q", given, why)
	}
	// the generation ID's buffer, the top page, is QEMU's: never given
	gen := append([]span{}, used...)
	top := []span{{0x7ffff000, 0x7fffffff, 1}}
	if _, given, _ := firmwareEdgeFor(f133Receiver, top, gen); len(given) != 0 {
		t.Errorf("the VM generation ID's page was given: %v", given)
	}
	// where the tables lie is not known: nothing is given
	if _, given, why := firmwareEdgeFor(f133Receiver, need, []span{{0, 1<<32 - 1, 2}}); len(given) != 0 || why == "" {
		t.Errorf("nothing may be given without knowing where the tables are: %v %q", given, why)
	}
	// a system whose memory ends below the block: nothing to do, nothing said
	short := []span{{0x100000, 0x7ffcefff, 1}}
	if got3, given, why := firmwareEdgeFor(f133Receiver, short, used); len(given) != 0 || why != "" || len(got3) != len(f133Receiver) {
		t.Errorf("nothing needed: %v %q", given, why)
	}
}

func TestFirmwareUsesParsers(t *testing.T) {
	sp := acpiTableSpans(f133Log)
	if len(sp) != 9 || sp[4] != (span{0x7ffdf000, 0x7ffdf03f, 3}) || sp[0] != (span{0xf5290, 0xf52a3, 3}) {
		t.Errorf("the kernel's table list: %v", sp)
	}
	ep, _ := hex.DecodeString(f133SMBIOS)
	if s, ok := smbiosTable(ep); !ok || s != (span{0xf52d0, 0xf52d0 + 0x191 - 1, 2}) {
		t.Errorf("SMBIOS 2.8 entry point: %v %v", s, ok)
	}
	ep3 := make([]byte, 24)
	copy(ep3, "_SM3_")
	ep3[12], ep3[13] = 0x00, 0x10 // 4 KiB
	ep3[16], ep3[17], ep3[18], ep3[19] = 0x00, 0xd0, 0xfd, 0x7f
	if s, ok := smbiosTable(ep3); !ok || s != (span{0x7ffdd000, 0x7ffddfff, 2}) {
		t.Errorf("SMBIOS 3 entry point: %v %v", s, ok)
	}
	if _, ok := smbiosTable([]byte("nonsense, not an entry point")); ok {
		t.Error("nonsense read as an SMBIOS entry point")
	}
	ssdt, _ := hex.DecodeString(f133SSDT)
	if p := amlPointers(ssdt); len(p) != 1 || p[0] != (span{0x7fffe000, 0x7fffffff, 2}) {
		t.Errorf("VGIA names the generation ID's buffer at 0x7ffff000 (its page and the one below, for a pointer near a page's start): %v", p)
	}
	tpm := make([]byte, 76)
	copy(tpm, "TPM2")
	tpm[64], tpm[65] = 0x00, 0x00
	tpm[66] = 0x01 // 64 KiB
	tpm[68], tpm[69], tpm[70], tpm[71] = 0x00, 0x00, 0xfd, 0x7f
	if s, ok := tpmLog("TPM2", tpm); !ok || s != (span{0x7ffd0000, 0x7ffdffff, 2}) {
		t.Errorf("TPM2 event log: %v %v", s, ok)
	}
}

func TestKeepsFirmware(t *testing.T) {
	keep, rest := keepsFirmware("rdinit=/envmove envmove.sram=100000-7ffcffff envmove.keepfw=1 console=ttyS0")
	if !keep || strings.Contains(rest, "keepfw") || !strings.Contains(rest, "envmove.sram=") {
		t.Errorf("%v %q", keep, rest)
	}
	if keep, _ := keepsFirmware("rdinit=/envmove envmove.keepfw=0"); keep {
		t.Error("only =1 says it")
	}
}

func TestHandedNotes(t *testing.T) {
	file := "DSDT=abc\nS5=5 5\n" + handedNotes([]string{"memory: the firmware's 0x7ffcf000-0x7ffcffff is given", "not a note", "memory: two\nlines"})
	got := handedACPI([]byte(file))
	if len(got) != 3 || got[2] != "memory: the firmware's 0x7ffcf000-0x7ffcffff is given" {
		t.Errorf("the next kernel says the CD receiver's notes, and only those: %q", got)
	}
}

// F133's wiring, read from the Linux-only files: the sender asks for the edge
// rule exactly when it does not ask for firmwareFor's, the receiver follows it
// before firmwareFor and hands its notes on, and the edge rule never runs
// under UEFI.
func TestFirmwareEdgeWired(t *testing.T) {
	boot, err := os.ReadFile("boot.go")
	if err != nil {
		t.Fatal(err)
	}
	edge, err := os.ReadFile("fwedge_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		src  []byte
		re   string
		what string
	}{
		{boot, `(?s)if ram := lowRAM\(\); \(cross \|\| acpiOffAlready\(\)\) && ram != "" \{\s+cmdline \+= " envmove.sram=" \+ ram[^\n]*\n\s+\} else if ram != "" \{.*?cmdline \+= " envmove.sram=" \+ ram \+ " envmove.keepfw=1"`,
			"the sender asks for the edge rule when the system keeps this platform's ACPI"},
		{boot, `(?s)keep, rest := keepsFirmware\(cmdline\)\s+cmdline = rest.*?if need, rest := senderRAM\(cmdline\); len\(need\) > 0 && keep \{.*?here, notes = withFirmwareEdgeFor\(here, need, say\)\s+\} else if len\(need\) > 0 \{.*?here, acpi = withFirmwareFor\(here, need, say\)`,
			"the receiver follows keepfw before firmwareFor"},
		{boot, `\[\]byte\(strings\.Join\(acpiFacts\(\), "\\n"\)\+"\\n"\+handedNotes\(notes\)\)`, "the notes are handed to the next kernel"},
		{edge, `(?s)func withFirmwareEdgeFor\(.*?if _, err := os\.Stat\("/sys/firmware/efi"\); err == nil \{\s+out, given := loaderLeftovers\(sp, need, used\).*?return res, notes\s+\}\s+out, given, why := firmwareEdgeFor\(sp, need, used\)`,
			"under UEFI the CD's own leftovers are given, and the edge rule never runs (F139)"},
		{edge, `(?s)used, uerr := firmwareUses\(\)\s+if uerr != nil \{\s+used = \[\]span\{\{0, 1<<32 - 1, 2\}\}`, "tables not found: nothing given"},
	} {
		if !regexp.MustCompile(c.re).Match(c.src) {
			t.Error("F133: " + c.what)
		}
	}
}

// isMem says whether address a is memory (kind 1) in map m.
func isMem(m []span, a uint64) bool {
	for _, r := range m {
		if r.Kind == 1 && r.Start <= a && a <= r.End {
			return true
		}
	}
	return false
}

// F139, measured on 11 December 2026 on Proxmox VE 9.3.1 (OVMF 4.2026.08-1,
// q35, 2112 MiB): the map the CD's kernel started with on a VM shaped like
// GF74c's new one (the CD's "look" role, efi=debug), its table list, and the
// memory of the AlmaLinux 8.9 system that was refused, started by the same
// firmware on the other cluster.
const f139Log = `[    0.020198] ACPI: RSDP 0x000000007FF77014 000024 (v02 BOCHS )
[    0.020205] ACPI: XSDT 0x000000007FF760E8 00005C (v01 BOCHS  BXPC     00000001      01000013)
[    0.020293] ACPI: FACP 0x000000007FF6C000 0000F4 (v03 BOCHS  BXPC     00000001 BXPC 00000001)
[    0.020322] ACPI: DSDT 0x000000007FF6D000 007536 (v01 BOCHS  BXPC     00000001 BXPC 00000001)
[    0.020350] ACPI: FACS 0x000000007FFD5000 000040
[    0.020383] ACPI: APIC 0x000000007FF6B000 000080 (v03 BOCHS  BXPC     00000001 BXPC 00000001)
[    0.020399] ACPI: SSDT 0x000000007FF6A000 0000CA (v01 BOCHS  VMGENID  00000001 BXPC 00000001)
[    0.020416] ACPI: MCFG 0x000000007FF69000 00003C (v01 BOCHS  BXPC     00000001 BXPC 00000001)
[    0.020432] ACPI: WAET 0x000000007FF68000 000028 (v01 BOCHS  BXPC     00000001 BXPC 00000001)
[    0.020437] ACPI: BGRT 0x000000007FF67000 000038 (v01 INTEL  EDK2     00000002      01000013)
`

var f139Here = []span{{0, 0x2ffff, 1}, {0x30000, 0x4ffff, 2}, {0x50000, 0x9efff, 1}, {0x9f000, 0x9ffff, 2},
	{0x100000, 0x811fff, 1}, {0x812000, 0x812fff, 2}, {0x813000, 0x7dd60fff, 1}, {0x7dd61000, 0x7dd63fff, 3},
	{0x7dd64000, 0x7fce5fff, 1}, {0x7fce6000, 0x7ff65fff, 2}, {0x7ff66000, 0x7ff77fff, 3}, {0x7ff78000, 0x7fff7fff, 4},
	{0x7fff8000, 0x7fffffff, 1}, {0x80000000, 0x83ffffff, 2}, {0xe0000000, 0xefffffff, 2}, {0xfeffc000, 0xfeffffff, 2}}

var f139Sender = []span{{0, 0x2ffff, 1}, {0x50000, 0x9efff, 1}, {0x100000, 0x811fff, 1}, {0x813000, 0x7fce5fff, 1},
	{0x7fff8000, 0x7fffffff, 1}}

// gapsIn is what of need (kind 1) is not memory in m, as the receiver's
// uncovered (image.go, Linux only) reports it.
func gapsIn(need, m []span) []span {
	var out []span
	for _, n := range need {
		at := n.Start
		for at <= n.End {
			next := n.End + 1
			hit := false
			for _, r := range m {
				if r.Kind == 1 && r.Start <= at && at <= r.End {
					at, hit = min(r.End, n.End)+1, true
					break
				}
				if r.Kind == 1 && r.Start > at && r.Start < next {
					next = r.Start
				}
			}
			if !hit {
				out = append(out, span{at, next - 1, 1})
				at = next
			}
		}
	}
	return out
}

func TestLoaderLeftovers(t *testing.T) {
	used := acpiTableSpans(f139Log)
	if gaps := gapsIn(f139Sender, f139Here); len(gaps) != 1 || gaps[0].Start != 0x7dd61000 {
		t.Fatalf("the measured maps do not show F139's gap: %+v", gaps)
	}
	out, given := loaderLeftovers(f139Here, f139Sender, used)
	if len(given) != 1 || given[0] != (span{0x7dd61000, 0x7dd63fff, 1}) {
		t.Errorf("given %+v (want the CD's own 0x7dd61000-0x7dd63fff)", given)
	}
	if gaps := gapsIn(f139Sender, out); len(gaps) != 0 {
		t.Errorf("the receiver still lacks %+v", gaps)
	}
	for _, a := range []uint64{0x7ff66000, 0x7ff77014, 0x7ff78000, 0x7fce6000, 0x812000, 0x80000000} {
		if isMem(out, a) {
			t.Errorf("%#x (the firmware's tables, NVS, runtime or SMM memory) was given", a)
		}
	}
	// a stretch of the kind that holds a table, a buffer its ACPI program names or
	// the SMBIOS table is the firmware's, wherever it lies
	busy := append(append([]span(nil), used...), span{0x7dd62000, 0x7dd62fff, 2})
	if _, g := loaderLeftovers(f139Here, f139Sender, busy); len(g) != 0 {
		t.Errorf("a stretch holding something of the firmware's was given: %+v", g)
	}
	// only where the moving system has memory, only below 4 GiB, only that kind
	if _, g := loaderLeftovers(f139Here, []span{{0x813000, 0x7dd60fff, 1}}, used); len(g) != 0 {
		t.Errorf("given where the moving system has no memory: %+v", g)
	}
	reserved := append([]span(nil), f139Here...)
	reserved[7].Kind = 2
	if _, g := loaderLeftovers(reserved, f139Sender, used); len(g) != 0 {
		t.Errorf("a reserved stretch was given: %+v", g)
	}
	high := []span{{0, 0xffffffff, 1}, {0x100000000, 0x100002fff, 3}}
	if _, g := loaderLeftovers(high, []span{{0x100000000, 0x1ffffffff, 1}}, used); len(g) != 0 {
		t.Errorf("a stretch above 4 GiB was given: %+v", g)
	}
}
