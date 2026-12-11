package main

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
)

// applyLikeCore is core.c's apply() for one write: a kind-1 write moves past
// a branch-tracking mark the image has, when the stub still fits after it.
func applyLikeCore(mem []byte, w pagePut) {
	off := int(w.pfn)*framePage + w.off
	if w.keepEndbr && w.off+4+len(w.data) <= framePage && bytes.Equal(mem[off:off+4], endbr64Mark) {
		off += 4
	}
	copy(mem[off:], w.data)
}

func TestEntryStubAnywhereInPage(t *testing.T) {
	core, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`if \(p->kind == 1 && off \+ 4 \+ p->len <= PAGE && memcmp\(pg \+ off, endbr64, 4\) == 0\)\s+off \+= 4;`).Match(core) {
		t.Fatal("core.c no longer keeps the mark the way applyLikeCore does; bring the two together")
	}
	if m, _ := os.ReadFile("main.go"); !regexp.MustCompile(`(?m)^const page = 4096$`).Match(m) || !regexp.MustCompile(`#define PAGE 4096`).Match(core) {
		t.Fatal("framePage is no longer the image's page (main.go page, core.c PAGE)")
	}
	stub := append(append([]byte{0x48, 0xb8}, 3, 0, 0, 0, 0, 0, 0, 0x80), 0xc3) // efioff's
	for _, st := range [][]byte{stub, acpiOffStubForTest} {
		for off := framePage - 40; off < framePage; off++ {
			for _, marked := range []bool{false, true} {
				mem := bytes.Repeat([]byte{0xcc}, 3*framePage)
				p := uint64(framePage + off)
				if marked {
					copy(mem[p:], endbr64Mark)
				}
				was := append([]byte(nil), mem...)
				ws := entryPuts(p, st)
				if len(ws) == 0 {
					t.Fatalf("offset %#x: nothing written", off)
				}
				for _, w := range ws {
					applyLikeCore(mem, w)
				}
				end := int(p) + len(endbr64Mark) + len(st)
				if !bytes.Equal(mem[:p], was[:p]) || !bytes.Equal(mem[end:], was[end:]) {
					t.Errorf("offset %#x (mark %v): bytes changed outside the function's first %d", off, marked, end-int(p))
				}
				got := mem[p:]
				if bytes.HasPrefix(got, endbr64Mark) {
					got = got[4:]
				} else if marked {
					t.Errorf("offset %#x: the function's mark was overwritten", off)
				}
				if !bytes.HasPrefix(got, st) {
					t.Errorf("offset %#x (mark %v): the function does not begin with the stub: % x", off, marked, mem[p:end])
				}
			}
		}
	}
	// M026d: efi_call 16 bytes before its page's end; the 11-byte stub fits after a mark, in one write
	if ws := entryPuts(0x21aebff0, stub); len(ws) != 1 || !ws[0].keepEndbr || ws[0].off != 0xff0 {
		t.Errorf("efi_call at 0xff0 is not one mark-keeping write: %+v", ws)
	}
}

var acpiOffStubForTest = []byte{0xb8, 0x05, 0x00, 0x00, 0x00, 0xc3}

func TestEFIWrappersChosen(t *testing.T) {
	syms := map[string]uint64{
		"virt_efi_get_variable":          0x1000,
		"virt_efi_get_variable.cold.11":  0x9000,
		"virt_efi_reset_system":          0x1100,
		"virt_efi_set_variable_nb":       0x1200,
		"efi_thunk_get_time":             0x1300,
		"efi_call_rts":                   0x1400,
		"efi_call":                       0x1500,
		"virt_efi_tiny":                  0x1600,
		"virt_efi_hidden":                0,
		"efi_call_virt_check_flags":      0x1700,
		"virt_efi_query_variable_info":   0x1800,
		"__efi_call":                     0x1900,
		"some_virt_efi_get_variable_ref": 0x1a00,
		"efi_thunk_runtime_setup":        0x8000, // start-up code, freed after boot (F103)
		"virt_efi_before_text":           0x0800,
		"virt_efi_across_the_end":        0x7ff8,
	}
	end := func(a uint64) uint64 {
		if a == 0x1600 {
			return a + 8 // shorter than a stub
		}
		return a + 0x100
	}
	got := efiWrappers(syms, end, 15, 0x1000, 0x8000) // _stext, _etext
	if none := efiWrappers(syms, end, 15, 0, 0x8000); len(none) != 0 {
		t.Errorf("wrappers %#x chosen with no known start of the kernel's code", none)
	}
	want := []uint64{0x1000, 0x1100, 0x1200, 0x1300, 0x1800}
	if len(got) != len(want) {
		t.Fatalf("wrappers %#x, want %#x", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("wrappers %#x, want %#x", got, want)
		}
	}
}

func TestIRQRouterStub(t *testing.T) {
	// a void function's whole answer: return at once (patch.go is built for Linux only, so read as text)
	b, err := os.ReadFile("patch.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^var irqRouterStub = \[\]byte\{0xc3\}$`).Match(b) {
		t.Fatal("irqRouterStub is not a lone ret (c3)")
	}
}

func TestEFIOffWiring(t *testing.T) {
	b, err := os.ReadFile("patch.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	efi := regexp.MustCompile(`(?s)case "efioff":(.*?)case "acpioff":(.*?)case "acpiports":`).FindStringSubmatch(src)
	if efi == nil {
		t.Fatal("efioff and acpioff not found in patch.go")
	}
	for _, c := range []struct{ in, re, what string }{
		{efi[1], `entry\(name, at, stub\)\s+fs\.efiQuiet = true`, "the call gate is stubbed wherever it lies"},
		{efi[1], `(?s)allSymbols\(\).*?if s\.module == "" \{\s+own\[nm\] = s\.addr.*?lo, hi := own\["_stext"\], own\["_etext"\]\s+for _, a := range efiWrappers\(own, func\(a uint64\) uint64 \{ return symbolEnd\(addrs, a\) \}, len\(endbr64Mark\)\+len\(stub\), lo, hi\) \{\s+entry\(name, a, stub\)`, "every kernel entry to the runtime services answers before reading the old firmware's tables"},
		{efi[2], `entry\(name, at, acpiOffStub\)\s+fs\.acpiOff = true`, "the ACPI evaluator is stubbed wherever it lies"},
		// F124: the link driver's wake-up step set the old machine's interrupt links again through the stubbed evaluator
		{efi[2], `if ir := sym\["irqrouter_resume"\]; ir != 0 \{\s+entry\(name, ir, irqRouterStub\)`, "the old machine's interrupt links are not set again at wake-up"},
		{src, `kernelSymbols\([^)]*"irqrouter_resume"\)`, "irqrouter_resume is looked up"},
		{src, `(?s)entry := func\(fix string, v uint64, stub \[\]byte\) \{\s+for _, w := range entryPuts\(phys\(v\), stub\) \{\s+fs\.byPfn\[w\.pfn\] = append\(fs\.byPfn\[w\.pfn\], edit\{fix: fix, off: w\.off, data: w\.data, keepEndbr: w\.keepEndbr\}\)`, "entry writes what entryPuts says"},
	} {
		if !regexp.MustCompile(c.re).MatchString(c.in) {
			t.Errorf("not wired: %s", c.what)
		}
	}
	if strings.Contains(efi[1]+efi[2], "page boundary") {
		t.Error("efioff or acpioff is still skipped for where its function lies in its page")
	}
}
