package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The AlmaLinux 8 guest on Proxmox (OVMF) of 10 December 2026: two option
// ROMs handed over as setup_data split four pages between "System RAM" entries.
const almaIomem = `00000000-00000fff : Reserved
00001000-0002ffff : System RAM
00030000-0004ffff : Reserved
00050000-0009efff : System RAM
0009f000-0009ffff : Reserved
000a0000-000bffff : PCI Bus 0000:00
00100000-00811fff : System RAM
00812000-00812fff : Reserved
00813000-79ca0017 : System RAM
  4be00000-4ce031d0 : Kernel code
  4ce031d1-4d6b6a7f : Kernel data
79ca0018-79cc7457 : System RAM
79cc7458-79cc7fff : System RAM
79cc8000-79cebfff : Reserved
79cec000-7a1b9017 : System RAM
7a1b9018-7a1c2a57 : System RAM
7a1c2a58-7bce5fff : System RAM
7bce6000-7bf65fff : Reserved
7bf66000-7bf77fff : ACPI Tables
7bf78000-7bff7fff : ACPI Non-volatile Storage
7bff8000-7bffffff : System RAM
7c000000-7fffffff : Reserved
`

func TestSplitPages(t *testing.T) {
	got := fmt.Sprintf("%x", splitPages(almaIomem))
	if want := "[79ca0 79cc7 7a1b9 7a1c2]"; got != want {
		t.Fatalf("split pages %s, want %s", got, want)
	}
	for name, io := range map[string]string{
		// two entries meeting on a page boundary share no page
		"aligned": "00100000-7a1c1fff : System RAM\n7a1c2000-7bce5fff : System RAM\n",
		// memory next to something else mid-page: that page is not wholly memory
		"next to reserved": "00100000-7a1c2a57 : System RAM\n7a1c2a58-7a1c3fff : Reserved\n7a1c4000-7bce5fff : System RAM\n",
		// a gap between the two entries: the page is not wholly memory
		"gap": "00100000-7a1c2a57 : System RAM\n7a1c2b00-7bce5fff : System RAM\n",
		// a run of memory that itself starts or ends mid-page: that page is not wholly memory
		"run starts mid-page": "00100000-7a1c200f : Reserved\n7a1c2010-7a1c2a57 : System RAM\n7a1c2a58-7bce5fff : System RAM\n",
		"run ends mid-page":   "00100000-7a1c2a57 : System RAM\n7a1c2a58-7a1c2eff : System RAM\n7a1c2f00-7a1c3fff : Reserved\n",
		// what is inside an entry is not an entry
		"nested": "00100000-7bce5fff : System RAM\n  7a1c2a58-7a1c2fff : Kernel data\n",
	} {
		if p := splitPages(io); len(p) != 0 {
			t.Errorf("%s: split pages %x, want none", name, p)
		}
	}
	// three entries in one page make one page, and the order of the lines does not matter
	if p := splitPages("7a1c2a58-7bce5fff : System RAM\n00100000-7a1c2017 : System RAM\n7a1c2018-7a1c2a57 : System RAM\n"); fmt.Sprintf("%x", p) != "[7a1c2]" {
		t.Errorf("three entries in a page: %x, want [7a1c2]", p)
	}
}

func TestCarryProbes(t *testing.T) {
	const pob = 0xffff999a40000000
	lines := carryProbes([]uint64{0x79ca0, 0x7a1c2}, pob, true)
	if len(lines) != 16 {
		t.Fatalf("%d probe lines, want 8 per page", len(lines))
	}
	for _, l := range lines {
		if len(l) >= 4000 {
			t.Errorf("a probe line of %d bytes: the kernel reads commands of under 4 KiB", len(l))
		}
		if !strings.HasPrefix(l, "r:envmove/c") || !strings.Contains(l, " swsusp_save a0=@0x") || strings.Count(l, "=@0x") != carryPerEvent {
			t.Errorf("probe line %.80s", l)
		}
	}
	// page 2's fourth part, value 5: its address in the kernel's map of memory
	want := fmt.Sprintf("r:envmove/c1_3 swsusp_save a0=@0x%x:x64", uint64(pob)+0x7a1c2000+3*512)
	if !strings.HasPrefix(lines[11], want) || !strings.Contains(lines[11], fmt.Sprintf(" a5=@0x%x:x64", uint64(pob)+0x7a1c2000+3*512+5*8)) {
		t.Errorf("page 2 part 3: %.120s", lines[11])
	}
	if l := carryProbes([]uint64{1}, pob, false)[0]; !strings.Contains(l, ":u64") || strings.Contains(l, ":x64") {
		t.Errorf("a kernel without x64 gets u64: %.80s", l)
	}
	// the frozen part reads what these name: c<page>_<part>, a0..a63
	if carryEvent(3, 5) != "c3_5" || framePage/(carryPerEvent*8) != 8 {
		t.Errorf("event names or parts changed: core.c's carryparse reads c<n>_<part> with 8 parts of 64")
	}
}

// TestCarryCore compiles core.c's carry part on its own with this machine's C
// compiler and runs it on traces and page lists made here.
func TestCarryCore(t *testing.T) {
	src, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	b, e := strings.Index(s, "/* carry: begin"), strings.Index(s, "/* carry: end */")
	if b < 0 || e < b {
		t.Fatal("core.c has no carry: begin / carry: end part")
	}
	if !regexp.MustCompile(`#define ZERO_PAGE_FLAG \(1UL << 63\)`).MatchString(s) {
		t.Fatal("core.c's ZERO_PAGE_FLAG is not the one this test compiles the part with")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler here")
	}
	harness := `#include <stdio.h>
#include <string.h>
typedef unsigned char u8;
typedef unsigned long long u64;
#define ZERO_PAGE_FLAG (1ULL << 63)
` + strings.ReplaceAll(s[b:e], "1UL", "1ULL") + `
static char trace[1 << 20];
static u8 pages[3 * 4096], got[3];
static void line(int n, int part, unsigned long long base, int hex, int upto) {
	char *p = trace + strlen(trace);
	p += sprintf(p, "              64-6907  [000] d...  1507.348703: c%d_%d: (create_image+0x5b/0x1d0 <- swsusp_save)", n, part);
	for (int k = 0; k < upto; k++)
		p += hex ? sprintf(p, " a%d=0x%llx", k, base + k) : sprintf(p, " a%d=%llu", k, base + k);
	strcpy(p, "\n");
}
int main(void) {
	strcpy(trace, "# tracer: nop\n#\n#  _-----=> irqs-off\n");
	for (int n = 0; n < 3; n++)
		for (int part = 0; part < 8; part++)
			line(n, part, 0xafafafaf00000000ULL + n * 4096 + part * 64, n != 1, 64);
	line(2, 4, 0x1111, 1, 64);  /* the snapshot asked for again: the later line wins */
	line(0, 7, 0x2222, 1, 63);  /* a line cut short counts for nothing */
	int whole = carryparse(trace, strlen(trace), 3, pages, got);
	u64 v0, v1, v2, v3;
	memcpy(&v0, pages + 0 * 4096 + 7 * 512 + 2 * 8, 8);
	memcpy(&v1, pages + 1 * 4096 + 3 * 512 + 63 * 8, 8);
	memcpy(&v2, pages + 2 * 4096 + 4 * 512 + 5 * 8, 8);
	memcpy(&v3, pages + 2 * 4096 + 5 * 512 + 0 * 8, 8);
	printf("parse %d %llx %llx %llx %llx\n", whole, v0, v1, v2, v3);
	strcpy(trace, "x: c0_0: (swsusp_save) a0=0x1\n");
	/* the call first, then what it wrote: C leaves the order of a call's
	   arguments open, and gcc reads got[0] before calling (0.7.89's build) */
	int part = carryparse(trace, strlen(trace), 1, pages, got);
	printf("partial %d %d\n", part, got[0]);

	u64 l[] = {10, 11, 12 | ZERO_PAGE_FLAG, 15}, c[] = {9, 12, 13, 20}, m[16], where[4];
	int which[4], nin = -1;
	long nm = carrymerge(l, 4, c, 4, m, where, which, &nin);
	printf("merge %ld %d:", nm, nin);
	for (long i = 0; i < nm; i++)
		printf(" %llx", m[i]);
	printf(" |");
	for (int k = 0; k < nin; k++)
		printf(" %llu@%d", where[k], which[k]);
	printf("\n");
	u64 bad[] = {10, 12, 11};
	printf("unordered %ld\n", carrymerge(bad, 3, c, 1, m, where, which, &nin));
	u64 none[] = {5};
	long none_n = carrymerge(none, 1, none, 1, m, where, which, &nin);
	printf("nothing new %ld %d\n", none_n, nin);
	return 0;
}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "carry.c"), []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "carry")
	if out, err := exec.Command(cc, "-std=c11", "-Wall", "-Werror", "-o", bin, filepath.Join(dir, "carry.c")).CombinedOutput(); err != nil {
		t.Fatalf("compiling core.c's carry part: %v\n%s", err, out)
	}
	out, err := exec.Command(bin).Output()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{
		// page 0 part 7 from its full line, not the short one; page 1 in decimal; page 2 part 4 from the later line
		"parse 3 afafafaf000001c2 afafafaf000010ff 1116 afafafaf00002140",
		"partial 0 0",
		// 9 and 13 and 20 go in, 12 is already there (as zeros): data places 0, 3, 5
		"merge 7 3: 9 a b 800000000000000c d f 14 | 0@0 3@2 5@3",
		"unordered -1",
		"nothing new 1 0",
	}, "\n") + "\n"
	if string(out) != want {
		t.Fatalf("core.c's carry part:\n%s\nwant:\n%s", out, want)
	}
}

// TestCarryWiring holds the places where the parts meet: the engine sets the
// probes before the clock or anything else is changed, the frozen part empties
// the trace before each try at the image, puts the pages in before anything
// is sent, and takes their contents in the order of the lists.
func TestCarryWiring(t *testing.T) {
	snap, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	sg := string(snap)
	i, j, k := strings.Index(sg, "carrySplitPages()"), strings.Index(sg, "current_clocksource"), strings.Index(sg, "copyDisks(to)")
	if i < 0 || i > j || i > k || !strings.Contains(sg, "defer carryBack()") || !strings.Contains(sg, "core = append(core, carryPlan...)") {
		t.Error("send() must set the probes before the clock and the disk copy, take them away at its end, and hand their plan to the frozen part")
	}
	src, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	if n := strings.Count(s, "carryclear();\n\t\tr = sioctl(SNAP, SNAP_CREATE_IMAGE") + strings.Count(s, "carryclear();\n\tr = sioctl(SNAP, SNAP_CREATE_IMAGE"); n != strings.Count(s, "sioctl(SNAP, SNAP_CREATE_IMAGE") {
		t.Errorf("%d of %d tries at the image empty the trace first", n, strings.Count(s, "sioctl(SNAP, SNAP_CREATE_IMAGE"))
	}
	put, whereabouts := strings.Index(s, "carrymerge(L, n0, P.carrypfn"), strings.Index(s, "there = L[r0] == markpfn")
	if put < 0 || whereabouts < 0 || put > whereabouts {
		t.Error("the carried pages must be put into the lists before the lists are checked and sent")
	}
	for _, w := range []string{
		"*(u64 *)(hdr + OFF_IMAGE_PAGES) = imgp;\n\t\t\t*(u64 *)(hdr + OFF_PAGES) = 1 + nl + imgp;",
		"else if (ci < ncar && cdat[ci] == data) /* a page carried in (F105) */",
		`} else if (seq(w, "carry") && P.ncarry < 64) {`,
	} {
		if !strings.Contains(s, w) {
			t.Errorf("core.c lost: %.70s", w)
		}
	}
	if carryMaxPages != 64 || !strings.Contains(s, "u64 carrypfn[64];") {
		t.Error("carryMaxPages and core.c's carrypfn[] must agree")
	}
}
