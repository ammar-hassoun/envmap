package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// F28 (9 December 2026, AlmaLinux 10.2 moved ESXi -> Proxmox after an earlier
// move): a processor would not stop for the image, the kernel answered the
// image ioctl with success and "restored", and the core ran the arrival on the
// machine it never left. The core now decides where it is from its own page,
// which only the copy sent in the image says MOVED.
func TestWhereaboutsDecidesTheArrival(t *testing.T) {
	b, err := os.ReadFile("core/core.c")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	body := func(sig string) string {
		i := strings.Index(src, sig)
		if i < 0 {
			t.Fatalf("%s not found", sig)
		}
		j := strings.Index(src[i:], "\n}\n")
		return src[i : i+j]
	}
	leave := body("static int leave(")
	for what, re := range map[string]string{
		"a page of its own, never a zero page": `static volatile u64 whereabouts\[PAGE / 8\] __attribute__\(\(aligned\(PAGE\)\)\) = \{WHERE_MAGIC, WHERE_HERE\};`,
		"made its own before the freeze":       `SYS\(NR_mlockall, 3, 0, 0\);\n\twhereabouts\[1\] = WHERE_HERE;`,
		"its frame from pagemap":               `sopen\("/proc/self/pagemap", O_RDONLY \| O_CLOEXEC\)`,
	} {
		if !regexp.MustCompile(re).MatchString(src) {
			t.Errorf("core.c: %s: lacks %s", what, re)
		}
	}
	for what, re := range map[string]string{
		// the arrival is decided by the page, never by the kernel's answer
		"arrival by the page": `if \(whereabouts\[1\] == WHERE_MOVED\) \{\s+saidsource = onsource;\s+return arrive\(envp\);\s+\}`,
		// "restored" with the page saying HERE: nothing was taken, thaw
		"no image, thaw": `if \(!onsource\) \{[^}]*back\(\);\s+unfreeze\(\);\s+(/\*[^*]*\*/\s+)?pr\("THAWED: carrying on here: the kernel did not take the memory image[^"]*nothing of the system reached the new VM\\n"\);\s+return 1;\s+\}`,
		// the copy sent says MOVED
		"the mark in transit": `if \(!\(markpfn = framenum\(whereabouts\)\)\)\s+return thawfail\(`,
		"its correction":      `mp->pfn = markpfn;\s+mp->off = 8;\s+mp->kind = 0;\s+mp->len = 8;\s+mp->data = \(u8 \*\)&moved;`,
		// nothing is sent without it, and the last page never goes unmarked
		"in the image before anything is sent": `there = L\[r0\] == markpfn;\s+if \(!there\)\s+return thawfail\(`,
		"checked as sent":                      `if \(f == markpfn\) \{\s+if \(\(\(u64 \*\)pg\)\[0\] != WHERE_MAGIC \|\| \(\(u64 \*\)pg\)\[1\] != WHERE_MOVED\)\s+return thawfail\(`,
	} {
		if !regexp.MustCompile(re).MatchString(leave) {
			t.Errorf("leave(): %s: lacks %s", what, re)
		}
	}
	if n := strings.Count(leave, "if (i == total - 1 && !marked)\n"); n != 2 {
		t.Errorf("leave(): %d guards on the last page; both ways of sending it need one", n)
	}
	if n := strings.Count(src, "return arrive(envp);"); n != 1 {
		t.Errorf("core.c reaches the arrival %d ways; only through the page", n)
	}
	if regexp.MustCompile(`if \(!onsource\)\s+return arrive`).MatchString(src) {
		t.Error("core.c still takes the kernel's word for the arrival")
	}
	if !strings.Contains(body("static int arrive("), "if (saidsource)") {
		t.Error("arrive() does not say when the kernel answered otherwise")
	}
	if !regexp.MustCompile(`P.patch = alloc\(sizeof\(struct patch\) \* \(u64\)\(maxp \+ 1\)\)`).MatchString(src) {
		t.Error("the patch list has no room for the mark")
	}
}
