package main

import (
	"os"
	"regexp"
	"testing"
)

// M020d: AlmaLinux 10 warned in pm_restore_gfp_mask on every arrival; the
// image now carries the count one higher, only where it holds 1.
func TestGfpCount(t *testing.T) {
	el10 := "ffffffff84faa7f0 T gfp_allowed_mask\nffffffff85a0f9d0 b saved_gfp_mask\nffffffff85a0f9d4 b saved_gfp_count\n"
	if at, _ := gfpCountAt(el10); at != 0xffffffff85a0f9d4 {
		t.Errorf("EL10's count at %#x", at)
	}
	for what, ks := range map[string]string{
		"a kernel without it":   "ffffffff84faa7f0 T gfp_allowed_mask\n",
		"two of the name":       el10 + "ffffffff85a0f000 b saved_gfp_count\n",
		"in a module":           "ffffffffc0001000 b saved_gfp_count [some]\n",
		"addresses hidden":      "0000000000000000 b saved_gfp_count\n",
		"an address not in hex": "zz b saved_gfp_count\n",
	} {
		if at, note := gfpCountAt(ks); at != 0 || note == "" {
			t.Errorf("%s: at %#x, %q", what, at, note)
		}
	}
	was, now := gfpCountEdit()
	if string(was) != "\x01\x00\x00\x00" || string(now) != "\x02\x00\x00\x00" {
		t.Errorf("the edit: %v -> %v", was, now)
	}
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	core, snap, patch, gocore := read("core/core.c"), read("snap.go"), read("patch.go"), read("core.go")
	for what, ok := range map[string]bool{
		"every move asks for it": regexp.MustCompile(`return append\(f, [^)]*"gfpcount"\)`).MatchString(snap),
		"the edit is conditional, the count as it is and as it arrives": regexp.MustCompile(`was, now := gfpCountEdit\(\)\s+fs\.byPfn\[p/page\] = append\(fs\.byPfn\[p/page\], edit\{fix: name, off: int\(p % page\), data: now, ifWas: was\}\)`).MatchString(patch),
		"the plan sends it as kind 2, expected bytes first":             regexp.MustCompile(`if e\.ifWas != nil \{\s+kind, data = 2, append\(append\(\[\]byte\(nil\), e\.ifWas\.\.\.\), e\.data\.\.\.\)`).MatchString(gocore),
		"the core writes kind 2 only over what it expects":              regexp.MustCompile(`if \(p->kind == 2\) \{\s+/\*[^*]*\*/\s+u32 h = p->len / 2;\s+if \(memcmp\(pg \+ off, p->data, h\) == 0\) \{\s+memcpy\(pg \+ off, p->data \+ h, h\);\s+n\+\+;\s+\}\s+continue;`).MatchString(core),
		"the core checks the written half against the page":             regexp.MustCompile(`p->off \+ \(p->kind == 2 \? p->len / 2 : p->len\) > PAGE`).MatchString(core),
	} {
		if !ok {
			t.Errorf("gfpcount: %s", what)
		}
	}
}
