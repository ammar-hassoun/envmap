package main

import "strings"

// gfpcount: the kernel restricts what memory allocations may do (no disk,
// no filesystem) while devices sleep for a memory image, and lets go again
// afterwards. Linux 6.17 made that a count (saved_gfp_count) and warned when
// a release found nothing held; EL10's 6.12 carries it, warning included
// (kernel/power/main.c:40, "WARNING ... pm_restore_gfp_mask"). Making an
// image from user space releases once before anything is held (that warning
// is printed on the old machine, before the freeze, and no program can keep
// it from printing), and an arrival releases twice: hibernation_snapshot
// lets go of the hold the image was made under, and the thaw
// (SNAPSHOT_UNFREEZE) lets go again of what is no longer held, which warned
// on every arrival (AlmaLinux 10.2, 6.12.0-211, M020d, 10 December 2026).
// Upstream dropped the warning since; the count itself stayed.
//
// The image carries one hold more: the count, 1 when the image is made,
// arrives as 2. hibernation_snapshot's release then only counts down, and
// the thaw's is the one that lets go, with the mask the hold kept. The
// kernel's restriction lasts until the thaw instead of ending just before
// it: what the frozen part does on arrival runs under it, as everything up
// to that point already did. The edit is made only where the image holds
// exactly 1, so a kernel that counts otherwise is left as it is, and only
// in the image: a move that thaws where it was releases once, as made.

// gfpCountAt returns where saved_gfp_count is, from /proc/kallsyms, and
// what to say: 0 for a kernel without the count, or with more than one
// symbol of that name, or with it in a module.
func gfpCountAt(kallsyms string) (uint64, string) {
	var at uint64
	n := 0
	for _, line := range strings.Split(kallsyms, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[2] != "saved_gfp_count" {
			continue
		}
		n++
		if len(f) > 3 {
			return 0, "gfpcount: skipped, the count is in a module"
		}
		at = parseHex(f[0])
	}
	switch {
	case n == 0:
		return 0, "gfpcount: nothing to do, this kernel does not count its allocation holds"
	case n > 1:
		return 0, "gfpcount: skipped, the kernel names more than one saved_gfp_count"
	case at == 0:
		return 0, "gfpcount: skipped, the kernel hides its symbol addresses"
	}
	return at, "gfpcount: the image carries one more allocation hold than it was made with, so the thaw on arrival " +
		"releases a hold that exists (this kernel warns otherwise, as it already did once when the image was made: " +
		"its own warning, printed by every program that makes a memory image, harmless)"
}

// gfpCountEdit is the count as the image holds it and as it arrives.
func gfpCountEdit() (was, now []byte) {
	return []byte{1, 0, 0, 0}, []byte{2, 0, 0, 0}
}

func parseHex(s string) uint64 {
	var v uint64
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | uint64(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | uint64(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v<<4 | uint64(c-'A'+10)
		default:
			return 0
		}
	}
	return v
}
