package main

// Whether the frozen system's memory image fits in its free memory without
// writing anything to disk: plain arithmetic, tested on any system.
//
// The kernel takes the image by copying every page in use into a free one.
// When they do not all fit, it first makes room by swapping out and writing
// back, and on a move between ESXi and Proxmox that is impossible by then:
// the storage is held and the disk controller already let go of, so the
// writes wait for ever and the system stays frozen (a real ESXi 8.0.3 host,
// 1 December 2026: "Preallocating image memory", then nothing). Moves between
// two ESXi hosts never hold the storage, which is why they never showed it.
//
// So, before anything is held, the sender makes sure it fits: it tells the
// kernel it may keep an image as large as memory allows (so it does not shrink
// towards its default target of two fifths), reclaims what is short while the
// disks still work, and refuses before freezing when it still does not fit.

// imageShortfall is how much must be reclaimed (KiB) before the image fits
// with room to spare, 0 when it already does. usedKiB counts every page the
// image would copy: memory in use, and the memory the kernel reserved for
// itself at boot (its own code and data are in the image too); freeKiB is free
// memory; totalKiB is all memory.
func imageShortfall(totalKiB, freeKiB, usedKiB uint64) uint64 {
	// The kernel's own reserves, the image's bookkeeping and the pages it keeps
	// for its own I/O: 64 MiB and 2% of memory.
	margin := uint64(64<<10) + totalKiB/50
	if freeKiB >= usedKiB+margin {
		return 0
	}
	// every KiB reclaimed leaves what is in use and joins what is free
	return (usedKiB + margin - freeKiB + 1) / 2
}
