package main

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// The least of an NTFS volume the reader needs: a boot sector, $MFT's first
// four records ($LogFile is record 2, $Volume record 3) and the journal's two
// restart pages, each record and page with its update sequence applied the
// way Windows writes it (the last two bytes of every 512 moved into the
// array and the sequence number put in their place).

type restart struct {
	lsn   uint64
	inUse uint16
	flags uint16
	raw   []byte // instead of a page: written as given
	at    int    // where the restart area starts (0: 0x30)
}

type ntfsSpec struct {
	cluster, rec byte // the boot sector's two bytes
	flags        uint16
	logLCN       int64
	logRun       []byte // the journal's mapping pairs, if not the plain one
	pages        [2]restart
}

func withUSA(b []byte, usaAt int) {
	n := len(b)/512 + 1
	binary.LittleEndian.PutUint16(b[4:], uint16(usaAt))
	binary.LittleEndian.PutUint16(b[6:], uint16(n))
	usn := []byte{0x2A, 0x00}
	copy(b[usaAt:], usn)
	for i := 1; i < n; i++ {
		end := i*512 - 2
		copy(b[usaAt+2*i:], b[end:end+2])
		copy(b[end:], usn)
	}
}

func ntfsImage(t *testing.T, s ntfsSpec) []byte {
	t.Helper()
	const bps = 512
	spc := int64(s.cluster)
	if s.cluster > 0x80 {
		spc = 1 << (256 - int(s.cluster))
	}
	cluster := bps * spc
	rec := int64(int8(s.rec))
	if rec < 0 {
		rec = 1 << -rec
	} else {
		rec *= cluster
	}
	const mftLCN = 4
	img := make([]byte, (s.logLCN)*cluster+2*4096+cluster)
	copy(img[3:], "NTFS    ")
	binary.LittleEndian.PutUint16(img[0x0B:], bps)
	img[0x0D] = s.cluster
	binary.LittleEndian.PutUint64(img[0x30:], mftLCN)
	img[0x40] = s.rec
	record := func(n int64, attrs ...[]byte) {
		r := make([]byte, rec)
		copy(r, "FILE")
		at := (0x30 + 2*(len(r)/512+1) + 7) / 8 * 8 // after the update sequence array, as Windows places it
		binary.LittleEndian.PutUint16(r[0x14:], uint16(at))
		for _, a := range attrs {
			copy(r[at:], a)
			at += len(a)
		}
		binary.LittleEndian.PutUint32(r[at:], 0xFFFFFFFF)
		withUSA(r, 0x30)
		copy(img[mftLCN*cluster+n*rec:], r)
	}
	si := make([]byte, 0x60) // a $STANDARD_INFORMATION, so the walk steps over one
	binary.LittleEndian.PutUint32(si, 0x10)
	binary.LittleEndian.PutUint32(si[4:], 0x60)
	vi := make([]byte, 0x28)
	binary.LittleEndian.PutUint32(vi, ntfsVolumeInfo)
	binary.LittleEndian.PutUint32(vi[4:], 0x28)
	binary.LittleEndian.PutUint32(vi[0x10:], 12)
	binary.LittleEndian.PutUint16(vi[0x14:], 0x18)
	vi[0x18+8], vi[0x18+9] = 3, 1
	binary.LittleEndian.PutUint16(vi[0x18+0x0A:], s.flags)
	record(3, si, vi)
	run := s.logRun
	if run == nil {
		run = []byte{0x11, 2, byte(s.logLCN), 0}
	}
	da := make([]byte, 0x40+(len(run)+7)/8*8)
	binary.LittleEndian.PutUint32(da, ntfsData)
	binary.LittleEndian.PutUint32(da[4:], uint32(len(da)))
	da[8] = 1
	binary.LittleEndian.PutUint16(da[0x20:], 0x40)
	copy(da[0x40:], run)
	record(2, si, da)
	for i, p := range s.pages {
		at := s.logLCN*cluster + int64(i)*4096
		if p.raw != nil {
			copy(img[at:], p.raw)
			continue
		}
		copy(img[at:], restartPage(p))
	}
	return img
}

func restartPage(p restart) []byte {
	b := make([]byte, 4096)
	copy(b, "RSTR")
	binary.LittleEndian.PutUint32(b[0x10:], 4096)
	binary.LittleEndian.PutUint32(b[0x14:], 4096)
	at := p.at
	if at == 0 {
		at = 0x30
	}
	binary.LittleEndian.PutUint16(b[0x18:], uint16(at))
	binary.LittleEndian.PutUint64(b[at:], p.lsn)
	binary.LittleEndian.PutUint16(b[at+0x0C:], p.inUse)
	binary.LittleEndian.PutUint16(b[at+0x0E:], p.flags)
	withUSA(b, 0x1E)
	return b
}

var (
	closed = restart{lsn: 10, inUse: lfsNoClient}
	marked = restart{lsn: 10, inUse: 0, flags: lfsVolumeIsClean}
	open   = restart{lsn: 10, inUse: 0}
	ffPage = restart{raw: bytes.Repeat([]byte{0xFF}, 4096)}
	newer  = func(r restart) restart { r.lsn = 20; return r }
)

func TestNtfsVolumeStateSaysWhetherWindowsClosedItsVolume(t *testing.T) {
	// the newer copy, closed, with a sector not written with the rest: were
	// it read anyway, it would decide, and say closed
	torn := restartPage(newer(closed))
	torn[2*512-2] ^= 0xFF
	for _, c := range []struct {
		name  string
		s     ntfsSpec
		clean bool
		flags uint16
	}{
		{"shut down: no client has the journal", ntfsSpec{cluster: 8, rec: 0xF6, logLCN: 8, pages: [2]restart{closed, closed}}, true, 0},
		{"shut down, flagged dirty long ago (Windows runs with that)", ntfsSpec{cluster: 8, rec: 0xF6, flags: 0x201, logLCN: 8, pages: [2]restart{marked, marked}}, true, 0x201},
		{"powered off: the journal still open", ntfsSpec{cluster: 8, rec: 0xF6, flags: ntfsVolumeDirty, logLCN: 8, pages: [2]restart{open, open}}, false, ntfsVolumeDirty},
		{"the newer restart page decides: open", ntfsSpec{cluster: 8, rec: 0xF6, logLCN: 8, pages: [2]restart{closed, newer(open)}}, false, 0},
		{"the newer restart page decides: closed", ntfsSpec{cluster: 8, rec: 0xF6, logLCN: 8, pages: [2]restart{newer(closed), open}}, true, 0},
		{"a journal a Linux driver emptied", ntfsSpec{cluster: 8, rec: 0xF6, logLCN: 8, pages: [2]restart{ffPage, ffPage}}, true, 0},
		{"a torn first page: the second copy is read", ntfsSpec{cluster: 8, rec: 0xF6, logLCN: 8, pages: [2]restart{{raw: torn}, open}}, false, 0},
		{"128 KiB clusters, 4 KiB records", ntfsSpec{cluster: 0xF8, rec: 0xF4, logLCN: 8, pages: [2]restart{closed, closed}}, true, 0},
		{"records named in clusters", ntfsSpec{cluster: 2, rec: 1, logLCN: 8, pages: [2]restart{open, open}}, false, 0},
		// "no client" on the two bytes the update sequence keeps: read
		// without undoing it, they say a client has the journal open
		{"a field on a sector's end", ntfsSpec{cluster: 8, rec: 0xF6, logLCN: 8, pages: [2]restart{{lsn: 10, inUse: lfsNoClient, at: 510 - 0x0C}, {lsn: 9, inUse: 0}}}, true, 0},
		// a place past 0x7F takes two bytes, or it reads as a negative one
		{"the journal far out", ntfsSpec{cluster: 8, rec: 0xF6, logLCN: 0x90, logRun: []byte{0x21, 2, 0x90, 0x00, 0}, pages: [2]restart{closed, closed}}, true, 0},
	} {
		st, err := ntfsVolumeState(bytes.NewReader(ntfsImage(t, c.s)))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if st.LogClean != c.clean || st.Flags != c.flags {
			t.Fatalf("%s: closed %v flags %#x, want %v %#x", c.name, st.LogClean, st.Flags, c.clean, c.flags)
		}
		if !st.LogClean && st.LogWhy == "" {
			t.Fatalf("%s: not closed, and no words for it", c.name)
		}
	}
}

func TestNtfsVolumeStateRefusesWhatItCannotRead(t *testing.T) {
	good := ntfsSpec{cluster: 8, rec: 0xF6, logLCN: 8, pages: [2]restart{closed, closed}}
	img := ntfsImage(t, good)
	tornRec := append([]byte(nil), img...)
	tornRec[4*4096+3*1024+510] ^= 0xFF // $Volume's record not written whole
	bitlocker := append([]byte(nil), img...)
	copy(bitlocker[3:], "-FVE-FS-")
	noRec := append([]byte(nil), img...)
	copy(noRec[4*4096+2*1024:], "BAAD")
	// one byte 0x88 is the place -120, not 136: read unsigned, it would land
	// on these good restart pages and say closed
	negative := ntfsSpec{cluster: 8, rec: 0xF6, logLCN: 0x88, logRun: []byte{0x11, 2, 0x88, 0}, pages: [2]restart{closed, closed}}
	noPage := ntfsSpec{cluster: 8, rec: 0xF6, logLCN: 8, pages: [2]restart{{raw: []byte("CHKD")}, {raw: []byte("CHKD")}}}
	for name, b := range map[string][]byte{
		"torn record":            tornRec,
		"BitLocker":              bitlocker,
		"journal's record bad":   noRec,
		"cut short":              img[:4*4096+3*1024+100],
		"empty":                  nil,
		"journal place negative": ntfsImage(t, negative),
		"no restart page":        ntfsImage(t, noPage),
	} {
		if st, err := ntfsVolumeState(bytes.NewReader(b)); err == nil {
			t.Fatalf("%s: read as a volume (%+v)", name, st)
		}
	}
}
