package main

// ntfsVolumeState reads, straight from the partition, the two things the
// taker must know before it writes on a Windows volume: whether Windows
// closed it (its journal, $LogFile), and the volume's flags ($Volume).
//
// Measured on Windows Server 2025 (10 December 2026), and the reason the
// journal decides and the flag does not:
//   - powered off from ESXi without a shutdown: the journal still open, the
//     registry file not closed either (SYSTEM seq 97/96, 2 MB in its log),
//     and the volume flagged dirty;
//   - the same copy started, then shut down from Windows: the journal closed,
//     the registry closed, and the volume STILL flagged dirty. Windows had
//     run and written with the flag set, checked nothing at its start, and
//     did not clear it. `fsutil dirty query` read "is Dirty" while it ran;
//   - a Windows shut down cleanly that never had the flag: "is NOT Dirty".
// So the flag says a check was wanted once, which Windows itself does not
// hold back for; a journal that is not closed says Windows did not finish
// with its volume, and then nothing is written there (ntfs-3g refuses such a
// volume for the same reason). The taker writes a flagged volume through
// ntfs3's "force" and leaves the flag as it found it.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

const (
	ntfsVolumeDirty  = 0x0001 // VOLUME_IS_DIRTY
	ntfsVolumeInfo   = 0x70   // $VOLUME_INFORMATION
	ntfsData         = 0x80   // $DATA
	ntfsFixupStride  = 512    // the update sequence covers the last two bytes of every 512
	lfsNoClient      = 0xFFFF // no client has the journal open
	lfsVolumeIsClean = 0x0002 // RESTART_VOLUME_IS_CLEAN: Windows closed the volume
)

type ntfsState struct {
	Flags    uint16 // $VOLUME_INFORMATION's flags
	LogClean bool   // the journal says Windows closed the volume
	LogWhy   string // what the journal says when it is not closed
}

type ntfsVol struct {
	r       io.ReaderAt
	cluster int64
	rec     int64
	mft     int64
}

func ntfsVolumeState(r io.ReaderAt) (ntfsState, error) {
	v, err := ntfsOpen(r)
	if err != nil {
		return ntfsState{}, err
	}
	var st ntfsState
	vol, err := v.record(3)
	if err != nil {
		return st, fmt.Errorf("its record of the volume: %w", err)
	}
	info, nonres, err := attr(vol, ntfsVolumeInfo)
	if err != nil {
		return st, fmt.Errorf("its record of the volume: %w", err)
	}
	if nonres {
		return st, fmt.Errorf("its volume information is not where NTFS keeps it")
	}
	vlen := int(binary.LittleEndian.Uint32(info[0x10:]))
	voff := int(binary.LittleEndian.Uint16(info[0x14:]))
	if vlen < 12 || voff+vlen > len(info) {
		return st, fmt.Errorf("its volume information is cut short")
	}
	st.Flags = binary.LittleEndian.Uint16(info[voff+0x0A:])
	st.LogClean, st.LogWhy, err = v.journal()
	return st, err
}

func ntfsOpen(r io.ReaderAt) (*ntfsVol, error) {
	boot := make([]byte, 512)
	if _, err := r.ReadAt(boot, 0); err != nil {
		return nil, fmt.Errorf("its first sector could not be read: %w", err)
	}
	if string(boot[3:11]) != "NTFS    " {
		return nil, fmt.Errorf("not an NTFS volume")
	}
	bps := int64(binary.LittleEndian.Uint16(boot[0x0B:]))
	spc := int64(boot[0x0D])
	if spc > 0x80 { // a cluster of 2^(256-n) sectors
		spc = 1 << (256 - spc)
	}
	if bps < 256 || bps > 4096 || bps&(bps-1) != 0 || spc == 0 {
		return nil, fmt.Errorf("its boot sector names %d bytes a sector and %d sectors a cluster", bps, spc)
	}
	v := &ntfsVol{r: r, cluster: bps * spc}
	v.rec = int64(int8(boot[0x40]))
	if v.rec < 0 {
		v.rec = 1 << -v.rec
	} else {
		v.rec *= v.cluster
	}
	if v.rec < 1024 || v.rec > 65536 {
		return nil, fmt.Errorf("its boot sector names MFT records of %d bytes", v.rec)
	}
	v.mft = int64(binary.LittleEndian.Uint64(boot[0x30:])) * v.cluster
	return v, nil
}

// record reads one of $MFT's first records (they always lie together at its
// start) and undoes the update sequence.
func (v *ntfsVol) record(n int64) ([]byte, error) {
	b := make([]byte, v.rec)
	if _, err := v.r.ReadAt(b, v.mft+n*v.rec); err != nil {
		return nil, fmt.Errorf("could not be read: %w", err)
	}
	if string(b[:4]) != "FILE" {
		return nil, fmt.Errorf("not an MFT record")
	}
	if err := fixup(b); err != nil {
		return nil, err
	}
	return b, nil
}

func fixup(b []byte) error {
	usa, n := int(binary.LittleEndian.Uint16(b[4:])), int(binary.LittleEndian.Uint16(b[6:]))
	if n < 2 || usa+2*n > len(b) || (n-1)*ntfsFixupStride > len(b) {
		return fmt.Errorf("no valid update sequence")
	}
	for i := 1; i < n; i++ {
		end := i*ntfsFixupStride - 2
		if b[end] != b[usa] || b[end+1] != b[usa+1] {
			return fmt.Errorf("torn (update sequence %d)", i)
		}
		b[end], b[end+1] = b[usa+2*i], b[usa+2*i+1]
	}
	return nil
}

// attr finds an unnamed attribute of a type in a record.
func attr(rec []byte, typ uint32) (a []byte, nonres bool, err error) {
	at := int(binary.LittleEndian.Uint16(rec[0x14:]))
	for at+16 <= len(rec) {
		t := binary.LittleEndian.Uint32(rec[at:])
		if t == 0xFFFFFFFF {
			break
		}
		size := int(binary.LittleEndian.Uint32(rec[at+4:]))
		if size < 16 || at+size > len(rec) {
			break
		}
		if t == typ && rec[at+9] == 0 { // no name
			return rec[at : at+size], rec[at+8] != 0, nil
		}
		at += size
	}
	return nil, false, fmt.Errorf("no attribute %#x", typ)
}

// journal reads $LogFile's restart pages (two copies; the newer counts) and
// says whether Windows closed the volume: no client has the journal open,
// or the restart area says the volume is clean. A journal reset to 0xFF by
// a Linux driver is empty, which is clean too.
func (v *ntfsVol) journal() (bool, string, error) {
	rec, err := v.record(2)
	if err != nil {
		return false, "", fmt.Errorf("its journal's record: %w", err)
	}
	data, nonres, err := attr(rec, ntfsData)
	if err != nil || !nonres || len(data) < 0x48 {
		return false, "", fmt.Errorf("its journal has no data of its own")
	}
	runs := int(binary.LittleEndian.Uint16(data[0x20:]))
	if runs >= len(data) {
		return false, "", fmt.Errorf("its journal's place is cut short")
	}
	h := data[runs]
	ln, on := int(h&0x0F), int(h>>4)
	if ln == 0 || on == 0 || runs+1+ln+on > len(data) {
		return false, "", fmt.Errorf("its journal's place cannot be read")
	}
	var lcn int64
	for i := on - 1; i >= 0; i-- { // the first run's place, a signed number
		lcn = lcn<<8 | int64(data[runs+1+ln+i])
	}
	if data[runs+ln+on]&0x80 != 0 {
		lcn -= 1 << (8 * on)
	}
	if lcn <= 0 {
		return false, "", fmt.Errorf("its journal's place cannot be read")
	}
	start := lcn * v.cluster
	var best []byte
	var bestLSN uint64
	empty := 0
	page := int64(4096)
	for i := int64(0); i < 2; i++ {
		b := make([]byte, page)
		if _, err := v.r.ReadAt(b, start+i*page); err != nil {
			return false, "", fmt.Errorf("its journal could not be read: %w", err)
		}
		if bytes.Count(b[:512], []byte{0xFF}) == 512 {
			empty++
			continue
		}
		if string(b[:4]) != "RSTR" {
			continue // a torn or chkdsk-marked copy: the other one is read
		}
		if sp := int64(binary.LittleEndian.Uint32(b[0x10:])); sp != page {
			if i == 0 && sp >= 512 && sp <= 65536 && sp&(sp-1) == 0 {
				page = sp
				i = -1
				best, empty = nil, 0
				continue
			}
			continue
		}
		if fixup(b) != nil {
			continue
		}
		ra := int(binary.LittleEndian.Uint16(b[0x18:]))
		if ra+0x10 > len(b) {
			continue
		}
		if lsn := binary.LittleEndian.Uint64(b[ra:]); best == nil || lsn > bestLSN {
			best, bestLSN = b[ra:], lsn
		}
	}
	if best == nil {
		if empty == 2 {
			return true, "", nil
		}
		return false, "", fmt.Errorf("its journal has no restart page that can be read")
	}
	inUse := binary.LittleEndian.Uint16(best[0x0C:])
	flags := binary.LittleEndian.Uint16(best[0x0E:])
	if inUse == lfsNoClient || flags&lfsVolumeIsClean != 0 {
		return true, "", nil
	}
	return false, "its journal is still open (Windows did not close the volume)", nil
}
