package main

import (
	"bytes"
	"fmt"
	"io"
	"strings"
)

const fwPage = 4096

// The firmware memory a moving system takes along (memlogic.go,
// firmwareCarry): read before the freeze, written back once it has arrived.
// Plain logic over a reader and a writer, tested on any system; the device is
// /dev/mem (fwcarry_linux.go).

type fwPiece struct {
	at   uint64
	data []byte
}

// carryWhy says whether the firmware memory goes along, and if not, why not.
// It goes only to a system that will call neither of the new machine's
// firmware programs: one that still runs the ACPI program, or still calls
// the firmware's runtime services, uses the new machine's memory there.
func carryWhy(said, acpiOff, efi, efiQuiet bool, n int) (bool, string) {
	switch {
	case !acpiOff:
		return false, "" // the same platform: the new machine's tables are the ones the system uses
	case !said:
		return false, "the receiver did not say where this system's firmware memory can go (an older receiver), so programs that read the firmware's tables (fwupd, dmidecode) will read the new machine's bytes there"
	case efi && !efiQuiet:
		return false, "not taken along: the system still calls the firmware's runtime services, which use the new machine's memory there"
	case n == 0:
		return false, "none of this system's firmware memory lies where the new machine has memory of its own"
	}
	return true, ""
}

// readPieces reads the stretches a page at a time, and names the pages that
// could not be read; those are left out.
func readPieces(r io.ReaderAt, spans []span) ([]fwPiece, []string) {
	var out []fwPiece
	var bad []string
	for _, s := range spans {
		for a := s.Start; a <= s.End; a += fwPage {
			b := make([]byte, fwPage)
			if n, err := r.ReadAt(b, int64(a)); n != fwPage {
				bad = appendRange(bad, a, fmt.Sprint(err))
				continue
			}
			if k := len(out) - 1; k >= 0 && out[k].at+uint64(len(out[k].data)) == a {
				out[k].data = append(out[k].data, b...)
				continue
			}
			out = append(out, fwPiece{a, b})
		}
	}
	return out, bad
}

// writePieces writes the pieces back a page at a time, reads each page again,
// and names the pages that did not take (a refusal, or a page that reads
// otherwise afterwards: the kernel skips a write it does not allow without
// saying so). It returns how many bytes took.
func writePieces(rw interface {
	io.ReaderAt
	io.WriterAt
}, pieces []fwPiece) (int, []string) {
	var bad []string
	took := 0
	got := make([]byte, fwPage)
	for _, p := range pieces {
		for off := 0; off < len(p.data); off += fwPage {
			a, b := p.at+uint64(off), p.data[off:min(off+fwPage, len(p.data))]
			if _, err := rw.WriteAt(b, int64(a)); err != nil {
				bad = appendRange(bad, a, err.Error())
				continue
			}
			if n, err := rw.ReadAt(got[:len(b)], int64(a)); n != len(b) || !bytes.Equal(got[:len(b)], b) {
				why := "reads otherwise afterwards"
				if err != nil {
					why = err.Error()
				}
				bad = appendRange(bad, a, why)
				continue
			}
			took += len(b)
		}
	}
	return took, bad
}

// appendRange names a failed page, joined to the one before when the pages
// follow on and failed the same way: "0x9f000-0x9ffff: why".
func appendRange(l []string, a uint64, why string) []string {
	if k := len(l) - 1; k >= 0 {
		if r, w, _ := strings.Cut(l[k], ": "); w == why {
			if s, e, ok := strings.Cut(r, "-"); ok {
				var start, end uint64
				if _, err := fmt.Sscanf(s+" "+e, "0x%x 0x%x", &start, &end); err == nil && end+1 == a {
					l[k] = fmt.Sprintf("%#x-%#x: %s", start, a+fwPage-1, why)
					return l
				}
			}
		}
	}
	return append(l, fmt.Sprintf("%#x-%#x: %s", a, a+fwPage-1, why))
}
