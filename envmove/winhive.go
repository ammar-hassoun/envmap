package main

// A Windows moved powered off to the other hypervisor finds its disk on
// another controller there, and starts from it only if that controller's
// driver starts with Windows. A driver Windows has but never used on that
// machine is set to start on demand (Start 3), so Windows stops at its first
// start with INACCESSIBLE_BOOT_DEVICE: the same as switching a PC's disk
// from IDE to AHCI. The taker sets the driver's Start to 0 (with Windows),
// and every StartOverride entry Windows keeps for it to 0 as well, in the
// SYSTEM registry file on the new VM's disk, as virt-v2v does.
//
// Only values that are already there are changed, and each change is the 4
// bytes of a DWORD stored inside its value's record: nothing in the file
// moves, grows or is allocated, and its header is not touched. A file this
// reader does not understand is not written.

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
)

const (
	hiveBins    = 0x1000
	regDword    = 4
	nkNameASCII = 0x20
	vkNameASCII = 0x0001
)

// hiveEdit is 4 bytes to write at an offset of the file.
type hiveEdit struct {
	At   int64
	Val  uint32
	What string
}

type hive struct{ b []byte }

func (h hive) u16(off int) uint16 { return binary.LittleEndian.Uint16(h.b[off:]) }
func (h hive) u32(off int) uint32 { return binary.LittleEndian.Uint32(h.b[off:]) }

// cell gives the file offset of a cell's contents, after its size.
func (h hive) cell(rel uint32) (int, error) {
	off := hiveBins + int(rel)
	if rel == 0xFFFFFFFF || off+8 > len(h.b) || off < hiveBins {
		return 0, fmt.Errorf("a record outside the file (%#x)", rel)
	}
	size := int32(h.u32(off))
	if size >= 0 || off+int(-size) > len(h.b) {
		return 0, fmt.Errorf("a record that is not in use (%#x)", rel)
	}
	return off + 4, nil
}

func (h hive) name(off, n int, ascii bool) (string, error) {
	if off+n > len(h.b) {
		return "", fmt.Errorf("a name outside the file")
	}
	raw := h.b[off : off+n]
	if ascii {
		r := make([]rune, n)
		for i, c := range raw {
			r[i] = rune(c)
		}
		return string(r), nil
	}
	if n%2 != 0 {
		return "", fmt.Errorf("a name of an odd length")
	}
	u := make([]uint16, n/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	return string(utf16.Decode(u)), nil
}

// key is a key's record ("nk"): its name and where its subkeys and values are.
type hkey struct {
	off  int
	name string
}

func (h hive) key(rel uint32) (hkey, error) {
	off, err := h.cell(rel)
	if err != nil {
		return hkey{}, err
	}
	if off+0x4C > len(h.b) || string(h.b[off:off+2]) != "nk" {
		return hkey{}, fmt.Errorf("not a key's record (%#x)", rel)
	}
	n, err := h.name(off+0x4C, int(h.u16(off+0x48)), h.u16(off+2)&nkNameASCII != 0)
	return hkey{off, n}, err
}

// subkeys reads a key's subkey list, whichever of its four forms.
func (h hive) subkeys(k hkey) ([]hkey, error) {
	if h.u32(k.off+0x14) == 0 {
		return nil, nil
	}
	var out []hkey
	var walk func(rel uint32, depth int) error
	walk = func(rel uint32, depth int) error {
		if depth > 2 {
			return fmt.Errorf("a subkey list nested too deep")
		}
		off, err := h.cell(rel)
		if err != nil {
			return err
		}
		if off+4 > len(h.b) {
			return fmt.Errorf("a subkey list outside the file")
		}
		sig, n := string(h.b[off:off+2]), int(h.u16(off+2))
		step := 4
		switch sig {
		case "lf", "lh":
			step = 8
		case "li", "ri":
		default:
			return fmt.Errorf("a subkey list of an unknown form (%q)", sig)
		}
		if off+4+n*step > len(h.b) {
			return fmt.Errorf("a subkey list outside the file")
		}
		for i := 0; i < n; i++ {
			e := h.u32(off + 4 + i*step)
			if sig == "ri" {
				if err := walk(e, depth+1); err != nil {
					return err
				}
				continue
			}
			c, err := h.key(e)
			if err != nil {
				return err
			}
			out = append(out, c)
		}
		return nil
	}
	return out, walk(h.u32(k.off+0x1C), 0)
}

func (h hive) child(k hkey, name string) (hkey, bool, error) {
	subs, err := h.subkeys(k)
	if err != nil {
		return hkey{}, false, err
	}
	for _, s := range subs {
		if strings.EqualFold(s.name, name) {
			return s, true, nil
		}
	}
	return hkey{}, false, nil
}

// hval is a value's record ("vk").
type hval struct {
	off   int
	name  string
	typ   uint32
	size  uint32
	data  uint32
	inner bool // the data is the record's own 4 bytes
}

func (h hive) values(k hkey) ([]hval, error) {
	n := int(h.u32(k.off + 0x24))
	if n == 0 {
		return nil, nil
	}
	list, err := h.cell(h.u32(k.off + 0x28))
	if err != nil {
		return nil, err
	}
	if list+4*n > len(h.b) {
		return nil, fmt.Errorf("a value list outside the file")
	}
	var out []hval
	for i := 0; i < n; i++ {
		off, err := h.cell(h.u32(list + 4*i))
		if err != nil {
			return nil, err
		}
		if off+0x14 > len(h.b) || string(h.b[off:off+2]) != "vk" {
			return nil, fmt.Errorf("not a value's record")
		}
		name, err := h.name(off+0x14, int(h.u16(off+2)), h.u16(off+0x10)&vkNameASCII != 0)
		if err != nil {
			return nil, err
		}
		size := h.u32(off + 4)
		out = append(out, hval{off: off, name: name, typ: h.u32(off + 0x0C), size: size & 0x7FFFFFFF,
			data: h.u32(off + 8), inner: size&0x80000000 != 0})
	}
	return out, nil
}

// hiveBootStart says what to write so each service starts with Windows, in
// every control set the file holds. found names the services it found in
// at least one; a service in none is not on this Windows.
//
// Only in a file Windows closed: its two sequence numbers agree. In one it
// did not (a Windows powered off without shutting down: SYSTEM at 97 and 96,
// measured 10 December 2026), Windows applies the file's own log
// (SYSTEM.LOG1/LOG2) at its next start, and a page from there replaces the
// page written here.
func hiveBootStart(b []byte, services []string) (edits []hiveEdit, found map[string]bool, err error) {
	if err := hiveHeader(b); err != nil {
		return nil, nil, err
	}
	if s1, s2 := binary.LittleEndian.Uint32(b[4:]), binary.LittleEndian.Uint32(b[8:]); s1 != s2 {
		return nil, nil, fmt.Errorf("Windows did not close it (its sequence numbers are %d and %d), so at its next "+
			"start Windows applies the file's own log to it, which can undo a change made here", s1, s2)
	}
	return hiveBootEdits(b, services)
}

func hiveHeader(b []byte) error {
	if len(b) < hiveBins+0x20 || string(b[:4]) != "regf" || string(b[hiveBins:hiveBins+4]) != "hbin" {
		return fmt.Errorf("not a Windows registry file")
	}
	return nil
}

// hiveBootEdits is hiveBootStart without the question whether Windows closed
// the file: a look, for saying what a Windows will do, never for writing.
func hiveBootEdits(b []byte, services []string) (edits []hiveEdit, found map[string]bool, err error) {
	if err := hiveHeader(b); err != nil {
		return nil, nil, err
	}
	h := hive{b}
	root, err := h.key(h.u32(0x24))
	if err != nil {
		return nil, nil, err
	}
	tops, err := h.subkeys(root)
	if err != nil {
		return nil, nil, err
	}
	found = map[string]bool{}
	sets := 0
	for _, cs := range tops {
		if !strings.HasPrefix(strings.ToLower(cs.name), "controlset") {
			continue
		}
		sets++
		svcs, ok, err := h.child(cs, "Services")
		if err != nil || !ok {
			if err != nil {
				return nil, nil, err
			}
			continue
		}
		for _, name := range services {
			svc, ok, err := h.child(svcs, name)
			if err != nil {
				return nil, nil, err
			}
			if !ok {
				continue
			}
			found[name] = true
			vals, err := h.values(svc)
			if err != nil {
				return nil, nil, err
			}
			set := func(v hval, what string) error {
				if v.typ != regDword || !v.inner || v.size != 4 {
					return fmt.Errorf("%s is not a DWORD held in its own record", what)
				}
				if v.data != 0 {
					edits = append(edits, hiveEdit{At: int64(v.off + 8), Val: 0, What: fmt.Sprintf("%s (was %d)", what, v.data)})
				}
				return nil
			}
			start := false
			for _, v := range vals {
				if strings.EqualFold(v.name, "Start") {
					start = true
					if err := set(v, cs.name+`\Services\`+name+`\Start`); err != nil {
						return nil, nil, err
					}
				}
			}
			if !start {
				return nil, nil, fmt.Errorf(`%s\Services\%s has no Start value`, cs.name, name)
			}
			over, ok, err := h.child(svc, "StartOverride")
			if err != nil {
				return nil, nil, err
			}
			if ok {
				ovals, err := h.values(over)
				if err != nil {
					return nil, nil, err
				}
				for _, v := range ovals {
					if err := set(v, cs.name+`\Services\`+name+`\StartOverride\`+v.name); err != nil {
						return nil, nil, err
					}
				}
			}
		}
	}
	if sets == 0 {
		return nil, nil, fmt.Errorf("the registry file holds no control set: it is not a SYSTEM file")
	}
	return edits, found, nil
}
