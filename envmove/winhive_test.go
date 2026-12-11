package main

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

// hiveMaker writes a registry file by the format's published layout: the
// base block, one hbin, records as cells with a negative size.
type hiveMaker struct{ b []byte }

func newHiveMaker() *hiveMaker {
	m := &hiveMaker{b: make([]byte, hiveBins)}
	copy(m.b, "regf")
	m.b = append(m.b, make([]byte, 0x20)...)
	copy(m.b[hiveBins:], "hbin")
	return m
}

// put adds a cell and gives its offset from the first hbin.
func (m *hiveMaker) put(body []byte) uint32 {
	n := (len(body) + 4 + 7) &^ 7
	c := make([]byte, n)
	binary.LittleEndian.PutUint32(c, uint32(int32(-n)))
	copy(c[4:], body)
	off := len(m.b) - hiveBins
	m.b = append(m.b, c...)
	return uint32(off)
}

func le32(v uint32) []byte { b := make([]byte, 4); binary.LittleEndian.PutUint32(b, v); return b }

func (m *hiveMaker) value(name string, typ, data uint32, inner bool, utf16name bool) uint32 {
	v := make([]byte, 0x14)
	copy(v, "vk")
	nb := []byte(name)
	flags := uint16(vkNameASCII)
	if utf16name {
		flags = 0
		nb = nil
		for _, u := range utf16.Encode([]rune(name)) {
			nb = append(nb, byte(u), byte(u>>8))
		}
	}
	binary.LittleEndian.PutUint16(v[2:], uint16(len(nb)))
	size := uint32(4)
	if inner {
		size |= 0x80000000
	}
	binary.LittleEndian.PutUint32(v[4:], size)
	binary.LittleEndian.PutUint32(v[8:], data)
	binary.LittleEndian.PutUint32(v[0x0C:], typ)
	binary.LittleEndian.PutUint16(v[0x10:], flags)
	return m.put(append(v, nb...))
}

// key adds a key record with its subkeys in a list of the form given ("lh", "li" or "ri").
func (m *hiveMaker) key(name string, subs []uint32, form string, vals []uint32) uint32 {
	k := make([]byte, 0x4C)
	copy(k, "nk")
	binary.LittleEndian.PutUint16(k[2:], nkNameASCII)
	binary.LittleEndian.PutUint32(k[0x14:], uint32(len(subs)))
	binary.LittleEndian.PutUint32(k[0x1C:], 0xFFFFFFFF)
	if len(subs) > 0 {
		var list []byte
		switch form {
		case "li":
			list = append([]byte("li"), byte(len(subs)), 0)
			for _, s := range subs {
				list = append(list, le32(s)...)
			}
		case "ri":
			half := len(subs) / 2
			l1 := append([]byte("lh"), byte(half), 0)
			for _, s := range subs[:half] {
				l1 = append(append(l1, le32(s)...), 0, 0, 0, 0)
			}
			l2 := append([]byte("lh"), byte(len(subs)-half), 0)
			for _, s := range subs[half:] {
				l2 = append(append(l2, le32(s)...), 0, 0, 0, 0)
			}
			list = append(append([]byte("ri"), 2, 0), append(le32(m.put(l1)), le32(m.put(l2))...)...)
		default:
			list = append([]byte("lh"), byte(len(subs)), 0)
			for _, s := range subs {
				list = append(append(list, le32(s)...), 0, 0, 0, 0)
			}
		}
		binary.LittleEndian.PutUint32(k[0x1C:], m.put(list))
	}
	binary.LittleEndian.PutUint32(k[0x24:], uint32(len(vals)))
	binary.LittleEndian.PutUint32(k[0x28:], 0xFFFFFFFF)
	if len(vals) > 0 {
		var list []byte
		for _, v := range vals {
			list = append(list, le32(v)...)
		}
		binary.LittleEndian.PutUint32(k[0x28:], m.put(list))
	}
	binary.LittleEndian.PutUint16(k[0x48:], uint16(len(name)))
	return m.put(append(k, name...))
}

func (m *hiveMaker) root(off uint32) []byte {
	binary.LittleEndian.PutUint32(m.b[0x24:], off)
	return m.b
}

func applyEdits(b []byte, edits []hiveEdit) {
	for _, e := range edits {
		binary.LittleEndian.PutUint32(b[e.At:], e.Val)
	}
}

// A Windows that never drove SATA on its old host: storahci on demand in
// both control sets, one of them with a StartOverride, lists of three forms.
func TestHiveBootStartSetsTheDriverToStartWithWindows(t *testing.T) {
	m := newHiveMaker()
	ahci1 := m.key("storahci", []uint32{m.key("StartOverride", nil, "", []uint32{m.value("0", regDword, 3, true, true)})}, "lh",
		[]uint32{m.value("Type", regDword, 1, true, false), m.value("Start", regDword, 3, true, false)})
	other := m.key("Tcpip", nil, "", []uint32{m.value("Start", regDword, 1, true, false)})
	svc1 := m.key("Services", []uint32{other, ahci1}, "li", nil)
	cs1 := m.key("ControlSet001", []uint32{svc1}, "lh", nil)
	ahci2 := m.key("STORAHCI", nil, "", []uint32{m.value("Start", regDword, 0, true, false)})
	svc2 := m.key("Services", []uint32{ahci2, m.key("a", nil, "", nil), m.key("b", nil, "", nil)}, "ri", nil)
	cs2 := m.key("ControlSet002", []uint32{svc2}, "lh", nil)
	b := m.root(m.key("ROOT", []uint32{m.key("Select", nil, "", nil), cs1, cs2}, "lh", nil))

	edits, found, err := hiveBootStart(b, []string{"storahci", "stornvme"})
	if err != nil {
		t.Fatal(err)
	}
	if !found["storahci"] || found["stornvme"] {
		t.Fatalf("found %v", found)
	}
	var what []string
	for _, e := range edits {
		what = append(what, e.What)
	}
	want := []string{`ControlSet001\Services\storahci\Start (was 3)`, `ControlSet001\Services\storahci\StartOverride\0 (was 3)`}
	if strings.Join(what, "|") != strings.Join(want, "|") {
		t.Fatalf("edits %q, want %q (a value already 0 is not written)", what, want)
	}
	before := append([]byte(nil), b...)
	applyEdits(b, edits)
	again, _, err := hiveBootStart(b, []string{"storahci"})
	if err != nil || len(again) != 0 {
		t.Fatalf("after the edits: %v %v", again, err)
	}
	diff := 0
	for i := range b {
		if b[i] != before[i] {
			diff++
		}
	}
	if diff != 2 {
		t.Fatalf("%d bytes changed: only the two DWORDs' low bytes may", diff)
	}
	if string(b[:0x24]) != string(before[:0x24]) {
		t.Fatal("the file's header was changed")
	}
}

// What it does not understand, it does not write.
func TestHiveBootStartRefusesWhatItCannotRead(t *testing.T) {
	if _, _, err := hiveBootStart([]byte("not a hive at all, nothing like one, at all at all"), []string{"storahci"}); err == nil {
		t.Fatal("a file that is not a hive was read")
	}
	m := newHiveMaker()
	ahci := m.key("storahci", nil, "", []uint32{m.value("Start", regDword, 0x1000, false, false)})
	b := m.root(m.key("ROOT", []uint32{m.key("ControlSet001", []uint32{m.key("Services", []uint32{ahci}, "lh", nil)}, "lh", nil)}, "lh", nil))
	if _, _, err := hiveBootStart(b, []string{"storahci"}); err == nil || !strings.Contains(err.Error(), "not a DWORD held in its own record") {
		t.Fatalf("a Start kept outside its record: %v", err)
	}
	m = newHiveMaker()
	b = m.root(m.key("ROOT", []uint32{m.key("SOFTWARE-ish", nil, "", nil)}, "lh", nil))
	if _, _, err := hiveBootStart(b, []string{"storahci"}); err == nil || !strings.Contains(err.Error(), "no control set") {
		t.Fatalf("a file with no control set: %v", err)
	}
	// a file Windows did not close: its log goes over it at the next start
	m = newHiveMaker()
	ahci = m.key("storahci", nil, "", []uint32{m.value("Start", regDword, 3, true, false)})
	b = m.root(m.key("ROOT", []uint32{m.key("ControlSet001", []uint32{m.key("Services", []uint32{ahci}, "lh", nil)}, "lh", nil)}, "lh", nil))
	b[4], b[8] = 97, 96
	if _, _, err := hiveBootStart(b, []string{"storahci"}); err == nil || !strings.Contains(err.Error(), "97 and 96") {
		t.Fatalf("a file Windows did not close was written: %v", err)
	}
	if e, found, err := hiveBootEdits(b, []string{"storahci"}); err != nil || !found["storahci"] || len(e) != 1 {
		t.Fatalf("and a look at it still says what it holds: %v %v %v", e, found, err)
	}
	b[8] = 97
	if e, _, err := hiveBootStart(b, []string{"storahci"}); err != nil || len(e) != 1 {
		t.Fatalf("a file Windows closed: %v %v", e, err)
	}
	// a cell pointing past the end
	m = newHiveMaker()
	k := m.key("ROOT", []uint32{0x7FFFFF0}, "lh", nil)
	if _, _, err := hiveBootStart(m.root(k), []string{"storahci"}); err == nil {
		t.Fatal("a record outside the file was followed")
	}
}
