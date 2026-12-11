package main

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// gpeKernel is a kernel's ACPI event file as the kernel answers it: newer
// kernels (mask) by drivers/acpi/sysfs.c of 6.x, older ones by the same file
// of 3.10, which reads any word it does not know as the counter's new value.
type gpeKernel struct {
	old            bool // no mask: 3.10
	count          int
	record, masked bool // enabled for run (ACPICA's record), masked
	hw             bool // the enable bit in the hardware
	invalid        bool
}

func (k *gpeKernel) read(string) (string, error) {
	st := "disabled"
	if k.invalid {
		st = "invalid"
	} else if k.record {
		st = "enabled"
	}
	if k.old {
		return fmt.Sprintf("%8d   %s\n", k.count, st), nil
	}
	en, m := "  ", "unmasked"
	if k.hw {
		en = "EN"
	}
	if k.masked {
		m = "masked"
	}
	return fmt.Sprintf("%8d  %s     %-12s %s\n", k.count, en, st, m), nil
}

func (k *gpeKernel) write(_, w string) error {
	einval := errors.New("write gpe01: invalid argument")
	if k.invalid {
		return einval
	}
	switch {
	case w == "disable\n" && k.record:
		k.record, k.hw = false, false
	case w == "enable\n" && !k.record:
		k.record, k.hw = true, true
	case !k.old && w == "mask\n":
		if k.masked {
			return einval
		}
		k.masked, k.hw = true, false
	case !k.old && w == "unmask\n":
		if !k.masked {
			return einval
		}
		k.masked, k.hw = false, k.record
	default:
		n, err := strconv.Atoi(strings.TrimSpace(w))
		if err != nil && !k.old {
			return einval
		}
		k.count = n // 3.10: strtoul, 0 for a word, and success
	}
	return nil
}

func onKernel(t *testing.T, k *gpeKernel) {
	oldW, oldR := gpeWord, gpeRead
	t.Cleanup(func() { gpeWord, gpeRead = oldW, oldR })
	gpeWord, gpeRead = k.write, k.read
}

// M020f: the answerer masks QEMU's hot-plug event while it answers, and
// unmasks it when it stops.
func TestHotplugEventMasked(t *testing.T) {
	k := &gpeKernel{record: true, hw: true, count: 7}
	onKernel(t, k)
	undo, said := maskGPE(pcihpGPE)
	if !k.masked || k.hw || !strings.Contains(said, "masked while it answers") {
		t.Errorf("masking left %+v, said %q", *k, said)
	}
	undo()
	if k.masked || !k.hw {
		t.Errorf("unmasking left %+v", *k)
	}
	gpeRead = func(string) (string, error) { return "", errors.New("no such file") }
	if undo, said := maskGPE(pcihpGPE); !strings.Contains(said, "could not") {
		t.Errorf("no such event: said %q", said)
	} else {
		undo()
	}
	b, err := os.ReadFile("pcihp_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?s)func runPCIHP\(.*unmask, note := maskGPE\(pcihpGPE\)[^\n]*\n.*leave := func\(\) \{\s+unmask\(\).*defer leave\(\).*for \{\s+out, ok := hotplugPass`).Match(b) {
		t.Error("runPCIHP does not mask the event before its loop and give it back at its end")
	}
	if pcihpGPE != "gpe01" {
		t.Error("QEMU's PCI hot-plug is ACPI event 1")
	}
}

// F93, M025f: a 3.10 kernel has no mask; it took "mask" as a counter value
// and the event stayed on. The event is switched off there, and said so only
// once the kernel reads it so.
func TestHotplugEventOldKernel(t *testing.T) {
	k := &gpeKernel{old: true, record: true, hw: true, count: 1}
	onKernel(t, k)
	undo, said := maskGPE(pcihpGPE)
	if k.record || k.hw || !strings.Contains(said, "switched off while it answers") {
		t.Errorf("3.10: left %+v, said %q", *k, said)
	}
	undo()
	if !k.record || !k.hw {
		t.Errorf("3.10: the stop does not give the event back: %+v", *k)
	}
	// the record carried off with the bit on (the receiver's kernel set it):
	// on, then off, clears the bit; at the end it stays off, as found
	*k = gpeKernel{old: true, hw: true}
	undo, said = maskGPE(pcihpGPE)
	if k.hw || k.record || strings.Contains(said, "could not") {
		t.Errorf("3.10, carried: left %+v, said %q", *k, said)
	}
	undo()
	if k.record || k.hw {
		t.Errorf("3.10, carried: the stop switched on an event found off: %+v", *k)
	}
	// a kernel that will not take it is said as that, never as done
	gpeWord = func(string, string) error { return nil }
	*k = gpeKernel{old: true, record: true, hw: true}
	if _, said := maskGPE(pcihpGPE); !strings.Contains(said, "could not") || !strings.Contains(said, "still reads 0 enabled") {
		t.Errorf("not taken: said %q", said)
	}
	gpeWord = k.write
	*k = gpeKernel{old: true, invalid: true}
	if _, said := maskGPE(pcihpGPE); !strings.Contains(said, "no method") {
		t.Errorf("invalid: said %q", said)
	}
}

// M021e: a mask carried in the image is refused as the kernel refuses it
// (EINVAL), with the event switched on in the new machine's hardware; the
// answerer unmasks first, so its mask is taken and switches the bit off.
func TestHotplugEventMaskCarried(t *testing.T) {
	k := &gpeKernel{record: true, masked: true, hw: true} // the image's record, the new machine's enable bit
	onKernel(t, k)
	undo, said := maskGPE(pcihpGPE)
	if !k.masked || k.hw || !strings.Contains(said, "masked while it answers") {
		t.Errorf("masked %v, hardware on %v, said %q", k.masked, k.hw, said)
	}
	undo()
	if k.masked {
		t.Error("the stop does not give the event back")
	}
	// and on a kernel that never had it masked, the first unmask is refused and nothing minds
	*k = gpeKernel{record: true, hw: true}
	if _, said := maskGPE(pcihpGPE); !k.masked || k.hw || strings.Contains(said, "could not") {
		t.Errorf("not masked before: masked %v, hardware on %v, said %q", k.masked, k.hw, said)
	}
}
