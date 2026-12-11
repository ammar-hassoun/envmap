//go:build linux

package main

// The two corrections of procfix.go, made in this running kernel's image.
// Every address is proved through kmem.verified before anything is written,
// and a correction that cannot be made for certain says so: "caps" in a note
// (the move goes on, as before it existed), "apicrate" by refusing the move
// before anything freezes, because timers that all fire fifteen times late
// are a broken system.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// capsFix puts every feature this kernel did not start with on its list of
// features to take away from a processor it identifies (procfix.go).
func capsFix(putPA func(string, uint64, []byte)) string {
	syms, addrs, err := allSymbols()
	if err != nil {
		return "caps: skipped, " + err.Error()
	}
	bcd, ok1 := syms["boot_cpu_data"]
	clr, ok2 := syms["cpu_caps_cleared"]
	tab, ok3 := syms["x86_cap_flags"]
	if !ok1 || !ok2 || !ok3 || bcd.module != "" || clr.module != "" || tab.module != "" {
		return "caps: skipped, this kernel does not name boot_cpu_data, cpu_caps_cleared and x86_cap_flags"
	}
	k, err := openKernel(syms)
	if err != nil {
		return "caps: skipped, " + err.Error()
	}
	defer k.close()
	le := binary.LittleEndian
	// The names table has one entry per feature bit, so its size is the
	// number of feature words; the list of features to clear holds at least
	// that many (and the bug words after them).
	words := int((symbolEnd(addrs, tab.addr) - tab.addr) / (32 * 8))
	clrWords := int((symbolEnd(addrs, clr.addr) - clr.addr) / 4)
	if words < 9 || words > 64 || words > clrWords {
		return fmt.Sprintf("caps: skipped, the feature names table reads as %d words and the list to clear as %d", words, clrWords)
	}
	tbl := make([]byte, words*32*8)
	if err := k.read(tab.addr, tbl); err != nil {
		return "caps: skipped, " + err.Error()
	}
	names := make([]string, words*32)
	for i := range names {
		if p := le.Uint64(tbl[i*8:]); p != 0 {
			s := make([]byte, 40)
			if k.read(p, s) != nil {
				return "caps: skipped, a feature name cannot be read"
			}
			if z := strings.IndexByte(string(s), 0); z >= 0 {
				names[i] = string(s[:z])
			}
		}
	}
	if names[0] != "fpu" || names[4*32+31] != "hypervisor" {
		return "caps: skipped, the feature names table is not the one this was written for"
	}
	have, err := cpuinfoFlags()
	if err != nil {
		return "caps: skipped, " + err.Error()
	}
	size := symbolEnd(addrs, bcd.addr) - bcd.addr
	if size > 4096 {
		size = 4096
	}
	mem := make([]byte, size)
	if err := k.read(bcd.addr, mem); err != nil {
		return "caps: skipped, " + err.Error()
	}
	at, err := findCaps(mem, names, have)
	if err != nil {
		return "caps: skipped, " + err.Error()
	}
	cur := make([]byte, words*4)
	if err := k.read(clr.addr, cur); err != nil {
		return "caps: skipped, " + err.Error()
	}
	boot, held := make([]uint32, words), make([]uint32, words)
	kept := 0
	for i := range boot {
		boot[i], held[i] = le.Uint32(mem[at+4*i:]), le.Uint32(cur[4*i:])
		for b := boot[i]; b != 0; b &= b - 1 {
			kept++
		}
	}
	out := make([]byte, words*4)
	for i, w := range capsCleared(held, boot) {
		le.PutUint32(out[4*i:], w)
	}
	pa, err := k.verified(clr.addr, len(out))
	if err != nil {
		return "caps: skipped, " + err.Error()
	}
	putPA("caps", pa, out)
	return fmt.Sprintf("caps: a processor started on the new machine keeps to the %d features this kernel started with", kept)
}

// cpuinfoFlags is the features every processor shows (the kernel's list for
// its first processor is what they share).
func cpuinfoFlags() (map[string]bool, error) {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return nil, err
	}
	var all map[string]bool
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(k) != "flags" {
			continue
		}
		this := map[string]bool{}
		for _, f := range strings.Fields(v) {
			if all == nil || all[f] {
				this[f] = true
			}
		}
		all = this
	}
	if all == nil {
		return nil, errors.New("/proc/cpuinfo shows no processor features")
	}
	return all, nil
}

// apicBusHz is the clock this machine's local APIC timers run from, before
// the kernel's divide by 16: what VMware tells its guests at boot, or KVM's,
// which is 1 GHz (KVM's APIC_BUS_CYCLE_NS default of 1 ns; QEMU changes it
// only for TDX guests; a Proxmox guest's kernel measured 999.98 MHz on 9
// December 2026). 0 when this machine does not say.
func apicBusHz() uint64 {
	if s, err := readKmsg(); err == nil {
		if hz := busHzFrom(s); hz != 0 {
			return hz
		}
	}
	if kvmGuest() {
		return 1_000_000_000
	}
	return 0
}

// apicRateFix gives this kernel's counting timers the receiver's rate
// (procfix.go). rxBus is the receiver's APIC bus clock (0: it did not say).
// It returns an error only for a move that must not go ahead.
func apicRateFix(putPA func(string, uint64, []byte), rxBus uint64) (string, error) {
	syms, _, err := allSymbols()
	if err != nil {
		return "apicrate: skipped, " + err.Error(), nil
	}
	ev, ok1 := syms["lapic_events"]
	tmpl, ok2 := syms["lapic_clockevent"]
	count, ok3 := syms["lapic_next_event"]
	pco, ok4 := syms["__per_cpu_offset"]
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return "apicrate: skipped, this kernel does not name its local APIC timer", nil
	}
	k, err := openKernel(syms)
	if err != nil {
		return "apicrate: skipped, " + err.Error(), nil
	}
	defer k.close()
	le := binary.LittleEndian
	base, err := k.u64(pco.addr)
	if err != nil {
		return "apicrate: skipped, " + err.Error(), nil
	}
	b := make([]byte, 64)
	if err := k.read(base+ev.addr, b); err != nil {
		return "apicrate: skipped, " + err.Error(), nil
	}
	if le.Uint64(b[8:]) != count.addr {
		// The first processor's timer runs on the TSC deadline (or is not the
		// local APIC's): its rate is the time-stamp counter's, checked already.
		return "apicrate: nothing to correct, the timers do not count down at the APIC's rate", nil
	}
	dev, err := lapicDevice(b)
	if err != nil {
		return "", fmt.Errorf("this kernel's timers count at its processor's interrupt controller rate and %v; nothing was frozen", err)
	}
	here := dev.tickHz()
	if rxBus == 0 {
		if (hvVendor() == "KVMKVMKVM") == targetKVM { // on now: a kernel started on KVM may be on ESXi
			return "apicrate: nothing to correct, the same kind of hypervisor on both sides", nil
		}
		return "", fmt.Errorf("this kernel's timers count at %.3f MHz and the receiver did not say what its timers count at: every timer could fire at the wrong time there; nothing was frozen", here/1e6)
	}
	there := float64(rxBus) / apicDivisor
	if sameRate(here, there) {
		return fmt.Sprintf("apicrate: nothing to correct, the timers count at %.3f MHz on both sides", here/1e6), nil
	}
	nd, err := dev.rescaled(there)
	if err != nil {
		return "", fmt.Errorf("%v; nothing was frozen", err)
	}
	// Every processor's own device (the first is running; the others are
	// set up again from the template when they start), and the template.
	devs := []uint64{tmpl.addr}
	for c := 0; c < possibleCPUs(); c++ {
		o, err := k.u64(pco.addr + uint64(c)*8)
		if err != nil {
			break
		}
		devs = append(devs, o+ev.addr)
	}
	n := 0
	for _, va := range devs {
		d := make([]byte, 64)
		if k.read(va, d) != nil || le.Uint64(d[8:]) != count.addr {
			continue // a processor that never started has no device yet
		}
		if got, err := lapicDevice(d); err != nil || got.mult != dev.mult {
			continue
		}
		pa, err := k.verified(va, 64)
		if err != nil {
			return "", fmt.Errorf("the timer device at %#x: %v; nothing was frozen", va, err)
		}
		nd.put(d)
		putPA("apicrate", pa+uint64(nd.maxAt), d[nd.maxAt:nd.multAt+4])
		n++
	}
	if n < 2 {
		return "", errors.New("the running processor's timer device and its template were not both found; nothing was frozen")
	}
	// The period a timer is started with (the name before kernel 5.3 included).
	for _, name := range []string{"lapic_timer_period", "lapic_timer_frequency"} {
		if s, ok := syms[name]; ok {
			v := make([]byte, 4)
			if k.read(s.addr, v) == nil {
				p := float64(le.Uint32(v)) * there / here
				if pa, err := k.verified(s.addr, 4); err == nil && p >= 1 && p < 1<<31 {
					le.PutUint32(v, uint32(p+0.5))
					putPA("apicrate", pa, v)
				}
			}
			break
		}
	}
	return fmt.Sprintf("apicrate: the timers count at %.3f MHz here and %.3f MHz on the receiver; %d timer devices set to the receiver's rate",
		here/1e6, there/1e6, n), nil
}

// mceBanks is how many machine-check banks this machine's first processor
// has, as its kernel shows them (one file per bank).
func mceBanks() int {
	b, _ := filepath.Glob("/sys/devices/system/machinecheck/machinecheck0/bank*")
	return len(b)
}

// mceBanksFix gives this kernel's machine-check banks the receiver's number
// (rx: 0 when it did not say). A kernel that counts each processor's banks
// (5.3 on, and RHEL 8) counted its processors' banks at boot and walks that
// many on resume and every five minutes after; on a machine with fewer, each
// walk writes and reads registers that are not there (seen on 9 December
// 2026: KVM offers 10 banks, the ESXi VM fewer, "unchecked MSR access error:
// WRMSR to 0x420" on arrival), so their counts are lowered. A processor
// started later counts its own again, and its list has room for 32. A kernel
// with one count for the whole system is oneCountBanks' (procfix.go, F92).
// The error refuses the move before anything freezes.
func mceBanksFix(putPA func(string, uint64, []byte), rx int) (string, error) {
	mine := mceBanks()
	if rx <= 0 {
		return "mcebanks: nothing to correct (the receiver did not say how many machine-check banks it has)", nil
	}
	syms, addrs, err := allSymbols()
	if err != nil {
		return "mcebanks: skipped, " + err.Error(), nil
	}
	if _, ok := syms["mce_num_banks"]; !ok {
		return oneCountBanks(putPA, syms, addrs, rx)
	}
	if mine <= rx {
		return fmt.Sprintf("mcebanks: nothing to correct (%d machine-check banks here, the receiver says %d)", mine, rx), nil
	}
	nb, ok1 := syms["mce_num_banks"]
	pco, ok2 := syms["__per_cpu_offset"]
	if !ok1 || !ok2 || nb.module != "" {
		return "mcebanks: skipped, this kernel keeps its bank count where this correction does not look", nil
	}
	k, err := openKernel(syms)
	if err != nil {
		return "mcebanks: skipped, " + err.Error(), nil
	}
	defer k.close()
	n := 0
	for c := 0; c < possibleCPUs(); c++ {
		o, err := k.u64(pco.addr + uint64(c)*8)
		if err != nil {
			break
		}
		b := make([]byte, 4)
		// One byte or four, by kernel version; the count is below 256 either
		// way, so the low byte is the count and the rest is 0 or not ours.
		if k.read(o+nb.addr, b) != nil || int(b[0]) != mine {
			continue
		}
		pa, err := k.verified(o+nb.addr, 1)
		if err != nil {
			continue
		}
		putPA("mcebanks", pa, []byte{byte(rx)})
		n++
	}
	if n == 0 {
		return fmt.Sprintf("mcebanks: skipped, no processor's count read as the %d banks this machine shows", mine), nil
	}
	return fmt.Sprintf("mcebanks: the kernel walks %d machine-check banks, as the receiver has, not %d (%d processors)", rx, mine, n), nil
}

// oneCountBanks is mceBanksFix for a kernel that keeps one count for the
// whole system (mca_cfg.banks) and one list (mce_banks): see procfix.go. On
// the receiver every processor that starts counts rx banks, so the list must
// name rx of them, and the count must not be above rx.
func oneCountBanks(putPA func(string, uint64, []byte), syms map[string]ksym, addrs []uint64, rx int) (string, error) {
	cs, ok1 := syms["mca_cfg"]
	ls, ok2 := syms["mce_banks"]
	if !ok1 || !ok2 || cs.module != "" || ls.module != "" {
		return "mcebanks: skipped, this kernel keeps its machine-check banks where this correction does not look", nil
	}
	refuse := func(why string) (string, error) {
		return "", fmt.Errorf("this kernel counts its machine-check banks once for the whole system and %s; the new machine's processors have %d, "+
			"and once there the kernel would walk banks it cannot (it faults): move the VM powered off, and it counts them afresh there; nothing was frozen", why, rx)
	}
	k, err := openKernel(syms)
	if err != nil {
		return refuse("its memory cannot be read (" + err.Error() + ")")
	}
	defer k.close()
	size := symbolEnd(addrs, cs.addr) - cs.addr
	if size == 0 || size > 256 {
		size = 64
	}
	cfg := make([]byte, size)
	if err := k.read(cs.addr, cfg); err != nil {
		return refuse("its machine-check settings cannot be read (" + err.Error() + ")")
	}
	base, err := k.u64(ls.addr)
	if err != nil {
		return refuse("its list of banks cannot be found (" + err.Error() + ")")
	}
	if base == 0 {
		return "mcebanks: nothing to correct (machine checks are off in this kernel)", nil
	}
	at, err := mcaBanksAt(cfg)
	if err != nil {
		return refuse(err.Error())
	}
	count := int(cfg[at])
	head := make([]byte, 1024)
	if err := k.read(base, head); err != nil {
		return refuse("its list of banks cannot be read (" + err.Error() + ")")
	}
	l, err := mceListLayout(head, base)
	if err != nil {
		return refuse(err.Error())
	}
	mem := make([]byte, maxMCEBanks*l.size)
	if err := k.read(base, mem); err != nil {
		return refuse("its list of banks cannot be read (" + err.Error() + ")")
	}
	named, err := l.named(mem)
	if err != nil {
		return refuse(err.Error())
	}
	var did []string
	if rx > named {
		cpus, _ := os.ReadFile("/sys/devices/system/cpu/online")
		switch {
		case l.fresh(mem, named):
			for j := named; j < rx; j++ {
				data := l.naming(j)
				va := base + uint64(j*l.size+l.nameAt)
				pa, err := k.verified(va, len(data))
				if err != nil {
					return refuse("bank " + strconv.Itoa(j) + " of its list: " + err.Error())
				}
				putPA("mcebanks", pa, data)
			}
			did = append(did, fmt.Sprintf("banks %d to %d named in the kernel's list as it names its own, for the processors that count %d there", named, rx-1, rx))
		case cpuListCount(string(cpus)) <= 1:
			did = append(did, fmt.Sprintf("the kernel's list holds %d banks and the receiver has %d, but one processor runs and none starts there to count again", named, rx))
		default:
			return refuse(fmt.Sprintf("its list holds only the %d it found at boot", named))
		}
	}
	if count > rx {
		pa, err := k.verified(cs.addr+uint64(at), 1)
		if err != nil {
			return refuse("its bank count: " + err.Error())
		}
		putPA("mcebanks", pa, []byte{byte(rx)})
		did = append(did, fmt.Sprintf("the count the kernel walks lowered from %d to the receiver's %d", count, rx))
	}
	if len(did) == 0 {
		return fmt.Sprintf("mcebanks: nothing to correct (the kernel walks %d machine-check banks and names %d, the receiver has %d)", count, named, rx), nil
	}
	return "mcebanks: " + strings.Join(did, "; ") + " (one count for the whole system)", nil
}
