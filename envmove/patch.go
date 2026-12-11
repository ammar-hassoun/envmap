//go:build linux

package main

// Corrections made to the system's memory while it travels.
//
// A kernel learns what machine it is on once, at boot, and keeps that in its
// own memory: where the firmware left its notes, which code to call for an
// interrupt, how to reach the firmware's services. After a move to different
// hardware some of that is wrong, and a few of the wrong parts hurt (see
// RESULTS.md). The kernel offers no way to correct them from outside while it
// runs. But during a move every page of its memory passes through this
// program, so the correction is made there: the system wakes up on the other
// side already holding the right value.
//
// Each fix names kernel symbols, never fixed addresses: the addresses come
// from the running kernel's own symbol table, so the same fix serves every
// kernel build that has the symbol, and is skipped (and said so) where it has
// not.
//
//	bootdata   forget the firmware's boot notes (their memory stayed behind;
//	           following them faults whenever a device is added, which leaves
//	           new devices without interrupts on UEFI guests)
//	noacpiirq  route device interrupts the plain way, not through the ACPI
//	           program (which belongs to the machine that was left; kernel
//	           3.10 crashes running it, newer ones log errors)
//	efioff     make every call into the firmware's runtime services fail
//	           politely instead of jumping into code that stayed behind
//	acpioff    stop the kernel running its ACPI program at all. That program was
//	           read from the old machine's firmware at boot; after a move its
//	           code is whatever the new firmware left at those addresses, and
//	           even an exact copy would be the old machine's instructions for
//	           the old machine's hardware. Every request to run it now gets
//	           "not found", which the kernel handles everywhere. The power-off
//	           codes it would have looked up there are set to the receiver's.
//	           Use together with acpiports
//	settle     after a disk controller is reset the kernel waits a fixed ten
//	           seconds ("settle time") before it lets disk requests through
//	           again: time real hardware once needed. A controller kept through a
//	           move has to be reset on arrival, and a virtual one is ready at once,
//	           so the wait becomes 50 ms in the reset path this tool uses
//	kvm        leaving KVM for another hypervisor: KVM's shortcuts off, its
//	           clock rewritten for the receiver (kvmfix.go)
//	display    leaving VMware for another platform: VMware's display driver
//	           takes no part in freezing and waking (display_linux.go, F52)
//	pcigsi     the receiving machine's PCI interrupt wiring, which only its ACPI
//	           program names, put in the kernel's MP interrupt table, and the
//	           kernel's PCI interrupt hook made the one that reads it (pcigsi.go);
//	           or both put back as the kernel started, for a receiver whose
//	           chipset routes its pins to legacy lines
//	acpiports  give the kernel the receiving machine's ACPI register addresses
//	           (power button, power-off, reset, the ACPI timer, the event
//	           registers every ACPI interrupt is read from). The kernel keeps
//	           its own copy of that table from boot; without this, powering off
//	           from inside writes to a port that only existed on the old machine

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type edit struct {
	fix       string
	off       int
	data      []byte // bytes to put at off
	keepEndbr bool   // a function entry: if it starts with the branch-tracking mark, keep the mark and write after it
	ifWas     []byte // put only where the image holds these bytes (as long as data)
}

type fixSet struct {
	byPfn    map[uint64][]edit
	notes    []string
	clocks   []pvEntry // KVM clock records the receiver rewrites (fix kvm)
	acpiOff  bool      // the moved kernel runs no ACPI program: what the new machine asks of one is done another way (pcihp.go)
	efiQuiet bool      // the moved kernel calls none of the firmware's runtime services (fwcarry_linux.go)
}

// acpiOffStub is what acpioff puts at the ACPI evaluator's entry:
// mov $AE_NOT_FOUND, %eax ; ret.
var acpiOffStub = []byte{0xb8, 0x05, 0x00, 0x00, 0x00, 0xc3}

// irqRouterStub is what acpioff puts at irqrouter_resume's entry: ret. It
// returns nothing (void, or void with a context argument in newer kernels).
var irqRouterStub = []byte{0xc3}

// acpiOffAlready: a move before this one stopped the kernel running its ACPI
// program (acpioff), and it stays so until the system restarts.
func acpiOffAlready() bool {
	syms, _, err := allSymbols()
	if err != nil {
		return false
	}
	s, ok := syms["acpi_ns_evaluate"]
	if !ok || s.module != "" {
		return false
	}
	k, err := openKernel(syms)
	if err != nil {
		return false
	}
	defer k.close()
	b := make([]byte, 10)
	if k.read(s.addr, b) != nil {
		return false
	}
	if b[0] == 0xf3 && b[1] == 0x0f && b[2] == 0x1e && b[3] == 0xfa { // the branch-tracking mark acpioff keeps
		b = b[4:]
	}
	return string(b[:len(acpiOffStub)]) == string(acpiOffStub)
}

// kernelSymbols returns the addresses of the named symbols.
func kernelSymbols(names ...string) (map[string]uint64, error) {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	got := map[string]uint64{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<16), 1<<20)
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) < 3 || !want[p[2]] || len(p) > 3 { // a fourth field means a module's symbol
			continue
		}
		if _, dup := got[p[2]]; dup {
			continue
		}
		a, _ := strconv.ParseUint(p[0], 16, 64)
		got[p[2]] = a
	}
	if a, ok := got["_text"]; ok && a == 0 {
		return nil, errors.New("this kernel hides its symbol addresses (kernel.kptr_restrict); they are needed to make corrections in transit")
	}
	return got, nil
}

// kernelCodeAt is the physical address the kernel's code was loaded at.
func kernelCodeAt() (uint64, error) {
	b, err := os.ReadFile("/proc/iomem")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "Kernel code") {
			a, err := strconv.ParseUint(strings.TrimSpace(strings.SplitN(line, "-", 2)[0]), 16, 64)
			if err == nil && a != 0 {
				return a, nil
			}
		}
	}
	return 0, errors.New("cannot tell where the kernel is loaded (/proc/iomem shows no address)")
}

// resolveFixes turns fix names into page edits for this running kernel.
func resolveFixes(names []string, fadt []byte, s5 []byte) (*fixSet, error) {
	fs := &fixSet{byPfn: map[uint64][]edit{}}
	if len(names) == 0 {
		return fs, nil
	}
	sym, err := kernelSymbols("_text", "boot_params", "pcibios_enable_irq", "pcibios_disable_irq",
		"pirq_enable_irq", "pirq_disable_irq", "__efi_call", "efi_call", "acpi_gbl_FADT",
		"acpi_gbl_xpm1a_status", "acpi_gbl_xpm1a_enable", "acpi_gbl_xpm1b_status", "acpi_gbl_xpm1b_enable", "pmtmr_ioport",
		"acpi_ns_evaluate", "acpi_gbl_sleep_type_a", "acpi_gbl_sleep_type_b", "irqrouter_resume")
	if err != nil {
		return nil, err
	}
	base, err := kernelCodeAt()
	if err != nil {
		return nil, err
	}
	text, ok := sym["_text"]
	if !ok {
		return nil, errors.New("the kernel's symbol table has no _text")
	}
	phys := func(v uint64) uint64 { return v - text + base }
	put := func(fix string, v uint64, data []byte) {
		for p := phys(v); len(data) > 0; {
			n := page - int(p%page)
			if n > len(data) {
				n = len(data)
			}
			fs.byPfn[p/page] = append(fs.byPfn[p/page], edit{fix: fix, off: int(p % page), data: data[:n]})
			p, data = p+uint64(n), data[n:]
		}
	}
	le64 := func(v uint64) []byte { b := make([]byte, 8); binary.LittleEndian.PutUint64(b, v); return b }
	putPA := func(fix string, p uint64, data []byte) {
		for len(data) > 0 {
			n := page - int(p%page)
			if n > len(data) {
				n = len(data)
			}
			fs.byPfn[p/page] = append(fs.byPfn[p/page], edit{fix: fix, off: int(p % page), data: data[:n]})
			p, data = p+uint64(n), data[n:]
		}
	}
	// entry makes the kernel function at v answer with stub, wherever in its page it begins (entrystub.go)
	entry := func(fix string, v uint64, stub []byte) {
		for _, w := range entryPuts(phys(v), stub) {
			fs.byPfn[w.pfn] = append(fs.byPfn[w.pfn], edit{fix: fix, off: w.off, data: w.data, keepEndbr: w.keepEndbr})
		}
	}
	for _, name := range names {
		switch name {
		case "bootdata":
			bp, ok := sym["boot_params"]
			if !ok {
				fs.notes = append(fs.notes, "bootdata: skipped, this kernel does not name boot_params")
				continue
			}
			put(name, bp+0x250, make([]byte, 8)) // setup_header.setup_data
			fs.notes = append(fs.notes, "bootdata: the pointer to the firmware's boot notes will be cleared")
		case "noacpiirq":
			en, d := sym["pcibios_enable_irq"], sym["pcibios_disable_irq"]
			pe, pd := sym["pirq_enable_irq"], sym["pirq_disable_irq"]
			if en == 0 || d == 0 || pe == 0 || pd == 0 {
				fs.notes = append(fs.notes, "noacpiirq: skipped, this kernel does not name the interrupt-routing hooks")
				continue
			}
			put(name, en, le64(pe))
			put(name, d, le64(pd))
			fs.notes = append(fs.notes, "noacpiirq: device interrupts will be routed without the ACPI program")
		case "efioff":
			at := sym["__efi_call"]
			if at == 0 {
				at = sym["efi_call"]
			}
			if at == 0 {
				fs.notes = append(fs.notes, "efioff: skipped, this kernel has no firmware runtime calls")
				fs.efiQuiet = true
				continue
			}
			// mov $EFI_UNSUPPORTED, %rax ; ret
			// Not EFI_ABORTED: Linux turns that into EINTR, "try again", and
			// programs that read a firmware variable (cat, fwupd) asked again
			// for ever, each holding the variables' lock in turn, so every
			// other reader waited too (real ESXi 8.0.3 hosts, 29 November
			// 2026). EFI_UNSUPPORTED is what firmware itself answers for a
			// runtime service it does not offer: "operation not supported".
			stub := append(append([]byte{0x48, 0xb8}, le64(0x8000000000000003)...), 0xc3)
			entry(name, at, stub)
			fs.efiQuiet = true
			// and every entry to it, before it reads the old firmware's tables (entrystub.go, efiWrappers)
			n, also := 0, ""
			if all, addrs, err := allSymbols(); err != nil {
				also = fmt.Sprintf("; only the call gate answers so, as the kernel's symbol list could not be read (%v)", err)
			} else {
				own := map[string]uint64{}
				for nm, s := range all {
					if s.module == "" {
						own[nm] = s.addr
					}
				}
				// only the kernel's lasting code: start-up code is freed and its memory used again (entrystub.go, F103)
				lo, hi := own["_stext"], own["_etext"]
				for _, a := range efiWrappers(own, func(a uint64) uint64 { return symbolEnd(addrs, a) }, len(endbr64Mark)+len(stub), lo, hi) {
					entry(name, a, stub)
					n++
				}
				also = fmt.Sprintf(", at the call gate and at the kernel's %d entries to them, before anything of the old firmware is read", n)
				if lo == 0 || hi <= lo {
					also = "; only the call gate answers so, as the kernel does not name where its code ends (_stext, _etext)"
				}
			}
			fs.notes = append(fs.notes, "efioff: calls into the firmware's runtime services will answer \"not supported\" instead of running"+also+
				" (firmware variables cannot be read or written until the next restart)")
		case "acpioff":
			at := sym["acpi_ns_evaluate"]
			if at == 0 {
				fs.notes = append(fs.notes, "acpioff: skipped, this kernel does not name its ACPI evaluator")
				continue
			}
			entry(name, at, acpiOffStub)
			fs.acpiOff = true
			note := "acpioff: the kernel will no longer run the old machine's ACPI program"
			// F124 (11 December 2026, AlmaLinux 9 from Proxmox's Q35 machine to
			// ESXi with two cards): at wake-up the kernel's ACPI link driver set
			// every interrupt link of the old machine again (\_SB_.GSIA..GSIH),
			// each answered "not found" here, and its error path turned
			// interrupts on inside the resume step: "Interrupts enabled after
			// irqrouter_resume", a kernel warning with a trace. Those links
			// belong to the machine that was left and the ACPI program that
			// would set them is off, so the step returns at once.
			if ir := sym["irqrouter_resume"]; ir != 0 {
				entry(name, ir, irqRouterStub)
				note += "; the old machine's PCI interrupt links are not set again at wake-up"
			}
			if a, b := sym["acpi_gbl_sleep_type_a"], sym["acpi_gbl_sleep_type_b"]; a != 0 && b != 0 && len(s5) == 2 {
				put(name, a, s5[0:1])
				put(name, b, s5[1:2])
				note += fmt.Sprintf("; power-off codes set to the receiver's (%d, %d)", s5[0], s5[1])
			} else {
				note += "; the receiver's power-off codes are not known, so power-off from inside may not work"
			}
			fs.notes = append(fs.notes, note)
		case "acpiports":
			at := sym["acpi_gbl_FADT"]
			if at == 0 || len(fadt) < 116 {
				fs.notes = append(fs.notes, "acpiports: skipped, the kernel does not name its ACPI table copy or the receiver sent none")
				continue
			}
			// One register block: the 64-bit description if the table has one, else built from the 32-bit field.
			block := func(xoff, off32, lenoff int) []byte {
				if len(fadt) >= xoff+12 && binary.LittleEndian.Uint64(fadt[xoff+4:]) != 0 {
					return fadt[xoff : xoff+12]
				}
				g := make([]byte, 12)
				if a := binary.LittleEndian.Uint32(fadt[off32:]); a != 0 {
					g[0], g[1] = 1, fadt[lenoff]*8 // I/O port space, width in bits
					binary.LittleEndian.PutUint64(g[4:], uint64(a))
				}
				return g
			}
			put(name, at+56, fadt[56:94]) // the 32-bit register addresses and their lengths
			if len(fadt) >= 129 {
				put(name, at+112, fadt[112:129]) // flags, reset register and value
			}
			for _, r := range [][3]int{{148, 56, 88}, {160, 60, 88}, {172, 64, 89}, {184, 68, 89}, {196, 72, 90}, {208, 76, 91}, {220, 80, 92}, {232, 84, 93}} {
				put(name, at+uint64(r[0]), block(r[0], r[1], r[2]))
			}
			// The event block is used as two halves: status, then enable.
			half := fadt[88] / 2
			for _, r := range []struct {
				x, off32 int
				st, en   string
			}{{148, 56, "acpi_gbl_xpm1a_status", "acpi_gbl_xpm1a_enable"}, {160, 60, "acpi_gbl_xpm1b_status", "acpi_gbl_xpm1b_enable"}} {
				b := block(r.x, r.off32, 88)
				addr := binary.LittleEndian.Uint64(b[4:])
				for i, s := range []string{r.st, r.en} {
					if sym[s] == 0 {
						continue
					}
					g := make([]byte, 12)
					if addr != 0 {
						g[0], g[1] = b[0], half*8
						binary.LittleEndian.PutUint64(g[4:], addr+uint64(i)*uint64(half))
					}
					put(name, sym[s], g)
				}
			}
			if t := sym["pmtmr_ioport"]; t != 0 {
				put(name, t, fadt[76:80])
			}
			fs.notes = append(fs.notes, fmt.Sprintf("acpiports: the kernel's ACPI register addresses will be the receiver's (power control at port %#x)",
				binary.LittleEndian.Uint32(fadt[64:])))
			// The kernel's own list of event registers was made from that table
			// at boot, and is read on every ACPI interrupt (F55, gpeblock.go).
			fs.notes = append(fs.notes, gpeBlockFix(putPA, fadt))
		case "pcigsi":
			spec := targetPCIGSI
			if targetIRQRoute != "" {
				spec = "" // the receiver's chipset routes its pins to legacy lines (irqroute): the proven way there
			}
			fs.notes = append(fs.notes, pciGSIFix(putPA, spec))
		case "settle":
			fs.notes = append(fs.notes, settleFix(putPA))
		case "kvm":
			n, c := kvmFix(putPA)
			fs.notes = append(fs.notes, n...)
			fs.clocks = c
		case "caps":
			fs.notes = append(fs.notes, capsFix(putPA))
		case "apicrate":
			n, err := apicRateFix(putPA, targetAPICBus)
			if err != nil {
				return nil, err
			}
			fs.notes = append(fs.notes, n)
		case "mcebanks":
			n, err := mceBanksFix(putPA, targetBanks)
			if err != nil {
				return nil, err
			}
			fs.notes = append(fs.notes, n)
		case "msrs":
			fs.notes = append(fs.notes, msrsFix(putPA, targetMSRs, targetMSRsSaid))
		case "pciehp":
			fs.notes = append(fs.notes, pciehpFix(putPA, targetPCIEHP))
		case "gfpcount":
			ks, err := os.ReadFile("/proc/kallsyms")
			if err != nil {
				fs.notes = append(fs.notes, "gfpcount: skipped, the kernel's symbol table cannot be read")
				continue
			}
			at, note := gfpCountAt(string(ks))
			if at != 0 {
				p := phys(at)
				if page-int(p%page) < 4 {
					fs.notes = append(fs.notes, "gfpcount: skipped, the count sits across a page boundary")
					continue
				}
				was, now := gfpCountEdit()
				fs.byPfn[p/page] = append(fs.byPfn[p/page], edit{fix: name, off: int(p % page), data: now, ifWas: was})
			}
			fs.notes = append(fs.notes, note)
		case "display":
			fs.notes = append(fs.notes, displayPMFix(putPA, targetPlatform))
			if n := conMapFix(putPA, targetPlatform); n != "" {
				fs.notes = append(fs.notes, n)
			}
		default:
			return nil, fmt.Errorf("unknown fix %q (bootdata, noacpiirq, efioff, acpioff, acpiports, pcigsi, settle, kvm, caps, apicrate, mcebanks, msrs, pciehp, display, gfpcount)", name)
		}
	}
	return fs, nil
}

// settleFix finds the kernel's settle-time constant (ten seconds, as
// milliseconds, loaded for a call to msleep) in the reset path a user-space
// reset request takes, and has it replaced by 50 ms in transit. The reset
// handler of the user-space request is preferred: then only resets this tool
// asks for are shortened, and the kernel's own error handling keeps its waits.
// If the compiler kept the reset helpers separate, the wait is in them, and
// shortening it there shortens it for every reset of a SCSI host until the
// next restart; for virtual controllers that is harmless.
func settleFix(putPA func(string, uint64, []byte)) string {
	syms, addrs, err := allSymbols()
	if err != nil {
		return "settle: skipped, " + err.Error()
	}
	k, err := openKernel(syms)
	if err != nil {
		return "settle: skipped, " + err.Error()
	}
	defer k.close()
	find := func(fn string, ms byte) []uint64 {
		s, ok := syms[fn]
		if !ok {
			return nil
		}
		end := symbolEnd(addrs, s.addr)
		if end <= s.addr || end-s.addr > 16384 {
			end = s.addr + 16384
		}
		code := make([]byte, end-s.addr)
		if k.read(s.addr, code) != nil {
			return nil
		}
		var at []uint64
		for i := 0; i+6 <= len(code); i++ {
			// mov $10000, %edi ; call ...   (or mov $50, %edi, as a move before this one left it)
			lo, hi := byte(0x10), byte(0x27)
			if ms != 0 {
				lo, hi = ms, 0
			}
			if code[i] == 0xbf && code[i+1] == lo && code[i+2] == hi && code[i+3] == 0 && code[i+4] == 0 && code[i+5] == 0xe8 {
				at = append(at, s.addr+uint64(i)+1)
			}
		}
		return at
	}
	where, at := "the reset path user-space requests take", find("scsi_ioctl_reset", 0)
	if len(at) == 0 {
		where = "the SCSI reset helpers (error handling included)"
		at = append(find("scsi_try_host_reset", 0), find("scsi_try_bus_reset", 0)...)
	}
	if len(at) == 0 {
		// a system moved before carries the shortened wait with it: the
		// change lives in its memory until its next restart
		if len(find("scsi_ioctl_reset", 50))+len(find("scsi_try_host_reset", 50))+len(find("scsi_try_bus_reset", 50)) > 0 {
			return "settle: the wait after a controller reset is 50 ms already (a move before this one shortened it)"
		}
		return "settle: skipped, the settle time was not found in this kernel's SCSI code; the first disk access after the move may wait ten seconds"
	}
	pas := make([]uint64, len(at))
	for i, va := range at {
		pa, err := k.verified(va-1, 16) // the whole instruction and what follows, read both ways
		if err != nil {
			return "settle: skipped, " + err.Error()
		}
		pas[i] = pa + 1
	}
	for _, pa := range pas {
		putPA("settle", pa, []byte{50, 0, 0, 0})
	}
	mod := syms["scsi_try_host_reset"].module
	if s, ok := syms["scsi_ioctl_reset"]; ok {
		mod = s.module
	}
	if mod == "" {
		mod = "the kernel"
	}
	return fmt.Sprintf("settle: the ten-second wait after a controller reset becomes 50 ms (%d place(s) in %s, in %s)", len(at), where, mod)
}
