//go:build linux

package main

import (
	"errors"
	"os"
	"syscall"
)

// savedMSRsHere reads this kernel's list of processor registers it writes
// back on waking (msrs.go) through /proc/kcore. The caller closes k.
func savedMSRsHere() (list []savedMSR, k *kernelMem, err error) {
	syms, _, err := allSymbols()
	if err != nil {
		return nil, nil, err
	}
	sc, ok := syms["saved_context"]
	if !ok || sc.module != "" {
		return nil, nil, errors.New("this kernel does not name saved_context")
	}
	if k, err = openKernel(syms); err != nil {
		return nil, nil, err
	}
	ctx := make([]byte, 512)
	if err := k.read(sc.addr, ctx); err != nil {
		k.close()
		return nil, nil, err
	}
	list, err = findSavedMSRs(ctx, [2]uint64{k.pageOffset, k.pageOffset + 1<<46}, func(va uint64, n int) ([]byte, error) {
		b := make([]byte, n)
		return b, k.read(va, b)
	})
	if err != nil {
		k.close()
		return nil, nil, err
	}
	return list, k, nil
}

// msrsHello is the receiver's MSRS= line (msrsReport): which registers this
// machine's processor lets be read, measured through the msr device.
func msrsHello() string {
	list, k, err := savedMSRsHere()
	if k != nil {
		k.close()
	}
	f, ferr := os.Open("/dev/cpu/0/msr")
	if ferr != nil {
		// a module in most kernels; the receiver's initramfs carries it (mkrx, rxOptional)
		modprobeCmd("-q", "msr").Run()
		f, ferr = os.Open("/dev/cpu/0/msr")
	}
	if ferr != nil {
		return msrsReport(list, err, nil)
	}
	defer f.Close()
	return msrsReport(list, err, func(n uint32) (bool, error) {
		b := make([]byte, 8)
		if _, err := f.ReadAt(b, int64(n)); err != nil {
			if errors.Is(err, syscall.EIO) {
				return false, nil // the processor refused the read: rdmsr_safe's answer, and the kernel's
			}
			return false, err
		}
		return true, nil
	})
}

// msrsFix is the "msrs" correction on the sender (patch.go).
func msrsFix(putPA func(string, uint64, []byte), there map[uint32]bool, said bool) string {
	if !said {
		return msrsEdits(nil, nil, false, nil, putPA)
	}
	list, k, err := savedMSRsHere()
	if err != nil {
		return "msrs: skipped, " + err.Error()
	}
	defer k.close()
	return msrsEdits(list, there, true, func(va uint64) (uint64, error) { return k.verified(va, 1) }, putPA)
}
