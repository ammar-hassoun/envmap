package main

// The hypervisor's own name for itself, from the processor.
//
// Found on 9 December 2026 (Proxmox to ESXi, AlmaLinux 10, EFI): the
// receiver's kernel is started by kexec from the generic receiver, with no
// EFI tables handed on, so it finds no SMBIOS ("DMI not present or invalid")
// and /sys/class/dmi/id/sys_vendor is empty. The receiver then told the moving
// system PLATFORM=other, the step that starts VMware Tools on arrival did
// nothing, and EnvMap could not see the system it had just moved. The kernel
// on that receiver had said "Hypervisor detected: VMware" all along: it asks
// the processor (CPUID leaf 0x40000000), as systemd-detect-virt does, and that
// answer needs no firmware table.

import "encoding/binary"

// hvVendor is the hypervisor's signature, the twelve bytes of CPUID leaf
// 0x40000000 ("VMwareVMware", "KVMKVMKVM", "Microsoft Hv"), or "" when the
// processor says no hypervisor is there. A KVM that offers Hyper-V's
// interface (Proxmox does for Windows guests) answers "Microsoft Hv" there
// and gives its own name at 0x40000100, which is looked at too.
func hvVendor() string {
	if _, _, c, _ := cpuid(1, 0); c&(1<<31) == 0 {
		return ""
	}
	sig := func(leaf uint32) (string, uint32) {
		max, b, c, d := cpuid(leaf, 0)
		return hvName(b, c, d), max
	}
	s, max := sig(0x40000000)
	if s == "Microsoft Hv" && max >= 0x40000100 {
		if k, _ := sig(0x40000100); k == "KVMKVMKVM" {
			return k
		}
	}
	return s
}

// hvName is a signature from the three registers, as the processor gives it
// (EBX, ECX, EDX), without the NULs KVM pads its name with.
func hvName(b, c, d uint32) string {
	var r [12]byte
	binary.LittleEndian.PutUint32(r[0:], b)
	binary.LittleEndian.PutUint32(r[4:], c)
	binary.LittleEndian.PutUint32(r[8:], d)
	n := len(r)
	for n > 0 && r[n-1] == 0 {
		n--
	}
	return string(r[:n])
}
