package main

// The receiver's CD is let go of from inside the system once it has arrived.
//
// The moved kernel looks at the new VM's devices again on arrival, finds the
// CD drive with the receiver's disc in it, and udev reads the disc. EnvMap
// then takes the disc out from the host side, and Proxmox does that as a
// forced eject: the kernel still believes a disc is in, and every read of it
// fails, about twenty lines of "Medium not present" and "I/O error, dev sr0"
// in the moved system's log within its first second here (ESXi to Proxmox,
// AlmaLinux 8, 10 December 2026, M026r). Ejected from inside first, the drive
// is empty in the system's own eyes before the host takes the disc away.
//
// Only on KVM (ejectsHere). On VMware an eject from inside the guest makes the
// host disconnect the disc image and ask "the guest operating system has
// locked the CD-ROM door ... disconnect anyway?" (the guest's drive locks the
// door whenever anything has it open, and udev opens it on arrival), and the
// whole VM stands still until somebody answers: both processors stalled in
// device registers for 240 s, until the host answered "no" for itself
// (ESXi to ESXi, Debian 13, 10 December 2026, M027c, F110). There EnvMap takes
// the disc out from the host and answers that question itself
// (moveside.Esxi.cd_out), as it did before this step existed.

// ejectsHere says whether the receiver's disc is ejected from inside on the
// machine the system arrived on, from the hypervisor's own name for itself
// (hvVendor, asked of the processor: the firmware tables still describe the
// machine the system started on). Only KVM: anything else, a VMware that
// hides itself included, is left to EnvMap's host-side step.
func ejectsHere(hv string) bool { return hv == "KVMKVMKVM" }

// receiverLabel is the volume name of the receiver's CD (app/moveiso.py,
// receiver_iso: label="ENVMAP_RX"); carry the two together.
const receiverLabel = "ENVMAP_RX"

// isReceiverDisc says whether pvd, the 2048 bytes at byte 32768 of a disc, is
// the primary volume descriptor of the receiver's CD: an ISO 9660 one whose
// volume name is receiverLabel. Nobody else's disc is ever ejected.
func isReceiverDisc(pvd []byte) bool {
	if len(pvd) < 72 || pvd[0] != 1 || string(pvd[1:6]) != "CD001" {
		return false
	}
	name := string(pvd[40:72])
	for len(name) > 0 && (name[len(name)-1] == ' ' || name[len(name)-1] == 0) {
		name = name[:len(name)-1]
	}
	return name == receiverLabel
}

// udevDone says whether udev has finished with the block device whose
// numbers are devnum ("11:0"): its database entry for it is written and its
// queue of events is empty (the flag file udevadm settle waits on). noUdev:
// no udev runs here, so nobody but this program reads the drive. exists
// says whether a path exists.
func udevDone(exists func(string) bool, devnum string) (done, noUdev bool) {
	if !exists("/run/udev/control") {
		return true, true
	}
	return exists("/run/udev/data/b"+devnum) && !exists("/run/udev/queue"), false
}
