package main

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestPlatformOf(t *testing.T) {
	for _, c := range []struct {
		hv, vendor string
		kvm        bool
		want       string
	}{
		{"", "VMware, Inc.", false, "vmware"},
		{"", "QEMU", true, "kvm"},
		{"", "Proxmox", true, "kvm"},
		{"", "Microsoft Corporation", false, "hyperv"},
		{"", "Dell Inc.", false, "other"},
		// 9 December 2026: the receiver on ESXi, its kernel started by kexec
		// with no firmware tables: no maker to read, the processor says VMware.
		{"VMwareVMware", "", false, "vmware"},
		{"KVMKVMKVM", "", false, "kvm"},
		{"KVMKVMKVM", "", true, "kvm"},
		// KVM offering Hyper-V's interface, its own name not found: the clock says KVM.
		{"Microsoft Hv", "QEMU", true, "kvm"},
		{"Microsoft Hv", "", false, "hyperv"},
		// the signature wins over a firmware maker that says otherwise
		{"VMwareVMware", "QEMU", true, "vmware"},
	} {
		if g := platformOf(c.hv, c.vendor, c.kvm); g != c.want {
			t.Errorf("platformOf(%q, %q, %v) = %q, want %q", c.hv, c.vendor, c.kvm, g, c.want)
		}
	}
	// The signature as the processor gives it: EBX, ECX, EDX, little-endian,
	// KVM's padded with NULs.
	if g := hvName(0x61774d56, 0x4d566572, 0x65726177); g != "VMwareVMware" {
		t.Errorf("hvName VMware = %q", g)
	}
	if g := hvName(0x4b4d564b, 0x564b4d56, 0x0000004d); g != "KVMKVMKVM" {
		t.Errorf("hvName KVM = %q", g)
	}
	// The receiver's answer must come from the processor first.
	src, _ := os.ReadFile("platform_linux.go")
	if !regexp.MustCompile(`platformOf\(hvVendor\(\), `).Match(src) {
		t.Errorf("thisPlatform must ask the processor (hvVendor) before the firmware tables")
	}
	// VMware's authentication service before the tools that require it.
	u := toolUnits("vmware")
	if strings.Index(strings.Join(u, " "), "vgauthd") > strings.Index(strings.Join(u, " "), "vmtoolsd") {
		t.Errorf("vgauthd must start before vmtoolsd: %v", u)
	}
	if !strings.Contains(strings.Join(toolUnits("kvm"), " "), "qemu-guest-agent.service") || toolUnits("other") != nil {
		t.Errorf("tool units: kvm %v, other %v", toolUnits("kvm"), toolUnits("other"))
	}
	if !strings.Contains(toolsDropIn, "\n[Unit]\nConditionVirtualization=\n") {
		t.Errorf("the drop-in must clear the unit's conditions:\n%s", toolsDropIn)
	}
}

// The receiver's device names as a VMware VM made by EnvMap sends them
// (modalias of each PCI device), and what modprobe -R on AlmaLinux 10 answers.
func TestStorageAliases(t *testing.T) {
	in := []string{
		"pci:v00008086d00007190sv000015ADsd00001976bc06sc00i00",                              // host bridge
		"pci:v00008086d00007111sv000015ADsd00001976bc01sc01i8a",                              // IDE (the CD)
		"pci:v000015ADd000007E0sv000015ADsd000007E0bc01sc06i01",                              // SATA
		"pci:v000015ADd000007C0sv000015ADsd000007C0bc01sc07i00",                              // PVSCSI
		"pci:v000015ADd000007B0sv000015ADsd000007B0bc02sc00i00",                              // VMXNET3
		"pci:v00001AF4d00001004sv00001AF4sd00000008bc01sc00i00", "virtio:d00000008v00001AF4", // virtio-scsi
		"virtio:d00000002v00001AF4", // virtio-blk
		"virtio:d00000001v00001AF4", // virtio-net
	}
	want := []string{in[1], in[2], in[3], in[5], in[6], in[7]}
	if g := storageAliases(in); !reflect.DeepEqual(g, want) {
		t.Errorf("storageAliases:\n got %v\nwant %v", g, want)
	}
}

const lsinitrdEL10 = `Image: /boot/initramfs-6.12.0-211.7.3.el10_2.x86_64.img: 38M
========================================================================
Early CPIO image
========================================================================
-rw-r--r--   1 root     root        20856 Jan 30  2026 usr/lib/modules/6.12.0-211.7.3.el10_2.x86_64/kernel/drivers/ata/ahci.ko.xz
-rw-r--r--   1 root     root        27688 Jan 30  2026 usr/lib/modules/6.12.0-211.7.3.el10_2.x86_64/kernel/drivers/ata/libahci.ko.xz
-rw-r--r--   1 root     root        20412 Jan 30  2026 usr/lib/modules/6.12.0-211.7.3.el10_2.x86_64/kernel/drivers/scsi/virtio_scsi.ko.xz
-rw-r--r--   1 root     root        11111 Jan 30  2026 usr/lib/modules/6.12.0-211.7.3.el10_2.x86_64/kernel/drivers/ata/ata-generic.ko.zst
`

func TestImageLacks(t *testing.T) {
	if g := lsinitrdImage(lsinitrdEL10); g != "/boot/initramfs-6.12.0-211.7.3.el10_2.x86_64.img" {
		t.Errorf("lsinitrdImage = %q", g)
	}
	if g := lsinitrdImage("no header here\n"); g != "" {
		t.Errorf("lsinitrdImage without a header = %q", g)
	}
	// The image of a system built on Proxmox, asked for VMware's controllers.
	g := imageLacks([]string{"ata_piix", "ata_generic", "ahci", "vmw_pvscsi"}, lsinitrdEL10)
	if !reflect.DeepEqual(g, []string{"ata_piix", "vmw_pvscsi"}) {
		t.Errorf("imageLacks = %v, want [ata_piix vmw_pvscsi]", g)
	}
	// lsinitramfs prints bare paths.
	if g := imageLacks([]string{"vmw_pvscsi"}, "usr/lib/modules/6.1.0-28-amd64/kernel/drivers/scsi/vmw_pvscsi.ko\n"); len(g) != 0 {
		t.Errorf("imageLacks on an lsinitramfs listing = %v", g)
	}
	if g := moduleBase("kernel/drivers/ata/ata-piix.ko.xz"); g != "ata_piix" {
		t.Errorf("moduleBase = %q", g)
	}
	b := builtinSet("kernel/drivers/ata/libata.ko\nkernel/drivers/scsi/sd_mod.ko\n")
	if !b["libata"] || !b["sd_mod"] || b["ahci"] {
		t.Errorf("builtinSet = %v", b)
	}
	h := initramfsHook([]string{"vmw_pvscsi", "ata_piix"})
	if !strings.Contains(h, "manual_add_modules \"$m\"") || !strings.Contains(h, "for m in ata_piix vmw_pvscsi;") ||
		!strings.Contains(h, "prereqs) prereqs; exit 0;;") {
		t.Errorf("initramfs hook:\n%s", h)
	}
	if g := uniq([]string{"ata_piix", "ata_piix", "", "ata_generic"}); !reflect.DeepEqual(g, []string{"ata_piix", "ata_generic"}) {
		t.Errorf("uniq = %v", g)
	}
}

// The steps exist only if they are called where they must be: the start-up
// image before the disks are copied and put back unless the system arrived,
// the hello carrying the platform, the tools on arrival, the hot-plug fix
// asked for on every move, panic_on_warn before anything.
func TestAppears(t *testing.T) {
	d := t.TempDir()
	late := filepath.Join(d, "late")
	go func() {
		time.Sleep(150 * time.Millisecond)
		os.WriteFile(late, nil, 0o600)
	}()
	if !appears(late, 2*time.Second, 20*time.Millisecond) {
		t.Error("a path that appears after a moment is not waited for")
	}
	t0 := time.Now()
	if appears(filepath.Join(d, "never"), 200*time.Millisecond, 20*time.Millisecond) {
		t.Error("a path that never appears is reported")
	}
	if el := time.Since(t0); el < 200*time.Millisecond || el > 1500*time.Millisecond {
		t.Errorf("gave up after %s, not after the limit", el)
	}
	b, err := os.ReadFile("platform_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`if platform == "kvm" \{\s+if !appears\(agentPort, agentPortWait, `).MatchString(string(b)) ||
		agentPortWait < 10*time.Second {
		t.Error("the guest agent's channel is looked at once on arrival, not waited for")
	}
}

func TestPlatformWired(t *testing.T) {
	read := func(f string) string {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	snap, patch, dev := read("snap.go"), read("patch.go"), read("devices.go")
	for _, re := range []string{
		`bootBack, bootDone, err := prepareBootImages\(targetDrivers\)\s+if err != nil \{\s+return err\s+\}\s+defer func\(\) \{\s+if arrivedElsewhere \{\s+bootDone\(\)\s+\} else \{\s+bootBack\(\)`,
		`(?s)prepareBootImages\(targetDrivers\).*ds, err = copyDisks\(to\)`,
		`(?s)if panicOnWarn\(\) \{.*?return errors.New\("kernel: .*?nothing was frozen"\).*if err := preflight\(to, h\)`,
		`lines = append\(lines, "PLATFORM="\+thisPlatform\(\)\)`,
		`lines = append\(lines, fmt.Sprintf\("PCIEHP=%d", map\[bool\]int\{true: 1\}\[nativeHotplug\(\)\]\)\)`,
		`targetPlatform = line\[9:\]`,
		`targetPCIEHP = line == "PCIEHP=1"`,
		`func afterArrival\(\) \{\s+keepNames\(\)\s+((//[^\n]*\n\s+)*cdGone := make\(chan struct\{\}\)\n\s+go func\(\) \{ ejectReceiverCD\(\); close\(cdGone\) \}\(\)\n\s+)?(//[^\n]*\n\s+)*startPCIHP\(\)\s+(putFirmwareBack\(\)[^\n]*\n\s+)?((//[^\n]*\n\s+)*cardsBack := netBack\(\)\n\s+)?(<-cdGone\n\s+)?if targetPlatform != "" \{\s+platformTools\(targetPlatform\)\s+kdumpAfter\(\)`,
		`return append\(f, "caps", "apicrate", "mcebanks", "msrs", "pciehp", "display"(, "gfpcount")?\)`,
	} {
		if !regexp.MustCompile(re).MatchString(snap) {
			t.Errorf("snap.go lacks %s", re)
		}
	}
	if !regexp.MustCompile(`case "pciehp":\s+fs.notes = append\(fs.notes, pciehpFix\(putPA, targetPCIEHP\)\)`).MatchString(patch) {
		t.Error("patch.go lacks the pciehp case")
	}
	if !regexp.MustCompile(`if arrivedElsewhere && targetPlatform != "" && targetPlatform != "vmware" && len\(stopped\) > 0 \{(?s).*?stopped = nil\s+\}\s+for _, svc := range stopped \{`).MatchString(dev) {
		t.Error("devices.go starts VMware Tools again on a machine that is not VMware")
	}
}
