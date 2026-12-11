package main

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// F65: the receiver initramfs AlmaLinux 8's dracut built had no virtio_net,
// because dracut 049 stopped at virtio_pci (built into that kernel) and said
// nothing; on Proxmox the receiver found no card and the sender waited ten
// minutes. These are the pieces that make that impossible, and the wiring.
func TestRxModules(t *testing.T) {
	// as AlmaLinux 8's modules.dep and modules.builtin write them
	dep := "kernel/drivers/net/virtio_net.ko.xz: kernel/drivers/net/net_failover.ko.xz kernel/net/core/failover.ko.xz\n" +
		"kernel/drivers/net/vmxnet3/vmxnet3.ko.xz:\n" +
		"kernel/drivers/scsi/virtio_scsi.ko.xz:\n" +
		"kernel/drivers/block/virtio_blk.ko.xz:\n" +
		"kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko.xz: kernel/drivers/ptp/ptp.ko.xz\n" +
		"kernel/drivers/scsi/vmw_pvscsi.ko.xz:\n" +
		"kernel/drivers/scsi/mpt3sas/mpt3sas.ko.xz:\n" +
		"kernel/fs/isofs/isofs.ko.xz:\n"
	builtin := "kernel/drivers/virtio/virtio.ko\nkernel/drivers/virtio/virtio_pci.ko\nkernel/drivers/ata/ahci.ko\n"
	files, inKernel := kernelModules(dep, builtin)
	if !files["virtio_net"] || !files["vmxnet3"] || files["virtio_pci"] || !inKernel["virtio_pci"] {
		t.Fatalf("modules.dep/builtin read wrong: files %v builtin %v", files, inKernel)
	}
	add, builtIn, lacking := rxPlan([]string{"vmw_pvscsi", "vmxnet3", "virtio_pci", "virtio_scsi", "virtio_blk", "virtio_net", "mptspi", "ahci", "e1000e", "isofs"}, files, inKernel)
	if want := []string{"vmw_pvscsi", "vmxnet3", "virtio_scsi", "virtio_blk", "virtio_net", "e1000e", "isofs"}; !reflect.DeepEqual(add, want) {
		t.Errorf("asked for %v, want %v (only what the kernel has as files)", add, want)
	}
	if !reflect.DeepEqual(builtIn, []string{"virtio_pci", "ahci"}) || !reflect.DeepEqual(lacking, []string{"mptspi"}) {
		t.Errorf("built in %v, lacking %v", builtIn, lacking)
	}
	if modName("kernel/drivers/net/foo-bar.ko.zst") != "foo_bar" || modName("modules.alias") != "" || modName("") != "" {
		t.Error("modName: a dash is an underscore, and only .ko files are modules")
	}

	// lsinitrd's long lines and lsinitramfs's paths
	listing := "Image: /dev/shm/envmove-rx.img.base: 25M\n" +
		"-rw-r--r--   1 root     root         9136 Oct 14  2023 usr/lib/modules/4.18.0-513.5.1.el8_9.x86_64/kernel/drivers/block/virtio_blk.ko.xz\n" +
		"-rw-r--r--   1 root     root        30084 Oct 14  2023 usr/lib/modules/4.18.0-513.5.1.el8_9.x86_64/kernel/drivers/net/vmxnet3/vmxnet3.ko.xz\n" +
		"-rw-r--r--   1 root     root       147737 Oct 14  2023 usr/lib/modules/4.18.0-513.5.1.el8_9.x86_64/modules.alias\n" +
		"usr/lib/modules/6.1.0-50-amd64/kernel/drivers/scsi/virtio_scsi.ko\n" +
		"lib/modules/6.1.0-50-amd64/kernel/fs/isofs/isofs.ko\n" +
		"usr/bin/kmod\n"
	img := imageModules(listing)
	if !img["virtio_blk"] || !img["vmxnet3"] || !img["virtio_scsi"] || !img["isofs"] || img["kmod"] || img["modules"] {
		t.Fatalf("image modules read wrong: %v", img)
	}
	// what the EL8 image was: virtio_net missing, said by name
	if miss := missingFrom(add, img); !reflect.DeepEqual(miss, []string{"vmw_pvscsi", "virtio_net", "e1000e"}) {
		t.Errorf("missing %v", miss)
	}

	// the word: what is in the image or built in, of the cards' drivers only
	if w := netsWord(img, builtIn); w != "envmove.nets=vmxnet3" {
		t.Errorf("word %q", w)
	}
	if w := netsWord(img, []string{"virtio_net", "e1000"}); w != "envmove.nets=vmxnet3,virtio_net,e1000" {
		t.Errorf("built-in card drivers count too: %q", w)
	}
	if w := netsWord(map[string]bool{"virtio_scsi": true}, nil); w != "" {
		t.Errorf("no card driver, no word: %q", w)
	}

	nets, given, rest := takeNets("rdinit=/envmove envmove.nets=vmxnet3,virtio_net envmove.port=8000")
	if !given || !reflect.DeepEqual(nets, []string{"vmxnet3", "virtio_net"}) || rest != "rdinit=/envmove envmove.port=8000" {
		t.Errorf("takeNets: %v %v %q", nets, given, rest)
	}
	if _, given, rest := takeNets("rdinit=/envmove"); given || rest != "rdinit=/envmove" {
		t.Error("no word: not given, the line unchanged")
	}

	if why := netRefusal("virtio_net", []string{"vmxnet3"}, true); !strings.HasPrefix(why, "kernel: ") || !strings.Contains(why, "needs virtio_net") || !strings.Contains(why, "has vmxnet3") {
		t.Errorf("refusal: %q", why)
	}
	if netRefusal("virtio_net", []string{"vmxnet3", "virtio_net"}, true) != "" || netRefusal("virtio-net", []string{"virtio_net"}, true) != "" {
		t.Error("a kernel with the card's driver is refused")
	}
	if netRefusal("virtio_net", nil, false) != "" || netRefusal("", []string{"vmxnet3"}, true) != "" {
		t.Error("an older sender (no word) or an unknown card is not judged")
	}
	if why := netRefusal("e1000e", nil, true); !strings.Contains(why, "has none of them") {
		t.Errorf("empty list: %q", why)
	}

	// wiring (boot.go is Linux-only: read as text, like TestWithoutACPI)
	b, err := os.ReadFile("boot.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	mk := src[strings.Index(src, "func mkrx("):]
	mk = mk[:strings.Index(mk, "\n}\n")]
	for _, want := range []string{
		`rxPlan(rxDrivers, files, inKernel)`,               // only the kernel's own files are asked for
		`"--add-drivers", strings.Join(ask, " ")`,          // and those, not the whole list
		`opt, _, _ := rxPlan(rxOptional, files, inKernel)`, // F138: msr, also only if the kernel has the file
		`ask := append(append([]string(nil), add...), opt...)`,
		`"MODULES=most\n"`,                              // initramfs-tools: every common driver
		`exec.Command(p, "-d", conf, "-o", base, kver)`, // through the private copy of its settings
		`missingFrom(add, have)`,                        // the image is listed and judged
		`netsWord(have, builtIn)`,                       // the word comes from what is really there
	} {
		if !strings.Contains(mk, want) {
			t.Errorf("mkrx no longer has %s", want)
		}
	}
	if strings.Contains(mk, `strings.Join(rxDrivers, " ")`) {
		t.Error("mkrx asks for the whole driver list again")
	}
	boot := src[strings.Index(src, "func bootInit("):]
	i, j, k := strings.Index(boot, "takeNets(cmdline)"), strings.Index(boot, "netRefusal(cardDriver("), strings.Index(boot, `c.Write([]byte("TAKEN\n"))`)
	if i < 0 || j < i || k < j {
		t.Error("the generic receiver must judge the kernel's network drivers before it says TAKEN")
	}
	sr := src[strings.Index(src, "func startReceiver("):]
	if !strings.Contains(sr, `extra += " " + word`) || !strings.Contains(sr, "handOverStop(err, heard, waited, ip)") {
		t.Error("the sender must hand the word over, and let handOverStop decide when to stop")
	}
	// a refusal with a reason stops the first time, on the line the portal reads
	stop, line := handOverStop(fmt.Errorf("x: %w", handRefused("kernel: this machine's transfer card needs virtio_net")), true, time.Second, "169.254.0.2")
	if stop == nil || !strings.HasSuffix(stop.Error(), "; nothing was frozen") || line != "receiver: kernel: this machine's transfer card needs virtio_net" {
		t.Errorf("refusal: %v / %q", stop, line)
	}
	if stop, _ := handOverStop(errors.New("connection refused"), true, time.Minute, "169.254.0.2"); stop != nil {
		t.Error("a receiver still starting is tried again")
	}
	if stop, _ := handOverStop(errors.New("connection refused"), false, NoNeighbour+time.Second, "169.254.0.2"); stop == nil || !strings.Contains(stop.Error(), "no ARP reply") {
		t.Error("a card that never answered stops early")
	}
	if stop, _ := handOverStop(errors.New("connection refused"), true, 11*time.Minute, "169.254.0.2"); stop == nil {
		t.Error("ten minutes is the end")
	}
	ho := src[strings.Index(src, "func handOver("):]
	if !strings.Contains(ho[:strings.Index(ho, "\n}\n")], `"REFUSED "`) {
		t.Error("handOver must read a refusal's reason")
	}
}
