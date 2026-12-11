//go:build linux

package main

// Becoming a receiver on a real hypervisor.
//
// A fresh target VM on ESXi or Proxmox can only start from a disk or a CD. So
// EnvMap gives it two CDs: the generic EnvMap receiver (one ISO for every move,
// see tools in lab/iso.py) and a small one with this move's settings. The
// generic receiver starts a small Linux with this program as its first
// process (envmove.role=boot). It brings up the transfer network card, waits
// for the moving system to hand over its own kernel and a receiver initramfs,
// and starts that kernel with kexec. That kernel starts this program again as
// its first process (envmove.role=rx), which is the receiver the lab proves.
//
// The moving system's own kernel is used for receiving because the restore
// code and the image header must match; any kernel would not do.

import (
	"bufio"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// cmdlineArgs is the kernel command line as key=value pairs.
func cmdlineArgs() map[string]string {
	b, _ := os.ReadFile("/proc/cmdline")
	out := map[string]string{}
	for _, f := range strings.Fields(string(b)) {
		k, v, _ := strings.Cut(f, "=")
		out[k] = v
	}
	return out
}

// earlyMounts gives a first process what it needs to look around.
func earlyMounts() {
	for _, m := range []struct{ dir, fs string }{{"/proc", "proc"}, {"/sys", "sysfs"}, {"/dev", "devtmpfs"}, {"/run", "tmpfs"}, {"/tmp", "tmpfs"}} {
		os.MkdirAll(m.dir, 0o755)
		syscall.Mount(m.fs, m.dir, m.fs, 0, "")
	}
}

func modprobe(names ...string) {
	for _, n := range names {
		modprobeCmd("-q", n).Run()
	}
}

// modprobeCmd runs the module loader with args. Where no program is called
// modprobe (a minimal initramfs carries only kmod), kmod is run under that
// name: kmod decides what to do by the name it is started with.
func modprobeCmd(args ...string) *exec.Cmd { return kmodCmd("modprobe", args...) }

// kmodCmd runs a module tool (modprobe, insmod) by its own program if there
// is one, else as kmod under that name, else as busybox under that name.
func kmodCmd(tool string, args ...string) *exec.Cmd {
	for _, d := range []string{"/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/"} {
		if _, err := os.Stat(d + tool); err == nil {
			return exec.Command(d+tool, args...)
		}
	}
	for _, p := range []string{"/usr/bin/kmod", "/bin/kmod", "/usr/sbin/kmod", "/sbin/kmod", "/bin/busybox", "/usr/bin/busybox"} {
		if _, err := os.Stat(p); err == nil {
			return &exec.Cmd{Path: p, Args: append([]string{tool}, args...)}
		}
	}
	return exec.Command(tool, args...)
}

// loopAttach attaches a file to a free loop device and returns its path.
func loopAttach(file string) (string, error) {
	ctl, err := os.OpenFile("/dev/loop-control", os.O_RDWR, 0)
	if err != nil {
		return "", err
	}
	defer ctl.Close()
	n, _, e := syscall.Syscall(syscall.SYS_IOCTL, ctl.Fd(), 0x4C82, 0) // LOOP_CTL_GET_FREE
	if e != 0 {
		return "", e
	}
	dev := fmt.Sprintf("/dev/loop%d", n)
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var l *os.File
	for i := 0; i < 50; i++ { // the node shows up a moment after it is made
		if l, err = os.OpenFile(dev, os.O_RDWR, 0); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		return "", err
	}
	defer l.Close()
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, l.Fd(), 0x4C00, f.Fd()); e != 0 { // LOOP_SET_FD
		return "", e
	}
	return dev, nil
}

type bootConfig struct {
	IP    string `json:"ip"`    // IP/BITS for the transfer network card
	GW    string `json:"gw"`    // default gateway, may be empty
	MAC   string `json:"mac"`   // the transfer card; empty: the first card
	Port  int    `json:"port"`  // where to wait for the moving system
	Token string `json:"token"` // what the moving system must say first
	// Where the moving system waits, frozen, for its verdict (IP:PORT), and
	// the token a verdict starts with. A receiver that starts while the system
	// waits there is a receiver that started again after the move failed on
	// this machine: it tells the system to carry on where it was.
	Verdict string `json:"verdict"`
	VToken  string `json:"vtoken"`
	// A helper of a powered-off move (cold_linux.go): its role ("give" on the
	// old host, "take" on the new one), where the taker waits (IP:PORT, for
	// the giver), and the place of each disk.
	Role  string     `json:"role"`
	To    string     `json:"to"`
	Disks []coldSlot `json:"disks"`
	// a taker of a Windows moved to another hypervisor: its cards (wincarry.go)
	Windows []winCard `json:"windows,omitempty"`
	// and the disk drivers that must start with it there (winhive.go)
	WinBoot []string `json:"winboot,omitempty"`
}

// bringBack watches for the moving system waiting for a verdict, and when it
// finds it, tells it to carry on where it was. On the first start the port is
// closed (the system has not left yet) until this receiver hands over to the
// moving system's own kernel, which ends this watch with everything else; it
// can only be found open by a receiver started afresh after a failed arrival.
func bringBack(addr, token string, say func(string, ...any)) {
	tries := 0
	for {
		time.Sleep(3 * time.Second)
		c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			if tries++; tries%10 == 1 {
				say("the moving system's verdict port %s does not answer: %v", addr, err)
			}
			continue
		}
		c.SetDeadline(time.Now().Add(10 * time.Second))
		c.Write([]byte(token + " thaw\n"))
		ans := make([]byte, 16)
		n, _ := io.ReadAtLeast(c, ans, 1)
		c.Close()
		got := strings.TrimSpace(string(ans[:n]))
		if got == "TAKEN" {
			say("the moving system was still waiting at %s while this receiver started afresh: it did not arrive here, so it was told to carry on where it was", addr)
			halt()
		}
		say("asked the moving system at %s to carry on; it answered %q", addr, got)
		if got == "REFUSED" {
			return // another token: not this move's system
		}
	}
}

// bootInit is the generic receiver's first process.
func bootInit() {
	earlyMounts()
	say := func(f string, a ...any) { fmt.Printf("envboot: "+f+"\n", a...) }
	modprobe("cdrom", "sr_mod", "isofs", "ata_piix", "ahci", "virtio_pci", "virtio_scsi", "squashfs", "loop")
	time.Sleep(time.Second)
	// The CDs: the receiver itself (with the drivers bundle) and this move's settings.
	var cfg *bootConfig
	modloop, cdDir := "", ""
	for i := 0; i < 8; i++ {
		dev := fmt.Sprintf("/dev/sr%d", i)
		if _, err := os.Stat(dev); err != nil {
			continue
		}
		dir := fmt.Sprintf("/media/cd%d", i)
		os.MkdirAll(dir, 0o755)
		if err := syscall.Mount(dev, dir, "iso9660", syscall.MS_RDONLY, ""); err != nil {
			continue
		}
		if b, err := os.ReadFile(dir + "/envmove.jsn"); err == nil {
			var c bootConfig
			if json.Unmarshal(b, &c) == nil {
				cfg, cdDir = &c, dir
			}
		}
		if _, err := os.Stat(dir + "/boot/modloop"); err == nil {
			modloop = dir + "/boot/modloop"
		}
	}
	if modloop != "" {
		if dev, err := loopAttach(modloop); err == nil {
			os.MkdirAll("/.modloop", 0o755)
			if err := syscall.Mount(dev, "/.modloop", "squashfs", syscall.MS_RDONLY, ""); err == nil {
				os.RemoveAll("/lib/modules")
				os.Symlink("/.modloop/modules", "/lib/modules")
				os.RemoveAll("/lib/firmware")
				os.Symlink("/.modloop/firmware", "/lib/firmware")
			} else {
				say("the drivers bundle does not mount: %v", err)
			}
		} else {
			say("the drivers bundle cannot be attached: %v", err)
		}
	}
	// Drivers carried on the CD itself (a slim receiver), in the order they depend on each other.
	if order, err := os.ReadFile("/envmove-mods/order"); err == nil {
		for _, m := range strings.Fields(string(order)) {
			kmodCmd("insmod", "/envmove-mods/"+m).Run()
		}
		time.Sleep(time.Second)
	}
	ownDrivers()
	if cfg == nil {
		say("no settings CD (envmove.jsn); nothing to do")
		halt()
	}
	if cfg.Role == "look" {
		lookInit(cdDir) // report what this machine's devices are, twice: it never returns
	}
	if cfg.Role != "" {
		coldInit(cfg) // a helper of a powered-off move: it never returns
	}
	id, err := netFromConfig(cfg.IP, cfg.GW, cfg.MAC)
	if err != nil {
		say("network: %v", err)
		halt()
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf(":%d", cfg.Port))
	if err != nil {
		say("%v", err)
		halt()
	}
	say("waiting on %s port %d for the moving system", id, cfg.Port) // only once really listening
	if cfg.Verdict != "" && len(cfg.VToken) >= 16 {
		go bringBack(cfg.Verdict, cfg.VToken, say)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		kernel, initrd, cmdline, err := takeBoot(c, cfg.Token)
		if err != nil {
			c.Write([]byte("REFUSED\n"))
			c.Close()
			say("refused a hand-over: %v", err)
			continue
		}
		// A kernel without the driver of this machine's card would start, find no
		// card and wait for ever, with the sender waiting on it (F65, rxmods.go).
		nets, given, rest := takeNets(cmdline)
		cmdline = rest
		if why := netRefusal(cardDriver(strings.Fields(id)[0]), nets, given); why != "" {
			c.Write([]byte("REFUSED " + why + "\n"))
			c.Close()
			say("refused a hand-over: %s", why)
			continue
		}
		c.Write([]byte("TAKEN\n"))
		c.Close()
		// Every connection to the receiving kernel must carry this move's token.
		cmdline += " envmove.token=" + cfg.Token
		if !strings.Contains(cmdline, "envmove.ip=") {
			// The receiving kernel uses the same transfer card and address.
			cmdline += " envmove.ip=" + cfg.IP
			if cfg.GW != "" {
				cmdline += " envmove.gw=" + cfg.GW
			}
			if mac := cardMAC(cfg.MAC); mac != "" {
				cmdline += " envmove.mac=" + mac
			}
		}
		if rsdp := acpiRSDP(); rsdp != "" && !strings.Contains(cmdline, "acpi_rsdp=") {
			// A kernel started this way gets no firmware tables; on UEFI machines it
			// would not find ACPI by itself.
			cmdline += " acpi_rsdp=" + rsdp
		}
		here, _ := readMemmap()
		here = withLonePages(here, say)
		keep, rest := keepsFirmware(cmdline)
		cmdline = rest
		var notes []string // said by the next kernel in its answer (handed with its ACPI facts)
		if need, rest := senderRAM(cmdline); len(need) > 0 && keep {
			// F133: the system keeps this machine's ACPI; only the bottom of
			// SeaBIOS's block, below every table, may be given.
			cmdline = rest
			here, notes = withFirmwareEdgeFor(here, need, say)
		} else if len(need) > 0 {
			cmdline = rest // for this receiver only, not the next kernel's
			var acpi bool
			here, acpi = withFirmwareFor(here, need, say)
			if acpi {
				// its ACPI tables are its memory now (acpiGiven)
				var said []string
				cmdline, said = withoutACPI(cmdline)
				for _, s := range said {
					say("%s", s)
				}
			}
		}
		ln.Close()
		// Every device this kernel used is stopped and reset before the next
		// kernel takes over: a card still busy when kexec jumps can write into
		// memory the next kernel uses, and an older driver may not recover it.
		if err := letGo(nil); err != nil {
			say("letting go of the devices: %v", err)
		}
		// This machine's ACPI facts, read here where its tables are intact, for
		// the next kernel to answer the hello with (acpifacts.go): that kernel
		// may have been given the table pages as memory.
		initrds := []string{initrd}
		facts := cpioNewc(strings.TrimPrefix(handedACPIPath, "/"), 0o100644, []byte(strings.Join(acpiFacts(), "\n")+"\n"+handedNotes(notes)))
		if p := filepath.Join(filepath.Dir(initrd), "envmove-acpi.cpio"); os.WriteFile(p, facts, 0o600) == nil {
			initrds = append(initrds, p)
		} else {
			say("this machine's ACPI facts could not be handed to the next kernel; it reads its own tables")
		}
		say("starting the moving system's own kernel")
		if err := rekexec(formatMap(here), kernel, cmdline, initrds, false); err != nil {
			say("kexec: %v", err)
			for _, f := range []string{"/proc/sys/kernel/kexec_load_disabled", "/sys/kernel/security/lockdown", "/proc/sys/kernel/kexec_load_limit_reboot"} {
				b, _ := os.ReadFile(f)
				say("%s: %s", f, strings.TrimSpace(string(b)))
			}
			st, _ := os.ReadFile("/proc/self/status")
			for _, l := range strings.Split(string(st), "\n") {
				if strings.HasPrefix(l, "Cap") {
					say("%s", l)
				}
			}
			if k, err := readKmsg(); err == nil {
				lines := strings.Split(strings.TrimSpace(k), "\n")
				if len(lines) > 12 {
					lines = lines[len(lines)-12:]
				}
				for _, l := range lines {
					say("kernel: %s", l)
				}
			}
		}
		halt()
	}
}

// takeBoot reads a hand-over: ENVBOOT1, the token, then kernel, initramfs and
// command line, each with its length.
func takeBoot(c net.Conn, token string) (kernel, initrd, cmdline string, err error) {
	r := bufio.NewReaderSize(c, 1<<20)
	var magic [8]byte
	if _, err = io.ReadFull(r, magic[:]); err != nil || string(magic[:]) != "ENVBOOT1" {
		return "", "", "", errors.New("not a hand-over")
	}
	part := func(max uint64) ([]byte, error) {
		var n [8]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return nil, err
		}
		size := binary.LittleEndian.Uint64(n[:])
		if size > max {
			return nil, fmt.Errorf("a part of %d bytes is too large", size)
		}
		b := make([]byte, size)
		_, err := io.ReadFull(r, b)
		return b, err
	}
	fmt.Println("envboot: a hand-over is arriving")
	tok, err := part(256)
	if err != nil {
		return
	}
	if token == "" || subtle.ConstantTimeCompare(tok, []byte(token)) != 1 {
		return "", "", "", errors.New("wrong token")
	}
	k, err := part(256 << 20)
	if err != nil {
		return
	}
	fmt.Printf("envboot: kernel received (%d MiB)\n", len(k)>>20)
	i, err := part(2 << 30)
	if err != nil {
		return
	}
	fmt.Printf("envboot: initramfs received (%d MiB)\n", len(i)>>20)
	cl, err := part(4096)
	if err != nil {
		return
	}
	kernel, initrd = "/run/kernel", "/run/initrd"
	if err = os.WriteFile(kernel, k, 0o600); err != nil {
		return
	}
	if err = os.WriteFile(initrd, i, 0o600); err != nil {
		return
	}
	return kernel, initrd, string(cl), nil
}

// handOver sends this system's kernel and a receiver initramfs to a generic
// receiver, which starts them.
func handOver(to, token, kernel, initrd, cmdline string) error {
	c, err := net.DialTimeout("tcp", to, 10*time.Second)
	if err != nil {
		return fmt.Errorf("the generic receiver at %s does not answer: %w", to, err)
	}
	defer c.Close()
	w := bufio.NewWriterSize(c, 1<<20)
	w.WriteString("ENVBOOT1")
	put := func(b []byte) {
		var n [8]byte
		binary.LittleEndian.PutUint64(n[:], uint64(len(b)))
		w.Write(n[:])
		w.Write(b)
	}
	put([]byte(token))
	for _, f := range []string{kernel, initrd} {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		put(b)
	}
	put([]byte(cmdline))
	if err := w.Flush(); err != nil {
		return err
	}
	// The receiver answers once it has it all; a reset in between means it did not.
	c.(*net.TCPConn).CloseWrite()
	c.SetReadDeadline(time.Now().Add(60 * time.Second))
	ack, _ := bufio.NewReader(c).ReadString('\n')
	if why, ok := strings.CutPrefix(strings.TrimSpace(ack), "REFUSED "); ok {
		return handRefused(why)
	}
	if ack != "TAKEN\n" {
		return fmt.Errorf("the generic receiver did not confirm the hand-over (%q)", strings.TrimSpace(ack))
	}
	return nil
}

func acpiRSDP() string {
	b, err := os.ReadFile("/sys/firmware/efi/systab")
	if err != nil {
		// No firmware table listing: the kernel's own log names the address.
		if k, err := readKmsg(); err == nil {
			for _, line := range strings.Split(k, "\n") {
				if i := strings.Index(line, "ACPI: RSDP 0x"); i >= 0 {
					return strings.Fields(line[i+len("ACPI: RSDP "):])[0]
				}
			}
		}
		return ""
	}
	for _, key := range []string{"ACPI20=", "ACPI="} {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, key) {
				return strings.TrimPrefix(line, key)
			}
		}
	}
	return ""
}

// netFromConfig gives the card with mac (or the first card) an address.
func netFromConfig(addr, gw, mac string) (string, error) {
	var id netID
	var err error
	if id.IP, id.Mask, err = parseCIDR(addr); err != nil {
		return "", err
	}
	if gw != "" {
		copy(id.GW[:], net.ParseIP(gw).To4())
	}
	ctl, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(ctl)
	name := ""
	for i := 0; i < 100 && name == ""; i++ {
		if mac != "" {
			name = ifByMAC(ctl, strings.ToLower(mac))
		} else {
			name = ifFirst(ctl)
		}
		if name == "" {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if name == "" {
		return "", errors.New("no network card found")
	}
	if err := ifConfigure(ctl, name, id); err != nil {
		return "", fmt.Errorf("configuring %s: %w", name, err)
	}
	return name + " " + addr, nil
}

// rxInit is the first process of the moving system's own kernel on the target:
// the receiver, set up from the command line.
func rxInit() {
	earlyMounts()
	consoleToKmsg()
	a := cmdlineArgs()
	fmt.Println("envmove: receiver starting in the moving system's own kernel")
	ownDrivers()
	if ents, err := os.ReadDir("/sys/class/net"); err == nil {
		var cards []string
		for _, e := range ents {
			cards = append(cards, e.Name())
		}
		fmt.Println("envmove: network cards here:", strings.Join(cards, " "))
	}
	// Drivers carried beside the initramfs's own (the lab packs network drivers
	// this way), loaded in the order they depend on each other.
	if _, err := os.Stat("/lab/mods"); err == nil {
		for _, m := range []string{"pps_core", "ptp", "failover", "net_failover", "virtio", "virtio_ring", "virtio_pci", "virtio_net", "vmxnet3", "e1000e", "e1000"} {
			fs, _ := filepath.Glob("/lab/mods/" + m + ".ko*")
			for _, f := range fs {
				kmodCmd("insmod", f).Run()
			}
		}
		time.Sleep(2 * time.Second)
	}
	port := a["envmove.port"]
	if port == "" {
		port = "8000"
	}
	rxToken = a["envmove.token"]
	if a["envmove.ip"] != "" {
		if id, err := netFromConfig(a["envmove.ip"], a["envmove.gw"], a["envmove.mac"]); err != nil {
			fmt.Println("envmove: network:", err)
		} else {
			fmt.Println("envmove: network:", id)
		}
	}
	err := recv(":"+port, "", "", false, a["envmove.hold"] == "1")
	if err != nil && err != errSaid {
		fmt.Println("envmove:", err)
	}
	halt()
}

// consoleToKmsg sends what the receiver prints into the kernel's log, which
// every console shows. A first process prints to /dev/console, which is the
// LAST console= of the command line (tty0 for the receiver), and after the
// hand-over on an EFI VM that screen no longer changes: on 9 December 2026 a
// receiver that never came up showed nothing anywhere, while the serial port
// carried the kernel's own lines up to "Run /envmove as init process".
func consoleToKmsg() {
	k, err := os.OpenFile("/dev/kmsg", os.O_WRONLY, 0)
	if err != nil {
		return
	}
	if outputTo(k) != nil {
		k.Close()
	}
}

// heldStd keeps this program's own fd 1 and 2 once os.Stdout and os.Stderr
// point elsewhere. Dropped, the collector closes them, and the next file or
// connection opened takes their numbers: the frozen part, which is started
// with fds 0, 1 and 2 as they are, then wrote its log into the sender's
// connection and died of it (SIGPIPE) half-way through restoring (a real ESXi
// host, 9 December 2026).
var heldStd []*os.File

// outputTo sends what this program prints, line by line, to k.
func outputTo(k io.Writer) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	heldStd = append(heldStd, os.Stdout, os.Stderr)
	os.Stdout, os.Stderr = w, w
	go func() {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 4096), 1<<16)
		for sc.Scan() {
			if l := strings.TrimRight(sc.Text(), " "); l != "" {
				k.Write([]byte("<5>" + l + "\n")) // notice: shown on a console at the default level
			}
		}
	}()
	return nil
}

// halt keeps a first process alive (its end would panic the kernel) and
// leaves the console readable.
func halt() {
	for {
		time.Sleep(time.Hour)
	}
}

// asInit runs a first-process role when the kernel started this program as its first process.
func asInit() bool {
	if os.Getpid() != 1 {
		return false
	}
	os.MkdirAll("/proc", 0o755)
	syscall.Mount("proc", "/proc", "proc", 0, "")
	switch cmdlineArgs()["envmove.role"] {
	case "boot":
		bootInit()
	case "rx":
		rxInit()
	default:
		fmt.Println("envmove: started as the first process without envmove.role=boot or rx")
		halt()
	}
	return true
}

// startReceiver hands this system's own kernel and a receiver initramfs to a
// generic receiver, then waits until the receiver they start answers at to.
func startReceiver(boot, token, initrd, extra, to string, cross bool) error {
	kernel := "/boot/vmlinuz-" + release()
	if _, err := os.Stat(kernel); err != nil {
		return fmt.Errorf("this system's kernel is not at %s", kernel)
	}
	if initrd == "" {
		initrd = "/dev/shm/envmove-rx.img"
		if _, err := os.Stat("/dev/shm"); err != nil {
			initrd = "/tmp/envmove-rx.img"
		}
		fmt.Println("receiver: building a receiver initramfs for this kernel")
		t0 := time.Now()
		word, err := mkrx(initrd)
		if err != nil {
			return fmt.Errorf("%v; nothing was frozen", err)
		}
		extra += " " + word
		defer os.Remove(initrd)
		fi, _ := os.Stat(initrd)
		fmt.Printf("receiver: built (%d MiB) in %.0f s\n", fi.Size()>>20, time.Since(t0).Seconds())
	}
	host, port, err := net.SplitHostPort(to)
	if err != nil {
		return err
	}
	// no_console_suspend: what this kernel says while it hands the machine to
	// the arriving system stays on the console; otherwise a hand-over that
	// fails is silent from "Suspending console(s)" on (real ESXi hosts).
	cmdline := "rdinit=/envmove envmove.role=rx envmove.port=" + port + " console=ttyS0,115200 console=tty0 no_console_suspend " + extra
	// Between ESXi and Proxmox (-repoint), and for a system an earlier move
	// left running no ACPI program (acpiOffAlready): the generic receiver then
	// gives firmware pages the system uses as memory (firmwareFor), which is
	// right only for a system that calls none of the new machine's firmware.
	// A system that came to Proxmox from ESXi keeps ESXi's memory map, and
	// moving it on to another Proxmox cluster met the same OVMF pages its
	// first move did ("the page at 0x7de17000 cannot be taken out of use
	// here", M020c, 10 December 2026). A system that still runs its own
	// platform's ACPI program, between two hosts of one kind, goes without it,
	// as the lab proved those moves.
	if ram := lowRAM(); (cross || acpiOffAlready()) && ram != "" {
		cmdline += " envmove.sram=" + ram // the generic receiver's, so it can give firmware pages as memory
	} else if ram != "" {
		// Between two hosts of one kind, with the system still running this
		// platform's ACPI program, only the bottom of SeaBIOS's block may go,
		// below all its tables (F133, firmwareEdgeFor): a new VM with one CD
		// drive more than the VM the system started in has its memory end a
		// page lower ("the page at 0x7ffcf000 cannot be taken out of use
		// here", FI2, 11 December 2026).
		cmdline += " envmove.sram=" + ram + " envmove.keepfw=1"
	}
	_ = host
	fmt.Println("receiver: handing this system's kernel to the generic receiver at", boot)
	// The target may still be starting: try for a while before giving up. A
	// receiver whose card never answers on the transfer network is not still
	// starting: the two VMs are not on one network. That was ten minutes of
	// silence and "did not come up" (seen 9 December 2026, a test switch that
	// dropped a nested hypervisor's guest); it is said, and said early.
	t1 := time.Now()
	ip, _, _ := net.SplitHostPort(boot) // boot is "address:port"
	heard, said := false, time.Duration(0)
	for {
		err := handOver(boot, token, kernel, initrd, cmdline)
		if err == nil {
			break
		}
		heard = heard || arpSeen(ip)
		waited := time.Since(t1)
		if stop, line := handOverStop(err, heard, waited, ip); stop != nil {
			if line != "" {
				fmt.Println(line)
			}
			return stop
		}
		if waited-said >= 30*time.Second {
			said = waited
			state := "its card answers, its kernel does not yet"
			if !heard {
				state = "its card has not answered on the transfer network yet"
			}
			fmt.Printf("receiver: waiting for the target after %.0f s: %s (%v)\n", waited.Seconds(), state, err)
		}
		time.Sleep(3 * time.Second)
	}
	t0 := time.Now()
	for time.Since(t0) < 10*time.Minute {
		// A connection alone proves nothing (address translation in between may
		// accept it on the receiver's behalf): the receiver must say it is ready.
		if c, err := net.DialTimeout("tcp", to, 3*time.Second); err == nil {
			c.SetDeadline(time.Now().Add(5 * time.Second))
			c.Write(kindAndToken("ENVMOVEQ"))
			line, _ := bufio.NewReader(c).ReadString('\n')
			c.Close()
			if line == "READY\n" {
				fmt.Printf("receiver: this system's kernel answers on the target after %.0f s\n", time.Since(t0).Seconds())
				return nil
			}
		}
		time.Sleep(2 * time.Second)
	}
	// Said as the move's reason (vmmove.stopped_first): a receiver that stopped
	// on the way answers nobody, and its console is the only place that says
	// why (M021b, 10 December 2026: its kernel crashed letting go of a device).
	return errors.New("the receiver did not come up on the target within 10 minutes: it stopped or could not " +
		"start there, and only the new VM's console says where (open it during another try); nothing was frozen")
}

// cardMAC is the address of the card the settings name, or of the first card.
func cardMAC(mac string) string {
	if mac != "" {
		return strings.ToLower(mac)
	}
	ctl, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return ""
	}
	defer syscall.Close(ctl)
	if n := ifFirst(ctl); n != "" {
		return ifMAC(ctl, n)
	}
	return ""
}

// rxDrivers are the virtual disk controllers and network cards of ESXi and
// Proxmox (and a few more), so the receiving kernel can use whatever the
// target has.
var rxDrivers = []string{"vmw_pvscsi", "vmxnet3", "virtio_pci", "virtio_scsi", "virtio_blk", "virtio_net",
	"nvme", "ahci", "ata_piix", "sd_mod", "sr_mod", "e1000", "e1000e", "mptsas", "mptspi", "sym53c8xx", "megaraid_sas", "isofs"}

// rxOptional are put in the receiver initramfs when this kernel has them, and
// the move does not wait on them: msr, the device through which the receiver
// asks this machine's processor which saved registers it takes (msrs.go, F138).
var rxOptional = []string{"msr"}

// mkrx builds a receiver initramfs for this very kernel, with this system's
// own tool for it, and puts envmove into it as /envmove. It returns the
// command-line word naming the network drivers that receiver will have, and
// refuses when the tool left out a driver it was asked for (F65, rxmods.go).
func mkrx(out string) (string, error) {
	kver := release()
	base := out + ".base"
	defer os.Remove(base)
	mods := "/lib/modules/" + kver
	dep, err := os.ReadFile(mods + "/modules.dep")
	if err != nil {
		return "", fmt.Errorf("this kernel's list of modules cannot be read (%v), so its receiver's drivers cannot be chosen", err)
	}
	builtin, _ := os.ReadFile(mods + "/modules.builtin") // none listed: none built in
	files, inKernel := kernelModules(string(dep), string(builtin))
	// Only what this kernel has as files is asked for: a name the tool cannot
	// install stopped dracut 049 at that name, silently.
	add, builtIn, _ := rxPlan(rxDrivers, files, inKernel)
	// Asked for last, so that a name the tool stops at can only cost these,
	// and never checked for: the move does not depend on them.
	opt, _, _ := rxPlan(rxOptional, files, inKernel)
	ask := append(append([]string(nil), add...), opt...)
	var cmd *exec.Cmd
	var lister string
	if p, err := exec.LookPath("dracut"); err == nil {
		cmd = exec.Command(p, "--force", "--no-hostonly", "--no-hostonly-cmdline", "--no-early-microcode",
			"-m", "base kernel-modules", "--add-drivers", strings.Join(ask, " "), "--kver", kver, base)
		lister = "lsinitrd"
	} else if p, err := exec.LookPath("mkinitramfs"); err == nil {
		// The system's own settings, with every common driver and these named
		// besides: with MODULES=dep there it keeps only this machine's drivers.
		conf, err := os.MkdirTemp("", "envmove-rxconf")
		if err != nil {
			return "", err
		}
		defer os.RemoveAll(conf)
		if b, err := exec.Command("cp", "-a", "/etc/initramfs-tools/.", conf).CombinedOutput(); err != nil {
			return "", fmt.Errorf("copying /etc/initramfs-tools: %v: %s", err, strings.TrimSpace(string(b)))
		}
		os.MkdirAll(conf+"/conf.d", 0o755)
		if err := os.WriteFile(conf+"/conf.d/zz-envmove-receiver", []byte("MODULES=most\n"), 0o644); err != nil {
			return "", err
		}
		f, err := os.OpenFile(conf+"/modules", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return "", err
		}
		f.WriteString("\n" + strings.Join(ask, "\n") + "\n")
		f.Close()
		cmd = exec.Command(p, "-d", conf, "-o", base, kver)
		lister = "lsinitramfs"
	} else {
		return "", errors.New("neither dracut nor mkinitramfs is here to build a receiver initramfs")
	}
	tool := filepath.Base(cmd.Path)
	cmd.Stdout, cmd.Stderr = nil, nil
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("%s: %v: %s", tool, err, strings.TrimSpace(string(b))[max(0, len(b)-400):])
	}
	// The tool's word for it is not enough (dracut 049 said nothing): the
	// image is listed, and every driver asked for must be in it.
	listing, err := exec.Command(lister, base).Output()
	if err != nil {
		return "", fmt.Errorf("%s cannot list the receiver initramfs %s built (%v), so whether it holds the drivers the new VM needs is not known", lister, tool, err)
	}
	have := imageModules(string(listing))
	if miss := missingFrom(add, have); len(miss) > 0 {
		return "", fmt.Errorf("the receiver initramfs %s built leaves out %s, which this kernel has and the new VM may need, and %s did not say so", tool, strings.Join(miss, ", "), tool)
	}
	word := netsWord(have, builtIn)
	if word == "" {
		return "", fmt.Errorf("this kernel has no driver for any network card ESXi or Proxmox gives a VM (%s)", strings.Join(rxNetDrivers, ", "))
	}
	fmt.Printf("receiver: its network drivers: %s\n", strings.TrimPrefix(word, netsKey))
	img, err := os.ReadFile(base)
	if err != nil {
		return "", err
	}
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return "", err
	}
	// The kernel looks for the next archive only at a four-byte boundary, and
	// a compressed image ends wherever it ends: zeros in between are skipped.
	for len(img)%512 != 0 {
		img = append(img, 0)
	}
	img = append(img, cpioNewc("envmove", 0o100755, self)...)
	return word, os.WriteFile(out, img, 0o600)
}

// cardDriver is the driver of a network card, by the card's name: for a
// VirtIO card that is the VirtIO device's (virtio_net), not the PCI one's.
func cardDriver(name string) string {
	t, err := os.Readlink("/sys/class/net/" + name + "/device/driver")
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

// senderRAM takes the moving system's memory below 4 GiB out of the command
// line it handed over (envmove.sram=START-END,...), and returns the rest.
func senderRAM(cmdline string) ([]span, string) {
	var need []span
	var rest []string
	for _, f := range strings.Fields(cmdline) {
		v, ok := strings.CutPrefix(f, "envmove.sram=")
		if !ok {
			rest = append(rest, f)
			continue
		}
		for _, p := range strings.Split(v, ",") {
			var a, b uint64
			if _, err := fmt.Sscanf(p, "%x-%x", &a, &b); err == nil && b >= a {
				need = append(need, span{a, b, 1})
			}
		}
	}
	return need, strings.Join(rest, " ")
}

// lowRAM is this system's memory below 4 GiB, for the receiver's senderRAM.
func lowRAM() string {
	m, err := readMemmap()
	if err != nil {
		return ""
	}
	var parts []string
	for _, r := range m {
		if r.Type == 1 && r.Start < 1<<32 {
			parts = append(parts, fmt.Sprintf("%x-%x", r.Start, min(r.End, 1<<32-1)))
		}
	}
	s := strings.Join(parts, ",")
	if len(s) > 2000 { // the hand-over's command line holds 4096 bytes, and the rest is needed too
		return ""
	}
	return s
}

// withFirmwareFor gives the next kernel, as memory, the firmware's pages the
// moving system uses as memory (see firmwareFor) and says which; true when
// that took this machine's ACPI tables or NVS (acpiGiven).
func withFirmwareFor(m []region, need []span, say func(string, ...any)) ([]region, bool) {
	sp := make([]span, len(m))
	for i, r := range m {
		sp[i] = span{r.Start, r.End, r.Type}
	}
	_, err := os.Stat("/sys/firmware/efi") // started by UEFI, or by a BIOS (firmwareFor)
	efi := err == nil
	out, given := firmwareFor(sp, need, efi)
	for _, g := range given {
		say("memory: the firmware's %#x-%#x is given to the moving system as memory, which it is there (this firmware's ACPI and runtime services are not called by it)", g.Start, g.End)
	}
	res := make([]region, len(out))
	for i, r := range out {
		res[i] = region{r.Start, r.End, r.Kind}
	}
	return res, acpiGiven(sp, given) || biosBlockGiven(sp, given)
}

// withLonePages gives the next kernel the firmware's lone NVS pages as memory
// (see lonePages) and says which.
func withLonePages(m []region, say func(string, ...any)) []region {
	sp := make([]span, len(m))
	for i, r := range m {
		sp[i] = span{r.Start, r.End, r.Type}
	}
	out, changed := lonePages(sp)
	for _, c := range changed {
		say("memory: the firmware's page at %#x is given to the moving system as memory (its ACPI and runtime services are not called there)", c.Start)
	}
	res := make([]region, len(out))
	for i, r := range out {
		res[i] = region{r.Start, r.End, r.Kind}
	}
	return res
}
