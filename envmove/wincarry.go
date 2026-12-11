package main

// A Windows moved powered off to the other hypervisor keeps its disk but
// not its network cards: Windows sees each card there as a new device, and
// a static address stays with the card that is gone (10 December 2026:
// Windows Server 2025 from ESXi to Proxmox came up on 169.254.x.x, off the
// network). The helper on the new host, once the copy is confirmed, leaves
// Windows a one-time start-up script (wincarry.ps1) through Windows' own
// local Group Policy: the script, a .cmd that starts it, and the two files
// that register it (gpt.ini, scripts.ini). At the first start the script
// puts each gone card's settings on the card with the same address (the move
// keeps every card's address) and takes all of it away again.
//
// Only files: nothing in Windows' registry is written from here. The two
// policy files may already hold somebody's own policy, so they are merged,
// and the versions found are kept beside them for the script to put back.

import (
	_ "embed"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

//go:embed wincarry.ps1
var winCarryScript string

const (
	winCarryName = "envmap-move-network"
	// Group Policy's Scripts extension, and the tool that edits it: a
	// gpt.ini that does not name them is not read for start-up scripts
	gpScriptsExt = "{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}"
)

// winCard is one of the VM's cards as EnvMap knows it: the address it keeps
// on the new host, the name the old host's firmware gave it (VMware's
// "Ethernet0" for ethernet0; empty when not known) and Proxmox's slot for it
// (18 to 23 for net0 to net5; 0 when not known). The script pairs the cards
// that are gone with these, from the surest evidence down, and never guesses.
type winCard struct {
	Mac  string `json:"mac"`
	Name string `json:"name,omitempty"`
	Slot int    `json:"slot,omitempty"`
}

// winCarryPlan is what goes on the Windows volume, by path under
// Windows/System32/GroupPolicy: the four files, and the policy files found
// there kept as NAME.envmap-before for the script to put back.
type winCarryPlan struct {
	Files map[string][]byte
}

var psQuote = strings.NewReplacer("'", "''")

// winCarryFiles: gpt and scripts are the files found (nil when there were
// none). kept says a NAME.envmap-before is there already: a move whose
// script never ran (the VM was moved again before it was started), so the
// file found is EnvMap's own and the one kept is the person's.
func winCarryFiles(cards []winCard, gpt, scripts []byte, keptGpt, keptScripts bool) (winCarryPlan, error) {
	if len(cards) == 0 {
		return winCarryPlan{}, fmt.Errorf("no cards to carry")
	}
	var lines []string
	for _, c := range cards {
		if len(strings.Map(func(r rune) rune {
			if strings.ContainsRune("0123456789abcdefABCDEF", r) {
				return r
			}
			return -1
		}, c.Mac)) != 12 {
			return winCarryPlan{}, fmt.Errorf("a card's address is not one: %q", c.Mac)
		}
		lines = append(lines, fmt.Sprintf("    @{ Mac = '%s'; Name = '%s'; Slot = %d }",
			psQuote.Replace(strings.ToUpper(c.Mac)), psQuote.Replace(c.Name), c.Slot))
	}
	if !strings.Contains(winCarryScript, "#CARDS#") {
		return winCarryPlan{}, fmt.Errorf("the carry script has no place for the cards")
	}
	ps := strings.Replace(winCarryScript, "#CARDS#", strings.Join(lines, "\n"), 1)
	files := map[string][]byte{
		"Machine/Scripts/Startup/" + winCarryName + ".ps1": crlf(ps),
		"Machine/Scripts/Startup/" + winCarryName + ".cmd": crlf("@echo off\n" +
			"rem EnvMap Move: carries this system's network settings to its cards here, once.\n" +
			"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command " +
			"\"iex ([IO.File]::ReadAllText('%~dp0" + winCarryName + ".ps1'))\"\n"),
	}
	g, err := gptMerge(gpt)
	if err != nil {
		return winCarryPlan{}, err
	}
	files["gpt.ini"] = g
	s, err := scriptsMerge(scripts)
	if err != nil {
		return winCarryPlan{}, err
	}
	files["Machine/Scripts/scripts.ini"] = s
	if gpt != nil && !keptGpt {
		files["gpt.ini.envmap-before"] = gpt
	}
	if scripts != nil && !keptScripts {
		files["Machine/Scripts/scripts.ini.envmap-before"] = scripts
	}
	return winCarryPlan{Files: files}, nil
}

func crlf(s string) []byte {
	return []byte(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n"))
}

var gptExtRe = regexp.MustCompile(`\[[^\]]*\]`)

// gptMerge names the Scripts extension in gPCMachineExtensionNames (Group
// Policy keeps that list sorted) and raises the computer half of Version (its
// low 16 bits): Windows reads the policy again only when the version moved.
func gptMerge(old []byte) ([]byte, error) {
	if old == nil {
		return crlf("[General]\ngPCMachineExtensionNames=[" + gpScriptsExt + "]\nVersion=1\n"), nil
	}
	text := strings.ReplaceAll(string(old), "\r\n", "\n")
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	sawExt, sawVer := false, false
	for i, l := range lines {
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "gpcmachineextensionnames":
			sawExt = true
			blocks := gptExtRe.FindAllString(v, -1)
			has := false
			for _, b := range blocks {
				if strings.EqualFold(b, "["+gpScriptsExt+"]") {
					has = true
				}
			}
			if !has {
				blocks = append(blocks, "["+gpScriptsExt+"]")
			}
			sort.Slice(blocks, func(a, b int) bool { return strings.ToUpper(blocks[a]) < strings.ToUpper(blocks[b]) })
			lines[i] = k + "=" + strings.Join(blocks, "")
		case "version":
			sawVer = true
			n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
			if err != nil {
				return nil, fmt.Errorf("gpt.ini: Version %q is not a number", strings.TrimSpace(v))
			}
			user, comp := n>>16, n&0xFFFF
			if comp == 0xFFFF {
				comp = 0
			}
			lines[i] = k + "=" + strconv.FormatUint(user<<16|(comp+1), 10)
		}
	}
	general := -1
	for i, l := range lines {
		if strings.EqualFold(strings.TrimSpace(l), "[General]") {
			general = i
		}
	}
	if general < 0 {
		lines = append([]string{"[General]"}, lines...)
		general = 0
	}
	var add []string
	if !sawExt {
		add = append(add, "gPCMachineExtensionNames=["+gpScriptsExt+"]")
	}
	if !sawVer {
		add = append(add, "Version=1")
	}
	lines = append(lines[:general+1], append(add, lines[general+1:]...)...)
	return crlf(strings.Join(lines, "\n") + "\n"), nil
}

// scriptsMerge adds the script under [Startup] with the next free number.
// Windows writes this file in UTF-16 with a byte-order mark, and reads ANSI.
func scriptsMerge(old []byte) ([]byte, error) {
	text := ""
	if old != nil {
		var err error
		if text, err = iniText(old); err != nil {
			return nil, err
		}
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if strings.Contains(strings.ToLower(text), strings.ToLower(winCarryName+".cmd")) {
		return utf16File(text), nil // already there: a second helper run adds nothing
	}
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	start, end := -1, len(lines)
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") {
			if start >= 0 && i > start {
				end = i
				break
			}
			if strings.EqualFold(t, "[Startup]") {
				start = i
			}
		}
	}
	entry := func(n int) []string {
		return []string{fmt.Sprintf("%dCmdLine=%s.cmd", n, winCarryName), fmt.Sprintf("%dParameters=", n)}
	}
	if start < 0 {
		if len(lines) == 1 && lines[0] == "" {
			lines = nil
		}
		lines = append(append(lines, "", "[Startup]"), entry(0)...)
		return utf16File(strings.Join(lines, "\n") + "\n"), nil
	}
	next := 0
	numRe := regexp.MustCompile(`^(\d+)(?i:cmdline)\s*=`)
	for _, l := range lines[start+1 : end] {
		if m := numRe.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			if n, _ := strconv.Atoi(m[1]); n >= next {
				next = n + 1
			}
		}
	}
	at := end
	for at > start+1 && strings.TrimSpace(lines[at-1]) == "" {
		at--
	}
	lines = append(lines[:at], append(entry(next), lines[at:]...)...)
	return utf16File(strings.Join(lines, "\n") + "\n"), nil
}

// iniText reads an .ini Windows wrote: UTF-16 with a byte-order mark, or ANSI.
func iniText(b []byte) (string, error) {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b = b[2:]
		if len(b)%2 != 0 {
			return "", fmt.Errorf("scripts.ini: an odd number of bytes in UTF-16")
		}
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		return string(utf16.Decode(u)), nil
	}
	if len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF {
		return "", fmt.Errorf("scripts.ini: big-endian UTF-16, which Windows does not write")
	}
	return strings.TrimPrefix(string(b), "\xef\xbb\xbf"), nil
}

func utf16File(s string) []byte {
	u := utf16.Encode([]rune(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")))
	out := []byte{0xFF, 0xFE}
	for _, c := range u {
		out = append(out, byte(c), byte(c>>8))
	}
	return out
}

// bootLook is what a Windows nothing is written in will do with its disk
// driver: "starts", "needs" (it stops with INACCESSIBLE_BOOT_DEVICE),
// "missing" (it has no such driver) or "" (could not be read, why says why).
type bootLook struct{ state, why string }

// winUnclosed is the note for a Windows that did not close its volume.
func winUnclosed(part, why string, boot []string, cards []winCard, look bootLook) string {
	s := "Windows: nothing was written in it, because " + why + " on " + part + ": it was powered off without " +
		"shutting down from Windows. It replays that journal at its next start, and writing before then can damage " +
		"the volume"
	if len(boot) > 0 {
		svc := strings.Join(boot, ", ")
		switch look.state {
		case "starts":
			s += ". Its disk driver (" + svc + ") already starts with it, so it starts on the new host"
		case "needs":
			s += ". Its disk driver (" + svc + ") does not start with it, so on the new host it stops at its first " +
				"start with INACCESSIBLE_BOOT_DEVICE"
		case "missing":
			s += ". It has no " + look.why + " driver, which its disk on the new host needs, so it stops there at " +
				"its first start with INACCESSIBLE_BOOT_DEVICE"
		default:
			s += ". Whether its disk driver (" + svc + ") starts with it could not be read (" + look.why + ")"
		}
	}
	if len(cards) > 0 {
		s += ". Its network settings were not carried"
	}
	s += ". To have it all done: delete the new VM, give the old one its name back, start it on its host, shut it " +
		"down from Windows (Start, then Shut down; or shutdown /s /t 0) and move it again"
	if len(cards) > 0 && (len(boot) == 0 || look.state == "starts") {
		s += "; or set the network settings on the new VM's console after it starts"
	}
	return s
}
