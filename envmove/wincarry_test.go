package main

import (
	"strings"
	"testing"
)

func TestWinCarryOnAVolumeWithNoPolicy(t *testing.T) {
	p, err := winCarryFiles([]winCard{{Mac: "00:0c:29:f8:2c:10", Name: "Ethernet0"}}, nil, nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	ps := string(p.Files["Machine/Scripts/Startup/envmap-move-network.ps1"])
	if !strings.Contains(ps, "@{ Mac = '00:0C:29:F8:2C:10'; Name = 'Ethernet0'; Slot = 0 }") || strings.Contains(ps, "#CARDS#") {
		t.Fatalf("the script does not carry the card: %q", ps[:200])
	}
	if !strings.Contains(ps, "\r\n") {
		t.Fatal("the script is not written with Windows line ends")
	}
	gpt := string(p.Files["gpt.ini"])
	if gpt != "[General]\r\ngPCMachineExtensionNames=["+gpScriptsExt+"]\r\nVersion=1\r\n" {
		t.Fatalf("gpt.ini: %q", gpt)
	}
	s, _ := iniText(p.Files["Machine/Scripts/scripts.ini"])
	if !strings.Contains(s, "[Startup]\r\n0CmdLine=envmap-move-network.cmd\r\n0Parameters=") {
		t.Fatalf("scripts.ini: %q", s)
	}
	if _, ok := p.Files["gpt.ini.envmap-before"]; ok {
		t.Fatal("a file that was not there is not kept")
	}
	cmd := string(p.Files["Machine/Scripts/Startup/envmap-move-network.cmd"])
	if !strings.Contains(cmd, "ReadAllText('%~dp0envmap-move-network.ps1')") {
		t.Fatalf("the .cmd does not start the script: %q", cmd)
	}
}

// A volume whose policy already runs start-up scripts keeps them, and its
// files are kept as they were for the script to put back.
func TestWinCarryMergesSomebodysPolicy(t *testing.T) {
	gpt := []byte("[General]\r\ngPCMachineExtensionNames=[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{0F6B957D-509E-11D1-A7CC-0000F87571E3}]\r\nVersion=131075\r\ngPCUserExtensionNames=[{X}]\r\n")
	old := utf16File("\n[Startup]\n0CmdLine=theirs.cmd\n0Parameters=\n1CmdLine=more.cmd\n1Parameters=-x\n\n[Shutdown]\n0CmdLine=bye.cmd\n0Parameters=\n")
	p, err := winCarryFiles([]winCard{{Mac: "00:50:56:00:00:aa", Name: "Ethernet0"}, {Mac: "bc:24:11:00:00:bb", Slot: 19}}, gpt, old, false, false)
	if err != nil {
		t.Fatal(err)
	}
	g := string(p.Files["gpt.ini"])
	if !strings.Contains(g, "gPCMachineExtensionNames=[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{0F6B957D-509E-11D1-A7CC-0000F87571E3}]["+gpScriptsExt+"]") {
		t.Fatalf("the extensions are not kept, sorted, with the scripts one: %q", g)
	}
	// 131075 is user 2, computer 3: the computer half moves to 4
	if !strings.Contains(g, "Version=131076\r\n") || !strings.Contains(g, "gPCUserExtensionNames=[{X}]") {
		t.Fatalf("the version or the user half: %q", g)
	}
	s, _ := iniText(p.Files["Machine/Scripts/scripts.ini"])
	want := "[Startup]\r\n0CmdLine=theirs.cmd\r\n0Parameters=\r\n1CmdLine=more.cmd\r\n1Parameters=-x\r\n2CmdLine=envmap-move-network.cmd\r\n2Parameters=\r\n\r\n[Shutdown]\r\n0CmdLine=bye.cmd"
	if !strings.Contains(s, want) {
		t.Fatalf("scripts.ini: %q", s)
	}
	if string(p.Files["gpt.ini.envmap-before"]) != string(gpt) || string(p.Files["Machine/Scripts/scripts.ini.envmap-before"]) != string(old) {
		t.Fatal("the files found are not kept as they were")
	}
	ps := string(p.Files["Machine/Scripts/Startup/envmap-move-network.ps1"])
	if !strings.Contains(ps, "@{ Mac = '00:50:56:00:00:AA'; Name = 'Ethernet0'; Slot = 0 }") ||
		!strings.Contains(ps, "@{ Mac = 'BC:24:11:00:00:BB'; Name = ''; Slot = 19 }") {
		t.Fatal("every card is in the script")
	}
	// a second run of the helper registers it once
	again, _ := scriptsMerge(p.Files["Machine/Scripts/scripts.ini"])
	if a, _ := iniText(again); strings.Count(a, "envmap-move-network.cmd") != 1 {
		t.Fatalf("registered twice: %q", a)
	}
}

func TestWinCarryOddPolicyFiles(t *testing.T) {
	// a gpt.ini with no extension list and no [General]; an ANSI scripts.ini with no [Startup]
	g, err := gptMerge([]byte("Version=7\r\n"))
	if err != nil || string(g) != "[General]\r\ngPCMachineExtensionNames=["+gpScriptsExt+"]\r\nVersion=8\r\n" {
		t.Fatalf("%q %v", g, err)
	}
	if _, err := gptMerge([]byte("[General]\r\nVersion=x\r\n")); err == nil {
		t.Fatal("a version that is not a number is refused, not guessed")
	}
	s, err := scriptsMerge([]byte("[Logon]\r\n0CmdLine=a.cmd\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if txt, _ := iniText(s); !strings.Contains(txt, "[Logon]\r\n0CmdLine=a.cmd\r\n\r\n[Startup]\r\n0CmdLine=envmap-move-network.cmd") {
		t.Fatalf("%q", txt)
	}
	if _, err := winCarryFiles(nil, nil, nil, false, false); err == nil {
		t.Fatal("nothing to carry is refused")
	}
	// a name with a quote cannot end the PowerShell string
	p, _ := winCarryFiles([]winCard{{Mac: "aa:bb:cc:dd:ee:ff", Name: "O'Neil LAN"}}, nil, nil, false, false)
	if !strings.Contains(string(p.Files["Machine/Scripts/Startup/envmap-move-network.ps1"]), "Name = 'O''Neil LAN'") {
		t.Fatal("a quote in a card's name is doubled")
	}
}

// Moved again before it was ever started: the policy files found are
// EnvMap's own and the person's are already kept. They stay kept.
func TestWinCarryAMoveBeforeTheScriptRan(t *testing.T) {
	theirs := []byte("[General]\r\nVersion=5\r\n")
	first, err := winCarryFiles([]winCard{{Mac: "00:0c:29:00:00:01"}}, theirs, nil, false, false)
	if err != nil {
		t.Fatal(err)
	}
	again, err := winCarryFiles([]winCard{{Mac: "00:0c:29:00:00:01"}}, first.Files["gpt.ini"], first.Files["Machine/Scripts/scripts.ini"], true, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := again.Files["gpt.ini.envmap-before"]; ok {
		t.Fatal("the person's gpt.ini, kept by the first move, would be replaced by EnvMap's own")
	}
	if !strings.Contains(string(again.Files["gpt.ini"]), "Version=7") {
		t.Fatalf("the version moves on: %q", again.Files["gpt.ini"])
	}
	if s, _ := iniText(again.Files["Machine/Scripts/scripts.ini"]); strings.Count(s, "envmap-move-network.cmd") != 1 {
		t.Fatalf("registered once: %q", s)
	}
	if _, err := winCarryFiles([]winCard{{Mac: "not one"}}, nil, nil, false, false); err == nil {
		t.Fatal("an address that is not one is refused")
	}
}

// A Windows powered off without shutting down: the note says what it will do
// on the new host, and every way to have the rest done.
func TestWinUnclosedSaysWhatHappensAndTheWayOut(t *testing.T) {
	cards := []winCard{{Mac: "00:0c:29:f8:2c:10", Name: "Ethernet0"}}
	why := "its journal is still open (Windows did not close the volume)"
	for _, c := range []struct {
		name      string
		boot      []string
		cards     []winCard
		look      bootLook
		want, not []string
	}{
		{"driver already starts", []string{"storahci"}, cards, bootLook{state: "starts"},
			[]string{"nothing was written", "sda2", "powered off without shutting down", "(storahci) already starts with it",
				"network settings were not carried", "delete the new VM", "shut it down from Windows", "shutdown /s /t 0",
				"set the network settings on the new VM's console"}, nil},
		{"driver needed", []string{"storahci"}, cards, bootLook{state: "needs"},
			[]string{"(storahci) does not start with it", "INACCESSIBLE_BOOT_DEVICE", "move it again"},
			[]string{"console"}}, // it does not start there: no console to set anything on
		{"no such driver", []string{"storahci"}, nil, bootLook{state: "missing", why: "storahci"},
			[]string{"It has no storahci driver", "INACCESSIBLE_BOOT_DEVICE"}, []string{"network", "console"}},
		{"registry unread", []string{"storahci"}, cards, bootLook{why: "not a Windows registry file"},
			[]string{"could not be read (not a Windows registry file)"}, []string{"console"}},
		{"cards only", nil, cards, bootLook{},
			[]string{"network settings were not carried", "console"}, []string{"driver"}},
	} {
		got := winUnclosed("sda2", why, c.boot, c.cards, c.look)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: no %q in %q", c.name, w, got)
			}
		}
		for _, w := range c.not {
			if strings.Contains(got, w) {
				t.Errorf("%s: %q in %q", c.name, w, got)
			}
		}
	}
}
