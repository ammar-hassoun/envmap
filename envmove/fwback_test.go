package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestFirewallRulesTakenAway(t *testing.T) {
	old := fwUndo
	defer func() { fwUndo = old }()
	fwUndo = filepath.Join(t.TempDir(), "envmove.fw")

	var ran []string
	run := func(fail string) runner {
		return func(name string, args ...string) (string, error) {
			ran = append(ran, name+" "+strings.Join(args, " "))
			if fail != "" && strings.Contains(strings.Join(args, " "), fail) {
				return "iptables: Bad rule (does a matching rule exist in that chain?).\n", errors.New("exit status 1")
			}
			return "", nil
		}
	}

	if got := fwBack(run("")); got != nil || len(ran) != 0 {
		t.Fatalf("no undo list: said %q, ran %q", got, ran)
	}

	undo := "iptables -D INPUT -i eth0 -j ACCEPT 2>/dev/null\n" +
		"iptables -D INPUT -s 169.254.87.70/32 -d 169.254.87.69/32 -j ACCEPT 2>/dev/null\n\n" +
		"nft delete rule inet firewalld filter_INPUT handle 273 2>/dev/null\n"
	os.WriteFile(fwUndo, []byte(undo), 0o600)
	got := fwBack(run(""))
	if len(ran) != 3 || ran[0] != "sh -c iptables -D INPUT -i eth0 -j ACCEPT 2>/dev/null" ||
		ran[2] != "sh -c nft delete rule inet firewalld filter_INPUT handle 273 2>/dev/null" {
		t.Errorf("each undo line is run on its own: %q", ran)
	}
	if len(got) != 1 || !strings.Contains(got[0], "the 3 rule(s) the move added for its transfer card taken out") {
		t.Errorf("said %q", got)
	}
	if _, err := os.Stat(fwUndo); err == nil {
		t.Error("the undo list stays after it ran, and would run again")
	}

	ran = nil
	os.WriteFile(fwUndo, []byte(undo), 0o600)
	got = fwBack(run("-s 169.254.87.70"))
	if len(ran) != 3 {
		t.Errorf("a failed line stops the rest: %q", ran)
	}
	if len(got) != 1 || !strings.Contains(got[0], "1 of the 3 rule(s)") || !strings.Contains(got[0], "could not be taken out") ||
		!strings.Contains(got[0], "-s 169.254.87.70/32") || !strings.Contains(got[0], "Bad rule") {
		t.Errorf("a rule left in place is not said, with which: %q", got)
	}

	// what it says reaches the move's log, on ESXi without a sign-in too (hostlog.go)
	if !arrivalKinds.MatchString(got[0]) {
		t.Errorf("the move's log does not carry %q", got[0])
	}

	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`func send\([^)]*\) error \{\n\s*// [^\n]*\n\s*defer func\(\) \{\s+for _, l := range fwBack\(sysRun\) \{\s+fmt\.Println\(l\)`).Match(b) {
		t.Error("send does not take the move's firewall rules away as its last step, on every way out")
	}

	// and the portal's list agrees. The image builds the engine with nothing
	// beside it, so there this half has nothing to read (0.7.89 failed there).
	py, err := os.ReadFile("../app/vmmove.py")
	if errors.Is(err, os.ErrNotExist) {
		t.Log("app/vmmove.py is not beside the engine here")
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ARRIVAL_LINES = "([^"]*)"`).FindSubmatch(py)
	if m == nil || string(m[1]) != arrivalKinds.String() {
		t.Errorf("vmmove.ARRIVAL_LINES %q and arrivalKinds %q differ", m, arrivalKinds.String())
	}
}
