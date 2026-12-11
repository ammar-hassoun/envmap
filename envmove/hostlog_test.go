package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// M022a: on ESXi, without a sign-in in the guest, the arrival's lines reach
// EnvMap through the VM's own log.
func TestArrivalToHostLog(t *testing.T) {
	log := "starting\nreceiver: network: the moving system's verdict port answers from here\nkdump: rebuilt\n" +
		"ARRIVED: thawed and running here\nnetwork: ens18 announced to the system again\n" +
		"NOTE network: ens18 is still without 10.0.0.5/24 after the move\n"
	got := arrivalLines(log)
	if len(got) != 4 || got[1] != "ARRIVED: thawed and running here" || !strings.HasPrefix(got[3], "NOTE network:") {
		t.Errorf("picked %q", got)
	}
	var many []string
	for i := 0; i < 50; i++ {
		many = append(many, "network: line")
	}
	if len(arrivalLines(strings.Join(many, "\n"))) != 40 {
		t.Error("not the last 40")
	}
	var ran []string
	run := func(name string, args ...string) (string, error) {
		ran = append(ran, name+"|"+strings.Join(args, "|"))
		return "", nil
	}
	if n := toHostLog([]string{"ARRIVED: thawed and running here", strings.Repeat("x", 2000)}, run); n != 2 {
		t.Errorf("%d lines went", n)
	}
	if ran[0] != "vmware-rpctool|log envmove: ARRIVED: thawed and running here" || len(ran[1]) > 940 {
		t.Errorf("the calls were %q", ran)
	}
	b, err := os.ReadFile("snap.go")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`<-cardsBack\n\tarrivalToHost\(\)[^\n]*\n\}`).Match(b) {
		t.Error("afterArrival does not copy the lines to the host's log last")
	}
}
