//go:build linux

package main

import "testing"

// The sender's low memory rides on the hand-over's command line and is taken
// off again before the next kernel sees it.
func TestSenderRAM(t *testing.T) {
	cl := "rdinit=/envmove envmove.role=rx envmove.sram=0-9ffff,100000-7fffffff envmove.port=8100 console=ttyS0"
	need, rest := senderRAM(cl)
	if len(need) != 2 || need[0] != (span{0, 0x9ffff, 1}) || need[1] != (span{0x100000, 0x7fffffff, 1}) {
		t.Errorf("parsed %v", need)
	}
	if rest != "rdinit=/envmove envmove.role=rx envmove.port=8100 console=ttyS0" {
		t.Errorf("the rest of the command line: %q", rest)
	}
	if need, rest := senderRAM("rdinit=/envmove quiet"); len(need) != 0 || rest != "rdinit=/envmove quiet" {
		t.Error("no list, nothing taken")
	}
	if need, _ := senderRAM("envmove.sram=zz-1,5-3"); len(need) != 0 {
		t.Error("nonsense is not memory")
	}
}
