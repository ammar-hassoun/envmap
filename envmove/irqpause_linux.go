//go:build linux

package main

import (
	"fmt"
	"strings"
	"sync"
	"syscall"
	"time"
)

// irqSettle is how long the move waits once irqbalance is held still: an
// interrupt it moved a moment before is cleaned up at its next delivery,
// within microseconds on a working card.
const irqSettle = time.Second

// pauseIRQBalance holds every irqbalance still (irqBalancers) and returns
// what lets them run again, once however often it is called.
func pauseIRQBalance() func() {
	var held []int
	for _, pid := range irqBalancers("/proc") {
		if syscall.Kill(pid, syscall.SIGSTOP) == nil {
			held = append(held, pid)
		}
	}
	if len(held) == 0 {
		return func() {}
	}
	fmt.Printf("devices: irqbalance (process %s) is held still while the devices are let go of: an interrupt it "+
		"moves to another processor at that moment can stop an older kernel when the freeze takes a processor down\n",
		pids(held))
	time.Sleep(irqSettle)
	var once sync.Once
	return func() {
		once.Do(func() {
			for _, pid := range held {
				syscall.Kill(pid, syscall.SIGCONT)
			}
			fmt.Printf("devices: irqbalance (process %s) runs again\n", pids(held))
		})
	}
}

// continueIRQBalance lets every irqbalance run again: the helper's way back
// when this program ended before the freeze (comeback.go).
func continueIRQBalance() {
	for _, pid := range irqBalancers("/proc") {
		syscall.Kill(pid, syscall.SIGCONT)
	}
}

func pids(p []int) string {
	s := make([]string, len(p))
	for i, n := range p {
		s[i] = fmt.Sprint(n)
	}
	return strings.Join(s, ", ")
}
