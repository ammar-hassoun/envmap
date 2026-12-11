//go:build !windows

package main

import (
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
)

func enableVT() {}

// watchResize calls fn whenever the terminal changes size, until stop closes.
func watchResize(stop <-chan struct{}, fn func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGWINCH)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-stop:
				return
			case <-ch:
				fn()
			}
		}
	}()
}

func openBrowser(u string) error {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	}
	cmd := exec.Command(name, u)
	cmd.Stdout, cmd.Stderr = nil, nil
	return cmd.Start()
}

// interruptSignals are the ones that end emsh politely (the terminal is put
// back and the session closed) when the terminal is not in raw mode.
var interruptSignals = []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP}
