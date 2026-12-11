//go:build windows

package main

import (
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/term"
)

// enableVT turns on the console's own escape-sequence handling, so colours
// and a remote program's screen drawing work in the classic console as well
// as in Windows Terminal (Windows 10 1607 and later).
func enableVT() {
	for _, f := range []*os.File{os.Stdout, os.Stderr} {
		h := windows.Handle(f.Fd())
		var mode uint32
		if windows.GetConsoleMode(h, &mode) == nil {
			_ = windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
		}
	}
}

// watchResize polls: the Windows console has no SIGWINCH.
func watchResize(stop <-chan struct{}, fn func()) {
	go func() {
		w, h, _ := term.GetSize(int(os.Stdout.Fd()))
		t := time.NewTicker(400 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				nw, nh, err := term.GetSize(int(os.Stdout.Fd()))
				if err == nil && (nw != w || nh != h) {
					w, h = nw, nh
					fn()
				}
			}
		}
	}()
}

func openBrowser(u string) error {
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
}

var interruptSignals = []os.Signal{os.Interrupt}
