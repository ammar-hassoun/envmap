package main

// The stretch between stopping VMware Tools and the freeze (F91, 10
// December 2026).
//
// On ESXi, EnvMap hears the guest only through VMware Tools, and the move
// stops them just before it freezes the system (quietVMCI). So when the tools
// go quiet, EnvMap calls the VM frozen. On CentOS 7 (M025d) a call in that
// stretch never returned (the display driver waited for a lock, F90): the
// system ran on with no tools, the new VM's receiver waited, and after 15
// minutes the move asked a person to "keep it on the new VM", which powers off
// the old copy, the only copy that ran. Nothing had moved.
//
// So the stretch is watched. If the freeze is not reached in stallLimit, the
// tools come back and the engine says, in its log and in the VM's own log on
// the host, which step did not return and that nothing was frozen; EnvMap then
// reads the VM answering where it was and undoes the move. The engine never
// freezes after that, even if the step returns later.

import (
	"fmt"
	"sync"
	"time"
)

const stallLimit = 5 * time.Minute

type stallGuard struct {
	mu      sync.Mutex
	step    string
	reached bool
	stalled string
	timer   interface{ Stop() bool }
	back    func()
	say     func(string)
	limit   time.Duration
	tools   bool   // VMware Tools were stopped for the move, and come back with back
	to      string // this move's receiver, which tells its line from an older move's in the VM's log
}

// guardFreeze starts watching. back gives the tools back (once: it is also
// the move's own deferred give-back); say writes a line where EnvMap reads it.
func guardFreeze(limit time.Duration, to string, tools bool, back func(), say func(string),
	after func(time.Duration, func()) interface{ Stop() bool }) *stallGuard {
	g := &stallGuard{step: "the steps before the freeze", back: back, say: say, limit: limit, tools: tools, to: to}
	g.timer = after(limit, g.fire)
	return g
}

// at names the step that runs now.
func (g *stallGuard) at(step string) {
	g.mu.Lock()
	g.step = step
	g.mu.Unlock()
}

// freezeNow is asked just before the system is frozen: an error once the
// guard has given up, and then nothing may be frozen.
func (g *stallGuard) freezeNow() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stalled != "" {
		return fmt.Errorf("%s", g.stalled)
	}
	g.reached = true
	g.timer.Stop()
	return nil
}

func (g *stallGuard) fire() {
	g.mu.Lock()
	if g.reached || g.stalled != "" {
		g.mu.Unlock()
		return
	}
	back := "nothing more is done"
	if g.tools {
		back = "VMware Tools run again"
	}
	g.stalled = fmt.Sprintf("the move stopped before anything was frozen: %s did not return in %s, so %s "+
		"and the system carries on where it was", g.step, g.limit, back)
	why := g.stalled
	step := g.step
	g.mu.Unlock()
	g.back()
	hint := ""
	if step == stepDisplay {
		hint = " VMware's display driver did not answer when its screen was switched off."
	}
	g.say("STALLED (to " + g.to + "): " + why + "." + hint + " The call is inside the kernel and cannot be stopped: until the " +
		"system restarts, this program stays, and EnvMap will not start another move of it")
}

// The step names the move reports (snap.go).
const (
	stepKVM     = "unloading KVM"
	stepCPUs    = "bringing every processor online"
	stepDisplay = "switching VMware's screen off"
	stepConsole = "taking the text console off the screen"
	stepMemory  = "making room in memory for the image"
	stepLetGo   = "letting go of the devices"
	stepHandOff = "handing over to the frozen part"
)

// onceFunc runs f once, whoever calls first.
func onceFunc(f func()) func() {
	var o sync.Once
	return func() { o.Do(f) }
}

// realAfter is time.AfterFunc for guardFreeze.
func realAfter(d time.Duration, f func()) interface{ Stop() bool } { return time.AfterFunc(d, f) }
