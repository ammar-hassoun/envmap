package main

// The QEMU guest agent's port, answered for a system that has no agent once
// it has arrived on Proxmox.
//
// Found on 10 December 2026 (M015d, AlmaLinux 8.9, ESXi to Proxmox): the
// system arrived and ran, and its network worked, but EnvMap sees an arrival
// on Proxmox only through that agent, and this system had never had one. The
// move ended "stuck", for a person to find the system on the new VM's
// console, every time. The stand-in answers the least that lets EnvMap see
// the move end: a ping, what it is (and whether the engine still runs), and
// a read of the engine's own log. No command runs and no other file opens:
// a system its owner kept without an agent does not get one from a move.
// It lets go of the port once that log has been read through, or after
// standInFor, whichever is first; after that the VM is as it was.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const (
	standInVersion = "envmove-standin"
	standInFor     = 30 * time.Minute
	// standInGrace: after the log is read through, the time left to EnvMap's
	// own last steps before the port goes back to nobody
	standInGrace = 10 * time.Second
	// standInChunk: the most one read hands back (qemu-ga's own limit is far
	// larger; Proxmox reads in pieces until the end anyway)
	standInChunk = 1 << 20
)

// standIn is the stand-in's state. log is the one file it opens; engine says
// whether the engine that started it still runs; stop powers the system down
// or restarts it, as qemu-ga's guest-shutdown does.
type standIn struct {
	log    string
	engine func() bool
	stop   func(mode string) error
	open   map[int64]*standInFile
	next   int64
	// readOut: the log was read to its end and closed
	readOut bool
}

type standInFile struct {
	f   io.ReadCloser
	eof bool
}

func newStandIn(log string, engine func() bool, stop func(string) error) *standIn {
	return &standIn{log: log, engine: engine, stop: stop, open: map[int64]*standInFile{}, next: 1000}
}

// standInCommands is what guest-info names. guest-shutdown sends no answer,
// as with qemu-ga.
var standInCommands = []string{"guest-sync-delimited", "guest-sync", "guest-ping", "guest-info",
	"guest-file-open", "guest-file-read", "guest-file-close", "guest-shutdown"}

// answer takes one request line and returns the reply ("" for none) and
// whether it starts with the 0xFF mark guest-sync-delimited asks for.
func (s *standIn) answer(line string) (string, bool) {
	var req struct {
		Execute   string `json:"execute"`
		Arguments struct {
			ID     json.Number `json:"id"`
			Path   string      `json:"path"`
			Mode   string      `json:"mode"`
			Handle json.Number `json:"handle"`
			Count  json.Number `json:"count"`
		} `json:"arguments"`
	}
	line = strings.TrimSpace(strings.ReplaceAll(line, "\xff", ""))
	if line == "" {
		return "", false
	}
	ret := func(v any) (string, bool) {
		b, _ := json.Marshal(map[string]any{"return": v})
		return string(b), false
	}
	fail := func(class, desc string) (string, bool) {
		b, _ := json.Marshal(map[string]any{"error": map[string]string{"class": class, "desc": desc}})
		return string(b), false
	}
	if json.Unmarshal([]byte(line), &req) != nil {
		return fail("GenericError", "not JSON")
	}
	switch req.Execute {
	case "guest-sync-delimited", "guest-sync":
		id, _ := req.Arguments.ID.Int64()
		b, _ := json.Marshal(map[string]any{"return": id})
		return string(b), req.Execute == "guest-sync-delimited"
	case "guest-ping":
		return ret(map[string]any{})
	case "guest-info":
		var cmds []map[string]any
		for _, c := range standInCommands {
			cmds = append(cmds, map[string]any{"name": c, "enabled": true, "success-response": c != "guest-shutdown"})
		}
		eng := "ended"
		if s.engine != nil && s.engine() {
			eng = "running"
		}
		return ret(map[string]any{"version": standInVersion, "supported_commands": cmds, "envmove-engine": eng})
	case "guest-file-open":
		if s.log == "" || req.Arguments.Path != s.log || (req.Arguments.Mode != "" && req.Arguments.Mode != "r") {
			return fail("GenericError", "this system has no QEMU guest agent: EnvMap Move answers in its place "+
				"while its move ends, and reads only its own log")
		}
		f, err := os.Open(s.log)
		if err != nil {
			return fail("GenericError", err.Error())
		}
		s.next++
		s.open[s.next] = &standInFile{f: f}
		return ret(s.next)
	case "guest-file-read":
		h, _ := req.Arguments.Handle.Int64()
		o := s.open[h]
		if o == nil {
			return fail("GenericError", "no such handle")
		}
		n, _ := req.Arguments.Count.Int64()
		if n <= 0 {
			n = 4096
		}
		if n > standInChunk {
			n = standInChunk
		}
		buf := make([]byte, n)
		got, err := io.ReadFull(o.f, buf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return fail("GenericError", err.Error())
		}
		o.eof = got < len(buf)
		return ret(map[string]any{"count": got, "buf-b64": base64.StdEncoding.EncodeToString(buf[:got]), "eof": o.eof})
	case "guest-file-close":
		h, _ := req.Arguments.Handle.Int64()
		o := s.open[h]
		if o == nil {
			return fail("GenericError", "no such handle")
		}
		o.f.Close()
		delete(s.open, h)
		if o.eof && (s.engine == nil || !s.engine()) {
			s.readOut = true // the whole log, written to its end: what EnvMap came for
		}
		return ret(map[string]any{})
	case "guest-shutdown":
		// a person pressed Shutdown or Reboot in Proxmox: Proxmox asks the
		// agent first, and an agent that answered the ping must do it
		mode := req.Arguments.Mode
		if mode == "" {
			mode = "powerdown"
		}
		if s.stop != nil {
			if err := s.stop(mode); err != nil {
				return fail("GenericError", err.Error())
			}
		}
		return "", false
	}
	return fail("CommandNotFound", fmt.Sprintf("this system has no QEMU guest agent: EnvMap Move answers in "+
		"its place while its move ends, and only %s; not %s", strings.Join(standInCommands, ", "), req.Execute))
}

// serveStandIn answers requests read from r on w until done says to stop:
// at `until`, or standInGrace after the log was read through.
func serveStandIn(s *standIn, lines <-chan string, w io.Writer, until time.Time, now func() time.Time,
	tick <-chan time.Time) string {
	var readAt time.Time
	for {
		select {
		case l, ok := <-lines:
			if !ok {
				return "the agent's port closed"
			}
			out, mark := s.answer(l)
			if out != "" {
				if mark {
					out = "\xff" + out
				}
				io.WriteString(w, out+"\n")
			}
			if s.readOut && readAt.IsZero() {
				readAt = now()
			}
		case <-tick:
		}
		t := now()
		if !readAt.IsZero() && t.Sub(readAt) >= standInGrace {
			return "EnvMap has read the move's log"
		}
		if !t.Before(until) {
			return fmt.Sprintf("%s have passed", standInFor)
		}
	}
}
