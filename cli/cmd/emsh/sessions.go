package main

// Recorded and live sessions: the list, a replay in this terminal, the
// commands typed, watching one as it runs, and ending one. Every read here
// is the portal's own handler, so it is scoped and audited as the page's is
// (a replay leaves "replayed" in the audit, a watch leaves "watching").

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"golang.org/x/term"
)

func cmdSessions(args []string) error {
	fs := flag.NewFlagSet("sessions", flag.ContinueOnError)
	tgt := fs.String("target", "", "only sessions on this target")
	who := fs.String("who", "", "only this person's sessions (email)")
	limit := fs.Int("limit", 30, "how many, newest first")
	fs.IntVar(limit, "n", 30, "how many (short)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseFlags(fs, args, "emsh sessions [--target T] [--who EMAIL] [--limit N] [--json]"); err != nil {
		return err
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	q := url.Values{"limit": {fmt.Sprint(*limit)}}
	if *who != "" {
		q.Set("who", *who)
	}
	if *tgt != "" {
		t, _, err := resolveTarget(c, p, *tgt)
		if err != nil {
			return err
		}
		q.Set("target", t.ID)
	}
	var got struct {
		Sessions []session `json:"sessions"`
	}
	if err := c.do("GET", "/api/cli/v1/sessions", q, nil, &got); err != nil {
		return relogin(err, p)
	}
	if *asJSON {
		return printJSON(got.Sessions)
	}
	if len(got.Sessions) == 0 {
		say("No recorded sessions you may read.")
		return nil
	}
	tb := newTable("id", "started", "who", "target", "protocol", "took", "cmds", "status")
	for _, s := range got.Sessions {
		tb.row(s.ID, shortWhen(s.Started), s.Who, firstOf(s.TargetName, s.Address), s.Protocol,
			s.Took, fmt.Sprint(s.CmdCount), s.Status)
	}
	tb.flush()
	say("%s", dim("emsh play <id> replays one · emsh commands <id> lists what was typed"))
	return nil
}

func firstOf(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func cmdLive(args []string) error {
	fs := flag.NewFlagSet("live", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseFlags(fs, args, "emsh live [--json]"); err != nil {
		return err
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	var got struct {
		Sessions []session `json:"sessions"`
	}
	if err := c.do("GET", "/api/cli/v1/sessions/live", nil, nil, &got); err != nil {
		return relogin(err, p)
	}
	if *asJSON {
		return printJSON(got.Sessions)
	}
	if len(got.Sessions) == 0 {
		say("No session is open on a target you may see.")
		return nil
	}
	tb := newTable("id", "who", "target", "protocol", "for", "from", "recorded")
	for _, s := range got.Sessions {
		rec := "yes"
		if !s.Recorded {
			rec = "no"
		}
		tb.row(s.ID, s.Who, firstOf(s.Target, s.TargetName, s.Address), s.Protocol, s.Took, s.IP, rec)
	}
	tb.flush()
	say("%s", dim("emsh watch <id> follows an SSH session · emsh kill <id> ends one"))
	return nil
}

func cmdCommands(args []string) error {
	fs := flag.NewFlagSet("commands", flag.ContinueOnError)
	if err := parseFlags(fs, args, "emsh commands <session id>"); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: emsh commands <session id> (emsh sessions lists them)")
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	_, err = c.download("/api/cli/v1/sessions/"+url.PathEscape(fs.Arg(0))+"/commands", nil, os.Stdout)
	return relogin(err, p)
}

func cmdKill(args []string) error {
	fs := flag.NewFlagSet("kill", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "do not ask first")
	fs.BoolVar(yes, "y", false, "do not ask first (short)")
	if err := parseFlags(fs, args, "emsh kill <session id> [--yes]"); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: emsh kill <session id> (emsh live lists them)")
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	sid := fs.Arg(0)
	if !*yes {
		if !stdinIsTerminal() {
			return errors.New("ending somebody's session is asked first — add --yes to a script")
		}
		if !confirm(fmt.Sprintf("End live session %s now?", sid)) {
			return errCancelled
		}
	}
	var got struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err := c.do("POST", "/api/cli/v1/sessions/"+url.PathEscape(sid)+"/kill", nil, nil, &got); err != nil {
		return relogin(err, p)
	}
	if !got.OK {
		return errors.New(firstOf(got.Error, "the portal did not end it"))
	}
	say("%s Session %s ended.", green("✓"), sid)
	return nil
}

func cmdPlay(args []string) error {
	fs := flag.NewFlagSet("play", flag.ContinueOnError)
	speed := fs.Float64("speed", 1, "play faster (2) or slower (0.5)")
	idle := fs.Float64("idle", 2, "longest pause, in seconds (0 keeps every pause)")
	save := fs.String("save", "", "save the recording to this file instead of playing it")
	if err := parseFlags(fs, args, "emsh play <session id> [--speed 2] [--idle 2] [--save FILE]"); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: emsh play <session id> (emsh sessions lists them)")
	}
	if *speed <= 0 {
		return errors.New("--speed must be more than 0")
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	sid := fs.Arg(0)
	var s session
	if err := c.do("GET", "/api/cli/v1/sessions/"+url.PathEscape(sid), nil, nil, &s); err != nil {
		return relogin(err, p)
	}
	if !s.HasRec {
		return fmt.Errorf("session %s has no recording on the portal (recording was off, or the file has been removed)", sid)
	}
	path := "/api/cli/v1/sessions/" + url.PathEscape(sid) + "/recording"
	if *save != "" {
		n, err := saveTo(*save, func(w io.Writer) (int64, error) { return c.download(path, nil, w) })
		if err != nil {
			return relogin(err, p)
		}
		say("%s Saved %s (%s) to %s", green("✓"), sid, sizeWords(n), *save)
		return nil
	}
	if s.RecKind != "asciinema" {
		return fmt.Errorf("%s is a %s session; its recording plays in the browser: %s (or --save it)", sid, s.Protocol, s.ReplayURL)
	}
	var buf bytes.Buffer
	if _, err := c.download(path, nil, &buf); err != nil {
		return relogin(err, p)
	}
	if !term.IsTerminal(int(os.Stdout.Fd())) {
		// Not a terminal: the session's output, as text, without the waits.
		return playCast(&buf, os.Stdout, 0, 0, nil)
	}
	enableVT()
	say("%s", dim(fmt.Sprintf("Replaying %s — %s on %s, %s. Ctrl-C stops.", sid, s.Who, firstOf(s.TargetName, s.Address), shortWhen(s.Started))))
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, interruptSignals...)
	defer signal.Stop(stop)
	err = playCast(&buf, os.Stdout, *speed, time.Duration(*idle*float64(time.Second)), stop)
	fmt.Print("\x1b[0m")
	say("\n%s", dim("End of the recording "+sid+"."))
	return err
}

// playCast plays an asciinema v2 recording: its output events, at their
// pace (speed 0 = no waiting), each pause capped at idle.
func playCast(r io.Reader, w io.Writer, speed float64, idle time.Duration, stop <-chan os.Signal) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	last := 0.0
	first := true
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '[' {
			continue // the header, or anything that is not an event
		}
		var ev []any
		if json.Unmarshal(line, &ev) != nil || len(ev) < 3 {
			continue
		}
		at, _ := ev[0].(float64)
		kind, _ := ev[1].(string)
		data, _ := ev[2].(string)
		if kind != "o" {
			continue
		}
		if speed > 0 && !first {
			wait := time.Duration((at - last) / speed * float64(time.Second))
			if idle > 0 && wait > idle {
				wait = idle
			}
			if wait > 0 {
				select {
				case <-stop:
					return nil
				case <-time.After(wait):
				}
			}
		}
		first = false
		last = at
		if _, err := io.WriteString(w, data); err != nil {
			return err
		}
	}
	return sc.Err()
}

// cmdWatch follows a live SSH session by tailing its recording: what the
// person at the keyboard sees, as they see it. Read-only by construction.
func cmdWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	if err := parseFlags(fs, args, "emsh watch <session id>"); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: emsh watch <session id> (emsh live lists them)")
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	sid := fs.Arg(0)
	enableVT()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, interruptSignals...)
	defer signal.Stop(stop)
	say("%s", dim("Watching "+sid+" (read-only; the watch is in the portal's audit). Ctrl-C stops."))
	next := 0
	var part []byte
	for {
		var got struct {
			OK    bool   `json:"ok"`
			Live  bool   `json:"live"`
			Done  bool   `json:"done"`
			Text  string `json:"text"`
			Next  int    `json:"next"`
			Error string `json:"error"`
		}
		if err := c.do("GET", "/api/cli/v1/sessions/"+url.PathEscape(sid)+"/live", url.Values{"frm": {fmt.Sprint(next)}}, nil, &got); err != nil {
			return relogin(err, p)
		}
		if !got.OK {
			return errors.New(firstOf(got.Error, "the portal would not show that session"))
		}
		// The cast arrives in pieces that need not end on a line.
		part = append(part, got.Text...)
		for {
			i := bytes.IndexByte(part, '\n')
			if i < 0 {
				break
			}
			_ = playCast(bytes.NewReader(part[:i+1]), os.Stdout, 0, 0, nil)
			part = part[i+1:]
		}
		if got.Done {
			fmt.Print("\x1b[0m")
			if next == 0 && got.Next == 0 {
				return fmt.Errorf("session %s is not live (it may have ended: emsh play %s)", sid, sid)
			}
			say("\n%s", dim("The session has ended."))
			return nil
		}
		advanced := got.Next != next
		next = got.Next
		wait := time.Second
		if advanced {
			wait = 250 * time.Millisecond
		}
		select {
		case <-stop:
			fmt.Print("\x1b[0m")
			say("\n%s", dim("Stopped watching."))
			return nil
		case <-time.After(wait):
		}
	}
}

// saveTo writes to a file beside the destination and renames it into place,
// so a failed transfer never leaves half a file under the real name. "-" is
// standard output.
func saveTo(dst string, fill func(io.Writer) (int64, error)) (int64, error) {
	if dst == "-" {
		return fill(os.Stdout)
	}
	tmp, err := os.CreateTemp(filepath.Dir(absPath(dst)), "."+filepath.Base(dst)+".emsh-*")
	if err != nil {
		return 0, err
	}
	n, err := fill(tmp)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp.Name())
		return n, err
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		os.Remove(tmp.Name())
		return n, err
	}
	return n, nil
}

func sizeWords(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}
