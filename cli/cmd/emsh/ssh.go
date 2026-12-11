package main

// SSH sessions: the portal's own recorded session, opened over the same
// socket the browser terminal uses, with this terminal as its keyboard and
// screen. The gates are asked for HERE, before dialling, from what the
// target says it needs; the portal checks every one of them again.

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

// gateFlags are the answers a governed target may need, given as flags so
// a script never has to be asked.
type gateFlags struct {
	confirm, ticket, stime, summary string
	request, wait                   bool
}

func (g *gateFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&g.confirm, "confirm", "", "the target's name, typed: production targets ask for it")
	fs.StringVar(&g.ticket, "ticket", "", "a ticket link (http or https), where the portal asks for a justification")
	fs.StringVar(&g.stime, "time", "", "how long the session is for: 15m, 30m, 1h, 2h, 4h, 8h")
	fs.StringVar(&g.summary, "summary", "", "what the session is for")
	fs.StringVar(&g.summary, "reason", "", "same as --summary")
	fs.BoolVar(&g.request, "request", false, "if the target needs an approval, file the request without asking")
	fs.BoolVar(&g.wait, "wait", false, "wait for a request to be decided instead of stopping")
}

var ticketRe = regexp.MustCompile(`^(?i)https?://\S{3,}$`)

// gates works out what opening t will ask for and gathers the answers: the
// approval first (nothing else matters without it), then the justification,
// then the production name. It returns the socket's query parameters.
func gates(c *client, p *profile, t *target, times []string, g *gateFlags) (url.Values, error) {
	d, err := detail(c, t.ID)
	if err != nil {
		return nil, relogin(err, p)
	}
	*t = *d
	if !t.Live {
		return nil, fmt.Errorf("%s cannot be connected to from here (%s) — emsh open %s opens it in the browser", t.Name, t.ProtoLabel, quoteArg(t.Name))
	}
	if !t.MayConnect {
		return nil, fmt.Errorf("your roles let you see %s but not connect to it — that needs “Privileged Access: connect” on it", t.Name)
	}
	if t.NeedsApproval && t.Grant == nil {
		if err := getApproval(c, p, t, times, g); err != nil {
			return nil, err
		}
		if d, err = detail(c, t.ID); err != nil {
			return nil, relogin(err, p)
		}
		*t = *d
		if t.Grant == nil {
			return nil, fmt.Errorf("%s still has no approval for you", t.Name)
		}
	}
	q := url.Values{}
	if t.NeedsReason && t.Grant == nil {
		say("%s asks for a justification before a session opens.", bold(t.Name))
		ticket := strings.TrimSpace(g.ticket)
		for !ticketRe.MatchString(ticket) || len(ticket) < 10 {
			if ticket != "" {
				say("  %s", amber("the ticket must be a link (http or https)"))
			}
			if ticket, err = ask("  Ticket link: "); err != nil {
				return nil, err
			}
		}
		label := ""
		if g.stime != "" {
			if label, err = timeLabel(g.stime, times); err != nil {
				return nil, err
			}
		} else {
			if !stdinIsTerminal() {
				return nil, errors.New("give the session length with --time (15m, 30m, 1h, 2h, 4h, 8h)")
			}
			say("  How long is the session for?")
			i, err := choose("  Number: ", times)
			if err != nil {
				return nil, err
			}
			label = times[i]
		}
		summary := strings.TrimSpace(g.summary)
		for len(summary) < 4 {
			if summary, err = ask("  What is the session for? "); err != nil {
				return nil, err
			}
		}
		q.Set("ticket", ticket)
		q.Set("stime", label)
		q.Set("summary", summary)
	}
	if t.NeedsName {
		name := g.confirm
		if name == "" {
			say("%s is %s.", bold(t.Name), red("production"))
			if name, err = ask("  Type its name to connect: "); err != nil {
				return nil, err
			}
		}
		if name != t.Name {
			return nil, fmt.Errorf("that is not %s's name — nothing was opened", t.Name)
		}
		q.Set("confirm", name)
	}
	return q, nil
}

// getApproval files a request (or finds the one already waiting) and, if
// asked to, waits for an approver.
func getApproval(c *client, p *profile, t *target, times []string, g *gateFlags) error {
	rid := t.PendingRequest
	if rid == "" {
		say("%s needs an approved request before a session opens.", bold(t.Name))
		if !g.request {
			if !stdinIsTerminal() {
				return fmt.Errorf("%s needs an approval — file a request with: emsh request %s --reason … --ticket … --time … --wait", t.Name, quoteArg(t.Name))
			}
			if !confirm("  File a request now?") {
				return errCancelled
			}
		}
		r, err := fileRequest(c, p, t, times, g.summary, g.ticket, g.stime)
		if err != nil {
			return err
		}
		rid = r.ID
		say("%s Request %s filed: an approver decides it.", green("✓"), bold(rid))
	} else {
		say("Your request %s for %s is waiting for an approver.", bold(rid), t.Name)
	}
	if !g.wait && !stdinIsTerminal() {
		return fmt.Errorf("waiting for an approver — run this again once %s is approved, or add --wait", rid)
	}
	r, err := waitRequest(c, p, rid)
	if err != nil {
		return err
	}
	if r.State != "approved" {
		why := r.State
		if r.Note != "" {
			why += " — " + r.Note
		}
		return fmt.Errorf("request %s was %s", rid, why)
	}
	say("%s Approved by %s for %d minutes.", green("✓"), r.DecidedBy, r.Minutes)
	return nil
}

// sessionURL is the socket a session is opened on.
func sessionURL(base string, q url.Values) (*url.URL, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/pam/ssh.ws"
	u.RawQuery = q.Encode()
	return u, nil
}

type liveSession struct {
	ws       *wsConn
	sid      string
	recorded bool
	target   string
	address  string
}

type control struct {
	T        string `json:"t"`
	Sid      string `json:"sid"`
	Recorded bool   `json:"recorded"`
	Target   string `json:"target"`
	Address  string `json:"address"`
	Code     int    `json:"code"`
	Failed   bool   `json:"failed"`
}

var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

// openSession dials the portal and waits for its hello. Anything the portal
// says before the hello is a refusal, in its own words.
func openSession(c *client, t *target, q url.Values, rows, cols int, command string) (*liveSession, error) {
	q.Set("tid", t.ID)
	q.Set("rows", fmt.Sprint(rows))
	q.Set("cols", fmt.Sprint(cols))
	if command != "" {
		q.Set("cmd", command)
	}
	u, err := sessionURL(c.p.Base, q)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	h.Set("Authorization", "Bearer "+c.p.Token)
	h.Set("User-Agent", userAgent())
	ws, err := wsDial(u, h, c.tls, 30*time.Second)
	if err != nil {
		var he *httpError
		if errors.As(err, &he) {
			if he.Status == 404 {
				return nil, errors.New("this portal does not offer SSH sessions to emsh — it needs a newer EnvMap")
			}
			return nil, fmt.Errorf("the portal refused the session (%v)", he)
		}
		return nil, friendlyNetErr(c.p.Base, err)
	}
	var said strings.Builder
	for {
		op, msg, err := ws.Read()
		if err != nil {
			ws.Close()
			text := strings.TrimSpace(ansiRe.ReplaceAllString(said.String(), ""))
			var ce *CloseError
			if errors.As(err, &ce) {
				if text == "" {
					text = ce.Reason
				}
				if text == "" {
					text = "the portal closed the session before it opened"
				}
				return nil, errors.New(text)
			}
			if text != "" {
				return nil, errors.New(text)
			}
			return nil, fmt.Errorf("the connection to the portal ended before the session opened (%v)", err)
		}
		if op == opBinary {
			var m control
			if json.Unmarshal(msg, &m) == nil && m.T == "hello" {
				return &liveSession{ws: ws, sid: m.Sid, recorded: m.Recorded, target: m.Target, address: m.Address}, nil
			}
			continue
		}
		if said.Len() < 8192 {
			said.Write(msg)
		}
	}
}

func (s *liveSession) send(keys string) error {
	b, _ := json.Marshal(map[string]string{"i": keys})
	return s.ws.WriteText(string(b))
}

func (s *liveSession) resize(rows, cols int) error {
	b, _ := json.Marshal(map[string][]int{"r": {rows, cols}})
	return s.ws.WriteText(string(b))
}

// pump writes the session's output to out until it ends, and returns the
// remote exit status (-1 when the connection was lost without one).
func (s *liveSession) pump(out io.Writer) (code int, failed bool, ended bool) {
	code = -1
	for {
		op, msg, err := s.ws.Read()
		if err != nil {
			return code, failed, ended
		}
		if op == opBinary {
			var m control
			if json.Unmarshal(msg, &m) == nil && m.T == "exit" {
				code, failed, ended = m.Code, m.Failed, true
			}
			continue
		}
		_, _ = out.Write(msg)
	}
}

func cmdSSH(args []string) error {
	fs := flag.NewFlagSet("ssh", flag.ContinueOnError)
	var g gateFlags
	g.register(fs)
	quiet := fs.Bool("q", false, "say nothing of emsh's own (only the session's output)")
	use := "emsh ssh <target> [-- <command>] [--ticket URL --time 1h --summary TEXT] [--confirm NAME] [--request --wait]"
	if err := parseFlags(fs, args, use); err != nil {
		return err
	}
	pos, after := restArgs(fs)
	if len(pos) == 0 && (len(after) > 0 || !stdinIsTerminal()) {
		return fmt.Errorf("name a target\nusage: %s", use)
	}
	var command string
	if len(pos) > 0 {
		// `emsh ssh web-01 uptime` works like ssh: anything after the target
		// is the command, with or without "--".
		command = strings.Join(append(append([]string{}, pos[1:]...), after...), " ")
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	var t *target
	var times []string
	if len(pos) == 0 {
		t, times, err = chooseSSH(c, p)
	} else {
		t, times, err = resolveTarget(c, p, pos[0])
	}
	if err != nil {
		return err
	}
	if t.Protocol != "ssh" {
		return fmt.Errorf("%s is a %s target, which opens in the browser: emsh open %s", t.Name, t.ProtoLabel, quoteArg(t.Name))
	}
	q, err := gates(c, p, t, times, &g)
	if err != nil {
		return err
	}
	inTTY := stdinIsTerminal()
	outTTY := term.IsTerminal(int(os.Stdout.Fd()))
	cols, rows := 100, 30
	if w, h, err := term.GetSize(int(os.Stdout.Fd())); err == nil && w > 0 && h > 0 {
		cols, rows = w, h
	}
	s, err := openSession(c, t, q, rows, cols, command)
	if err != nil {
		return err
	}
	defer s.ws.Close()
	if !*quiet {
		rec := "recorded as " + s.sid
		if !s.recorded {
			rec = amber("not recorded") + dim(" (recording is off on this portal) · session "+s.sid)
		}
		if command == "" && inTTY {
			say("%s %s", green("●"), dim(fmt.Sprintf("Connected to %s (%s) · %s · ~. leaves", s.target, s.address, rec)))
		} else {
			say("%s", dim(fmt.Sprintf("● %s · %s", s.target, rec)))
		}
	}

	var out io.Writer = os.Stdout
	if !outTTY {
		// A terminal on the far side writes \r\n; a file or a pipe wants \n.
		out = &crlfWriter{w: os.Stdout}
	}

	stop := make(chan struct{})
	var stopOnce sync.Once
	leave := func() { stopOnce.Do(func() { close(stop) }) }
	var left atomic.Bool

	if inTTY {
		enableVT()
		old, err := term.MakeRaw(int(os.Stdin.Fd()))
		if err != nil {
			return fmt.Errorf("could not put this terminal in raw mode: %v", err)
		}
		defer term.Restore(int(os.Stdin.Fd()), old)
		watchResize(stop, func() {
			if w, h, err := term.GetSize(int(os.Stdout.Fd())); err == nil {
				_ = s.resize(h, w)
			}
		})
		go func() {
			if keyboard(s, os.Stdin) {
				left.Store(true)
				_ = s.ws.Close()
			}
		}()
	} else if command == "" {
		// Input from a pipe or a file: typed into the session as it is, then
		// an end-of-input, which ends a shell that reached the end of it.
		go func() {
			buf := make([]byte, 32*1024)
			var pend []byte
			for {
				n, err := os.Stdin.Read(buf)
				if n > 0 {
					pend = append(pend, buf[:n]...)
					whole, rest := splitUTF8(pend)
					if len(whole) > 0 && s.send(string(whole)) != nil {
						return
					}
					pend = append([]byte{}, rest...)
				}
				if err != nil {
					_ = s.send(string(pend) + "\x04")
					return
				}
			}
		}()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, interruptSignals...)
	defer signal.Stop(sig)
	go func() {
		select {
		case <-sig:
			left.Store(true)
			_ = s.ws.Close()
		case <-stop:
		}
	}()

	code, failed, ended := s.pump(out)
	leave()
	if f, ok := out.(*crlfWriter); ok {
		f.flush()
	}
	if inTTY {
		// back to a normal terminal before anything else is printed
		fmt.Fprint(os.Stderr, "\r")
	}
	switch {
	case left.Load() && !ended:
		if !*quiet {
			say("\r\n%s", dim("Left the session "+s.sid+"."))
		}
		return &exitCode{code: 130}
	case !ended:
		return errors.New("the connection to the portal was lost — the session has ended")
	}
	if !*quiet && command == "" {
		say("%s", dim(fmt.Sprintf("Session %s closed.", s.sid)))
	}
	if failed && code == 255 && !*quiet {
		say("%s", amber("The session could not be opened on the target (ssh exit 255) — what ssh said is above, and in the portal's audit."))
	}
	if code != 0 {
		if code < 0 {
			code = 1
		}
		return &exitCode{code: code}
	}
	return nil
}

// keyboard copies a raw terminal's keys into the session until stdin ends,
// with ssh's escapes at the start of a line: ~. leaves, ~? lists them, ~~
// sends one ~. It returns true when the person chose to leave.
func keyboard(s *liveSession, in io.Reader) bool {
	buf := make([]byte, 4096)
	var pend []byte
	lineStart, tilde := true, false
	for {
		n, err := in.Read(buf)
		var send []byte
		for _, b := range buf[:n] {
			if tilde {
				tilde = false
				switch b {
				case '.':
					// what came before the escape in this read still goes
					if whole, _ := splitUTF8(append(pend, send...)); len(whole) > 0 {
						_ = s.send(string(whole))
					}
					return true
				case '?':
					fmt.Fprint(os.Stderr, "\r\nemsh escapes, at the start of a line:\r\n  ~.  leave the session\r\n  ~?  this list\r\n  ~~  type a single ~\r\n")
					continue
				case '~':
					send = append(send, '~')
					lineStart = false
					continue
				}
				send = append(send, '~', b)
				lineStart = b == '\r' || b == '\n'
				continue
			}
			if lineStart && b == '~' {
				tilde = true
				continue
			}
			send = append(send, b)
			lineStart = b == '\r' || b == '\n'
		}
		if len(send) > 0 {
			pend = append(pend, send...)
			whole, rest := splitUTF8(pend)
			if len(whole) > 0 {
				if s.send(string(whole)) != nil {
					return false
				}
			}
			pend = append([]byte{}, rest...)
		}
		if err != nil {
			return false
		}
	}
}

// splitUTF8 keeps back an incomplete character at the end, so a key that
// arrived in two reads is sent whole.
func splitUTF8(b []byte) (whole, rest []byte) {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				return b[:i], b[i:]
			}
			break
		}
	}
	return b, nil
}

// crlfWriter turns \r\n into \n, holding a trailing \r until it knows.
type crlfWriter struct {
	w    io.Writer
	held bool
}

func (c *crlfWriter) Write(p []byte) (int, error) {
	out := make([]byte, 0, len(p)+1)
	if c.held {
		if len(p) == 0 || p[0] != '\n' {
			out = append(out, '\r')
		}
		c.held = false
	}
	for i, b := range p {
		if b == '\r' {
			if i == len(p)-1 {
				c.held = true
				continue
			}
			if p[i+1] == '\n' {
				continue
			}
		}
		out = append(out, b)
	}
	_, err := c.w.Write(out)
	return len(p), err
}

func (c *crlfWriter) flush() {
	if c.held {
		_, _ = c.w.Write([]byte{'\r'})
		c.held = false
	}
}
