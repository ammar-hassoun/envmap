package main

// Files: copied to and from an SSH target through the portal, inside a
// session the person holds there. That is the portal's rule (a transfer
// inherits the session's gates and is audited by name, direction and size);
// when there is no session open, emsh opens one for the copy -- recorded
// like any other -- and closes it after.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

type remoteRow struct {
	Name  string `json:"name"`
	Dir   bool   `json:"dir"`
	Link  bool   `json:"link"`
	Mode  string `json:"mode"`
	Owner string `json:"owner"`
	Group string `json:"group"`
	Size  int64  `json:"size"`
	When  string `json:"when"`
}

type remoteList struct {
	OK         bool        `json:"ok"`
	Error      string      `json:"error"`
	Path       string      `json:"path"`
	Rows       []remoteRow `json:"rows"`
	Truncated  bool        `json:"truncated"`
	Unreadable int         `json:"unreadable"`
}

// splitRemote reads "target:path". A one-letter "name" on Windows is a
// drive (C:\…), and anything with a slash before the colon is a local path.
func splitRemote(s string) (tgt, p string, ok bool) {
	i := strings.Index(s, ":")
	if i <= 0 {
		return "", "", false
	}
	head := s[:i]
	if strings.ContainsAny(head, `/\`) || (len(head) == 1 && isWindows()) {
		return "", "", false
	}
	return head, s[i+1:], true
}

// heldSession makes sure the person holds a session on t for as long as the
// transfer takes, and returns the function that lets go of one it opened.
func heldSession(c *client, p *profile, t *target, times []string, g *gateFlags) (func(), error) {
	var live struct {
		Sessions []session `json:"sessions"`
	}
	if err := c.do("GET", "/api/cli/v1/sessions/live", nil, nil, &live); err != nil {
		return nil, relogin(err, p)
	}
	for _, s := range live.Sessions {
		if s.TargetID == t.ID && strings.EqualFold(s.Who, p.Email) {
			say("%s", dim("Using your open session "+s.ID+" on "+t.Name+"."))
			return func() {}, nil
		}
	}
	q, err := gates(c, p, t, times, g)
	if err != nil {
		return nil, err
	}
	s, err := openSession(c, t, q, 24, 80, "")
	if err != nil {
		return nil, err
	}
	say("%s", dim(fmt.Sprintf("Opened session %s on %s for the copy (recorded).", s.sid, t.Name)))
	done := make(chan struct{})
	go func() {
		s.pump(io.Discard)
		close(done)
	}()
	return func() {
		// The shell is asked to exit, so the session closes as a session that
		// ended rather than one that was cut off.
		_ = s.send("exit\r")
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		_ = s.ws.Close()
	}, nil
}

func cmdCopy(args []string) error {
	fs := flag.NewFlagSet("cp", flag.ContinueOnError)
	var g gateFlags
	g.register(fs)
	use := "emsh cp <target>:<remote path> <local path>  |  emsh cp <local file> <target>:<remote dir>"
	if err := parseFlags(fs, args, use); err != nil {
		return err
	}
	pos, after := restArgs(fs)
	pos = append(pos, after...)
	if len(pos) != 2 {
		return fmt.Errorf("give a source and a destination\nusage: %s", use)
	}
	srcT, srcP, srcRemote := splitRemote(pos[0])
	dstT, dstP, dstRemote := splitRemote(pos[1])
	switch {
	case srcRemote && dstRemote:
		return errors.New("one side must be this computer: copy from a target to here, or from here to a target")
	case !srcRemote && !dstRemote:
		return errors.New("one side must be a target, written target:path (emsh ls lists targets)")
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	name := srcT
	if dstRemote {
		name = dstT
	}
	t, times, err := resolveTarget(c, p, name)
	if err != nil {
		return err
	}
	if t.Protocol != "ssh" {
		return fmt.Errorf("files move to and from SSH targets; %s is %s", t.Name, t.ProtoLabel)
	}
	if dstRemote {
		// an upload: the local file is checked before a session is opened
		if _, err := os.Stat(pos[0]); err != nil {
			return err
		}
	}
	release, err := heldSession(c, p, t, times, &g)
	if err != nil {
		return err
	}
	defer release()
	base := "/api/cli/v1/targets/" + url.PathEscape(t.ID) + "/files"
	if srcRemote {
		return download(c, p, t, base, srcP, pos[1])
	}
	return upload(c, p, t, base, pos[0], dstP)
}

func download(c *client, p *profile, t *target, base, remote, local string) error {
	if remote == "" {
		return errors.New("name the remote file: target:/path/to/file")
	}
	if local != "-" {
		if st, err := os.Stat(local); err == nil && st.IsDir() {
			local = filepath.Join(local, path.Base(strings.TrimRight(remote, "/")))
		}
	}
	started := time.Now()
	n, err := saveTo(local, func(w io.Writer) (int64, error) {
		return c.download(base+"/get", url.Values{"path": {remote}}, w)
	})
	if err != nil {
		return relogin(err, p)
	}
	if local != "-" {
		say("%s %s:%s → %s (%s in %s)", green("✓"), t.Name, remote, local, sizeWords(n), humanDur(time.Since(started).Round(time.Second)))
	}
	return nil
}

func upload(c *client, p *profile, t *target, base, local, remote string) error {
	f, err := os.Open(local)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.IsDir() {
		return fmt.Errorf("%s is a directory — emsh copies one file at a time (tar it first)", local)
	}
	dir, fname := remote, filepath.Base(local)
	if dir == "" {
		dir = "."
	}
	// A destination that is not a directory on the target is the new file's
	// name. Asked of the target, not guessed from a trailing slash.
	if !strings.HasSuffix(dir, "/") && dir != "." && dir != "~" {
		var l remoteList
		err := c.do("GET", base, url.Values{"path": {dir}}, nil, &l)
		// `ls -l` of a FILE lists that one file, so a listing is not proof
		// of a directory: one row naming the path itself is a file.
		isFile := err == nil && l.OK && len(l.Rows) == 1 && !l.Rows[0].Dir &&
			path.Base(l.Rows[0].Name) == path.Base(dir)
		if err != nil || !l.OK || isFile {
			dir, fname = path.Dir(dir), path.Base(dir)
		}
	}
	started := time.Now()
	var got struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
		Size  int64  `json:"size"`
	}
	if err := c.upload(base+"/put", map[string]string{"path": dir}, "file", fname, f, &got); err != nil {
		return relogin(err, p)
	}
	if !got.OK {
		return errors.New(firstOf(got.Error, "the target did not take the file"))
	}
	say("%s %s → %s:%s (%s in %s)", green("✓"), local, t.Name, path.Join(dir, fname), sizeWords(got.Size), humanDur(time.Since(started).Round(time.Second)))
	return nil
}

func cmdFiles(args []string) error {
	fs := flag.NewFlagSet("files", flag.ContinueOnError)
	var g gateFlags
	g.register(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseFlags(fs, args, "emsh files <target> [<remote dir>] [--json]"); err != nil {
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return errors.New("usage: emsh files <target> [<remote dir>]")
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	name, dir := fs.Arg(0), fs.Arg(1)
	if tn, tp, ok := splitRemote(name); ok && dir == "" {
		name, dir = tn, tp
	}
	if dir == "" {
		dir = "."
	}
	t, times, err := resolveTarget(c, p, name)
	if err != nil {
		return err
	}
	if t.Protocol != "ssh" {
		return fmt.Errorf("%s is %s; files are listed on SSH targets", t.Name, t.ProtoLabel)
	}
	release, err := heldSession(c, p, t, times, &g)
	if err != nil {
		return err
	}
	defer release()
	var l remoteList
	if err := c.do("GET", "/api/cli/v1/targets/"+url.PathEscape(t.ID)+"/files", url.Values{"path": {dir}}, nil, &l); err != nil {
		return relogin(err, p)
	}
	if !l.OK {
		return errors.New(firstOf(l.Error, "the target did not list it"))
	}
	if *asJSON {
		return printJSON(l)
	}
	say("%s", dim(t.Name+":"+l.Path))
	tb := newTable("mode", "owner", "size", "modified", "name")
	for _, r := range l.Rows {
		n := r.Name
		if r.Dir {
			n += "/"
		}
		tb.row(r.Mode, r.Owner, fmt.Sprint(r.Size), r.When, n)
	}
	tb.flush()
	if l.Truncated {
		say("%s", amber("(the list was cut short — a directory this large is better read with emsh ssh)"))
	}
	if l.Unreadable > 0 {
		say("%s", dim(fmt.Sprintf("(%d line(s) of the listing could not be read)", l.Unreadable)))
	}
	return nil
}
