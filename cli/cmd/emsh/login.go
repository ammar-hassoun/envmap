package main

// Signing in: the password and the authenticator code, or the browser (for
// Microsoft, single sign-on and passkeys), or a code typed into a browser on
// another machine.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
)

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	user := fs.String("user", "", "your email address")
	fs.StringVar(user, "u", "", "your email address (short)")
	browser := fs.Bool("browser", false, "sign in through the browser: Microsoft, single sign-on or a passkey")
	code := fs.Bool("code", false, "for a machine with no browser: show a code to type in a browser elsewhere")
	ca := fs.String("ca", "", "a PEM file with the CA that signed the portal's certificate")
	insecure := fs.Bool("insecure", false, "do not check the portal's certificate (test portals only)")
	noOpen := fs.Bool("no-open", false, "with --browser: print the address instead of opening it")
	if err := parseFlags(fs, args, "emsh login [<portal>] [--user EMAIL] [--browser | --code] [--ca FILE]"); err != nil {
		return err
	}
	st, err := loadStore()
	if err != nil {
		return err
	}
	where := fs.Arg(0)
	if where == "" {
		where = globalPortal
	}
	if where == "" {
		where = os.Getenv("EMSH_PORTAL")
	}
	if where == "" && st.Profiles[st.Current] != nil {
		where = st.Current
	}
	if where == "" {
		if where, err = ask("Portal address (e.g. envmap.example.com): "); err != nil {
			return err
		}
	}
	base, err := normBase(where)
	if err != nil {
		return err
	}
	p := st.Profiles[base]
	if p == nil {
		p = &profile{Base: base}
	}
	p.Token = ""
	if *ca != "" {
		p.CAFile = absPath(*ca)
	}
	if *insecure {
		p.Insecure = true
	}
	if p.Insecure {
		say("%s", amber("⚠ not checking "+base+"'s certificate (--insecure): anybody between you and it could read this sign-in"))
	}
	if strings.HasPrefix(base, "http://") && !isLoopbackURL(base) {
		say("%s", amber("⚠ "+base+" is plain http: your password and every session would cross the network unencrypted"))
	}
	c, err := newClient(p)
	if err != nil {
		return err
	}
	var info portalInfo
	if err := c.do("GET", "/api/cli/v1/info", nil, nil, &info); err != nil {
		return err
	}
	if !info.CLI {
		return errors.New("command-line access is switched off on this portal — an administrator turns it on in Settings → Privileged Access")
	}
	label := info.Name
	if label == "" {
		label = "EnvMap"
	}
	say("%s at %s %s", bold(label), base, dim("("+info.Version+")"))
	if older(version, info.Version) {
		say("%s", dim(fmt.Sprintf("  emsh %s is older than this portal; update with: curl -fsSL %s/cli/install.sh | sh", version, base)))
	}

	method := "password"
	switch {
	case *browser:
		method = "browser"
	case *code:
		method = "code"
	case (len(info.Methods.Microsoft) > 0 || info.Methods.OIDC != "") && *user == "" && stdinIsTerminal():
		sso := strings.Join(append(append([]string{}, info.Methods.Microsoft...), info.Methods.OIDC), ", ")
		sso = strings.Trim(strings.ReplaceAll(sso, ", ,", ","), ", ")
		i, err := choose("How do you sign in? ", []string{
			"email, password and authenticator code",
			"in the browser (" + sso + ", or a passkey)",
		})
		if err != nil {
			return err
		}
		if i == 1 {
			method = "browser"
		}
	}

	var got *signedIn
	switch method {
	case "browser":
		got, err = loginBrowser(c, base, *noOpen)
	case "code":
		got, err = loginDevice(c)
	default:
		got, err = loginPassword(c, *user, info)
	}
	if err != nil {
		return err
	}
	p.Token, p.Expires = got.Token, got.Expires
	p.Email, p.Name, p.Version = got.User.Email, info.Name, info.Version
	st.Profiles[base] = p
	st.Current = base
	if err := st.save(); err != nil {
		return fmt.Errorf("signed in, but the sign-in could not be saved: %v", err)
	}
	say("%s Signed in as %s until %s.", green("✓"), bold(got.User.Email), until(got.Expires))
	say("%s", dim("  Next: emsh ls · emsh ssh <target> · emsh help"))
	return nil
}

func loginPassword(c *client, email string, info portalInfo) (*signedIn, error) {
	var err error
	if email == "" {
		if email, err = ask("Email: "); err != nil {
			return nil, err
		}
	}
	pw, err := askSecret("Password: ")
	if err != nil {
		return nil, err
	}
	var step struct {
		Next   string `json:"next"`
		Ticket string `json:"ticket"`
	}
	err = c.do("POST", "/api/cli/v1/login", nil, map[string]string{
		"email": email, "password": pw, "client": "emsh " + version,
		"host": hostName(), "os": osName()}, &step)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == 401 && (len(info.Methods.Microsoft) > 0 || info.Methods.OIDC != "") {
			return nil, fmt.Errorf("%s\n  (if you sign in with single sign-on or a passkey: emsh login --browser)", ae.Message)
		}
		return nil, err
	}
	for tries := 0; ; tries++ {
		code, err := ask("Authenticator code: ")
		if err != nil {
			return nil, err
		}
		var got signedIn
		err = c.do("POST", "/api/cli/v1/login/mfa", nil, map[string]string{
			"ticket": step.Ticket, "code": strings.ReplaceAll(code, " ", "")}, &got)
		if err == nil {
			return &got, nil
		}
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == 401 && !ae.Relogin && tries < 4 {
			say("  %s", amber(ae.Message+" — try the next one"))
			continue
		}
		return nil, err
	}
}

// loginBrowser: emsh listens on 127.0.0.1, the browser signs in and comes
// back with a one-time code, and emsh trades it -- with the verifier only it
// holds -- for a sign-in.
func loginBrowser(c *client, base string, noOpen bool) (*signedIn, error) {
	verifier := randToken(48)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state := randToken(24)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("could not listen on this computer for the browser's answer (%v) — try emsh login --code", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	type answer struct {
		code string
		err  error
	}
	got := make(chan answer, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if q.Get("state") != state {
			w.WriteHeader(400)
			fmt.Fprint(w, page("This answer was not for this sign-in", "Run emsh login again."))
			return
		}
		if e := q.Get("error"); e != "" {
			fmt.Fprint(w, page("Cancelled", "Nothing was signed in. You can close this tab."))
			select {
			case got <- answer{err: errors.New("the sign-in was cancelled in the browser")}:
			default:
			}
			return
		}
		fmt.Fprint(w, page("Signed in to emsh", "You can close this tab and go back to your terminal."))
		select {
		case got <- answer{code: q.Get("code")}:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	q := url.Values{"port": {fmt.Sprint(port)}, "challenge": {challenge},
		"state": {state}, "host": {hostName()}, "client": {"emsh " + version},
		"os": {osName()}}
	link := base + "/cli/authorize?" + q.Encode()
	if noOpen || openBrowser(link) != nil {
		say("Open this address in a browser on this computer:\n\n  %s\n", link)
	} else {
		say("Opening your browser to sign in… If it did not open, go to:\n  %s", dim(link))
	}
	say("%s", dim("Waiting for the browser (Ctrl-C to stop)…"))
	select {
	case a := <-got:
		if a.err != nil {
			return nil, a.err
		}
		var s signedIn
		if err := c.do("POST", "/api/cli/v1/browser/token", nil, map[string]string{
			"code": a.code, "verifier": verifier}, &s); err != nil {
			return nil, err
		}
		return &s, nil
	case <-time.After(10 * time.Minute):
		return nil, errors.New("the browser did not answer within 10 minutes")
	}
}

func page(title, body string) string {
	return "<!doctype html><meta charset=utf-8><title>emsh</title>" +
		"<body style=\"font:15px system-ui,sans-serif;max-width:520px;margin:80px auto;padding:0 20px;color:#222\">" +
		"<h2>" + html.EscapeString(title) + "</h2><p>" + html.EscapeString(body) + "</p>"
}

// loginDevice: for a terminal with no browser at all.
func loginDevice(c *client) (*signedIn, error) {
	var d struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
		VerifyURL  string `json:"verify_url"`
		Interval   int    `json:"interval"`
		ExpiresIn  int    `json:"expires_in"`
	}
	if err := c.do("POST", "/api/cli/v1/device", nil, map[string]string{
		"client": "emsh " + version, "host": hostName(), "os": osName()}, &d); err != nil {
		return nil, err
	}
	say("\nOn any computer, open  %s\nsign in, and type this code:\n\n    %s\n", bold(d.VerifyURL), bold(cyan(d.UserCode)))
	say("%s", dim(fmt.Sprintf("Waiting up to %d minutes (Ctrl-C to stop)…", d.ExpiresIn/60)))
	interval := time.Duration(max(d.Interval, 2)) * time.Second
	deadline := time.Now().Add(time.Duration(d.ExpiresIn) * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(interval)
		var s signedIn
		err := c.do("POST", "/api/cli/v1/device/token", nil, map[string]string{"device_code": d.DeviceCode}, &s)
		if err == nil {
			return &s, nil
		}
		var ae *apiError
		if errors.As(err, &ae) {
			switch ae.Status {
			case 428:
				continue
			case 429:
				interval += time.Second
				continue
			}
		}
		return nil, err
	}
	return nil, errors.New("the code expired before anybody approved it — run emsh login --code again")
}

func cmdLogout(args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	all := fs.Bool("all", false, "sign out of every portal emsh is signed in to")
	if err := parseFlags(fs, args, "emsh logout [--all]"); err != nil {
		return err
	}
	st, err := loadStore()
	if err != nil {
		return err
	}
	var targets []*profile
	if *all {
		targets = st.sorted()
	} else {
		p, err := st.pick(globalPortal)
		if err != nil {
			return err
		}
		targets = []*profile{p}
	}
	for _, p := range targets {
		if p.Token != "" {
			if c, err := newClient(p); err == nil {
				// Ended on the portal first, so the token is dead even if
				// this file is copied somewhere before it is deleted.
				if err := c.do("POST", "/api/cli/v1/logout", nil, nil, nil); err != nil {
					var ae *apiError
					if !errors.As(err, &ae) || ae.Status != 401 {
						say("  %s", amber(p.Base+": "+err.Error()+" (forgotten here anyway)"))
					}
				}
			}
		}
		delete(st.Profiles, p.Base)
		if st.Current == p.Base {
			st.Current = ""
		}
		say("%s Signed out of %s", green("✓"), p.Base)
	}
	if st.Current == "" {
		for k := range st.Profiles {
			st.Current = k
			break
		}
	}
	return st.save()
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseFlags(fs, args, "emsh status [--json]"); err != nil {
		return err
	}
	st, err := loadStore()
	if err != nil {
		return err
	}
	p, err := st.pick(globalPortal)
	if err != nil {
		if len(st.Profiles) == 0 {
			return err
		}
	}
	if p != nil && p.signedIn() {
		c, err := newClient(p)
		if err != nil {
			return err
		}
		var me whoami
		if err := c.do("GET", "/api/cli/v1/whoami", nil, nil, &me); err != nil {
			return relogin(err, p)
		}
		if *asJSON {
			return printJSON(me)
		}
		say("%s %s", green("●"), bold(me.Email)+" on "+p.Base+dim(" ("+me.Portal.Version+")"))
		say("  signed in until %s %s", until(me.SignIn.Expires), dim("via "+me.SignIn.Via))
		can := []string{"read targets and recordings"}
		if me.MayConnect {
			can = append(can, "open sessions")
		}
		if me.MayApprove {
			can = append(can, "decide access requests")
		}
		say("  may        %s", strings.Join(can, ", "))
		r := me.Rules
		rules := []string{}
		if !r.Connect {
			rules = append(rules, amber("live connections are switched off"))
		}
		if r.RecordSessions {
			rules = append(rules, "sessions are recorded")
		}
		if r.RequireApproval != "off" {
			rules = append(rules, "approval needed ("+r.RequireApproval+")")
		}
		if r.RequireReason != "off" {
			rules = append(rules, "reason needed ("+r.RequireReason+")")
		}
		if r.IdleTimeout > 0 {
			rules = append(rules, fmt.Sprintf("idle limit %s", humanDur(time.Duration(r.IdleTimeout)*time.Second)))
		}
		say("  rules      %s", strings.Join(rules, " · "))
	} else if p != nil {
		say("%s %s — %s", amber("○"), p.Base, "signed out (run emsh login)")
	}
	others := 0
	for _, o := range st.sorted() {
		if p != nil && o.Base == p.Base {
			continue
		}
		if others == 0 {
			say("\n  also known:")
		}
		others++
		state := "signed out"
		if o.signedIn() {
			state = "signed in as " + o.Email + " until " + until(o.Expires)
		}
		say("    %s  %s", o.Base, dim(state))
	}
	return nil
}

func randToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)[:n]
}

func hostName() string {
	h, _ := os.Hostname()
	return h
}

func osName() string { return runtime.GOOS + "/" + runtime.GOARCH }

func isLoopbackURL(base string) bool {
	u, err := url.Parse(base)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
}

// older says whether client version a is older than portal version b
// (x.y.z, anything after a dash ignored). A dev build is never older.
func older(a, b string) bool {
	pa, pb := vparts(a), vparts(b)
	if pa == nil || pb == nil {
		return false
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return false
}

func vparts(v string) []int {
	v = strings.SplitN(strings.TrimPrefix(v, "v"), "-", 2)[0]
	f := strings.Split(v, ".")
	if len(f) != 3 {
		return nil
	}
	out := make([]int, 3)
	for i, s := range f {
		if _, err := fmt.Sscanf(s, "%d", &out[i]); err != nil {
			return nil
		}
	}
	return out
}
