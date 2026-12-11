package main

// Targets: listing them, finding the one a person meant, and opening the
// ones a terminal cannot (desktops, web applications) in the browser.

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

func cmdList(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ContinueOnError)
	proto := fs.String("protocol", "", "only this protocol: ssh, rdp, vnc, web, db…")
	env := fs.String("env", "", "only this environment")
	project := fs.String("project", "", "only this project")
	asJSON := fs.Bool("json", false, "print JSON")
	wide := fs.Bool("wide", false, "more columns: project, region, user, id")
	fs.BoolVar(wide, "w", false, "more columns (short)")
	if err := parseFlags(fs, args, "emsh ls [<search>] [--protocol ssh] [--env prod] [--project P] [--json] [--wide]"); err != nil {
		return err
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	q := url.Values{}
	if s := strings.Join(fs.Args(), " "); s != "" {
		q.Set("q", s)
	}
	if *proto != "" {
		q.Set("protocol", *proto)
	}
	if *env != "" {
		q.Set("env", *env)
	}
	if *project != "" {
		q.Set("project", *project)
	}
	var got targetList
	if err := c.do("GET", "/api/cli/v1/targets", q, nil, &got); err != nil {
		return relogin(err, p)
	}
	if *asJSON {
		return printJSON(got.Targets)
	}
	if len(got.Targets) == 0 {
		if len(q) > 0 {
			say("No target matches. emsh ls with nothing after it lists every target you may see.")
		} else {
			say("You may see no targets on %s. An administrator adds targets, and your roles decide which are yours.", p.Base)
		}
		return nil
	}
	// The coloured column goes last: tabwriter counts a colour's escape
	// bytes as width, so colour in the middle would push the next column.
	heads := []string{"name", "protocol", "address", "env"}
	if *wide {
		heads = append(heads, "user", "project", "region", "id")
	}
	t := newTable(append(heads, "access")...)
	for _, x := range got.Targets {
		row := []string{x.Name, protoName(x), addrOf(x), envText(x)}
		if *wide {
			row = append(row, x.Username, x.Project, x.Region, x.ID)
		}
		t.row(append(row, accessOf(x))...)
	}
	t.flush()
	say("%s", dim(fmt.Sprintf("%d target(s) · emsh ssh <name> to connect · emsh show <name> for details", len(got.Targets))))
	return nil
}

func protoName(t target) string {
	if t.Protocol != "" {
		return t.Protocol
	}
	return t.ProtoLabel
}

func addrOf(t target) string {
	a := t.Address
	port := fmt.Sprint(t.Port)
	if port != "" && port != "<nil>" && port != "0" && !strings.Contains(a, "://") {
		if strings.Contains(a, ":") && !strings.HasPrefix(a, "[") {
			a = "[" + a + "]"
		}
		a += ":" + port
	}
	return a
}

func envText(t target) string {
	e := t.EnvLabel
	if e == "" {
		e = t.Env
	}
	if t.IsProd && e == "" {
		e = "production"
	}
	return e
}

func envOf(t target) string {
	if t.IsProd {
		return red(envText(t))
	}
	return envText(t)
}

// accessOf says, in one word or two, what opening the target will take.
func accessOf(t target) string {
	switch {
	case !t.Live:
		return dim("not connectable")
	case !t.MayConnect:
		return dim("read only")
	case t.NeedsApproval && t.Grant != nil:
		return green(fmt.Sprintf("approved · %s left", humanDur(time.Duration(t.Grant.SecondsLeft)*time.Second)))
	case t.NeedsApproval:
		return amber("needs approval")
	case t.NeedsReason:
		return amber("needs a ticket")
	case t.NeedsName:
		return "type its name"
	}
	return green("ready")
}

// listTargets reads the catalogue, optionally narrowed by a search.
func listTargets(c *client, q string) ([]target, []string, error) {
	vals := url.Values{}
	if q != "" {
		vals.Set("q", q)
	}
	var got targetList
	if err := c.do("GET", "/api/cli/v1/targets", vals, nil, &got); err != nil {
		return nil, nil, err
	}
	return got.Targets, got.SessionTimes, nil
}

// resolveTarget finds the one target somebody meant: its id, its name, its
// address or hostname exactly, else the only one whose name contains what
// was typed. Several, on a terminal, are offered as a numbered list.
func resolveTarget(c *client, p *profile, want string) (*target, []string, error) {
	want = strings.TrimSpace(want)
	if want == "" {
		return nil, nil, errors.New("name a target (emsh ls lists them)")
	}
	all, times, err := listTargets(c, "")
	if err != nil {
		return nil, nil, relogin(err, p)
	}
	low := strings.ToLower(want)
	exact := func(f func(target) string) []target {
		var out []target
		for _, t := range all {
			if strings.EqualFold(f(t), want) {
				out = append(out, t)
			}
		}
		return out
	}
	for _, f := range []func(target) string{
		func(t target) string { return t.ID },
		func(t target) string { return t.Name },
		func(t target) string { return t.Hostname },
		func(t target) string { return t.Address },
		func(t target) string { return addrOf(t) },
	} {
		if m := exact(f); len(m) == 1 {
			return &m[0], times, nil
		} else if len(m) > 1 {
			return pickOne(m, want, times)
		}
	}
	var partial []target
	for _, t := range all {
		if strings.Contains(strings.ToLower(t.Name), low) ||
			strings.Contains(strings.ToLower(t.Hostname), low) ||
			strings.Contains(strings.ToLower(t.Address), low) {
			partial = append(partial, t)
		}
	}
	switch len(partial) {
	case 0:
		return nil, nil, fmt.Errorf("no target you may see is called %q (emsh ls lists them)", want)
	case 1:
		return &partial[0], times, nil
	}
	return pickOne(partial, want, times)
}

func pickOne(m []target, want string, times []string) (*target, []string, error) {
	if !stdinIsTerminal() {
		names := []string{}
		for _, t := range m {
			names = append(names, fmt.Sprintf("%s (%s)", t.Name, t.ID))
		}
		return nil, nil, fmt.Errorf("%q matches %d targets: %s — give the name or id exactly", want, len(m), strings.Join(names, ", "))
	}
	say("%q matches %d targets:", want, len(m))
	items := make([]string, len(m))
	for i, t := range m {
		items[i] = fmt.Sprintf("%-28s %-6s %-26s %s", clipCell(t.Name, 28), protoName(t), clipCell(addrOf(t), 26), envOf(t))
	}
	i, err := choose("Which one? (number, Enter to stop) ", items)
	if err != nil {
		return nil, nil, err
	}
	return &m[i], times, nil
}

// chooseSSH is `emsh ssh` with no target: the SSH targets this person may
// open, to pick one from. Only ones that can open are offered; the rest are
// counted, so a short list is not mistaken for the whole catalogue.
func chooseSSH(c *client, p *profile) (*target, []string, error) {
	all, times, err := listTargets(c, "")
	if err != nil {
		return nil, nil, relogin(err, p)
	}
	var m []target
	other := 0
	for _, t := range all {
		if t.Protocol != "ssh" {
			continue
		}
		if !t.MayConnect || !t.Live {
			other++
			continue
		}
		m = append(m, t)
	}
	if len(m) == 0 {
		if other > 0 {
			return nil, nil, fmt.Errorf("none of your %d SSH target(s) can be opened by you now (emsh ls says why)", other)
		}
		return nil, nil, errors.New("you have no SSH targets (emsh ls lists what you may see)")
	}
	if len(m) == 1 {
		return &m[0], times, nil
	}
	if other > 0 {
		say("%s", dim(fmt.Sprintf("%d SSH target(s) you may not open now are left out (emsh ls says why).", other)))
	}
	items := make([]string, len(m))
	for i, t := range m {
		items[i] = fmt.Sprintf("%-28s %-26s %-12s %s", clipCell(t.Name, 28), clipCell(addrOf(t), 26), envOf(t), accessOf(t))
	}
	i, err := choose("Open which? (number, Enter to stop) ", items)
	if err != nil {
		return nil, nil, err
	}
	return &m[i], times, nil
}

// detail reads one target fresh: its grant and any request already waiting.
func detail(c *client, id string) (*target, error) {
	var t target
	if err := c.do("GET", "/api/cli/v1/targets/"+url.PathEscape(id), nil, nil, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func cmdShow(args []string) error {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseFlags(fs, args, "emsh show <target> [--json]"); err != nil {
		return err
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	t, _, err := resolveTarget(c, p, strings.Join(fs.Args(), " "))
	if err != nil {
		return err
	}
	d, err := detail(c, t.ID)
	if err != nil {
		return relogin(err, p)
	}
	if *asJSON {
		return printJSON(d)
	}
	line := func(k, v string) {
		if v != "" {
			fmt.Printf("  %-12s %s\n", k, v)
		}
	}
	fmt.Println(bold(d.Name))
	line("id", d.ID)
	line("protocol", d.ProtoLabel)
	line("address", addrOf(*d))
	line("user", d.Username)
	line("hostname", d.Hostname)
	line("environment", envOf(*d))
	line("project", d.Project)
	line("region", d.Region)
	line("label", d.Label)
	line("source", d.Source)
	fmt.Println()
	line("access", accessOf(*d))
	var needs []string
	if d.NeedsName {
		needs = append(needs, "its name typed (production)")
	}
	if d.NeedsReason {
		needs = append(needs, "a ticket link, a session length and a summary")
	}
	if d.NeedsApproval {
		needs = append(needs, "an approved request")
	}
	if len(needs) > 0 {
		line("asks for", strings.Join(needs, "; "))
	}
	if d.PendingRequest != "" {
		line("request", amber(d.PendingRequest+" is waiting for an approver"))
	}
	if d.Grant != nil {
		line("approval", fmt.Sprintf("%s, %s left", d.Grant.ID, humanDur(time.Duration(d.Grant.SecondsLeft)*time.Second)))
	}
	line("browser", d.OpenURL)
	fmt.Println()
	switch {
	case d.Protocol == "ssh" && d.MayConnect:
		fmt.Printf("  %s\n", dim("emsh ssh "+quoteArg(d.Name)))
	case d.MayConnect:
		fmt.Printf("  %s\n", dim("emsh open "+quoteArg(d.Name)))
	}
	return nil
}

func cmdOpen(args []string) error {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	only := fs.Bool("print", false, "print the address instead of opening it")
	if err := parseFlags(fs, args, "emsh open <target> [--print]"); err != nil {
		return err
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	t, _, err := resolveTarget(c, p, strings.Join(fs.Args(), " "))
	if err != nil {
		return err
	}
	d, err := detail(c, t.ID)
	if err != nil {
		return relogin(err, p)
	}
	if *only || openBrowser(d.OpenURL) != nil {
		fmt.Println(d.OpenURL)
		return nil
	}
	say("Opening %s in your browser — the portal asks for anything else it needs there.", bold(d.Name))
	return nil
}

// cmdComplete answers the shell's completion: target names, session ids.
func cmdComplete(args []string) error {
	if len(args) == 0 {
		return nil
	}
	st, err := loadStore()
	if err != nil {
		return nil
	}
	p, err := st.pick(globalPortal)
	if err != nil || !p.signedIn() {
		return nil
	}
	c, err := newClient(p)
	if err != nil {
		return nil
	}
	c.http.Timeout = 3 * time.Second
	switch args[0] {
	case "targets":
		all, _, err := listTargets(c, "")
		if err != nil {
			return nil
		}
		for _, t := range all {
			if len(args) > 1 && args[1] == "ssh" && t.Protocol != "ssh" {
				continue
			}
			fmt.Println(t.Name)
		}
	case "sessions":
		var got struct {
			Sessions []session `json:"sessions"`
		}
		q := url.Values{"limit": {"30"}}
		if c.do("GET", "/api/cli/v1/sessions", q, nil, &got) == nil {
			for _, s := range got.Sessions {
				fmt.Println(s.ID)
			}
		}
	case "live":
		var got struct {
			Sessions []session `json:"sessions"`
		}
		if c.do("GET", "/api/cli/v1/sessions/live", nil, nil, &got) == nil {
			for _, s := range got.Sessions {
				fmt.Println(s.ID)
			}
		}
	case "requests":
		var got struct {
			Requests []accessRequest `json:"requests"`
		}
		q := url.Values{"scope": {"pending"}}
		if c.do("GET", "/api/cli/v1/requests", q, nil, &got) == nil {
			for _, r := range got.Requests {
				fmt.Println(r.ID)
			}
		}
	}
	return nil
}

// minutesOf reads a session length the way a person writes it: "30m",
// "1h", "90", "1 hour", "2 hours", "30 minutes".
func minutesOf(s string) int {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0
	}
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	if d, err := time.ParseDuration(strings.ReplaceAll(s, " ", "")); err == nil {
		return int(d.Minutes())
	}
	f := strings.Fields(s)
	if len(f) == 2 {
		n, err := strconv.Atoi(f[0])
		if err != nil {
			return 0
		}
		switch {
		case strings.HasPrefix(f[1], "min"):
			return n
		case strings.HasPrefix(f[1], "hour") || f[1] == "h" || f[1] == "hr" || f[1] == "hrs":
			return n * 60
		}
	}
	return 0
}

// timeLabel finds the portal's own label for a length, the only form its
// gate accepts.
func timeLabel(want string, labels []string) (string, error) {
	m := minutesOf(want)
	for _, l := range labels {
		if strings.EqualFold(l, strings.TrimSpace(want)) || (m > 0 && minutesOf(l) == m) {
			return l, nil
		}
	}
	return "", fmt.Errorf("%q is not a session length this portal offers — choose one of: %s", want, strings.Join(labels, ", "))
}

func quoteArg(s string) string {
	if s == "" || strings.ContainsAny(s, " \t'\"$`\\!*?[]{}()<>|&;#~") {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return s
}

func isWindows() bool { return os.PathSeparator == '\\' }
