package main

// Access requests: asking for a governed target, waiting for the answer,
// and -- for an approver -- giving it. The portal's own rules decide all of
// it (nobody approves their own request, a ticket is a link, the lengths are
// the portal's); emsh asks for what is missing and prints what it said.

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"
)

func fileRequest(c *client, p *profile, t *target, times []string, reason, ticket, stime string) (*accessRequest, error) {
	var err error
	for len(strings.TrimSpace(reason)) < 4 {
		if reason, err = ask("  What do you need the access for? "); err != nil {
			return nil, err
		}
	}
	for !ticketRe.MatchString(strings.TrimSpace(ticket)) || len(strings.TrimSpace(ticket)) < 10 {
		if ticket != "" {
			say("  %s", amber("the ticket must be a link (http or https)"))
		}
		if ticket, err = ask("  Ticket link: "); err != nil {
			return nil, err
		}
	}
	minutes := 0
	if stime != "" {
		label, err := timeLabel(stime, times)
		if err != nil {
			return nil, err
		}
		minutes = minutesOf(label)
	} else {
		if !stdinIsTerminal() {
			return nil, errors.New("give the length of the access with --time (15m, 30m, 1h, 2h, 4h, 8h)")
		}
		say("  For how long?")
		i, err := choose("  Number: ", times)
		if err != nil {
			return nil, err
		}
		minutes = minutesOf(times[i])
	}
	var got struct {
		Request accessRequest `json:"request"`
	}
	err = c.do("POST", "/api/cli/v1/requests", nil, map[string]any{
		"target": t.ID, "reason": strings.TrimSpace(reason),
		"ticket": strings.TrimSpace(ticket), "minutes": minutes}, &got)
	if err != nil {
		return nil, relogin(err, p)
	}
	return &got.Request, nil
}

// waitRequest polls until the request is decided. Ctrl-C stops waiting; the
// request stays filed.
func waitRequest(c *client, p *profile, rid string) (*accessRequest, error) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, interruptSignals...)
	defer signal.Stop(sig)
	say("%s", dim("Waiting for an approver (Ctrl-C stops waiting; the request stays filed)…"))
	started := time.Now()
	tick := time.NewTicker(4 * time.Second)
	defer tick.Stop()
	for {
		var got struct {
			Requests []accessRequest `json:"requests"`
		}
		if err := c.do("GET", "/api/cli/v1/requests", nil, nil, &got); err != nil {
			return nil, relogin(err, p)
		}
		found := false
		for i, r := range got.Requests {
			if r.ID != rid {
				continue
			}
			found = true
			if r.State != "pending" {
				return &got.Requests[i], nil
			}
		}
		if !found {
			return nil, fmt.Errorf("request %s is no longer listed as yours", rid)
		}
		select {
		case <-sig:
			return nil, fmt.Errorf("stopped waiting after %s — %s is still filed (emsh requests shows it, emsh cancel %s withdraws it)",
				humanDur(time.Since(started).Round(time.Second)), rid, rid)
		case <-tick.C:
		}
	}
}

func cmdRequest(args []string) error {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	reason := fs.String("reason", "", "what the access is for")
	ticket := fs.String("ticket", "", "a ticket link (http or https)")
	stime := fs.String("time", "", "how long: 15m, 30m, 1h, 2h, 4h, 8h")
	wait := fs.Bool("wait", false, "wait until it is decided")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseFlags(fs, args, "emsh request <target> --reason TEXT --ticket URL --time 1h [--wait]"); err != nil {
		return err
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	t, times, err := resolveTarget(c, p, strings.Join(fs.Args(), " "))
	if err != nil {
		return err
	}
	d, err := detail(c, t.ID)
	if err != nil {
		return relogin(err, p)
	}
	if d.PendingRequest != "" {
		return fmt.Errorf("you already have request %s waiting for %s", d.PendingRequest, d.Name)
	}
	if !d.NeedsApproval {
		say("%s", dim(d.Name+" does not need an approval on this portal; the request is filed anyway."))
	}
	r, err := fileRequest(c, p, d, times, *reason, *ticket, *stime)
	if err != nil {
		return err
	}
	if *asJSON && !*wait {
		return printJSON(r)
	}
	say("%s Request %s filed for %s (%d minutes): an approver decides it.", green("✓"), bold(r.ID), d.Name, r.Minutes)
	if !*wait {
		say("%s", dim("emsh requests shows its state · emsh ssh "+quoteArg(d.Name)+" opens the session once approved"))
		return nil
	}
	got, err := waitRequest(c, p, r.ID)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(got)
	}
	if got.State != "approved" {
		return fmt.Errorf("request %s was %s%s", got.ID, got.State, noteOf(got))
	}
	say("%s Approved by %s — %s left. emsh ssh %s", green("✓"), got.DecidedBy,
		humanDur(time.Duration(got.SecondsLeft)*time.Second), quoteArg(d.Name))
	return nil
}

func noteOf(r *accessRequest) string {
	if r.Note == "" {
		return ""
	}
	return " — " + r.Note
}

func cmdRequests(args []string) error {
	fs := flag.NewFlagSet("requests", flag.ContinueOnError)
	pending := fs.Bool("pending", false, "requests waiting for you to decide (approvers)")
	decided := fs.Bool("decided", false, "requests decided recently (approvers)")
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseFlags(fs, args, "emsh requests [--pending | --decided] [--json]"); err != nil {
		return err
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	scope := "mine"
	if *pending {
		scope = "pending"
	} else if *decided {
		scope = "decided"
	}
	var got struct {
		Requests []accessRequest `json:"requests"`
	}
	if err := c.do("GET", "/api/cli/v1/requests", url.Values{"scope": {scope}}, nil, &got); err != nil {
		return relogin(err, p)
	}
	if *asJSON {
		return printJSON(got.Requests)
	}
	if len(got.Requests) == 0 {
		switch scope {
		case "pending":
			say("Nothing is waiting for a decision.")
		case "decided":
			say("No request has been decided recently.")
		default:
			say("You have no access requests. emsh request <target> files one.")
		}
		return nil
	}
	heads := []string{"id", "target", "minutes", "created", "reason", "ticket"}
	if scope != "mine" {
		heads = append([]string{"id", "who"}, heads[1:]...)
	}
	tb := newTable(append(heads, "state")...)
	for _, r := range got.Requests {
		row := []string{r.ID, r.TargetName, fmt.Sprint(r.Minutes), shortWhen(r.Created), r.Reason, r.Ticket}
		if scope != "mine" {
			row = append([]string{r.ID, r.Who}, row[1:]...)
		}
		tb.row(append(row, stateOf(r))...)
	}
	tb.flush()
	if scope == "pending" {
		say("%s", dim("emsh approve <id> · emsh deny <id> --note …"))
	}
	return nil
}

func stateOf(r accessRequest) string {
	switch r.State {
	case "approved":
		if r.SecondsLeft > 0 {
			return green(fmt.Sprintf("approved · %s left", humanDur(time.Duration(r.SecondsLeft)*time.Second)))
		}
		return dim("approved · ended")
	case "pending":
		return amber("pending")
	case "denied":
		return red("denied")
	}
	return dim(r.State)
}

// shortWhen trims a stored timestamp to the minute.
func shortWhen(s string) string {
	s = strings.Replace(s, "T", " ", 1)
	if len(s) > 16 {
		s = s[:16]
	}
	return s
}

func cmdDecide(args []string, approve bool) error {
	word := "approve"
	if !approve {
		word = "deny"
	}
	fs := flag.NewFlagSet(word, flag.ContinueOnError)
	note := fs.String("note", "", "a note for the requester")
	if err := parseFlags(fs, args, "emsh "+word+" <request id> [--note TEXT]"); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: emsh %s <request id> [--note TEXT] (emsh requests --pending lists them)", word)
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	var got struct {
		Request accessRequest `json:"request"`
	}
	err = c.do("POST", "/api/cli/v1/requests/"+url.PathEscape(fs.Arg(0))+"/decide", nil,
		map[string]any{"approve": approve, "note": *note}, &got)
	if err != nil {
		return relogin(err, p)
	}
	r := got.Request
	say("%s %s %s's request for %s (%d minutes).", green("✓"),
		map[bool]string{true: "Approved", false: "Denied"}[approve], r.Who, r.TargetName, r.Minutes)
	return nil
}

func cmdCancel(args []string) error {
	fs := flag.NewFlagSet("cancel", flag.ContinueOnError)
	if err := parseFlags(fs, args, "emsh cancel <request id>"); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: emsh cancel <request id> (emsh requests lists yours)")
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	var got struct {
		Request accessRequest `json:"request"`
	}
	if err := c.do("POST", "/api/cli/v1/requests/"+url.PathEscape(fs.Arg(0))+"/cancel", nil, nil, &got); err != nil {
		return relogin(err, p)
	}
	say("%s Request %s for %s withdrawn.", green("✓"), got.Request.ID, got.Request.TargetName)
	return nil
}
