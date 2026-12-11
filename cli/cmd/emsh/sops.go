package main

// Runbooks (SOPs): the same ones the browser terminal shows beside a shell.

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"strings"
)

type sop struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Summary string   `json:"summary"`
	Tags    []string `json:"tags"`
	Updated string   `json:"updated"`
	Body    string   `json:"body"`
}

func cmdSops(args []string) error {
	fs := flag.NewFlagSet("sops", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseFlags(fs, args, "emsh sops [<search>] [--json]"); err != nil {
		return err
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	var got struct {
		Sops []sop `json:"sops"`
	}
	q := url.Values{}
	if s := strings.Join(fs.Args(), " "); s != "" {
		q.Set("q", s)
	}
	if err := c.do("GET", "/api/cli/v1/sops", q, nil, &got); err != nil {
		return relogin(err, p)
	}
	if *asJSON {
		return printJSON(got.Sops)
	}
	if len(got.Sops) == 0 {
		say("No runbooks match.")
		return nil
	}
	tb := newTable("id", "title", "tags", "updated")
	for _, s := range got.Sops {
		tb.row(s.ID, s.Title, strings.Join(s.Tags, ", "), shortWhen(s.Updated))
	}
	tb.flush()
	say("%s", dim("emsh sop <id> prints one"))
	return nil
}

func cmdSop(args []string) error {
	fs := flag.NewFlagSet("sop", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	if err := parseFlags(fs, args, "emsh sop <id> [--json]"); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: emsh sop <id> (emsh sops lists them)")
	}
	p, c, err := signedInClient()
	if err != nil {
		return err
	}
	var s sop
	if err := c.do("GET", "/api/cli/v1/sops/"+url.PathEscape(fs.Arg(0)), nil, nil, &s); err != nil {
		return relogin(err, p)
	}
	if *asJSON {
		return printJSON(s)
	}
	fmt.Println(bold(s.Title))
	if s.Summary != "" {
		fmt.Println(dim(s.Summary))
	}
	fmt.Println()
	fmt.Println(strings.TrimRight(s.Body, "\n"))
	return nil
}
