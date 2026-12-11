package main

// Printing for people: colour only on a terminal (and never with NO_COLOR),
// prompts that read one line, tables that line up.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

var (
	colorOnce sync.Once
	colorOK   bool
)

func useColor() bool {
	colorOnce.Do(func() {
		colorOK = os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" &&
			term.IsTerminal(int(os.Stderr.Fd()))
		if colorOK {
			enableVT()
		}
	})
	return colorOK
}

func paint(code, s string) string {
	if !useColor() {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func bold(s string) string  { return paint("1", s) }
func dim(s string) string   { return paint("2", s) }
func red(s string) string   { return paint("31", s) }
func green(s string) string { return paint("32", s) }
func amber(s string) string { return paint("33", s) }
func cyan(s string) string  { return paint("36", s) }

// say writes a line for the person to stderr, keeping stdout for what a
// script would capture (a listing, a command's output, a file).
func say(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }

func stdinIsTerminal() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

var stdinReader = bufio.NewReader(os.Stdin)

// ask reads one line. With no terminal to ask on, it says so instead of
// waiting for ever on a pipe.
func ask(prompt string) (string, error) {
	if !stdinIsTerminal() {
		return "", fmt.Errorf("emsh needs an answer to %q and has no terminal to ask on — give it as a flag", strings.TrimSpace(strings.TrimSuffix(prompt, ":")))
	}
	fmt.Fprint(os.Stderr, prompt)
	line, err := stdinReader.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func askSecret(prompt string) (string, error) {
	if !stdinIsTerminal() {
		return "", fmt.Errorf("emsh needs %q and has no terminal to ask on", strings.TrimSpace(strings.TrimSuffix(prompt, ":")))
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

func confirm(prompt string) bool {
	a, err := ask(prompt + " [y/N] ")
	if err != nil {
		return false
	}
	a = strings.ToLower(a)
	return a == "y" || a == "yes"
}

// choose offers a numbered list and returns the index picked.
func choose(prompt string, items []string) (int, error) {
	for i, it := range items {
		fmt.Fprintf(os.Stderr, "  %s %s\n", dim(fmt.Sprintf("%2d", i+1)), it)
	}
	for {
		a, err := ask(prompt)
		if err != nil {
			return -1, err
		}
		if a == "" {
			return -1, errCancelled
		}
		var n int
		if _, err := fmt.Sscanf(a, "%d", &n); err == nil && n >= 1 && n <= len(items) {
			return n - 1, nil
		}
		say("  %s", amber("type a number from 1 to "+fmt.Sprint(len(items))))
	}
}

var errCancelled = fmt.Errorf("cancelled")

type table struct {
	w    *tabwriter.Writer
	cols int
}

func newTable(headers ...string) *table {
	t := &table{w: tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0), cols: len(headers)}
	h := make([]string, len(headers))
	for i, s := range headers {
		h[i] = strings.ToUpper(s)
	}
	fmt.Fprintln(t.w, strings.Join(h, "\t"))
	return t
}

func (t *table) row(cells ...string) {
	for i, c := range cells {
		cells[i] = clipCell(c, 60)
	}
	fmt.Fprintln(t.w, strings.Join(cells, "\t"))
}

func (t *table) flush() { _ = t.w.Flush() }

func clipCell(s string, n int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\t", " "), "\n", " ")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func until(unix int64) string {
	if unix == 0 {
		return "unknown"
	}
	t := time.Unix(unix, 0)
	left := time.Until(t).Round(time.Minute)
	if left <= 0 {
		return "ended"
	}
	return fmt.Sprintf("%s (%s left)", t.Format("15:04 Mon 2 Jan"), humanDur(left))
}

func humanDur(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	if h == 0 {
		return fmt.Sprintf("%dm", m)
	}
	if m == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh%02dm", h, m)
}
