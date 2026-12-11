// emsh is EnvMap's Privileged Access from a terminal: sign in to a portal,
// list the targets you may reach, open recorded SSH sessions on them, move
// files inside a session, ask for and give approvals, and read recordings.
//
// It holds no credential for any target. Every session is opened BY the
// portal, which brokers the target's password or key, records the session
// and applies the same rules as the browser: the connect permission, a
// production target's name typed, a justification, an approval, idle and
// duration limits. emsh is a keyboard and a screen for that, nothing more.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// version is set at build time: -ldflags "-X main.version=0.7.90".
var version = "dev"

// globalPortal is --portal, taken from anywhere before "--".
var globalPortal string

type command struct {
	name    string
	aliases []string
	group   string
	usage   string
	short   string
	run     func([]string) error
	hidden  bool
}

var commands []*command

func init() {
	commands = []*command{
		{name: "login", group: "Signing in", usage: "emsh login [<portal>] [--user EMAIL] [--browser | --code] [--ca FILE]",
			short: "sign in: password and authenticator code, the browser (SSO, passkey), or a code", run: cmdLogin},
		{name: "logout", group: "Signing in", usage: "emsh logout [--all]",
			short: "sign out, ending the sign-in on the portal too", run: cmdLogout},
		{name: "status", aliases: []string{"whoami"}, group: "Signing in", usage: "emsh status [--json]",
			short: "who you are signed in as, until when, and the portal's rules", run: cmdStatus},
		{name: "use", group: "Signing in", usage: "emsh use <portal>",
			short: "make another signed-in portal the one commands use", run: cmdUse},

		{name: "ls", aliases: []string{"targets"}, group: "Targets", usage: "emsh ls [<search>] [--protocol ssh] [--env prod] [--project P] [--json]",
			short: "list the targets you may see", run: cmdList},
		{name: "show", aliases: []string{"info"}, group: "Targets", usage: "emsh show <target> [--json]",
			short: "one target: where it is and what opening it asks for", run: cmdShow},
		{name: "ssh", aliases: []string{"connect"}, group: "Targets", usage: "emsh ssh <target> [-- <command>] [--ticket URL --time 1h --summary TEXT] [--confirm NAME]",
			short: "open a recorded SSH session, or run one command", run: cmdSSH},
		{name: "open", group: "Targets", usage: "emsh open <target> [--print]",
			short: "open a target in the browser (desktops, web applications, databases)", run: cmdOpen},
		{name: "cp", aliases: []string{"scp"}, group: "Targets", usage: "emsh cp <target>:<remote path> <local path>   |   emsh cp <local file> <target>:<remote dir>",
			short: "copy a file to or from an SSH target, inside a recorded session", run: cmdCopy},
		{name: "files", group: "Targets", usage: "emsh files <target> [<remote dir>] [--json]",
			short: "list a directory on an SSH target", run: cmdFiles},

		{name: "request", group: "Approvals", usage: "emsh request <target> --reason TEXT --ticket URL --time 1h [--wait]",
			short: "ask for access to a target that needs an approval", run: cmdRequest},
		{name: "requests", group: "Approvals", usage: "emsh requests [--pending | --decided] [--json]",
			short: "your requests, or the ones waiting for you to decide", run: cmdRequests},
		{name: "approve", group: "Approvals", usage: "emsh approve <request id> [--note TEXT]",
			short: "approve somebody's request", run: func(a []string) error { return cmdDecide(a, true) }},
		{name: "deny", group: "Approvals", usage: "emsh deny <request id> [--note TEXT]",
			short: "deny somebody's request", run: func(a []string) error { return cmdDecide(a, false) }},
		{name: "cancel", group: "Approvals", usage: "emsh cancel <request id>",
			short: "withdraw a request of yours", run: cmdCancel},

		{name: "sessions", aliases: []string{"recordings"}, group: "Sessions", usage: "emsh sessions [--target T] [--who EMAIL] [--limit N] [--json]",
			short: "recorded sessions you may read, newest first", run: cmdSessions},
		{name: "live", group: "Sessions", usage: "emsh live [--json]",
			short: "sessions open right now", run: cmdLive},
		{name: "play", aliases: []string{"replay"}, group: "Sessions", usage: "emsh play <session id> [--speed 2] [--idle 2] [--save FILE]",
			short: "replay a recorded SSH session in this terminal, or save the recording", run: cmdPlay},
		{name: "commands", group: "Sessions", usage: "emsh commands <session id>",
			short: "the commands typed in a recorded session", run: cmdCommands},
		{name: "watch", aliases: []string{"join"}, group: "Sessions", usage: "emsh watch <session id>",
			short: "watch a live SSH session as it runs (read-only)", run: cmdWatch},
		{name: "kill", group: "Sessions", usage: "emsh kill <session id>",
			short: "end a live session", run: cmdKill},

		{name: "sops", group: "Runbooks", usage: "emsh sops [<search>] [--json]",
			short: "the runbooks (SOPs) written for these targets", run: cmdSops},
		{name: "sop", group: "Runbooks", usage: "emsh sop <id>",
			short: "print one runbook", run: cmdSop},

		{name: "version", group: "emsh", usage: "emsh version",
			short: "emsh's version, and the portal's", run: cmdVersion},
		{name: "update", group: "emsh", usage: "emsh update",
			short: "how to update emsh on this computer", run: cmdUpdate},
		{name: "completion", group: "emsh", usage: "emsh completion bash|zsh|fish|powershell",
			short: "print shell completion (target names complete too)", run: cmdCompletion},
		{name: "help", group: "emsh", usage: "emsh help [<command>]",
			short: "this help, or one command's", run: cmdHelp},
		{name: "__complete", hidden: true, run: cmdComplete},
	}
}

func find(name string) *command {
	for _, c := range commands {
		if c.name == name {
			return c
		}
		for _, a := range c.aliases {
			if a == name {
				return c
			}
		}
	}
	return nil
}

func main() {
	args, err := takeGlobal(os.Args[1:])
	if err != nil {
		say("emsh: %v", err)
		os.Exit(2)
	}
	if len(args) == 0 {
		usage(os.Stderr)
		os.Exit(2)
	}
	switch args[0] {
	case "-h", "--help":
		usage(os.Stdout)
		return
	case "-v", "--version":
		args[0] = "version"
	}
	c := find(args[0])
	if c == nil {
		say("emsh: %q is not a command.", args[0])
		if s := suggest(args[0]); s != "" {
			say("Did you mean: emsh %s", s)
		}
		say("Run emsh help for the list.")
		os.Exit(2)
	}
	err = c.run(args[1:])
	var ex *exitCode
	switch {
	case err == nil:
	case errors.As(err, &ex):
		os.Exit(ex.code)
	case errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errCancelled):
		say("%s", dim("cancelled"))
		os.Exit(130)
	default:
		say("%s %s", red("emsh:"), err.Error())
		os.Exit(1)
	}
}

// exitCode carries a remote command's exit status out to os.Exit.
type exitCode struct{ code int }

func (e *exitCode) Error() string { return fmt.Sprintf("exit %d", e.code) }

// takeGlobal removes --portal from anywhere before "--", so it can be given
// before or after the command.
func takeGlobal(args []string) ([]string, error) {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i:]...)
			break
		}
		switch {
		case a == "--portal" || a == "-portal":
			if i+1 >= len(args) {
				return nil, errors.New("--portal needs an address")
			}
			globalPortal = args[i+1]
			i++
		case strings.HasPrefix(a, "--portal=") || strings.HasPrefix(a, "-portal="):
			globalPortal = a[strings.Index(a, "=")+1:]
		default:
			out = append(out, a)
		}
	}
	return out, nil
}

// parseFlags parses flags given before, between or after the positional
// arguments (`emsh ssh web-01 --ticket …` and `emsh ssh --ticket … web-01`
// both work), stopping at "--", after which everything is positional.
func parseFlags(fs *flag.FlagSet, args []string, use string) error {
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	var flags, pos, after []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			after = append([]string{}, args[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				continue
			}
			f := fs.Lookup(name)
			if f == nil {
				if name == "h" || name == "help" {
					printUsage(fs, use)
					return flag.ErrHelp
				}
				return fmt.Errorf("unknown option %s\nusage: %s", a, use)
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 >= len(args) {
				return fmt.Errorf("%s needs a value\nusage: %s", a, use)
			}
			flags = append(flags, args[i+1])
			i++
			continue
		}
		pos = append(pos, a)
	}
	dashArgs[fs] = after
	// "--" between the flags and the positionals, so a positional is never
	// read as a flag and fs.Args() is exactly what came before a "--".
	if err := fs.Parse(append(append(flags, "--"), pos...)); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printUsage(fs, use)
			return err
		}
		return fmt.Errorf("%v\nusage: %s", err, use)
	}
	return nil
}

func printUsage(fs *flag.FlagSet, use string) {
	fmt.Printf("usage: %s\n", use)
	has := false
	fs.VisitAll(func(*flag.Flag) { has = true })
	if !has {
		return
	}
	fmt.Println("\noptions:")
	fs.VisitAll(func(f *flag.Flag) {
		dash := "--"
		if len(f.Name) == 1 {
			dash = "-"
		}
		fmt.Printf("  %-18s %s\n", dash+f.Name, f.Usage)
	})
}

// dashArgs holds what each command was given after "--".
var dashArgs = map[*flag.FlagSet][]string{}

// restArgs is a command's positional arguments, and what came after "--".
func restArgs(fs *flag.FlagSet) (before, after []string) {
	return fs.Args(), dashArgs[fs]
}

func usage(w io.Writer) {
	fmt.Fprintf(w, "emsh %s — EnvMap Privileged Access from the command line\n\n", version)
	fmt.Fprintln(w, "Every session is opened by the portal, which holds the target's credential,")
	fmt.Fprintln(w, "records the session and applies its rules. emsh holds no credential of a target.")
	groups := []string{}
	byGroup := map[string][]*command{}
	for _, c := range commands {
		if c.hidden {
			continue
		}
		if _, ok := byGroup[c.group]; !ok {
			groups = append(groups, c.group)
		}
		byGroup[c.group] = append(byGroup[c.group], c)
	}
	for _, g := range groups {
		fmt.Fprintf(w, "\n%s\n", g)
		for _, c := range byGroup[g] {
			fmt.Fprintf(w, "  %-11s %s\n", c.name, c.short)
		}
	}
	fmt.Fprintln(w, "\nFirst time:   emsh login envmap.example.com")
	fmt.Fprintln(w, "Then:         emsh ls · emsh ssh <target> · emsh ssh <target> -- uptime")
	fmt.Fprintln(w, "One command:  emsh help <command>")
	fmt.Fprintln(w, "\nEvery command takes --portal <address> to use another signed-in portal;")
	fmt.Fprintln(w, "$EMSH_PORTAL does the same. NO_COLOR turns colour off.")
}

func cmdHelp(args []string) error {
	if len(args) == 0 {
		usage(os.Stdout)
		return nil
	}
	c := find(args[0])
	if c == nil || c.hidden {
		return fmt.Errorf("%q is not a command", args[0])
	}
	fmt.Printf("%s\n\n%s\n", c.short, "usage: "+c.usage)
	if len(c.aliases) > 0 {
		fmt.Printf("also:  %s\n", strings.Join(c.aliases, ", "))
	}
	if ex := examples[c.name]; ex != "" {
		fmt.Printf("\n%s\n", ex)
	}
	fmt.Printf("\nAll options: emsh %s --help\n", c.name)
	return nil
}

var examples = map[string]string{
	"login": `examples:
  emsh login envmap.example.com
  emsh login envmap.example.com --user me@example.com
  emsh login envmap.example.com --browser      # Microsoft, single sign-on or a passkey
  emsh login envmap.example.com --code         # a server with no browser
  emsh login envmap.internal --ca corp-ca.pem  # a portal behind a private CA`,
	"ssh": `examples:
  emsh ssh web-01
  emsh ssh web-01 -- uptime
  emsh ssh db-prod-1 --confirm db-prod-1 --ticket https://jira.example.com/OPS-12 \
           --time 30m --summary "rotate the replication slot"

  Type ~. at the start of a line to leave a session; ~? lists the others.`,
	"cp": `examples:
  emsh cp web-01:/var/log/nginx/error.log .
  emsh cp ./build.tar.gz web-01:/tmp/
  emsh cp web-01:/etc/hosts -            # to standard output

  Files move inside a session you hold on the target. If you have none open,
  emsh opens one for the copy (recorded like any other) and closes it after.`,
	"request": `examples:
  emsh request db-prod-1 --reason "fix the stuck migration" \
               --ticket https://jira.example.com/OPS-12 --time 1h --wait`,
	"play": `examples:
  emsh play ps-1a2b3c4d
  emsh play ps-1a2b3c4d --speed 4 --idle 1
  emsh play ps-1a2b3c4d --save session.cast   # asciinema can play it too`,
}

// suggest finds the command a mistyped name was probably meant to be.
func suggest(name string) string {
	best, bestD := "", 3
	for _, c := range commands {
		if c.hidden {
			continue
		}
		for _, n := range append([]string{c.name}, c.aliases...) {
			if d := editDistance(name, n); d < bestD {
				best, bestD = c.name, d
			}
		}
	}
	return best
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

// signedInClient is the profile and client every command after login uses.
func signedInClient() (*profile, *client, error) {
	st, err := loadStore()
	if err != nil {
		return nil, nil, err
	}
	p, err := st.pick(globalPortal)
	if err != nil {
		return nil, nil, err
	}
	if !p.signedIn() {
		return nil, nil, fmt.Errorf("your sign-in to %s has ended — run: emsh login %s", p.Base, shortBase(p.Base))
	}
	c, err := newClient(p)
	if err != nil {
		return nil, nil, err
	}
	return p, c, nil
}

// relogin turns "your sign-in has ended" into the command that fixes it.
func relogin(err error, p *profile) error {
	var ae *apiError
	if errors.As(err, &ae) && ae.Relogin {
		return fmt.Errorf("%s\n  run: emsh login %s", ae.Message, shortBase(p.Base))
	}
	return err
}

func shortBase(base string) string {
	return strings.TrimPrefix(base, "https://")
}

func absPath(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

func cmdUse(args []string) error {
	st, err := loadStore()
	if err != nil {
		return err
	}
	if len(args) != 1 {
		names := []string{}
		for _, p := range st.sorted() {
			mark := "  "
			if p.Base == st.Current {
				mark = "* "
			}
			names = append(names, mark+p.Base)
		}
		sort.Strings(names)
		if len(names) > 0 {
			fmt.Println(strings.Join(names, "\n"))
		}
		return errors.New("usage: emsh use <portal>")
	}
	p, err := st.pick(args[0])
	if err != nil {
		return err
	}
	st.Current = p.Base
	if err := st.save(); err != nil {
		return err
	}
	say("%s commands now use %s", green("✓"), p.Base)
	return nil
}

func cmdVersion(args []string) error {
	fmt.Printf("emsh %s\n", version)
	st, err := loadStore()
	if err != nil {
		return nil
	}
	p, err := st.pick(globalPortal)
	if err != nil || p == nil {
		return nil
	}
	c, err := newClient(p)
	if err != nil {
		return nil
	}
	var info portalInfo
	if err := c.do("GET", "/api/cli/v1/info", nil, nil, &info); err == nil {
		fmt.Printf("portal %s at %s\n", info.Version, p.Base)
		if older(version, info.Version) {
			say("%s", amber("emsh is older than the portal — emsh update says how to update it"))
		}
	}
	return nil
}

func cmdUpdate(args []string) error {
	exe, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	low := strings.ToLower(exe)
	base := "https://<your portal>"
	if st, err := loadStore(); err == nil {
		if p, err := st.pick(globalPortal); err == nil {
			base = p.Base
		}
	}
	switch {
	case strings.Contains(low, "/cellar/") || strings.Contains(low, "/homebrew/") || strings.Contains(low, "linuxbrew"):
		fmt.Println("brew upgrade envmap")
	case strings.Contains(low, `\scoop\`):
		fmt.Println("scoop update emsh")
	case strings.Contains(low, `\chocolatey\`):
		fmt.Println("choco upgrade emsh")
	case strings.Contains(low, `\winget\`) || strings.Contains(low, `\microsoft\winget\`):
		fmt.Println("winget upgrade EnvMap.emsh")
	case strings.HasPrefix(low, "/usr/bin/"):
		// /usr/bin is a package's: the install script never writes there.
		fmt.Println(linuxUpdate(fileExists))
	case isWindows():
		fmt.Printf("irm %s/cli/install.ps1 | iex\n", base)
	default:
		fmt.Printf("curl -fsSL %s/cli/install.sh | sh\n", base)
	}
	return nil
}

// linuxUpdate is what updates an emsh that a package installed: the command
// of the package manager this machine has, newest first, as the manual gives
// it. exists is os.Stat in use, and a stand-in in the tests.
func linuxUpdate(exists func(string) bool) string {
	switch {
	case exists("/usr/bin/apt-get"):
		return "sudo apt update && sudo apt install envmap"
	case exists("/usr/bin/dnf"):
		return "sudo dnf upgrade envmap"
	case exists("/usr/bin/yum"):
		return "sudo yum update envmap"
	}
	return "Update it with the package manager that installed it (the package is called envmap)."
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
