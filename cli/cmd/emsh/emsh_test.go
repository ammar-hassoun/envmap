package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSplitUTF8KeepsAHalfCharacterBack(t *testing.T) {
	b := []byte("é€") // 2 bytes + 3 bytes
	for cut := 0; cut <= len(b); cut++ {
		whole, rest := splitUTF8(b[:cut])
		if string(whole)+string(rest) != string(b[:cut]) {
			t.Fatalf("cut %d: lost bytes", cut)
		}
		if !utf8Valid(whole) {
			t.Fatalf("cut %d: sent half a character %q", cut, whole)
		}
	}
	if w, r := splitUTF8([]byte{0xff}); len(w) != 1 || len(r) != 0 {
		t.Fatalf("an invalid byte must go, not wait for ever: %q %q", w, r)
	}
}

func utf8Valid(b []byte) bool { return strings.ToValidUTF8(string(b), "?") == string(b) }

func TestCRLFWriter(t *testing.T) {
	var out bytes.Buffer
	w := &crlfWriter{w: &out}
	for _, piece := range []string{"a\r", "\nb\r\n", "c\rd", "\r"} {
		w.Write([]byte(piece))
	}
	w.flush()
	if got := out.String(); got != "a\nb\nc\rd\r" {
		t.Fatalf("got %q", got)
	}
}

func TestMinutesAndLabels(t *testing.T) {
	cases := map[string]int{"30m": 30, "1h": 60, "90": 90, "1 hour": 60, "2 hours": 120,
		"15 minutes": 15, "1h30m": 90, "": 0, "soon": 0}
	for in, want := range cases {
		if got := minutesOf(in); got != want {
			t.Errorf("minutesOf(%q) = %d, want %d", in, got, want)
		}
	}
	labels := []string{"15 minutes", "30 minutes", "1 hour", "2 hours"}
	for in, want := range map[string]string{"1h": "1 hour", "30": "30 minutes", "2 HOURS": "2 hours"} {
		if got, err := timeLabel(in, labels); err != nil || got != want {
			t.Errorf("timeLabel(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := timeLabel("3h", labels); err == nil {
		t.Error("a length the portal does not offer must be refused here, not by the gate")
	}
}

func TestSplitRemote(t *testing.T) {
	for in, want := range map[string][2]string{
		"web-01:/etc/hosts": {"web-01", "/etc/hosts"},
		"web-01:":           {"web-01", ""},
		"web-01:rel/path":   {"web-01", "rel/path"},
	} {
		tg, p, ok := splitRemote(in)
		if !ok || tg != want[0] || p != want[1] {
			t.Errorf("splitRemote(%q) = %q %q %v", in, tg, p, ok)
		}
	}
	for _, local := range []string{"./a:b", "/tmp/x:y", "plain", ":nohost"} {
		if _, _, ok := splitRemote(local); ok {
			t.Errorf("%q is local", local)
		}
	}
}

func TestNormBase(t *testing.T) {
	for in, want := range map[string]string{
		"envmap.example.com":             "https://envmap.example.com",
		"https://envmap.example.com/":    "https://envmap.example.com",
		"http://127.0.0.1:8471":          "http://127.0.0.1:8471",
		"envmap.example.com/portal/?x=1": "https://envmap.example.com/portal",
	} {
		if got, err := normBase(in); err != nil || got != want {
			t.Errorf("normBase(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "ftp://x", "https://"} {
		if _, err := normBase(bad); err == nil {
			t.Errorf("normBase(%q) should refuse", bad)
		}
	}
}

func TestOlder(t *testing.T) {
	if !older("0.7.89", "0.7.90") || older("0.7.90", "0.7.90") || older("0.8.0", "0.7.99") {
		t.Fatal("version order")
	}
	if older("dev", "0.7.90") || older("0.7.90", "weird") {
		t.Fatal("an unreadable version is never called older")
	}
}

func TestParseFlagsAnyOrderAndDoubleDash(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	ticket := fs.String("ticket", "", "")
	wait := fs.Bool("wait", false, "")
	err := parseFlags(fs, []string{"web-01", "--ticket", "https://t/1", "--wait", "--", "ls", "-la"}, "u")
	if err != nil {
		t.Fatal(err)
	}
	pos, after := restArgs(fs)
	if *ticket != "https://t/1" || !*wait || len(pos) != 1 || pos[0] != "web-01" ||
		strings.Join(after, " ") != "ls -la" {
		t.Fatalf("got %q %v %q %q", *ticket, *wait, pos, after)
	}
	// "--" first: nothing positional before it, everything after it kept
	fs2 := flag.NewFlagSet("y", flag.ContinueOnError)
	if err := parseFlags(fs2, []string{"--", "-rf"}, "u"); err != nil {
		t.Fatal(err)
	}
	if pos, after := restArgs(fs2); len(pos) != 0 || len(after) != 1 || after[0] != "-rf" {
		t.Fatalf("got %q %q", pos, after)
	}
	fs3 := flag.NewFlagSet("z", flag.ContinueOnError)
	if err := parseFlags(fs3, []string{"--nope"}, "u"); err == nil {
		t.Fatal("an unknown option must be refused")
	}
}

func TestTakeGlobalPortal(t *testing.T) {
	globalPortal = ""
	got, err := takeGlobal([]string{"ls", "--portal", "a.example", "x", "--", "--portal", "b"})
	if err != nil || globalPortal != "a.example" || strings.Join(got, " ") != "ls x -- --portal b" {
		t.Fatalf("%q %q %v", got, globalPortal, err)
	}
	globalPortal = ""
}

func TestPlayCastWritesOutputOnly(t *testing.T) {
	cast := `{"version": 2, "width": 80, "height": 24}
[0.1, "o", "hello "]
[0.2, "i", "secret"]
[0.3, "o", "world\r\n"]
not json
[0.4, "r", "100x30"]
`
	var out bytes.Buffer
	if err := playCast(strings.NewReader(cast), &out, 0, 0, nil); err != nil {
		t.Fatal(err)
	}
	if out.String() != "hello world\r\n" {
		t.Fatalf("got %q", out.String())
	}
}

// keyboard is driven through a real socket pair: what the portal receives
// is what the keys produced.
func TestKeyboardEscapes(t *testing.T) {
	cases := []struct {
		keys  string
		want  string
		leave bool
	}{
		{"ls\r", "ls\r", false},
		{"~.", "", true},
		{"a~.", "a~.", false},  // not at the start of a line
		{"x\r~.", "x\r", true}, // after Enter it is
		{"~~", "~", false},     // a single ~
		{"~x", "~x", false},    // not an escape: both go
		{"~?ok", "ok", false},  // the list, then on
		{"é~.", "é~.", false},  // a character is not a line start
	}
	for _, c := range cases {
		got, left := runKeyboard(t, c.keys)
		if got != c.want || left != c.leave {
			t.Errorf("keys %q: sent %q leave=%v, want %q leave=%v", c.keys, got, left, c.want, c.leave)
		}
	}
}

func runKeyboard(t *testing.T, keys string) (string, bool) {
	t.Helper()
	a, b := net.Pipe()
	s := &liveSession{ws: &wsConn{conn: a}}
	var sent strings.Builder
	done := make(chan struct{})
	go func() {
		defer close(done)
		ws := &serverSide{c: b}
		for {
			msg, err := ws.read()
			if err != nil {
				return
			}
			var m map[string]string
			if json.Unmarshal(msg, &m) == nil {
				sent.WriteString(m["i"])
			}
		}
	}()
	left := keyboard(s, strings.NewReader(keys))
	a.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the reader did not finish")
	}
	return sent.String(), left
}

// serverSide reads the client's masked frames, as a server would.
type serverSide struct{ c net.Conn }

func (s *serverSide) read() ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(s.c, h[:]); err != nil {
		return nil, err
	}
	n := int(h[1] & 0x7f)
	switch n {
	case 126:
		var l [2]byte
		if _, err := io.ReadFull(s.c, l[:]); err != nil {
			return nil, err
		}
		n = int(l[0])<<8 | int(l[1])
	case 127:
		var l [8]byte
		if _, err := io.ReadFull(s.c, l[:]); err != nil {
			return nil, err
		}
		n = int(l[6])<<8 | int(l[7])
	}
	var mask [4]byte
	if _, err := io.ReadFull(s.c, mask[:]); err != nil {
		return nil, err
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(s.c, p); err != nil {
		return nil, err
	}
	for i := range p {
		p[i] ^= mask[i%4]
	}
	return p, nil
}

func TestEditDistanceSuggests(t *testing.T) {
	if suggest("lgoin") != "login" || suggest("sesions") != "sessions" || suggest("zzzzzz") != "" {
		t.Fatal("suggestions")
	}
}

func TestLinuxUpdateNamesThePackageManagerThisMachineHas(t *testing.T) {
	has := func(paths ...string) func(string) bool {
		return func(p string) bool {
			for _, x := range paths {
				if x == p {
					return true
				}
			}
			return false
		}
	}
	cases := []struct {
		have []string
		want string
	}{
		{[]string{"/usr/bin/apt-get"}, "sudo apt update && sudo apt install envmap"},
		{[]string{"/usr/bin/dnf", "/usr/bin/yum"}, "sudo dnf upgrade envmap"},
		{[]string{"/usr/bin/yum"}, "sudo yum update envmap"},
		{nil, "the package is called envmap"},
	}
	for _, c := range cases {
		if got := linuxUpdate(has(c.have...)); !strings.Contains(got, c.want) {
			t.Errorf("with %v: %q, want %q", c.have, got, c.want)
		}
	}
}
