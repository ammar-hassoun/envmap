package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestStandInAnswers(t *testing.T) {
	dir := t.TempDir()
	logf := filepath.Join(dir, "envmove.log")
	body := strings.Repeat("ARRIVED: thawed and running here\n", 200) // 6600 bytes: more than one read of 4096
	os.WriteFile(logf, []byte(body), 0o600)
	other := filepath.Join(dir, "shadow")
	os.WriteFile(other, []byte("secret"), 0o600)
	running := true
	var stopped []string
	s := newStandIn(logf, func() bool { return running }, func(m string) error { stopped = append(stopped, m); return nil })
	ask := func(req string) map[string]any {
		t.Helper()
		out, mark := s.answer(req)
		if mark {
			t.Errorf("%s: marked, only guest-sync-delimited is", req)
		}
		var m map[string]any
		if json.Unmarshal([]byte(out), &m) != nil {
			t.Fatalf("%s: answer is not JSON: %q", req, out)
		}
		return m
	}
	if out, mark := s.answer("\xff{\"execute\":\"guest-sync-delimited\",\"arguments\":{\"id\":1234567}}\n"); !mark || out != `{"return":1234567}` {
		t.Errorf("guest-sync-delimited: %q mark %v", out, mark)
	}
	if m := ask(`{"execute":"guest-ping"}`); m["return"] == nil {
		t.Errorf("guest-ping: %v", m)
	}
	info := ask(`{"execute":"guest-info"}`)["return"].(map[string]any)
	if info["version"] != standInVersion || info["envmove-engine"] != "running" {
		t.Errorf("guest-info: %v", info)
	}
	// nothing but the engine's log opens, and nothing runs
	for _, req := range []string{
		`{"execute":"guest-file-open","arguments":{"path":"` + other + `"}}`,
		`{"execute":"guest-file-open","arguments":{"path":"` + logf + `","mode":"w"}}`,
		`{"execute":"guest-file-open","arguments":{"path":"` + logf + `","mode":"a+"}}`,
	} {
		if m := ask(req); m["error"] == nil {
			t.Errorf("%s: opened, only the engine's log may, to read", req)
		}
	}
	for _, c := range []string{"guest-exec", "guest-file-write", "guest-set-user-password", "guest-exec-status"} {
		m := ask(`{"execute":"` + c + `","arguments":{"path":"/bin/sh"}}`)
		if e, _ := m["error"].(map[string]any); e == nil || e["class"] != "CommandNotFound" {
			t.Errorf("%s: %v, want CommandNotFound", c, m)
		}
	}
	read := func() (string, bool) {
		h := ask(`{"execute":"guest-file-open","arguments":{"path":"` + logf + `"}}`)["return"]
		if h == nil {
			t.Fatal("the engine's log did not open")
		}
		hs, _ := json.Marshal(h)
		var got []byte
		for i := 0; i < 10; i++ {
			r := ask(`{"execute":"guest-file-read","arguments":{"handle":` + string(hs) + `,"count":4096}}`)["return"].(map[string]any)
			b, _ := base64.StdEncoding.DecodeString(r["buf-b64"].(string))
			got = append(got, b...)
			if r["eof"] == true {
				break
			}
		}
		ask(`{"execute":"guest-file-close","arguments":{"handle":` + string(hs) + `}}`)
		return string(got), s.readOut
	}
	if got, out := read(); got != body || out {
		t.Errorf("read while the engine runs: %d bytes, read out %v; want all %d and not read out (it still writes)", len(got), out, len(body))
	}
	running = false
	if eng := ask(`{"execute":"guest-info"}`)["return"].(map[string]any)["envmove-engine"]; eng != "ended" {
		t.Errorf("guest-info after the engine ended: %v", eng)
	}
	if got, out := read(); got != body || !out {
		t.Errorf("read after the engine ended: %d bytes, read out %v; want all and read out", len(got), out)
	}
	if out, _ := s.answer(`{"execute":"guest-shutdown","arguments":{"mode":"reboot"}}`); out != "" || len(stopped) != 1 || stopped[0] != "reboot" {
		t.Errorf("guest-shutdown: answered %q, stopped %v (qemu-ga sends nothing and does it)", out, stopped)
	}
	s.answer(`{"execute":"guest-shutdown"}`)
	if len(stopped) != 2 || stopped[1] != "powerdown" {
		t.Errorf("guest-shutdown without a mode: %v", stopped)
	}
}

func TestStandInLetsGo(t *testing.T) {
	dir := t.TempDir()
	logf := filepath.Join(dir, "l")
	os.WriteFile(logf, []byte("x\n"), 0o600)
	clock := time.Unix(1000, 0)
	now := func() time.Time { return clock }
	// read through: let go standInGrace later, not before
	s := newStandIn(logf, func() bool { return false }, nil)
	lines, tick := make(chan string, 8), make(chan time.Time)
	var w strings.Builder
	lines <- `{"execute":"guest-file-open","arguments":{"path":"` + logf + `"}}`
	lines <- `{"execute":"guest-file-read","arguments":{"handle":1001,"count":4096}}`
	lines <- `{"execute":"guest-file-close","arguments":{"handle":1001}}`
	done := make(chan string)
	until := clock.Add(standInFor) // here, not in the goroutine: the test moves the clock
	go func() { done <- serveStandIn(s, lines, &w, until, now, tick) }()
	time.Sleep(50 * time.Millisecond)
	select {
	case why := <-done:
		t.Fatalf("let go at once after the read (%s); EnvMap's last steps get %s", why, standInGrace)
	default:
	}
	clock = clock.Add(standInGrace)
	tick <- clock
	if why := <-done; !strings.Contains(why, "read") {
		t.Errorf("after the read and the grace: %q", why)
	}
	// nobody reads: let go at `until`
	s2 := newStandIn(logf, func() bool { return true }, nil)
	clock = time.Unix(5000, 0)
	until = clock.Add(standInFor)
	go func() { done <- serveStandIn(s2, make(chan string), &w, until, now, tick) }()
	clock = clock.Add(standInFor - time.Second)
	tick <- clock
	select {
	case why := <-done:
		t.Fatalf("let go before %s: %s", standInFor, why)
	case <-time.After(50 * time.Millisecond):
	}
	clock = clock.Add(time.Second)
	tick <- clock
	select {
	case why := <-done:
		if !strings.Contains(why, "passed") {
			t.Errorf("at the end of its time: %q", why)
		}
	case <-time.After(2 * time.Second):
		t.Errorf("still holds the port after %s", standInFor)
	}
}

func TestStandInWired(t *testing.T) {
	b, _ := os.ReadFile("platform_linux.go")
	if !regexp.MustCompile(`(?s)if platform == "kvm" \{\s+if !appears\(agentPort.*?\n\t\t\}\n\t\tif noAgentHere\(units\) \{\s+startStandIn\(\)[^\n]*\n\s+return\s+\}\n\t\}`).Match(b) {
		t.Error("platform_linux.go: a system with no agent arriving on Proxmox does not get the stand-in once the port is there")
	}
	m, _ := os.ReadFile("main.go")
	if !regexp.MustCompile(`case "qga":[^\n]*\n\s+err = runQGA\(os\.Args\[2:\]\)`).Match(m) {
		t.Error("main.go: no qga role")
	}
	q, _ := os.ReadFile("qgastand_linux.go")
	if !regexp.MustCompile(`if unitProp\(systemctl, u, "LoadState"\) == "loaded" \{\s+return false`).Match(q) {
		t.Error("qgastand_linux.go: the stand-in answers where an agent is installed (switched off is the owner's choice)")
	}
}

func TestUnitPropOldSystemd(t *testing.T) {
	var asked [][]string
	v219 := func(args ...string) (string, error) {
		asked = append(asked, args)
		for _, a := range args {
			if a == "--value" {
				return "systemctl: unrecognized option '--value'", fmt.Errorf("exit status 1")
			}
		}
		return "LoadState=masked", nil
	}
	if got := unitProp(v219, "data.mount", "LoadState"); got != "masked" {
		t.Errorf("systemd 219: %q (asked %v), want masked", got, asked)
	}
	several := func(args ...string) (string, error) { return "Id=x.device\nSysFSPath=/sys/devices/pci0000:00/x\n", nil }
	if got := unitProp(several, "x.device", "SysFSPath"); got != "/sys/devices/pci0000:00/x" {
		t.Errorf("among other lines: %q", got)
	}
	if got := unitProp(func(...string) (string, error) { return "", fmt.Errorf("no systemd") }, "u", "LoadState"); got != "" {
		t.Errorf("no answer: %q", got)
	}
	// nothing in the engine asks for --value: systemd 219 refuses it
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		if strings.Contains(string(b), `"--value"`) {
			t.Errorf("%s asks systemctl for --value, which systemd 219 (CentOS 7) does not know", f)
		}
	}
}
