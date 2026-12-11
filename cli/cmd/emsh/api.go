package main

// Talking to the portal: JSON over HTTPS to /api/cli/v1, the bearer token on
// every call, and the portal's own words when it refuses.

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
)

type client struct {
	p    *profile
	http *http.Client
	tls  *tls.Config
}

// apiError is a refusal from the portal, in its own words.
type apiError struct {
	Status  int
	Message string
	Relogin bool
	Body    map[string]any
}

func (e *apiError) Error() string { return e.Message }

func userAgent() string {
	return fmt.Sprintf("emsh/%s (%s/%s)", version, runtime.GOOS, runtime.GOARCH)
}

func tlsFor(p *profile) (*tls.Config, error) {
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if p.Insecure {
		// Asked for by name (--insecure) and said aloud on every sign-in:
		// for a test portal with a self-signed certificate, never a real one.
		conf.InsecureSkipVerify = true
	}
	if p.CAFile != "" {
		pem, err := os.ReadFile(p.CAFile)
		if err != nil {
			return nil, fmt.Errorf("the CA file %s: %v", p.CAFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("the CA file %s holds no PEM certificate", p.CAFile)
		}
		conf.RootCAs = pool
	}
	return conf, nil
}

func newClient(p *profile) (*client, error) {
	conf, err := tlsFor(p)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = conf
	return &client{p: p, tls: conf, http: &http.Client{
		Transport: tr,
		Timeout:   0, // downloads can be long; each call sets its own deadline where it matters
		// A redirect from the API is never right (a sign-in page, a proxy's
		// login): say what happened rather than follow it and parse HTML.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *client) url(path string, q url.Values) string {
	u := c.p.Base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return u
}

func (c *client) do(method, path string, q url.Values, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.url(path, q), rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.send(req, out, 60*time.Second)
}

func (c *client) send(req *http.Request, out any, timeout time.Duration) error {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent())
	if c.p.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.p.Token)
	}
	if timeout > 0 {
		cl := *c.http
		cl.Timeout = timeout
		return c.finish(cl.Do(req))(out)
	}
	return c.finish(c.http.Do(req))(out)
}

func (c *client) finish(resp *http.Response, err error) func(any) error {
	return func(out any) error {
		if err != nil {
			return friendlyNetErr(c.p.Base, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		if resp.StatusCode >= 300 {
			return refusal(resp, b)
		}
		if out == nil {
			return nil
		}
		if err := json.Unmarshal(b, out); err != nil {
			return fmt.Errorf("the portal answered something emsh cannot read (%v) — is %s an EnvMap portal?", err, c.p.Base)
		}
		return nil
	}
}

func refusal(resp *http.Response, b []byte) error {
	e := &apiError{Status: resp.StatusCode}
	var m map[string]any
	if json.Unmarshal(b, &m) == nil {
		e.Body = m
		if s, ok := m["error"].(string); ok {
			e.Message = s
		}
		if r, ok := m["relogin"].(bool); ok {
			e.Relogin = r
		}
	}
	if e.Message == "" {
		switch {
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			e.Message = fmt.Sprintf("the portal redirected to %s — this does not look like an EnvMap portal that serves emsh (it needs a release that includes emsh)", resp.Header.Get("Location"))
		case resp.StatusCode == 404:
			e.Message = "this portal does not serve emsh — it needs an EnvMap release that includes emsh, with Privileged Access switched on"
		default:
			t := strings.TrimSpace(string(b))
			if len(t) > 200 {
				t = t[:200] + "…"
			}
			e.Message = fmt.Sprintf("the portal answered %s %s", resp.Status, t)
		}
	}
	if resp.StatusCode == 401 {
		e.Relogin = true
	}
	return e
}

func friendlyNetErr(base string, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ce *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	switch {
	case errors.As(err, &ce), errors.As(err, &ua):
		return fmt.Errorf("%s presented a certificate this computer does not trust (%v). If the portal uses a private CA, sign in with --ca <file.pem>", base, err)
	case errors.As(err, &hn):
		return fmt.Errorf("%s presented a certificate for another name (%v)", base, err)
	}
	return fmt.Errorf("could not reach %s: %v", base, err)
}

// download writes a GET's body to w, for recordings and files.
func (c *client) download(path string, q url.Values, w io.Writer) (int64, error) {
	req, err := http.NewRequest("GET", c.url(path, q), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", userAgent())
	req.Header.Set("Authorization", "Bearer "+c.p.Token)
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, friendlyNetErr(c.p.Base, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return 0, refusal(resp, b)
	}
	return io.Copy(w, resp.Body)
}

// upload sends one file as a multipart form, streamed rather than read into
// memory first.
func (c *client) upload(path string, fields map[string]string, fileField, name string, r io.Reader, out any) error {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		for k, v := range fields {
			if err := mw.WriteField(k, v); err != nil {
				pw.CloseWithError(err)
				return
			}
		}
		fw, err := mw.CreateFormFile(fileField, name)
		if err != nil {
			pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(fw, r); err != nil {
			pw.CloseWithError(err)
			return
		}
		pw.CloseWithError(mw.Close())
	}()
	req, err := http.NewRequest("POST", c.url(path, nil), pr)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return c.send(req, out, 0)
}

// ── the API's shapes ───────────────────────────────────────────

type portalInfo struct {
	API          int     `json:"api"`
	Name         string  `json:"name"`
	Version      string  `json:"version"`
	CLI          bool    `json:"cli"`
	Base         string  `json:"base"`
	SessionHours float64 `json:"session_hours"`
	Methods      struct {
		Password  bool     `json:"password"`
		Browser   bool     `json:"browser"`
		Device    bool     `json:"device"`
		Microsoft []string `json:"microsoft"`
		OIDC      string   `json:"oidc"`
	} `json:"methods"`
}

type signedIn struct {
	Token   string `json:"token"`
	Expires int64  `json:"expires"`
	User    struct {
		Email string `json:"email"`
		Name  string `json:"name"`
	} `json:"user"`
	Portal struct {
		Base    string `json:"base"`
		Version string `json:"version"`
	} `json:"portal"`
}

type grantInfo struct {
	ID          string `json:"id"`
	SecondsLeft int    `json:"seconds_left"`
}

type target struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Protocol       string     `json:"protocol"`
	ProtoLabel     string     `json:"proto_label"`
	Address        string     `json:"address"`
	Port           any        `json:"port"`
	Username       string     `json:"username"`
	Hostname       string     `json:"hostname"`
	Label          string     `json:"label"`
	Env            string     `json:"env"`
	EnvLabel       string     `json:"env_label"`
	IsProd         bool       `json:"is_prod"`
	Source         string     `json:"source"`
	Project        string     `json:"project_name"`
	Region         string     `json:"region_name"`
	Live           bool       `json:"live"`
	MayConnect     bool       `json:"may_connect"`
	NeedsName      bool       `json:"needs_name"`
	NeedsReason    bool       `json:"needs_reason"`
	NeedsApproval  bool       `json:"needs_approval"`
	Grant          *grantInfo `json:"grant"`
	PendingRequest string     `json:"pending_request"`
	OpenURL        string     `json:"open_url"`
}

type targetList struct {
	Targets      []target `json:"targets"`
	SessionTimes []string `json:"session_times"`
}

type accessRequest struct {
	ID          string `json:"id"`
	Who         string `json:"who"`
	TargetID    string `json:"target_id"`
	TargetName  string `json:"target_name"`
	Reason      string `json:"reason"`
	Ticket      string `json:"ticket"`
	Minutes     int    `json:"minutes"`
	State       string `json:"state"`
	SecondsLeft int    `json:"seconds_left"`
	Created     string `json:"created"`
	Decided     string `json:"decided"`
	DecidedBy   string `json:"decided_by"`
	Note        string `json:"note"`
}

type session struct {
	ID          string  `json:"id"`
	TargetID    string  `json:"target_id"`
	TargetName  string  `json:"target_name"`
	Target      string  `json:"target"`
	Protocol    string  `json:"protocol"`
	Who         string  `json:"who"`
	Address     string  `json:"address"`
	Started     string  `json:"started"`
	Ended       string  `json:"ended"`
	Seconds     int     `json:"seconds"`
	Took        string  `json:"took"`
	Status      string  `json:"status"`
	RecKind     string  `json:"rec_kind"`
	CmdCount    int     `json:"cmd_count"`
	Reason      string  `json:"reason"`
	Ticket      string  `json:"ticket"`
	Recorded    bool    `json:"recorded"`
	Watchable   bool    `json:"watchable"`
	HasRec      bool    `json:"has_recording"`
	ReplayURL   string  `json:"replay_url"`
	SessionTime string  `json:"session_time"`
	Project     string  `json:"project_name"`
	Region      string  `json:"region_name"`
	Since       float64 `json:"since"`
	IP          string  `json:"ip"`
	Integrity   any     `json:"integrity"`
}

type whoami struct {
	Email      string   `json:"email"`
	Name       string   `json:"name"`
	Role       string   `json:"role"`
	Areas      []string `json:"areas"`
	MayConnect bool     `json:"may_connect"`
	MayApprove bool     `json:"may_approve"`
	SignIn     struct {
		ID      string `json:"id"`
		Via     string `json:"via"`
		Client  string `json:"client"`
		Host    string `json:"host"`
		Created int64  `json:"created"`
		Expires int64  `json:"expires"`
	} `json:"sign_in"`
	Portal struct {
		Base    string `json:"base"`
		Version string `json:"version"`
		Name    string `json:"name"`
	} `json:"portal"`
	Rules struct {
		Connect         bool     `json:"connect"`
		RecordSessions  bool     `json:"record_sessions"`
		RequireReason   string   `json:"require_reason"`
		RequireApproval string   `json:"require_approval"`
		IdleTimeout     int      `json:"idle_timeout"`
		MaxDuration     int      `json:"max_duration"`
		MaxConcurrent   int      `json:"max_concurrent"`
		SessionTimes    []string `json:"session_times"`
	} `json:"rules"`
}
