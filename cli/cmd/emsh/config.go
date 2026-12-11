package main

// Where emsh keeps its sign-ins: one profile per portal, in a file only the
// owner may read. The secret in it is a bearer token that ends with the
// browser sign-in's lifetime, and with the account's password, authenticator
// or access.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type profile struct {
	Base     string `json:"base"`
	Name     string `json:"name,omitempty"`
	Email    string `json:"email,omitempty"`
	Token    string `json:"token,omitempty"`
	Expires  int64  `json:"expires,omitempty"`
	CAFile   string `json:"ca_file,omitempty"`
	Insecure bool   `json:"insecure,omitempty"`
	Version  string `json:"version,omitempty"`
}

type store struct {
	Current  string              `json:"current"`
	Profiles map[string]*profile `json:"profiles"`
}

func homeDir() (string, error) {
	if d := os.Getenv("EMSH_HOME"); d != "" {
		return d, nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		h, herr := os.UserHomeDir()
		if herr != nil {
			return "", err
		}
		return filepath.Join(h, ".emsh"), nil
	}
	return filepath.Join(base, "emsh"), nil
}

func storePath() (string, error) {
	d, err := homeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "profiles.json"), nil
}

func loadStore() (*store, error) {
	p, err := storePath()
	if err != nil {
		return nil, err
	}
	s := &store{Profiles: map[string]*profile{}}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, fmt.Errorf("%s is not readable (%v) — delete it and sign in again", p, err)
	}
	if s.Profiles == nil {
		s.Profiles = map[string]*profile{}
	}
	return s, nil
}

func (s *store) save() error {
	p, err := storePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	// Written beside and renamed over, so a crash never leaves half a file;
	// created 0600, so the token is never readable by another account.
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(tmp, 0o600)
	return os.Rename(tmp, p)
}

// normBase turns what somebody typed into the portal's base URL:
// "envmap.example.com" -> "https://envmap.example.com".
func normBase(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("give the portal's address, e.g. emsh login envmap.example.com")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("%q is not a portal address", s)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery, u.Fragment = "", ""
	return u.String(), nil
}

// pick chooses the profile a command runs against: --portal, then
// $EMSH_PORTAL, then the one signed in last.
func (s *store) pick(want string) (*profile, error) {
	if want == "" {
		want = os.Getenv("EMSH_PORTAL")
	}
	if want != "" {
		base, err := normBase(want)
		if err != nil {
			return nil, err
		}
		if p := s.Profiles[base]; p != nil {
			return p, nil
		}
		// a bare host also finds an http:// profile
		for k, p := range s.Profiles {
			if strings.EqualFold(strings.SplitN(k, "://", 2)[1], strings.SplitN(base, "://", 2)[1]) {
				return p, nil
			}
		}
		return nil, fmt.Errorf("not signed in to %s — run: emsh login %s", base, want)
	}
	if p := s.Profiles[s.Current]; p != nil {
		return p, nil
	}
	return nil, errors.New("not signed in — run: emsh login <portal address>")
}

func (s *store) sorted() []*profile {
	out := make([]*profile, 0, len(s.Profiles))
	for _, p := range s.Profiles {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Base < out[j].Base })
	return out
}

func (p *profile) signedIn() bool {
	return p.Token != "" && time.Now().Unix() < p.Expires
}
