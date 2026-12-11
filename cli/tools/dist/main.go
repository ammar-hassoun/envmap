// dist builds emsh for every platform it is offered on and packs each build
// the way the install scripts and the package managers expect it:
//
//	emsh_<version>_<os>_<arch>.tar.gz   (linux, darwin: emsh, LICENSE, README.txt)
//	emsh_<version>_<os>_<arch>.zip      (windows: emsh.exe, LICENSE, README.txt)
//	SHA256SUMS
//
//	go run ./tools/dist -version 0.7.90 -out dist [-license ../LICENSE]
//
// The archives are reproducible: fixed file times (SOURCE_DATE_EPOCH, else
// 1 January 2026), fixed owners and modes, a fixed order, and -trimpath with
// no build id. The same source and Go version give the same bytes, so a
// checksum published anywhere can be checked against the portal's copy.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var platforms = []struct{ os, arch string }{
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"linux", "amd64"}, {"linux", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
}

var versionRe = regexp.MustCompile(`^[0-9A-Za-z.+-]{1,40}$`)

const readme = `emsh — EnvMap Privileged Access from the command line

  emsh login <your portal>     sign in (password and authenticator code,
                               or --browser for single sign-on and passkeys)
  emsh ls                      the targets you may see
  emsh ssh <target>            a recorded SSH session
  emsh help                    everything else

Every session is opened by the portal, which holds the target's credential,
records the session and applies its rules. emsh holds no credential of a
target. Your portal's Privileged Access → Command line page says more.
`

func main() {
	ver := flag.String("version", "", "the version to stamp and name the archives with")
	out := flag.String("out", "dist", "where to write the archives")
	lic := flag.String("license", "", "a LICENSE file to put in each archive")
	pkg := flag.String("pkg", "./cmd/emsh", "the package to build")
	flag.Parse()
	if !versionRe.MatchString(*ver) {
		fail("give -version (letters, digits, . + - only)")
	}
	when := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			fail("SOURCE_DATE_EPOCH is not a number")
		}
		when = time.Unix(n, 0).UTC()
	}
	var license []byte
	if *lic != "" {
		b, err := os.ReadFile(*lic)
		if err != nil {
			fail(err.Error())
		}
		license = b
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fail(err.Error())
	}
	work, err := os.MkdirTemp("", "emsh-dist-")
	if err != nil {
		fail(err.Error())
	}
	defer os.RemoveAll(work)

	sums := map[string]string{}
	for _, p := range platforms {
		exe := "emsh"
		if p.os == "windows" {
			exe = "emsh.exe"
		}
		bin := filepath.Join(work, p.os+"_"+p.arch, exe)
		cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false",
			"-ldflags", "-s -w -buildid= -X main.version="+*ver, "-o", bin, *pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+p.os, "GOARCH="+p.arch)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			fail(fmt.Sprintf("building for %s/%s: %v", p.os, p.arch, err))
		}
		body, err := os.ReadFile(bin)
		if err != nil {
			fail(err.Error())
		}
		files := []file{{exe, body, 0o755}, {"README.txt", []byte(readme), 0o644}}
		if license != nil {
			files = append(files, file{"LICENSE", license, 0o644})
		}
		sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
		name := fmt.Sprintf("emsh_%s_%s_%s", *ver, p.os, p.arch)
		var packed []byte
		if p.os == "windows" {
			name += ".zip"
			packed = zipOf(files, when)
		} else {
			name += ".tar.gz"
			packed = tgzOf(files, when)
		}
		if err := os.WriteFile(filepath.Join(*out, name), packed, 0o644); err != nil {
			fail(err.Error())
		}
		sum := sha256.Sum256(packed)
		sums[name] = hex.EncodeToString(sum[:])
		fmt.Fprintf(os.Stderr, "  %-40s %s\n", name, sums[name][:16])
	}
	names := make([]string, 0, len(sums))
	for n := range sums {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		fmt.Fprintf(&b, "%s  %s\n", sums[n], n)
	}
	if err := os.WriteFile(filepath.Join(*out, "SHA256SUMS"), []byte(b.String()), 0o644); err != nil {
		fail(err.Error())
	}
}

type file struct {
	name string
	body []byte
	mode int64
}

func tgzOf(files []file, when time.Time) []byte {
	var buf bytes.Buffer
	gz, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	gz.ModTime = when
	tw := tar.NewWriter(gz)
	for _, f := range files {
		h := &tar.Header{Name: f.name, Mode: f.mode, Size: int64(len(f.body)),
			ModTime: when, Uname: "root", Gname: "root", Format: tar.FormatPAX}
		must(tw.WriteHeader(h))
		_, err := tw.Write(f.body)
		must(err)
	}
	must(tw.Close())
	must(gz.Close())
	return buf.Bytes()
}

func zipOf(files []file, when time.Time) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: when}
		h.SetMode(os.FileMode(f.mode))
		w, err := zw.CreateHeader(h)
		must(err)
		_, err = w.Write(f.body)
		must(err)
	}
	must(zw.Close())
	return buf.Bytes()
}

func must(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "dist:", msg)
	os.Exit(1)
}
