"""The Linux packages, installed for real: apt, dnf and yum in containers.

    .venv/bin/python tests/e2e_linux_packages.py

Builds emsh for two versions (cli/tools/dist, as the image does), makes a
throwaway signing key, writes the apt and dnf/yum repositories with
cli/packaging/linuxpkg.py, serves them over HTTP and, in a container per
distribution, runs the commands the manual gives (without sudo: the
containers are root), then:

  - installs envmap and runs `emsh version`
  - finds the shell completions where that distribution looks for them
  - checks the downloaded package's signature (rpm -K / the apt signature)
  - upgrades to the second version after it is published
  - removes it
  - and is REFUSED a repository signed by another key (apt) and an unsigned
    package in a signed repository (dnf, yum): the checks are on.

Needs docker with these images (it pulls nothing):
buildpack-deps:bookworm-curl, buildpack-deps:noble-curl, fedora:latest,
almalinux:9, amazonlinux:2. The containers reach the server through
host.docker.internal (Docker Desktop). Each container's own distribution
repositories are removed first, so nothing but this repository is read.
"""
from __future__ import annotations

import functools
import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "cli", "packaging"))
import linuxpkg  # noqa: E402

V1, V2 = "0.7.90", "0.7.91"
FAILS: list[str] = []


def check(what: str, ok: bool, detail: str = "") -> None:
    print(("  ok    " if ok else "  FAIL  ") + what)
    if not ok:
        FAILS.append(what)
        if detail:
            print("        " + detail.strip().replace("\n", "\n        ")[-1500:])


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def images_present(images: list[str]) -> list[str]:
    return [i for i in images if run(["docker", "image", "inspect", i]).returncode != 0]


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D401
        pass


def serve(folder: str) -> tuple[http.server.ThreadingHTTPServer, int]:
    # Docker Desktop carries host.docker.internal to the Mac's loopback, so
    # the repository is never offered to the network.
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=folder))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def build_release(work: str, version: str) -> str:
    out = os.path.join(work, f"dist-{version}")
    r = run(["go", "run", "./tools/dist", "-version", version, "-out", out, "-license", "../LICENSE"],
            cwd=os.path.join(ROOT, "cli"))
    if r.returncode:
        sys.exit("dist: " + r.stderr)
    return out


def add(work: str, repo: str, version: str, url: str, gnupg: str, host_emsh: str) -> None:
    r = run([sys.executable, os.path.join(ROOT, "cli", "packaging", "linuxpkg.py"), "add",
             "--gnupghome", gnupg, "--dist", os.path.join(work, f"dist-{version}"), "--version", version,
             "--repo", repo, "--url", url, "--insecure-url", "--completions-from", host_emsh])
    if r.returncode:
        sys.exit("linuxpkg add: " + r.stderr + r.stdout)


def container(image: str, script: str) -> subprocess.CompletedProcess:
    return run(["docker", "run", "--rm", "--network", "bridge", image, "sh", "-ec", script])


# What the manual says, with the test server in place of https://envmap.tech/packages.
APT_SETUP = """
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
curl -fsSLo /usr/share/keyrings/envmap.gpg {url}/envmap.gpg
echo "deb [signed-by=/usr/share/keyrings/envmap.gpg] {url}/apt stable main" > /etc/apt/sources.list.d/envmap.list
apt-get update -qq
"""
RPM_SETUP = """
rm -f /etc/yum.repos.d/*.repo
curl -fsSLo /etc/yum.repos.d/envmap.repo {url}/rpm/envmap.repo
"""


def apt_distro(image: str, url: str, publish_v2, state: dict) -> None:
    name = image.split(":")[1]
    newest = V2 if state["v2"] else V1
    r = container(image, APT_SETUP.format(url=url) + """
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq envmap >/dev/null
echo "== version"; emsh version
echo "== files"; dpkg -L envmap
echo "== where"; command -v emsh
echo "== status"; dpkg-query -W -f '${Version} ${Architecture}\\n' envmap
""")
    out = r.stdout
    check(f"{name}: apt installs envmap and emsh runs", r.returncode == 0 and f"emsh {newest}" in out,
          r.stdout + r.stderr)
    check(f"{name}: emsh is /usr/bin/emsh", "== where\n/usr/bin/emsh" in out)
    check(f"{name}: bash, zsh and fish completions are where Debian looks",
          all(p in out for p in ("/usr/share/bash-completion/completions/emsh",
                                 "/usr/share/zsh/vendor-completions/_emsh",
                                 "/usr/share/fish/vendor_completions.d/emsh.fish")))
    check(f"{name}: dpkg reads the package's own version and architecture",
          f"{newest} arm64" in out or f"{newest} amd64" in out, out)

    publish_v2()
    r = container(image, APT_SETUP.format(url=url) + f"""
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq envmap={V1} >/dev/null
emsh version
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq envmap >/dev/null
echo "== after"; emsh version
DEBIAN_FRONTEND=noninteractive apt-get remove -y -qq envmap >/dev/null
echo "== removed"; [ -e /usr/bin/emsh ] && echo present || echo none
""")
    check(f"{name}: an older version stays installable, and apt moves it to the newest",
          r.returncode == 0 and f"== after\nemsh {V2}" in r.stdout, r.stdout + r.stderr)
    check(f"{name}: apt remove takes emsh away", "== removed\nnone" in r.stdout, r.stdout)


def apt_refuses(image: str, url: str, other_key_url: str) -> None:
    name = image.split(":")[1]
    r = container(image, f"""
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
curl -fsSLo /usr/share/keyrings/envmap.gpg {other_key_url}
echo "deb [signed-by=/usr/share/keyrings/envmap.gpg] {url}/apt stable main" > /etc/apt/sources.list.d/envmap.list
apt-get update 2>&1 || true
apt-cache policy envmap
""")
    out = r.stdout
    refused = any(w in out for w in ("NO_PUBKEY", "is not signed", "invalid signature", "BADSIG"))
    check(f"{name}: apt refuses the repository when the key it was given did not sign it",
          refused and "Candidate: 0." not in out, out + r.stderr)


def rpm_distro(image: str, tool: str, url: str, version_after: str, label: str) -> None:
    r = container(image, RPM_SETUP.format(url=url) + f"""
{tool} -y -q install envmap >/dev/null
echo "== version"; emsh version
echo "== files"; rpm -ql envmap
echo "== where"; command -v emsh
echo "== sig"; rpm -q --qf '%{{SIGPGP:pgpsig}}|%{{RSAHEADER:pgpsig}}\\n' envmap
echo "== keys"; rpm -q gpg-pubkey --qf '%{{SUMMARY}}\\n'
echo "== verify"; rpm -V envmap && echo intact
""")
    out = r.stdout
    check(f"{label}: {tool} installs envmap and emsh runs",
          r.returncode == 0 and f"emsh {version_after}" in out, r.stdout + r.stderr)
    check(f"{label}: completions where Fedora and RHEL look",
          all(p in out for p in ("/usr/share/bash-completion/completions/emsh",
                                 "/usr/share/zsh/site-functions/_emsh",
                                 "/usr/share/licenses/envmap/LICENSE")), out)
    check(f"{label}: the installed package carries EnvMap's signature",
          "RSA/SHA256" in out and "Key ID" in out, out)
    check(f"{label}: {tool} imported EnvMap's key", "EnvMap packages" in out, out)
    check(f"{label}: rpm -V finds every file as the package says", "== verify\nintact" in out, out)


def rpm_upgrade(image: str, tool: str, url: str, label: str) -> None:
    upgrade = "upgrade" if tool == "dnf" else "update"
    r = container(image, RPM_SETUP.format(url=url) + f"""
{tool} -y -q install envmap-{V1} >/dev/null
emsh version
{tool} -y -q {upgrade} envmap >/dev/null
echo "== after"; emsh version
{tool} -y -q remove envmap >/dev/null
echo "== removed"; [ -e /usr/bin/emsh ] && echo present || echo none
""")
    check(f"{label}: {tool} installs the older version and {upgrade}s it to the newest",
          r.returncode == 0 and f"== after\nemsh {V2}" in r.stdout, r.stdout + r.stderr)
    check(f"{label}: {tool} remove takes emsh away", "== removed\nnone" in r.stdout, r.stdout)


def rpm_refuses_unsigned(image: str, tool: str, bad_url: str, label: str) -> None:
    r = container(image, RPM_SETUP.format(url=bad_url) + f"""
{tool} -y install envmap 2>&1 || echo "== refused"
[ -e /usr/bin/emsh ] || echo "== absent"
""")
    check(f"{label}: {tool} refuses a package without EnvMap's signature, from a signed repository",
          "== refused" in r.stdout and "== absent" in r.stdout, r.stdout + r.stderr)


def main() -> int:
    images = ["buildpack-deps:bookworm-curl", "buildpack-deps:noble-curl", "fedora:latest",
              "almalinux:9", "amazonlinux:2"]
    missing = images_present(images)
    if missing:
        print("SKIP: docker images missing: " + ", ".join(missing))
        return 0
    work = tempfile.mkdtemp(prefix="linuxpkg-e2e-")
    gnupg = os.path.join(work, "gnupg")
    other = os.path.join(work, "gnupg-other")
    srv = None
    try:
        print("building two releases and a signing key")
        for v in (V1, V2):
            build_release(work, v)
        host_emsh = os.path.join(work, "emsh-host")
        r = run(["go", "build", "-ldflags", f"-X main.version={V1}", "-o", host_emsh, "./cmd/emsh"],
                cwd=os.path.join(ROOT, "cli"))
        if r.returncode:
            sys.exit("go build: " + r.stderr)
        linuxpkg.make_key(gnupg, "EnvMap packages (test)")
        linuxpkg.make_key(other, "Somebody else")
        site = os.path.join(work, "site")
        srv, port = serve(site)
        url = f"http://host.docker.internal:{port}/packages"
        repo = os.path.join(site, "packages")
        add(work, repo, V1, url, gnupg, host_emsh)

        # Another key's public half, to hand apt instead of EnvMap's.
        os.makedirs(os.path.join(site, "other"))
        with open(os.path.join(site, "other", "other.gpg"), "wb") as fh:
            fh.write(linuxpkg.Signer(other).public(armor=False))

        # A signed repository whose package carries no signature: dnf and yum
        # must refuse it with gpgcheck=1 even though the index verifies.
        bad = os.path.join(site, "bad")
        shutil.copytree(repo, bad)
        index = __import__("json").load(open(os.path.join(bad, "index.json")))
        signer = linuxpkg.Signer(gnupg)
        bins = linuxpkg.read_dist(os.path.join(work, f"dist-{V1}"), V1)
        for arch, got in bins.items():
            _, rpm_files = linuxpkg.contents(got["binary"], got["license"], {})
            blob, facts = linuxpkg.build_rpm(rpm_files, V1, linuxpkg.ARCHES[arch], 1, "test", sign=None)
            rel = linuxpkg.rpm_name(V1, arch)
            with open(os.path.join(bad, "rpm", rel), "wb") as fh:
                fh.write(blob)
            e = index["versions"][V1]["rpm"][arch]
            e.update(facts, size=len(blob), sha256=linuxpkg.sha(blob), time=1)
        linuxpkg.write_rpm_repo(bad, index, signer, url.replace("/packages", "/bad"), 0)

        print("checking what linuxpkg wrote, the way apt and dnf will read it")
        problems = linuxpkg.check(repo)
        check("the repository passes its own check", not problems, "\n".join(problems))

        state = {"v2": False}

        def publish_v2() -> None:
            if not state["v2"]:
                add(work, repo, V2, url, gnupg, host_emsh)
                state["v2"] = True

        print("apt: Debian 12 and Ubuntu 24.04")
        apt_distro("buildpack-deps:bookworm-curl", url, publish_v2, state)
        apt_distro("buildpack-deps:noble-curl", url, publish_v2, state)
        apt_refuses("buildpack-deps:bookworm-curl", url, f"http://host.docker.internal:{port}/other/other.gpg")

        print("dnf: Fedora (dnf5) and AlmaLinux 9 (dnf4); yum: AlmaLinux 9 and Amazon Linux 2 (yum 3, rpm 4.11)")
        for image, tool, label in (("fedora:latest", "dnf", "fedora"), ("almalinux:9", "dnf", "almalinux 9"),
                                   ("almalinux:9", "yum", "almalinux 9"), ("amazonlinux:2", "yum", "amazon linux 2")):
            rpm_distro(image, tool, url, V2, label)
            rpm_upgrade(image, tool, url, label)
            rpm_refuses_unsigned(image, tool, url.replace("/packages", "/bad"), label)
    finally:
        if srv:
            srv.shutdown()
        for home in (gnupg, other):
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "gpg-agent"], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    print("OK" if not FAILS else f"{len(FAILS)} FAILED")
    return len(FAILS)


if __name__ == "__main__":
    sys.exit(main())
