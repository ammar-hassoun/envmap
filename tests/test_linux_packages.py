"""cli/packaging/linuxpkg.py without containers: what it writes, read back.

    .venv/bin/python tests/test_linux_packages.py

tests/e2e_linux_packages.py installs the packages with the real apt, dnf and
yum; this one runs in seconds and holds the rules those runs rely on:

  - a .deb is ar(debian-binary, control.tar.gz, data.tar.xz) and says what it is
  - an .rpm has its regions, its header signature, the payload's digest in the
    signed header, and files whose digests match the header's
  - the repository's own check catches a changed package and a changed header
  - --keep drops the oldest versions, files and index entries both
  - a repository signed by one key is never re-signed by another
  - a release's archive that does not match SHA256SUMS is refused

Needs gpg and gpgv (Homebrew's gnupg); without them it says SKIP.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "cli", "packaging"))
import linuxpkg  # noqa: E402

FAILS: list[str] = []
URL = "https://envmap.tech/packages"


def check(what: str, ok: bool, detail: str = "") -> None:
    print(("  ok    " if ok else "  FAIL  ") + what)
    if not ok:
        FAILS.append(what)
        if detail:
            print("        " + str(detail)[-800:])


def release(work: str, version: str, tamper: bool = False) -> str:
    """A release folder like the image's: linux archives and SHA256SUMS."""
    out = os.path.join(work, f"dist-{version}")
    os.makedirs(out)
    sums = []
    for arch in ("amd64", "arm64"):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as t:
            for name, body, mode in (("emsh", f"#!/bin/sh\necho emsh {version} {arch}\n".encode(), 0o755),
                                     ("LICENSE", b"Apache License 2.0\n", 0o644)):
                ti = tarfile.TarInfo(name)
                ti.size, ti.mode = len(body), mode
                t.addfile(ti, io.BytesIO(body))
        name = f"emsh_{version}_linux_{arch}.tar.gz"
        with open(os.path.join(out, name), "wb") as fh:
            fh.write(buf.getvalue())
        sums.append(f"{hashlib.sha256(buf.getvalue()).hexdigest()}  {name}\n")
    with open(os.path.join(out, "SHA256SUMS"), "w") as fh:
        fh.writelines(sums)
    if tamper:
        with open(os.path.join(out, f"emsh_{version}_linux_amd64.tar.gz"), "ab") as fh:
            fh.write(b"x")
    return out


def add(gnupg: str, dist: str, version: str, repo: str, keep: int = 3) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, os.path.join(ROOT, "cli", "packaging", "linuxpkg.py"), "add",
                           "--gnupghome", gnupg, "--dist", dist, "--version", version, "--repo", repo,
                           "--url", URL, "--keep", str(keep), "--mtime", "1765400000"],
                          capture_output=True, text=True)


def main() -> int:
    if not (shutil.which("gpg") and shutil.which("gpgv")):
        print("SKIP: needs gpg and gpgv")
        return 0
    work = tempfile.mkdtemp(prefix="linuxpkg-")
    gnupg, other = os.path.join(work, "k1"), os.path.join(work, "k2")
    try:
        fpr = linuxpkg.make_key(gnupg, "EnvMap packages (test)")
        linuxpkg.make_key(other, "Somebody else")
        repo = os.path.join(work, "repo")

        print("a release goes in")
        r = add(gnupg, release(work, "0.7.90"), "0.7.90", repo)
        check("linuxpkg add succeeds", r.returncode == 0, r.stderr)
        check("the repository passes its own check", linuxpkg.check(repo) == [], linuxpkg.check(repo))
        index = json.load(open(os.path.join(repo, "index.json")))
        check("the index names the key that signed it", index.get("key") == fpr, index.get("key"))

        print("the .deb")
        deb = open(os.path.join(repo, "apt", linuxpkg.deb_name("0.7.90", "amd64")), "rb").read()
        d = linuxpkg.read_deb(deb)
        check("members are debian-binary, control.tar.gz, data.tar.xz in that order",
              d["members"] == ["debian-binary", "control.tar.gz", "data.tar.xz"], d["members"])
        check("its control names envmap, the version and the architecture",
              "Package: envmap\nVersion: 0.7.90\nArchitecture: amd64\n" in d["control"], d["control"])
        got = d["files"].get("./usr/bin/emsh")
        check("it installs the release's own emsh, executable",
              got is not None and got[0] == b"#!/bin/sh\necho emsh 0.7.90 amd64\n" and got[1] == 0o755, got)
        check("every directory above a file is in the archive (dpkg needs them)",
              all(k in d["files"] for k in ("./usr", "./usr/bin", "./usr/share/doc/envmap")), sorted(d["files"]))

        print("the .rpm")
        path = os.path.join(repo, "rpm", linuxpkg.rpm_name("0.7.90", "arm64"))
        blob = open(path, "rb").read()
        r = linuxpkg.read_rpm(blob)
        main_, sig = r["main"], r["sig"]
        check("name, version, release and arch are the package's",
              (main_[1000][1], main_[1001][1], main_[1002][1], main_[1022][1]) == ("envmap", "0.7.90", "1", "aarch64"))
        check("it names a source package, so rpm reads it as a binary one",
              main_[1044][1] == "envmap-0.7.90-1.src.rpm")
        il = struct.unpack(">I", r["header"][8:12])[0]
        first = struct.unpack(">IIiI", r["header"][16:32])
        dl = struct.unpack(">I", r["header"][12:16])[0]
        trailer = struct.unpack(">IIiI", r["header"][16 + il * 16 + dl - 16:16 + il * 16 + dl])
        check("the main header opens with its immutable region and the trailer covers all of it",
              first[0] == 63 and trailer == (63, 7, -il * 16, 16), (first, trailer))
        check("the payload's digest is in the header", main_[5092][1] == [hashlib.sha256(r["payload"]).hexdigest()])
        check("the signature header carries the header's SHA-256 and an RSA signature",
              sig[273][1] == hashlib.sha256(r["header"]).hexdigest() and len(sig.get(268, (0, b""))[1]) > 200)
        names = [d_ + b for d_, b in zip([main_[1118][1][i] for i in main_[1116][1]], main_[1117][1])]
        digests = dict(zip(names, main_[1035][1]))
        check("every file in the payload has the digest the header gives it",
              all(digests.get(n[1:]) == hashlib.sha256(body).hexdigest() for n, (body, _) in r["files"].items()),
              sorted(r["files"]))
        check("the licence is marked as one (%license)",
              main_[1037][1][main_[1117][1].index("LICENSE")] == 1 << 7)

        print("the check catches what apt and dnf would refuse")
        saved = blob
        with open(path, "wb") as fh:
            fh.write(blob[:-1] + bytes([blob[-1] ^ 1]))
        check("a changed .rpm is reported", any("does not match" in p for p in linuxpkg.check(repo)))
        # One letter of the summary, inside the signed header: the file still
        # parses, and only the signature can tell.
        h = bytearray(saved)
        at = saved.index(linuxpkg.SUMMARY.encode(), r["header_start"])
        h[at] = ord("e")
        with open(path, "wb") as fh:
            fh.write(bytes(h))
        problems = linuxpkg.check(repo)
        check("a changed rpm header is reported (its signature no longer verifies)",
              any("header signature" in p for p in problems), problems)
        with open(path, "wb") as fh:
            fh.write(saved)
        dpath = os.path.join(repo, "apt", linuxpkg.deb_name("0.7.90", "amd64"))
        with open(dpath, "ab") as fh:
            fh.write(b"\n")
        check("a changed .deb is reported", any("envmap_0.7.90_amd64.deb" in p for p in linuxpkg.check(repo)))
        with open(dpath, "wb") as fh:
            fh.write(deb)
        rel = os.path.join(repo, "apt", "dists", "stable", "InRelease")
        signed = open(rel, "rb").read()
        with open(rel, "wb") as fh:
            fh.write(signed.replace(b"Origin: EnvMap", b"Origin: EnvMaq"))
        check("a changed InRelease is reported", "apt: InRelease does not verify" in linuxpkg.check(repo))
        with open(rel, "wb") as fh:
            fh.write(signed)
        check("and put back, the repository is whole again", linuxpkg.check(repo) == [])

        print("releases come and go")
        for v in ("0.7.91", "0.7.92", "0.7.93"):
            r2 = add(gnupg, release(work, v), v, repo, keep=3)
            check(f"{v} goes in", r2.returncode == 0, r2.stderr)
        index = json.load(open(os.path.join(repo, "index.json")))
        check("--keep 3 keeps the three newest", sorted(index["versions"]) == ["0.7.91", "0.7.92", "0.7.93"],
              sorted(index["versions"]))
        check("and the oldest's files are gone",
              not os.path.exists(os.path.join(repo, "apt", linuxpkg.deb_name("0.7.90", "amd64")))
              and not os.path.exists(os.path.join(repo, "rpm", linuxpkg.rpm_name("0.7.90", "amd64"))))
        packages = open(os.path.join(repo, "apt", "dists", "stable", "main", "binary-arm64", "Packages")).read()
        check("apt's index lists each kept version once, for its own architecture",
              [packages.count(f"Version: {v}\n") for v in ("0.7.91", "0.7.92", "0.7.93")] == [1, 1, 1]
              and "Architecture: amd64" not in packages)
        check("the repository still passes its check", linuxpkg.check(repo) == [], linuxpkg.check(repo))
        repofile = open(os.path.join(repo, "rpm", "envmap.repo")).read()
        check("envmap.repo turns on both package and index signature checks",
              "gpgcheck=1\nrepo_gpgcheck=1\n" in repofile and f"gpgkey={URL}/envmap.asc" in repofile, repofile)

        print("refusals")
        r3 = add(other, release(work, "0.7.94"), "0.7.94", repo)
        check("another key may not sign a repository people already trust",
              r3.returncode != 0 and "signed with" in r3.stderr, r3.stderr)
        r4 = add(gnupg, release(work, "0.7.95", tamper=True), "0.7.95", repo)
        check("an archive that does not match SHA256SUMS is refused",
              r4.returncode != 0 and "does not match SHA256SUMS" in r4.stderr, r4.stderr)
        check("and neither left a trace", sorted(json.load(open(os.path.join(repo, "index.json")))["versions"])
              == ["0.7.91", "0.7.92", "0.7.93"])
    finally:
        for home in (gnupg, other):
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "gpg-agent"], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)
    print("OK" if not FAILS else f"{len(FAILS)} FAILED")
    return len(FAILS)


if __name__ == "__main__":
    sys.exit(main())
