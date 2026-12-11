#!/usr/bin/env python3
"""EnvMap's Linux packages, and the apt and dnf/yum repositories that serve them.

    # once, on the publishing machine: the key every package and index is signed with
    python3 cli/packaging/linuxpkg.py key  --gnupghome ~/.envmap-packages

    # each release: add its packages, drop the oldest, sign the indexes again
    python3 cli/packaging/linuxpkg.py add  --gnupghome ~/.envmap-packages \\
        --dist <folder holding the release's archives and SHA256SUMS> --version 0.7.90 \\
        --repo ../envmap-docs/packages --url https://envmap.tech/packages

    # check a repository the way apt and dnf will see it (no key needed)
    python3 cli/packaging/linuxpkg.py check --repo ../envmap-docs/packages

What a person types, once the repository is added (docs/pam/command-line):

    sudo apt install envmap          Debian, Ubuntu
    sudo dnf install envmap          Fedora, RHEL, Rocky, Alma, Amazon Linux 2023
    sudo yum install envmap          older RHEL and CentOS, Amazon Linux 2

The package is `envmap`; the command it installs is `emsh`. The bytes of the
binary are the release's own: taken out of the linux archives the portal image
serves at /cli/download, after checking them against the release's SHA256SUMS.

Why no dpkg-deb, rpmbuild or createrepo: the publishing machine is a Mac, and
the formats are small. A .deb is an ar archive of two tars; an .rpm is a lead,
a signature header, a header and a cpio payload. Both are written here and
read back by `check`, and tests/e2e_linux_packages.py installs them with the
real apt, dnf and yum. Standard library only; signing is gpg's.

Layout under --repo (served as is under --url):

    envmap.asc, envmap.gpg            the public key, armoured and binary
    apt/dists/stable/{InRelease,Release,Release.gpg}
    apt/dists/stable/main/binary-{amd64,arm64}/Packages{,.gz}
    apt/pool/main/e/envmap/envmap_<v>_<arch>.deb
    rpm/envmap.repo                   what dnf and yum are given
    rpm/repodata/{repomd.xml,repomd.xml.asc,<sum>-primary.xml.gz,...}
    rpm/packages/envmap-<v>-1.<arch>.rpm
    index.json                        what was added, so indexes are rebuilt from it
"""
from __future__ import annotations

import argparse
import email.utils
import gzip
import hashlib
import io
import json
import lzma
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from xml.sax.saxutils import escape, quoteattr

NAME = "envmap"
COMMAND = "emsh"
HOMEPAGE = "https://envmap.tech"
LICENSE = "Apache-2.0"
VENDOR = "DevOps EnvMap"
SUMMARY = "EnvMap Privileged Access from the command line (emsh)"
DESCRIPTION = (
    "emsh signs in to an EnvMap portal and opens recorded SSH sessions on the "
    "targets it lets you reach. The portal holds every credential, records "
    "every session and applies its rules; emsh holds none. Also: one-off "
    "commands, file copy inside a session, access requests and approvals, "
    "session replay and live watching.")
SUITE, COMPONENT = "stable", "main"
ARCHES = {"amd64": "x86_64", "arm64": "aarch64"}  # Debian name: RPM name
RPM_RELEASE = "1"
KEEP = 3
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")


def die(msg: str) -> "None":
    sys.exit(f"linuxpkg: {msg}")


def sha(data: bytes, algo: str = "sha256") -> str:
    return hashlib.new(algo, data).hexdigest()


# ── what goes in a package ───────────────────────────────────────────────────

class File:
    """One file a package installs, with its absolute path."""

    def __init__(self, path: str, body: bytes, mode: int, flags: int = 0):
        self.path, self.body, self.mode, self.flags = path, body, mode, flags


def contents(binary: bytes, license_text: bytes, completions: dict) -> tuple[list, list]:
    """The files of the .deb and of the .rpm, sorted by path. They differ only
    in where the licence goes and where zsh looks: each distribution's own place."""
    common = [File("/usr/bin/emsh", binary, 0o755)]
    if completions.get("bash"):
        common.append(File("/usr/share/bash-completion/completions/emsh", completions["bash"], 0o644))
    if completions.get("fish"):
        common.append(File("/usr/share/fish/vendor_completions.d/emsh.fish", completions["fish"], 0o644))
    deb = list(common)
    rpm = list(common)
    copyright_ = (f"Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"
                  f"Upstream-Name: EnvMap\nSource: {HOMEPAGE}\n\n"
                  f"Files: *\nCopyright: {VENDOR}\nLicense: {LICENSE}\n"
                  f" On Debian systems the full text is in /usr/share/common-licenses/Apache-2.0.\n").encode()
    deb.append(File("/usr/share/doc/envmap/copyright", copyright_, 0o644))
    if completions.get("zsh"):
        deb.append(File("/usr/share/zsh/vendor-completions/_emsh", completions["zsh"], 0o644))
        rpm.append(File("/usr/share/zsh/site-functions/_emsh", completions["zsh"], 0o644))
    if license_text:
        rpm.append(File("/usr/share/licenses/envmap/LICENSE", license_text, 0o644, flags=1 << 7))  # %license
    return sorted(deb, key=lambda f: f.path), sorted(rpm, key=lambda f: f.path)


def parents(paths: list[str]) -> list[str]:
    """Every directory above the files, outermost first ("/usr", "/usr/bin", ...)."""
    out: set[str] = set()
    for p in paths:
        d = os.path.dirname(p)
        while d not in ("/", ""):
            out.add(d)
            d = os.path.dirname(d)
    return sorted(out)


# ── .deb ─────────────────────────────────────────────────────────────────────

def _tar(entries: list[tuple[str, bytes | None, int]], mtime: int) -> bytes:
    """A tar of ("./path", body or None for a directory, mode), root-owned."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as t:
        for name, body, mode in entries:
            ti = tarfile.TarInfo(name)
            ti.mtime, ti.uid, ti.gid, ti.uname, ti.gname = mtime, 0, 0, "root", "root"
            ti.mode = mode
            if body is None:
                ti.type = tarfile.DIRTYPE
                t.addfile(ti)
            else:
                ti.size = len(body)
                t.addfile(ti, io.BytesIO(body))
    return buf.getvalue()


def _ar(members: list[tuple[str, bytes]], mtime: int) -> bytes:
    out = bytearray(b"!<arch>\n")
    for name, body in members:
        out += f"{name:<16}{mtime:<12}{0:<6}{0:<6}{0o100644:<8o}{len(body):<10}`\n".encode()
        out += body
        if len(body) % 2:
            out += b"\n"
    return bytes(out)


def deb_control(version: str, arch: str, installed_kib: int, maintainer: str) -> str:
    desc = "\n".join(" " + line for line in _wrap(DESCRIPTION, 72))
    return (f"Package: {NAME}\nVersion: {version}\nArchitecture: {arch}\n"
            f"Maintainer: {maintainer}\nInstalled-Size: {installed_kib}\n"
            f"Section: admin\nPriority: optional\nHomepage: {HOMEPAGE}\n"
            f"Description: {SUMMARY}\n{desc}\n")


def _wrap(text: str, width: int) -> list[str]:
    lines, cur = [], ""
    for word in text.split():
        if cur and len(cur) + 1 + len(word) > width:
            lines.append(cur)
            cur = word
        else:
            cur = f"{cur} {word}".strip()
    return lines + ([cur] if cur else [])


def build_deb(files: list[File], version: str, arch: str, maintainer: str, mtime: int) -> tuple[bytes, str]:
    installed = sum(len(f.body) for f in files)
    control = deb_control(version, arch, (installed + 1023) // 1024, maintainer)
    md5sums = "".join(f"{sha(f.body, 'md5')}  {f.path.lstrip('/')}\n" for f in files)
    ctl = _tar([("./", None, 0o755), ("./control", control.encode(), 0o644),
                ("./md5sums", md5sums.encode(), 0o644)], mtime)
    data_entries = [("./", None, 0o755)]
    data_entries += [("." + d + "/", None, 0o755) for d in parents([f.path for f in files])]
    data_entries += [("." + f.path, f.body, f.mode) for f in files]
    data = _tar(data_entries, mtime)
    deb = _ar([("debian-binary", b"2.0\n"),
               ("control.tar.gz", gzip.compress(ctl, 9, mtime=mtime)),
               ("data.tar.xz", lzma.compress(data, preset=6, check=lzma.CHECK_CRC64))], mtime)
    return deb, control


def read_deb(blob: bytes) -> dict:
    """The members of a .deb, and its control file: what `check` and the
    tests read back."""
    if not blob.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    pos, members = 8, {}
    while pos < len(blob):
        head = blob[pos:pos + 60]
        name = head[:16].decode().strip().rstrip("/")
        size = int(head[48:58].decode().strip())
        if head[58:60] != b"`\n":
            raise ValueError(f"bad ar member header at {pos}")
        members[name] = blob[pos + 60:pos + 60 + size]
        pos += 60 + size + (size % 2)
    if list(members)[:1] != ["debian-binary"] or members["debian-binary"] != b"2.0\n":
        raise ValueError("debian-binary must come first and say 2.0")
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(members["control.tar.gz"]))) as t:
        control = t.extractfile("./control").read().decode()
    with tarfile.open(fileobj=io.BytesIO(lzma.decompress(members["data.tar.xz"]))) as t:
        files = {m.name: (t.extractfile(m).read() if m.isfile() else None, m.mode)
                 for m in t.getmembers()}
    return {"members": list(members), "control": control, "files": files}


# ── .rpm ─────────────────────────────────────────────────────────────────────
# Tag numbers and types are rpm's own (lib/rpmtag.h). A header is: magic,
# index count, data length, the index (tag, type, offset, count), the data.
# Its first entry is a "region" whose trailer at the end of the data covers
# the whole header: modern rpm refuses a header without one.

NULL, CHAR, INT8, INT16, INT32, INT64, STRING, BIN, STRING_ARRAY, I18NSTRING = range(10)
ALIGN = {INT16: 2, INT32: 4, INT64: 8}
RPMSENSE_LESS, RPMSENSE_EQUAL, RPMSENSE_RPMLIB = 0x02, 0x08, 0x01000000
RPM_LEAD_ARCH = {"x86_64": 1, "aarch64": 19}


def _encode(typ: int, value) -> tuple[bytes, int]:
    if typ == STRING:
        return value.encode() + b"\0", 1
    if typ in (STRING_ARRAY, I18NSTRING):
        vals = value if isinstance(value, list) else [value]
        return b"".join(v.encode() + b"\0" for v in vals), len(vals)
    if typ == BIN:
        return bytes(value), len(value)
    fmt = {INT16: ">H", INT32: ">I", INT64: ">Q"}[typ]
    vals = value if isinstance(value, list) else [value]
    return b"".join(struct.pack(fmt, v) for v in vals), len(vals)


def header(entries: dict, region: int) -> bytes:
    """A header blob from {tag: (type, value)}, with the immutable region
    (62 for a signature header, 63 for the main one) first."""
    tags = sorted(entries)
    il = len(tags) + 1
    index, data = [], bytearray()
    for tag in tags:
        typ, value = entries[tag]
        body, count = _encode(typ, value)
        pad = (-len(data)) % ALIGN.get(typ, 1)
        data += b"\0" * pad
        index.append(struct.pack(">IIiI", tag, typ, len(data), count))
        data += body
    trailer_at = len(data)
    data += struct.pack(">IIiI", region, BIN, -il * 16, 16)
    index.insert(0, struct.pack(">IIiI", region, BIN, trailer_at, 16))
    return b"\x8e\xad\xe8\x01\0\0\0\0" + struct.pack(">II", il, len(data)) + b"".join(index) + bytes(data)


def read_header(blob: bytes, at: int) -> tuple[dict, int]:
    """{tag: (type, value)} of the header at `at`, and where it ends."""
    if blob[at:at + 4] != b"\x8e\xad\xe8\x01":
        raise ValueError(f"no header magic at {at}")
    il, dl = struct.unpack(">II", blob[at + 8:at + 16])
    store = at + 16 + il * 16
    out = {}
    for i in range(il):
        tag, typ, off, count = struct.unpack(">IIiI", blob[at + 16 + i * 16:at + 32 + i * 16])
        p = store + off
        if typ in (STRING, STRING_ARRAY, I18NSTRING):
            vals = []
            for _ in range(count):
                end = blob.index(b"\0", p)
                vals.append(blob[p:end].decode())
                p = end + 1
            out[tag] = (typ, vals[0] if typ == STRING else vals)
        elif typ == BIN:
            out[tag] = (typ, blob[p:p + count])
        else:
            fmt, n = {INT16: (">H", 2), INT32: (">I", 4), INT64: (">Q", 8)}[typ]
            out[tag] = (typ, [struct.unpack(fmt, blob[p + k * n:p + (k + 1) * n])[0] for k in range(count)])
    return out, store + dl


def _cpio(files: list[File], mtime: int) -> bytes:
    """newc cpio, every name prefixed "./" (rpmlib(PayloadFilesHavePrefix))."""
    out = bytearray()

    def entry(name: str, mode: int, body: bytes, ino: int, nlink: int) -> None:
        nb = name.encode() + b"\0"
        out.extend(("070701" + "".join(f"{v:08x}" for v in (
            ino, mode, 0, 0, nlink, mtime, len(body), 0, 0, 0, 0, len(nb), 0))).encode())
        out.extend(nb)
        out.extend(b"\0" * ((-len(out)) % 4))
        out.extend(body)
        out.extend(b"\0" * ((-len(out)) % 4))

    for i, f in enumerate(files, 1):
        entry("." + f.path, 0o100000 | f.mode, f.body, i, 1)
    entry("TRAILER!!!", 0, b"", 0, 1)
    return bytes(out)


def build_rpm(files: list[File], version: str, arch: str, mtime: int, packager: str,
              sign=None) -> tuple[bytes, dict]:
    """An .rpm, signed when `sign` (bytes -> OpenPGP signature) is given, and
    the facts the repository's primary.xml needs about it."""
    payload = _cpio(files, mtime)
    compressed = lzma.compress(payload, preset=6, check=lzma.CHECK_CRC64)
    dirs = sorted({os.path.dirname(f.path) + "/" for f in files})
    n = len(files)
    requires = [("rpmlib(CompressedFileNames)", "3.0.4-1"), ("rpmlib(FileDigests)", "4.6.0-1"),
                ("rpmlib(PayloadFilesHavePrefix)", "4.0-1"), ("rpmlib(PayloadIsXz)", "5.2-1")]
    evr = f"{version}-{RPM_RELEASE}"
    tags = {
        100: (STRING_ARRAY, ["C"]),
        1000: (STRING, NAME), 1001: (STRING, version), 1002: (STRING, RPM_RELEASE),
        1004: (I18NSTRING, SUMMARY), 1005: (I18NSTRING, DESCRIPTION),
        1006: (INT32, mtime), 1007: (STRING, "envmap-release"),
        1009: (INT32, sum(len(f.body) for f in files)),
        1011: (STRING, VENDOR), 1014: (STRING, LICENSE), 1015: (STRING, packager),
        1016: (I18NSTRING, "Applications/System"), 1020: (STRING, HOMEPAGE),
        1021: (STRING, "linux"), 1022: (STRING, arch),
        1028: (INT32, [len(f.body) for f in files]),
        1030: (INT16, [0o100000 | f.mode for f in files]),
        1033: (INT16, [0] * n),
        1034: (INT32, [mtime] * n),
        1035: (STRING_ARRAY, [sha(f.body) for f in files]),
        1036: (STRING_ARRAY, [""] * n),
        1037: (INT32, [f.flags for f in files]),
        1039: (STRING_ARRAY, ["root"] * n), 1040: (STRING_ARRAY, ["root"] * n),
        # A header with a source package named is a BINARY package; without
        # one, rpm takes it for a source package.
        1044: (STRING, f"{NAME}-{evr}.src.rpm"),
        1045: (INT32, [0xFFFFFFFF] * n),
        1047: (STRING_ARRAY, [NAME, f"{NAME}({'x86-64' if arch == 'x86_64' else arch})"]),
        1048: (INT32, [RPMSENSE_LESS | RPMSENSE_EQUAL | RPMSENSE_RPMLIB] * len(requires)),
        1049: (STRING_ARRAY, [r[0] for r in requires]),
        1050: (STRING_ARRAY, [r[1] for r in requires]),
        1064: (STRING, "4.16.1"),
        1095: (INT32, [1] * n), 1096: (INT32, list(range(1, n + 1))),
        1097: (STRING_ARRAY, [""] * n),
        1112: (INT32, [RPMSENSE_EQUAL, RPMSENSE_EQUAL]),
        1113: (STRING_ARRAY, [evr, evr]),
        1116: (INT32, [dirs.index(os.path.dirname(f.path) + "/") for f in files]),
        1117: (STRING_ARRAY, [os.path.basename(f.path) for f in files]),
        1118: (STRING_ARRAY, dirs),
        1124: (STRING, "cpio"), 1125: (STRING, "xz"), 1126: (STRING, "6"),
        1132: (STRING, f"{arch}-redhat-linux-gnu"),
        5011: (INT32, 8),  # file digests are SHA-256
        # The payload's digest sits in the header, so a signature over the
        # header alone covers the payload too: what rpm 4.14 and later sign.
        5092: (STRING_ARRAY, [sha(compressed)]), 5093: (INT32, 8),
    }
    main = header(tags, 63)
    sig = {
        269: (STRING, sha(main, "sha1")),
        273: (STRING, sha(main)),
        1000: (INT32, len(main) + len(compressed)),
        1004: (BIN, hashlib.md5(main + compressed).digest()),
        1007: (INT32, len(payload)),
    }
    if sign:
        sig[268] = (BIN, sign(main))  # RPMSIGTAG_RSA: OpenPGP signature of the header
    sighdr = header(sig, 62)
    sighdr += b"\0" * ((-len(sighdr)) % 8)
    name = f"{NAME}-{evr}".encode()[:65]
    lead = (b"\xed\xab\xee\xdb" + struct.pack(">BBHH", 3, 0, 0, RPM_LEAD_ARCH[arch])
            + name + b"\0" * (66 - len(name)) + struct.pack(">HH", 1, 5) + b"\0" * 16)
    blob = lead + sighdr + main + compressed
    start = len(lead) + len(sighdr)
    facts = {"header_start": start, "header_end": start + len(main),
             "installed": tags[1009][1], "archive": len(payload),
             "files": [f.path for f in files]}
    return blob, facts


def read_rpm(blob: bytes) -> dict:
    """The two headers of an .rpm and its payload's files, for `check` and the tests."""
    if blob[:4] != b"\xed\xab\xee\xdb":
        raise ValueError("no rpm lead")
    sig, end = read_header(blob, 96)
    start = end + ((-end) % 8)
    main, end = read_header(blob, start)
    payload = blob[end:]
    cpio = lzma.decompress(payload)
    files, p = {}, 0
    while True:
        if cpio[p:p + 6] != b"070701":
            raise ValueError("bad cpio entry")
        f = [int(cpio[p + 6 + 8 * k:p + 14 + 8 * k], 16) for k in range(13)]
        namesize, size, mode = f[11], f[6], f[1]
        name = cpio[p + 110:p + 110 + namesize - 1].decode()
        p += 110 + namesize
        p += (-p) % 4
        if name == "TRAILER!!!":
            break
        files[name] = (cpio[p:p + size], mode)
        p += size
        p += (-p) % 4
    return {"sig": sig, "main": main, "header": blob[start:end], "payload": payload,
            "files": files, "header_start": start, "header_end": end}


# ── signing ──────────────────────────────────────────────────────────────────

class Signer:
    """gpg in its own home, never the person's keyring. The key has no
    passphrase: it lives on the publishing machine, readable by its owner
    alone, like ~/.envmap-ai-catalog.key."""

    def __init__(self, home: str):
        self.home = os.path.abspath(os.path.expanduser(home))
        if not shutil.which("gpg"):
            die("gpg is not installed (brew install gnupg)")
        keys = self._keys()
        if len(keys) != 1:
            die(f"{self.home} holds {len(keys)} secret keys, not 1 (create it with: linuxpkg.py key)")
        self.fpr = keys[0]

    def _gpg(self, *args: str, data: bytes | None = None) -> bytes:
        r = subprocess.run(["gpg", "--homedir", self.home, "--batch", "--yes", "--quiet",
                            "--pinentry-mode", "loopback", "--passphrase", "", *args],
                           input=data, capture_output=True)
        if r.returncode:
            die("gpg " + " ".join(args[:2]) + ": " + r.stderr.decode(errors="replace").strip())
        return r.stdout

    def _keys(self) -> list[str]:
        if not os.path.isdir(self.home):
            return []
        out = subprocess.run(["gpg", "--homedir", self.home, "--batch", "--with-colons",
                              "--list-secret-keys"], capture_output=True, text=True).stdout
        keys, primary = [], False
        for ln in out.splitlines():
            if ln.startswith("sec:"):
                primary = True
            elif ln.startswith("fpr:") and primary:
                keys.append(ln.split(":")[9])
                primary = False
        return keys

    def detached(self, data: bytes, armor: bool = False, digest: str = "SHA256") -> bytes:
        return self._gpg("--local-user", self.fpr, "--digest-algo", digest,
                         *(["--armor"] if armor else []), "--detach-sign", "--output", "-", data=data)

    def clearsign(self, data: bytes) -> bytes:
        return self._gpg("--local-user", self.fpr, "--digest-algo", "SHA512",
                         "--clearsign", "--output", "-", data=data)

    def public(self, armor: bool) -> bytes:
        return self._gpg("--export", "--export-options", "export-minimal",
                         *(["--armor"] if armor else []), self.fpr)


def make_key(home: str, uid: str) -> str:
    home = os.path.abspath(os.path.expanduser(home))
    if os.path.isdir(home) and os.listdir(home):
        die(f"{home} is not empty: it may already hold the signing key")
    os.makedirs(home, mode=0o700, exist_ok=True)
    os.chmod(home, 0o700)
    with open(os.path.join(home, "gpg.conf"), "w") as fh:
        # SHA-1 binding signatures are refused by Fedora's rpm and by RHEL 9.
        fh.write("personal-digest-preferences SHA512 SHA384 SHA256\n"
                 "cert-digest-algo SHA512\ndefault-preference-list SHA512 SHA384 SHA256 AES256 ZLIB\n")
    # RSA, because rpm 4.11 (CentOS 7, Amazon Linux 2) reads nothing newer.
    r = subprocess.run(["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback",
                        "--passphrase", "", "--quick-gen-key", uid, "rsa4096", "sign", "never"],
                       capture_output=True, text=True)
    if r.returncode:
        die("gpg --quick-gen-key: " + r.stderr.strip())
    return Signer(home).fpr


# ── the repositories ─────────────────────────────────────────────────────────

def _write(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".part"
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)


def _vkey(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


def deb_name(v: str, arch: str) -> str:
    return f"pool/{COMPONENT}/{NAME[0]}/{NAME}/{NAME}_{v}_{arch}.deb"


def rpm_name(v: str, arch: str) -> str:
    return f"packages/{NAME}-{v}-{RPM_RELEASE}.{ARCHES[arch]}.rpm"


def write_apt(repo: str, index: dict, signer: Signer, now: int) -> None:
    base = os.path.join(repo, "apt")
    dist = os.path.join(base, "dists", SUITE)
    shutil.rmtree(dist, ignore_errors=True)
    listed = []
    for arch in ARCHES:
        stanzas = []
        for v in sorted(index["versions"], key=_vkey):
            d = index["versions"][v]["deb"][arch]
            stanzas.append(d["control"].rstrip("\n") + "\n"
                           + f"Filename: {d['file']}\nSize: {d['size']}\n"
                           + f"MD5sum: {d['md5']}\nSHA1: {d['sha1']}\nSHA256: {d['sha256']}\n")
        text = "\n".join(stanzas).encode()
        rel = f"{COMPONENT}/binary-{arch}/Packages"
        for name, body in ((rel, text), (rel + ".gz", gzip.compress(text, 9, mtime=0))):
            _write(os.path.join(dist, name), body)
            listed.append((name, body))
    release = (f"Origin: EnvMap\nLabel: EnvMap\nSuite: {SUITE}\nCodename: {SUITE}\n"
               f"Date: {email.utils.formatdate(now, usegmt=True)}\n"
               f"Architectures: {' '.join(ARCHES)}\nComponents: {COMPONENT}\n"
               f"Description: EnvMap command line (emsh)\nSHA256:\n"
               + "".join(f" {sha(b)} {len(b):>8} {n}\n" for n, b in listed)
               + "SHA512:\n"
               + "".join(f" {sha(b, 'sha512')} {len(b):>8} {n}\n" for n, b in listed)).encode()
    _write(os.path.join(dist, "Release"), release)
    _write(os.path.join(dist, "Release.gpg"), signer.detached(release, armor=True, digest="SHA512"))
    _write(os.path.join(dist, "InRelease"), signer.clearsign(release))


def _primary(pkgs: list[dict]) -> str:
    out = ['<?xml version="1.0" encoding="UTF-8"?>\n<metadata xmlns="http://linux.duke.edu/metadata/common"'
           f' xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="{len(pkgs)}">']
    for p in pkgs:
        ver = f'<version epoch="0" ver="{p["version"]}" rel="{RPM_RELEASE}"/>'
        prov = "".join(f'<rpm:entry name={quoteattr(n)} flags="EQ" epoch="0" ver="{p["version"]}"'
                       f' rel="{RPM_RELEASE}"/>' for n in (NAME, p["provides_arch"]))
        files = "".join(f"<file>{escape(f)}</file>" for f in p["files"])
        out.append(
            f'<package type="rpm"><name>{NAME}</name><arch>{p["arch"]}</arch>{ver}'
            f'<checksum type="sha256" pkgid="YES">{p["sha256"]}</checksum>'
            f"<summary>{escape(SUMMARY)}</summary><description>{escape(DESCRIPTION)}</description>"
            f"<packager>{escape(p['packager'])}</packager><url>{HOMEPAGE}</url>"
            f'<time file="{p["time"]}" build="{p["time"]}"/>'
            f'<size package="{p["size"]}" installed="{p["installed"]}" archive="{p["archive"]}"/>'
            f'<location href="{p["file"]}"/><format><rpm:license>{LICENSE}</rpm:license>'
            f"<rpm:vendor>{escape(VENDOR)}</rpm:vendor><rpm:group>Applications/System</rpm:group>"
            f"<rpm:buildhost>envmap-release</rpm:buildhost>"
            f"<rpm:sourcerpm>{NAME}-{p['version']}-{RPM_RELEASE}.src.rpm</rpm:sourcerpm>"
            f'<rpm:header-range start="{p["header_start"]}" end="{p["header_end"]}"/>'
            f"<rpm:provides>{prov}</rpm:provides>{files}</format></package>")
    out.append("</metadata>\n")
    return "\n".join(out)


def _filelists(pkgs: list[dict]) -> str:
    out = ['<?xml version="1.0" encoding="UTF-8"?>\n<filelists xmlns="http://linux.duke.edu/metadata/filelists"'
           f' packages="{len(pkgs)}">']
    for p in pkgs:
        files = "".join(f"<file>{escape(f)}</file>" for f in p["files"])
        out.append(f'<package pkgid="{p["sha256"]}" name="{NAME}" arch="{p["arch"]}">'
                   f'<version epoch="0" ver="{p["version"]}" rel="{RPM_RELEASE}"/>{files}</package>')
    out.append("</filelists>\n")
    return "\n".join(out)


def _other(pkgs: list[dict]) -> str:
    out = ['<?xml version="1.0" encoding="UTF-8"?>\n<otherdata xmlns="http://linux.duke.edu/metadata/other"'
           f' packages="{len(pkgs)}">']
    for p in pkgs:
        out.append(f'<package pkgid="{p["sha256"]}" name="{NAME}" arch="{p["arch"]}">'
                   f'<version epoch="0" ver="{p["version"]}" rel="{RPM_RELEASE}"/></package>')
    out.append("</otherdata>\n")
    return "\n".join(out)


def write_rpm_repo(repo: str, index: dict, signer: Signer, url: str, now: int) -> None:
    base = os.path.join(repo, "rpm")
    meta = os.path.join(base, "repodata")
    shutil.rmtree(meta, ignore_errors=True)
    pkgs = [index["versions"][v]["rpm"][a] for v in sorted(index["versions"], key=_vkey) for a in ARCHES]
    datas = []
    for kind, text in (("primary", _primary(pkgs)), ("filelists", _filelists(pkgs)), ("other", _other(pkgs))):
        raw = text.encode()
        gz = gzip.compress(raw, 9, mtime=0)
        # Named by their sum, as createrepo does: a cache that holds an older
        # repomd.xml can never pair it with a newer file of the same name.
        name = f"repodata/{sha(gz)}-{kind}.xml.gz"
        _write(os.path.join(base, name), gz)
        datas.append(f'<data type="{kind}"><checksum type="sha256">{sha(gz)}</checksum>'
                     f'<open-checksum type="sha256">{sha(raw)}</open-checksum>'
                     f'<location href="{name}"/><timestamp>{now}</timestamp>'
                     f"<size>{len(gz)}</size><open-size>{len(raw)}</open-size></data>")
    repomd = ('<?xml version="1.0" encoding="UTF-8"?>\n<repomd xmlns="http://linux.duke.edu/metadata/repo"'
              f' xmlns:rpm="http://linux.duke.edu/metadata/rpm"><revision>{now}</revision>'
              + "".join(datas) + "</repomd>\n").encode()
    _write(os.path.join(meta, "repomd.xml"), repomd)
    _write(os.path.join(meta, "repomd.xml.asc"), signer.detached(repomd, armor=True))
    _write(os.path.join(base, "envmap.repo"), (
        f"[envmap]\nname=EnvMap\nbaseurl={url}/rpm\nenabled=1\n"
        f"gpgcheck=1\nrepo_gpgcheck=1\ngpgkey={url}/envmap.asc\n").encode())


def read_dist(dist: str, version: str) -> dict:
    """The linux binaries (and LICENSE) of one release, checked against its SHA256SUMS."""
    sums = {}
    with open(os.path.join(dist, "SHA256SUMS")) as fh:
        for line in fh:
            m = re.match(r"^([0-9a-f]{64})\s+\*?(\S+)$", line.strip())
            if m:
                sums[m.group(2)] = m.group(1)
    out = {}
    for arch in ARCHES:
        name = f"emsh_{version}_linux_{arch}.tar.gz"
        path = os.path.join(dist, name)
        if name not in sums:
            die(f"SHA256SUMS does not list {name}")
        with open(path, "rb") as fh:
            blob = fh.read()
        if sha(blob) != sums[name]:
            die(f"{name} does not match SHA256SUMS")
        with tarfile.open(fileobj=io.BytesIO(blob)) as t:
            got = {m.name: t.extractfile(m).read() for m in t.getmembers() if m.isfile()}
        if COMMAND not in got:
            die(f"{name} holds no {COMMAND}")
        out[arch] = {"binary": got[COMMAND], "license": got.get("LICENSE", b"")}
    return out


def completions_from(exe: str | None) -> dict:
    """The shell completions, written by an emsh of the same release that runs
    here. Without one the packages simply carry none (emsh completion still works)."""
    if not exe:
        return {}
    out = {}
    for shell in ("bash", "zsh", "fish"):
        r = subprocess.run([exe, "completion", shell], capture_output=True)
        if r.returncode == 0 and r.stdout:
            out[shell] = r.stdout
    return out


def add(args) -> None:
    if not VERSION_RE.match(args.version):
        die("--version is X.Y.Z")
    url = args.url.rstrip("/")
    if not url.startswith("https://") and not args.insecure_url:
        die("--url must be https")
    signer = Signer(args.gnupghome)
    repo = os.path.abspath(args.repo)
    os.makedirs(repo, exist_ok=True)
    ipath = os.path.join(repo, "index.json")
    index = {"versions": {}}
    if os.path.exists(ipath):
        with open(ipath) as fh:
            index = json.load(fh)
        if index.get("key") and index["key"] != signer.fpr:
            die(f"the repository is signed with {index['key']}, and {args.gnupghome} holds {signer.fpr}:"
                " people who added it would refuse everything signed with another key")
    binaries = read_dist(args.dist, args.version)
    comps = completions_from(args.completions_from)
    mtime = int(args.mtime or os.environ.get("SOURCE_DATE_EPOCH") or time.time())
    entry = {"deb": {}, "rpm": {}}
    for arch, got in binaries.items():
        deb_files, rpm_files = contents(got["binary"], got["license"], comps)
        deb, control = build_deb(deb_files, args.version, arch, args.maintainer, mtime)
        rel = deb_name(args.version, arch)
        _write(os.path.join(repo, "apt", rel), deb)
        entry["deb"][arch] = {"file": rel, "size": len(deb), "control": control, "md5": sha(deb, "md5"),
                              "sha1": sha(deb, "sha1"), "sha256": sha(deb)}
        rarch = ARCHES[arch]
        blob, facts = build_rpm(rpm_files, args.version, rarch, mtime, args.maintainer, sign=signer.detached)
        rel = rpm_name(args.version, arch)
        _write(os.path.join(repo, "rpm", rel), blob)
        entry["rpm"][arch] = dict(facts, file=rel, size=len(blob), sha256=sha(blob), arch=rarch,
                                  version=args.version, time=mtime, packager=args.maintainer,
                                  provides_arch=f"{NAME}({'x86-64' if rarch == 'x86_64' else rarch})")
        print(f"  {NAME} {args.version} {arch}: deb {len(deb):,} bytes, rpm {len(blob):,} bytes")
    index["versions"][args.version] = entry
    index["key"] = signer.fpr
    # The oldest go, so the site stays small; a person who needs one of them
    # finds it on the GitHub release it came with.
    for old in sorted(index["versions"], key=_vkey)[:-args.keep]:
        for arch in ARCHES:
            for path in (os.path.join(repo, "apt", deb_name(old, arch)),
                         os.path.join(repo, "rpm", rpm_name(old, arch))):
                if os.path.exists(path):
                    os.remove(path)
        del index["versions"][old]
        print(f"  dropped {old}")
    now = int(time.time())
    _write(os.path.join(repo, "envmap.asc"), signer.public(armor=True))
    _write(os.path.join(repo, "envmap.gpg"), signer.public(armor=False))
    write_apt(repo, index, signer, now)
    write_rpm_repo(repo, index, signer, url, now)
    _write(ipath, (json.dumps(index, indent=1, sort_keys=True) + "\n").encode())
    problems = check(repo)
    if problems:
        die("the repository did not pass its own check:\n  " + "\n  ".join(problems))
    print(f"{repo}: {', '.join(sorted(index['versions'], key=_vkey))}, signed by {signer.fpr}")


def check(repo: str) -> list[str]:
    """Read the repository back the way apt and dnf will: every index entry
    names a file that is there, with the size and sum it says, and every
    signature verifies against the published key."""
    bad: list[str] = []

    def need(cond: bool, msg: str) -> None:
        if not cond:
            bad.append(msg)

    def body(rel: str) -> bytes:
        with open(os.path.join(repo, rel), "rb") as fh:
            return fh.read()

    with tempfile.TemporaryDirectory() as tmp:
        ring = os.path.join(tmp, "k.gpg")
        shutil.copy(os.path.join(repo, "envmap.gpg"), ring)

        def verify(sig: str | None, data_rel: str | None, data: bytes | None = None) -> bool:
            cmd = ["gpgv", "--keyring", ring]
            if sig:
                cmd.append(os.path.join(repo, sig))
            if data_rel:
                cmd.append(os.path.join(repo, data_rel))
            else:
                cmd.append("-")
            return subprocess.run(cmd, input=data, capture_output=True).returncode == 0

        dist = f"apt/dists/{SUITE}"
        release = body(f"{dist}/Release").decode()
        need(verify(f"{dist}/Release.gpg", f"{dist}/Release"), "apt: Release.gpg does not verify")
        need(verify(None, f"{dist}/InRelease"), "apt: InRelease does not verify")
        sums = re.search(r"^SHA256:\n((?: .*\n)+)", release, re.M)
        for line in (sums.group(1).splitlines() if sums else []):
            h, size, name = line.split()
            b = body(f"{dist}/{name}")
            need(sha(b) == h and len(b) == int(size), f"apt: {name} does not match Release")
        for arch in ARCHES:
            for st in body(f"{dist}/{COMPONENT}/binary-{arch}/Packages").decode().strip().split("\n\n"):
                f = dict(re.findall(r"^([A-Za-z0-9-]+): (.*)$", st, re.M))
                deb = body("apt/" + f["Filename"])
                need(sha(deb) == f["SHA256"] and len(deb) == int(f["Size"]), f"apt: {f['Filename']} does not match")
                try:
                    ctl = read_deb(deb)["control"]
                except (ValueError, KeyError, OSError, EOFError, lzma.LZMAError, tarfile.TarError) as e:
                    need(False, f"apt: {f['Filename']} cannot be read: {e}")
                    continue
                need(f"Architecture: {arch}\n" in ctl, f"apt: {f['Filename']} is not {arch}")
        repomd = body("rpm/repodata/repomd.xml")
        need(verify("rpm/repodata/repomd.xml.asc", "rpm/repodata/repomd.xml"), "rpm: repomd.xml.asc does not verify")
        for m in re.finditer(r'<checksum type="sha256">([0-9a-f]+)</checksum>.*?<location href="([^"]+)"/>',
                             repomd.decode()):
            need(sha(body("rpm/" + m.group(2))) == m.group(1), f"rpm: {m.group(2)} does not match repomd.xml")
        prim = re.search(r'<location href="(repodata/[^"]+-primary\.xml\.gz)"/>', repomd.decode())
        primary = gzip.decompress(body("rpm/" + prim.group(1))).decode() if prim else ""
        for m in re.finditer(r'pkgid="YES">([0-9a-f]+)</checksum>.*?<location href="([^"]+)"/>'
                             r'.*?<rpm:header-range start="(\d+)" end="(\d+)"/>', primary):
            blob = body("rpm/" + m.group(2))
            need(sha(blob) == m.group(1), f"rpm: {m.group(2)} does not match primary.xml")
            try:
                r = read_rpm(blob)
            except (ValueError, KeyError, struct.error, lzma.LZMAError, UnicodeDecodeError) as e:
                need(False, f"rpm: {m.group(2)} cannot be read: {e}")
                continue
            need((r["header_start"], r["header_end"]) == (int(m.group(3)), int(m.group(4))),
                 f"rpm: {m.group(2)} header range is wrong")
            sig = r["sig"].get(268, (None, b""))[1]
            with open(os.path.join(tmp, "s.sig"), "wb") as fh:
                fh.write(sig)
            need(subprocess.run(["gpgv", "--keyring", ring, os.path.join(tmp, "s.sig"), "-"],
                                input=r["header"], capture_output=True).returncode == 0,
                 f"rpm: {m.group(2)} header signature does not verify")
            need(r["main"][5092][1] == [sha(r["payload"])], f"rpm: {m.group(2)} payload digest is wrong")
            need(r["sig"][273][1] == sha(r["header"]), f"rpm: {m.group(2)} header digest is wrong")
    return bad


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("key", help="create the signing key (once)")
    k.add_argument("--gnupghome", required=True)
    k.add_argument("--uid", default="EnvMap packages (https://envmap.tech)")
    a = sub.add_parser("add", help="add a release's packages and sign the indexes again")
    a.add_argument("--gnupghome", required=True)
    a.add_argument("--dist", required=True, help="the release's archives and SHA256SUMS")
    a.add_argument("--version", required=True)
    a.add_argument("--repo", required=True)
    a.add_argument("--url", required=True, help="where --repo is served (https://envmap.tech/packages)")
    a.add_argument("--maintainer", default=os.environ.get("EMSH_MAINTAINER") or
                   "DevOps EnvMap <ammar-hassoun@users.noreply.github.com>")
    a.add_argument("--keep", type=int, default=KEEP, help=f"versions kept (default {KEEP})")
    a.add_argument("--completions-from", help="an emsh of this release that runs here")
    a.add_argument("--mtime", help="the time stamped on the files (default $SOURCE_DATE_EPOCH or now)")
    a.add_argument("--insecure-url", action="store_true", help=argparse.SUPPRESS)
    c = sub.add_parser("check", help="read a repository back and verify it")
    c.add_argument("--repo", required=True)
    args = ap.parse_args()
    if args.cmd == "key":
        print(make_key(args.gnupghome, args.uid))
    elif args.cmd == "add":
        if args.keep < 1:
            die("--keep is at least 1")
        add(args)
    else:
        problems = check(os.path.abspath(args.repo))
        print("\n".join(problems) or "ok")
        sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
