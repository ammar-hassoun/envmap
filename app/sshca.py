"""EnvMap as an SSH certificate authority: targets that store no credential.

WHY THIS EXISTS
    A PAM that holds passwords and keys has to guard them for ever, and the
    one product the comparison pages named as better on this point was
    Teleport, which keeps no credential at all: every connection uses a
    short-lived certificate. This gives an SSH target the same shape.

HOW
    EnvMap keeps ONE certificate authority key, made on request and stored
    sealed (the `pam_ssh_ca` settings row is in store.SEALED_SETTINGS). A host
    trusts it with one line of sshd configuration:

        TrustedUserCAKeys /etc/ssh/envmap_ca.pub

    and, as the settings page tells it to, names the accounts EnvMap may sign
    in as there (`AuthorizedPrincipalsFile /etc/ssh/envmap_principals/%u`, one
    file per account): with the first line alone a certificate opens ANY
    account, root included. Aiming a certificate target (a new one, or its
    address, port or username) is the Settings permission's for the same
    reason (`main._why_no_cert_point`, SEC-40).

    For each session EnvMap makes a fresh key pair in the session's own
    scratch directory and signs its public half for a few minutes, for the
    target's login name only (`-n <username>`), with an identity naming the
    EnvMap user (`-I envmap:<email>:<target>`), which sshd writes into its
    own log. Nothing about the target is stored but its address and login
    name: a stolen EnvMap database holds no key that opens it, and a
    certificate copied out of a session stops working minutes later.

WHAT IT DOES NOT DO
    Revoke a certificate before it expires (they live minutes, so the answer
    is to not issue the next one), put the CA on hosts for you, or sign
    host keys. Host keys are still pinned on first use, as for every target.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time

from . import env, store

KEY = "pam_ssh_ca"
VALID_MINUTES = 5            # how long a session's certificate opens doors
BACKDATE = "-1m"             # small clock differences must not refuse it


class CaError(ValueError):
    """Said in words to the person connecting or configuring."""


def _keygen() -> str:
    path = shutil.which("ssh-keygen", path=env.TOOL_PATH) or \
        shutil.which("ssh-keygen")
    if not path:
        raise CaError("ssh-keygen is not installed on this portal")
    return path


def config() -> dict:
    c = store._setting(KEY) or {}
    return {"private": c.get("private") or "", "public": c.get("public") or "",
            "fingerprint": c.get("fingerprint") or "",
            "created": c.get("created") or "", "created_by": c.get("created_by") or ""}


def ready() -> bool:
    c = config()
    return bool(c["private"] and c["public"])


def _fingerprint(pub_path: str) -> str:
    r = subprocess.run([_keygen(), "-l", "-f", pub_path], capture_output=True,
                       text=True, timeout=15)
    parts = r.stdout.split()
    return parts[1] if r.returncode == 0 and len(parts) > 1 else ""


def create(who: str) -> dict:
    """Make the authority. Refused when one exists: replacing it would lock
    out every host that trusts the old one, so that is a separate, deliberate
    act (`replace`)."""
    if ready():
        raise CaError("a certificate authority already exists")
    return _make(who)


def replace(who: str) -> dict:
    return _make(who)


def _make(who: str) -> dict:
    d = tempfile.mkdtemp(prefix="envmap-ca-")
    try:
        key = os.path.join(d, "ca")
        r = subprocess.run([_keygen(), "-q", "-t", "ed25519", "-N", "",
                            "-C", "envmap-user-ca", "-f", key],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            raise CaError(f"ssh-keygen could not make the key: {r.stderr.strip()[:200]}")
        with open(key) as fh:
            private = fh.read()
        with open(key + ".pub") as fh:
            public = fh.read().strip()
        row = {"private": private, "public": public,
               "fingerprint": _fingerprint(key + ".pub"),
               "created": time.strftime("%Y-%m-%d %H:%M:%S"), "created_by": who}
    finally:
        shutil.rmtree(d, ignore_errors=True)
    store._set_setting(KEY, row)
    return config()


def _safe(s: str) -> str:
    """An identity is free text sshd logs; keep it to plain characters."""
    return "".join(ch if ch.isalnum() or ch in "@._:-" else "_" for ch in s)[:120]


def issue(work: str, principal: str, identity: str,
          minutes: int = VALID_MINUTES) -> tuple[str, str]:
    """(key file, certificate file) for one session, written into `work`.

    The CA's private key is written beside them only for the instant
    ssh-keygen needs it, 0600, and removed before this returns, success or
    not."""
    c = config()
    if not (c["private"] and c["public"]):
        raise CaError("this portal has no SSH certificate authority yet — "
                      "an administrator creates one in Settings → Privileged Access")
    if not principal:
        raise CaError("a certificate is issued for a login name, and this "
                      "target has no username")
    keyfile = os.path.join(work, "id_cert")
    # A WORK DIRECTORY CAN BE REUSED (file transfer keeps one per target), and
    # ssh-keygen asks "Overwrite (y/n)?" on an existing file -- a question
    # with nobody to answer it. Each issue starts from nothing.
    for old in (keyfile, keyfile + ".pub", keyfile + "-cert.pub",
                os.path.join(work, "ca_signing")):
        try:
            os.remove(old)
        except OSError:
            pass
    r = subprocess.run([_keygen(), "-q", "-t", "ed25519", "-N", "",
                        "-C", "envmap-session", "-f", keyfile],
                       capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise CaError(f"could not make a session key: {r.stderr.strip()[:200]}")
    ca = os.path.join(work, "ca_signing")
    fd = os.open(ca, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(c["private"] if c["private"].endswith("\n") else c["private"] + "\n")
        r = subprocess.run([_keygen(), "-q", "-s", ca, "-I", _safe(identity),
                            "-n", principal,
                            "-V", f"{BACKDATE}:+{int(minutes)}m",
                            keyfile + ".pub"],
                           capture_output=True, text=True, timeout=30)
    finally:
        try:
            os.remove(ca)
        except OSError:
            pass
    cert = keyfile + "-cert.pub"
    if r.returncode != 0 or not os.path.exists(cert):
        raise CaError(f"could not sign the session key: {r.stderr.strip()[:200]}")
    return keyfile, cert


def describe(cert_path: str) -> str:
    """ssh-keygen's own reading of a certificate (for tests and the docs)."""
    r = subprocess.run([_keygen(), "-L", "-f", cert_path], capture_output=True,
                       text=True, timeout=15)
    return r.stdout
