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

WHERE THE AUTHORITY'S KEY LIVES (`where`)
    "envmap" (the default): in the sealed row above. Whoever has the database
    AND the sealing key, or the running process, has the authority, and can
    sign a certificate for every host that trusts it for as long as they like.
    That is the cost of the simple arrangement, said plainly.

    "vault": HashiCorp Vault's (or OpenBao's) SSH secrets engine holds it.
    EnvMap sends the session's public key to `<mount>/sign/<role>` with a token
    and gets the certificate back.

    "awskms": an asymmetric AWS KMS key (P-256, P-384, P-521 or RSA) holds it.
    EnvMap builds the certificate (app/sshcert.py) and asks KMS to sign it.

    In both, the key never leaves the service: a stolen database holds a Vault
    token or an AWS access key that can be revoked, and an intruder in the
    running process signs only while inside, each signature in the service's
    own log. EVERY certificate that comes back is read again
    (`sshcert.verify`) and refused unless it says exactly what was asked, so a
    Vault role looser than EnvMap's request widens nothing. The public key is
    asked of the service and kept here, because a session must never be
    signed by an authority the hosts were not given.

WHAT IT DOES NOT DO
    Revoke a certificate before it expires (they live minutes, so the answer
    is to not issue the next one), put the CA on hosts for you, or sign
    host keys. Host keys are still pinned on first use, as for every target.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from . import cloud, db, env, sshcert, store, urlguard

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


WHERE = ("envmap", "vault", "awskms")
# Never in config(), which pages and exports are given: these open the service.
SECRETS = ("private", "vault_token", "kms_secret", "kms_session_token")
# What a page may show about where the key is kept.
SHOWN = ("vault_addr", "vault_mount", "vault_role", "vault_namespace",
         "vault_ca", "kms_region", "kms_key", "kms_endpoint", "kms_access_key")
TIMEOUT = 15


def _row() -> dict:
    return store._setting(KEY) or {}


def config() -> dict:
    """The authority as a page may see it: never a key, a token or a secret."""
    c = _row()
    where = c.get("where") or "envmap"
    out = {"where": where if where in WHERE else "envmap",
           "public": c.get("public") or "",
           "fingerprint": c.get("fingerprint") or "",
           "created": c.get("created") or "", "created_by": c.get("created_by") or ""}
    for k in SHOWN:
        out[k] = c.get(k) or ""
    return out


def ready() -> bool:
    c = _row()
    if not c.get("public"):
        return False
    if (c.get("where") or "envmap") == "envmap":
        return bool(c.get("private"))
    return True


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
        row = {"where": "envmap", "private": private, "public": public,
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

    Kept in EnvMap, the CA's private key is written beside them only for the
    instant ssh-keygen needs it, 0600, and removed before this returns,
    success or not. Kept in Vault or KMS, it is never here at all: the
    service signs, and what it returns is checked before it is used."""
    c = _row()
    if not ready():
        raise CaError("this portal has no SSH certificate authority yet — "
                      "an administrator creates one in Settings → Privileged Access")
    if not principal:
        raise CaError("a certificate is issued for a login name, and this "
                      "target has no username")
    # ssh-keygen's -n is a COMMA-SEPARATED list: a username "deploy,root"
    # was a certificate for both accounts. One login name, always.
    if any(ch in principal for ch in ", \t\r\n"):
        raise CaError("a certificate is for one login name, and this "
                      "username contains a comma or a space")
    keyfile = _session_key(work)
    if (c.get("where") or "envmap") != "envmap":
        with open(keyfile + ".pub") as fh:
            pub = fh.read().strip()
        line = _sign_remote(c, pub, principal, _safe(identity), minutes)
        cert = keyfile + "-cert.pub"
        with open(cert, "w") as fh:
            fh.write(line)
        return keyfile, cert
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
    # The same reading as a certificate a service signed: one check, wherever
    # the key lives.
    try:
        with open(keyfile + ".pub") as fh, open(cert) as ch:
            sshcert.verify(ch.read(), fh.read().strip(), c["public"], principal,
                           _safe(identity), int(minutes) + 1)
    except sshcert.CertError as e:
        raise CaError(f"the certificate EnvMap signed was refused: {e}") from e
    return keyfile, cert


def _session_key(work: str) -> str:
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
    return keyfile


# ── the authority's key kept somewhere else ─────────────────────────────────
def _vault_ctx(c: dict):
    pem = (c.get("vault_ca") or "").strip()
    if not pem:
        return None
    try:
        return ssl.create_default_context(cadata=pem)
    except (ssl.SSLError, ValueError) as e:
        raise CaError(f"the CA certificate given for Vault cannot be read: {e}") from e


def _vault(c: dict, method: str, path: str, body: dict | None = None) -> tuple[int, str]:
    """One call to Vault. Its address goes through urlguard like every
    outbound address here, and the token travels in a header that a redirect
    to another host does not carry."""
    addr = (c.get("vault_addr") or "").strip().rstrip("/")
    url = f"{addr}/v1/{urllib.parse.quote(path.lstrip('/'), safe='/')}"
    try:
        url = urlguard.check(url)
    except urlguard.BlockedURL as e:
        raise CaError(f"Vault's address is refused: {e}") from e
    headers = {"Accept": "application/json"}
    if c.get("vault_token"):
        headers["X-Vault-Token"] = c["vault_token"]
    if c.get("vault_namespace"):
        headers["X-Vault-Namespace"] = c["vault_namespace"]
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    try:
        req = urllib.request.Request(urlguard.check(url), data=data, headers=headers,
                                     method=method)
        with urlguard.urlopen(req, timeout=TIMEOUT, context=_vault_ctx(c),
                              cross_host="refuse") as r:
            return r.getcode(), r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except (urllib.error.URLError, OSError, urlguard.BlockedURL) as e:
        raise CaError(f"Vault did not answer at {addr}: "
                      f"{getattr(e, 'reason', e)}") from e
    except (ValueError, UnicodeError) as e:
        # http.client refuses a header with a line break or a character
        # outside Latin-1; that is a setting to fix, never a 500.
        raise CaError(f"the request to Vault could not be made: {e}") from e


def _vault_said(text: str) -> str:
    try:
        errs = json.loads(text).get("errors") or []
        return "; ".join(str(x) for x in errs)[:300] or text[:300]
    except (ValueError, AttributeError):
        return text[:300]


def _vault_public(c: dict) -> str:
    code, text = _vault(c, "GET", f"{c['vault_mount']}/public_key")
    line = text.strip()
    if code != 200 or not line.startswith(("ssh-", "ecdsa-")):
        raise CaError(f"Vault has no SSH signing key at {c['vault_mount']} "
                      f"(HTTP {code}: {_vault_said(text)}). Its SSH engine "
                      "needs `vault write <mount>/config/ca generate_signing_key=true`")
    return " ".join(line.split()[:2])


def _vault_sign(c: dict, pub: str, principal: str, identity: str,
                minutes: int) -> str:
    code, text = _vault(c, "POST", f"{c['vault_mount']}/sign/{c['vault_role']}", {
        "public_key": pub, "cert_type": "user", "valid_principals": principal,
        "key_id": identity, "ttl": f"{int(minutes) * 60}s",
        "extensions": {n: "" for n in sshcert.EXTENSIONS}})
    if code != 200:
        raise CaError(f"Vault refused to sign (HTTP {code}): {_vault_said(text)}")
    try:
        return json.loads(text)["data"]["signed_key"].strip() + "\n"
    except (ValueError, KeyError, TypeError) as e:
        raise CaError("Vault answered without a signed key") from e


def _kms(c: dict, action: str, body: dict) -> dict:
    creds = {"key_id": c.get("kms_access_key") or "", "secret": c.get("kms_secret") or "",
             "session_token": c.get("kms_session_token") or ""}
    region = c.get("kms_region") or "us-east-1"
    try:
        code, text = cloud.aws_signed(
            creds, "kms", region, "POST", "/", "", json.dumps(body),
            {"Content-Type": "application/x-amz-json-1.1",
             "X-Amz-Target": f"TrentService.{action}"},
            endpoint=c.get("kms_endpoint") or "")
    except (cloud.CloudError, urlguard.BlockedURL) as e:
        raise CaError(f"AWS KMS: {e}") from e
    except Exception as e:                                  # noqa: BLE001
        raise CaError(f"AWS KMS did not answer: {e}") from e
    try:
        doc = json.loads(text or "{}")
    except ValueError:
        doc = {}
    if code != 200:
        kind = str(doc.get("__type") or "").split("#")[-1]
        said = doc.get("message") or doc.get("Message") or text[:200]
        raise CaError(f"AWS KMS refused {action} (HTTP {code}"
                      f"{', ' + kind if kind else ''}): {said}")
    return doc


def _kms_key(c: dict):
    doc = _kms(c, "GetPublicKey", {"KeyId": c["kms_key"]})
    if doc.get("KeyUsage") not in (None, "SIGN_VERIFY"):
        raise CaError("that KMS key is for encryption; the authority needs a "
                      "key whose usage is SIGN_VERIFY")
    try:
        key = sshcert.from_der(base64.b64decode(doc["PublicKey"]))
        sshcert.algorithm(key)
    except sshcert.CertError as e:
        raise CaError(f"that KMS key cannot be an SSH authority: {e}") from e
    except (KeyError, ValueError) as e:
        raise CaError(f"KMS gave back no usable public key: {e}") from e
    return key


def _kms_sign(c: dict, pub: str, principal: str, identity: str, minutes: int) -> str:
    key = sshcert.from_der(base64.b64decode(c["kms_public_der"]))
    _, alg = sshcert.algorithm(key)
    tbs = sshcert.to_be_signed(pub, key, principal, identity, minutes)
    doc = _kms(c, "Sign", {"KeyId": c["kms_key"], "MessageType": "RAW",
                            "SigningAlgorithm": alg,
                            "Message": base64.b64encode(tbs).decode()})
    try:
        return sshcert.assemble(tbs, key, base64.b64decode(doc["Signature"]))
    except (KeyError, ValueError) as e:
        raise CaError(f"KMS answered without a usable signature: {e}") from e


def _sign_remote(c: dict, pub: str, principal: str, identity: str,
                 minutes: int) -> str:
    where = c.get("where")
    if where == "vault":
        line = _vault_sign(c, pub, principal, identity, minutes)
    elif where == "awskms":
        line = _kms_sign(c, pub, principal, identity, minutes)
    else:
        raise CaError(f"the authority is kept in {where!r}, which EnvMap does not know")
    try:
        sshcert.verify(line, pub, c["public"], principal, identity, minutes)
    except sshcert.CertError as e:
        raise CaError(f"the certificate {'Vault' if where == 'vault' else 'KMS'} "
                      f"signed was refused: {e}") from e
    return line


REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+$")


def _https(url: str, what: str) -> None:
    """A token or a signed request goes to this address, so it must be
    https. Plain http is allowed only to this machine (a local Vault agent
    or proxy), where nothing crosses a network."""
    bits = urllib.parse.urlsplit(url)
    if bits.scheme == "https":
        return
    if bits.scheme == "http" and (bits.hostname or "") in ("127.0.0.1", "::1", "localhost"):
        return
    raise CaError(f"{what} must be an https:// address (plain http only to "
                  "this machine): the credential travels with every request")


def _clean(form: dict, where: str, old: dict) -> dict:
    """The settings an administrator typed, checked for shape. A secret left
    blank keeps the stored one, but only while it goes to the same place."""
    f = {k: str(form.get(k) or "").strip() for k in SHOWN + SECRETS[1:]}
    for k, v in f.items():
        if k != "vault_ca" and any(ord(ch) < 32 or ord(ch) == 127 for ch in v):
            raise CaError(f"{k.replace('_', ' ')} cannot contain a line break "
                          "or a control character")
    row = {"where": where}
    same = (old.get("where") == where)
    if where == "vault":
        if not f["vault_addr"]:
            raise CaError("Vault's address is needed, for example https://vault.example.com:8200")
        _https(f["vault_addr"], "Vault's address")
        f["vault_mount"] = f["vault_mount"].strip("/") or "ssh"
        if not f["vault_role"]:
            raise CaError("the Vault role EnvMap signs with is needed")
        for k in ("vault_mount", "vault_role"):
            if any(ch in f[k] for ch in "?#% ") or ".." in f[k]:
                raise CaError(f"the {k.split('_')[1]} cannot contain spaces, ?, #, % or ..")
        same = same and old.get("vault_addr") == f["vault_addr"]
        token = f["vault_token"] or (old.get("vault_token") if same else "")
        if not token:
            raise CaError("a Vault token is needed (only `sign` on that role)")
        row.update(vault_addr=f["vault_addr"], vault_mount=f["vault_mount"],
                   vault_role=f["vault_role"], vault_namespace=f["vault_namespace"],
                   vault_ca=f["vault_ca"], vault_token=token)
    elif where == "awskms":
        if not f["kms_key"]:
            raise CaError("the KMS key's ID, ARN or alias is needed")
        if not REGION.match(f["kms_region"]):
            raise CaError("the key's AWS region is needed, as AWS writes it: "
                          "for example eu-west-1")
        if f["kms_endpoint"]:
            _https(f["kms_endpoint"], "the KMS endpoint")
        if not f["kms_access_key"]:
            raise CaError("an access key ID is needed")
        # The region decides the host the signed request goes to, as the
        # endpoint does, so a stored secret is kept only if neither moved.
        same = same and old.get("kms_access_key") == f["kms_access_key"] \
            and old.get("kms_endpoint", "") == f["kms_endpoint"] \
            and old.get("kms_region", "") == f["kms_region"]
        secret = f["kms_secret"] or (old.get("kms_secret") if same else "")
        if not secret:
            raise CaError("the access key's secret is needed")
        row.update(kms_region=f["kms_region"], kms_key=f["kms_key"],
                   kms_endpoint=f["kms_endpoint"], kms_access_key=f["kms_access_key"],
                   kms_secret=secret,
                   kms_session_token=f["kms_session_token"] or (
                       old.get("kms_session_token", "") if same else ""))
    else:
        raise CaError("choose where the authority's key is kept")
    return row


def external(who: str, form: dict) -> dict:
    """Keep the authority's key in Vault or KMS. Nothing is stored until the
    service has handed over its public key AND signed a test certificate
    that verifies against it: a setting that cannot sign is found out here,
    not by the next person who connects."""
    where = str(form.get("where") or "")
    row = _clean(form, where, _row())
    if where == "vault":
        row["public"] = _vault_public(row)
    else:
        key = _kms_key(row)
        row["public"] = " ".join(sshcert.public_line(key).split()[:2])
        row["kms_public_der"] = base64.b64encode(key.public_bytes(
            sshcert.serialization.Encoding.DER,
            sshcert.serialization.PublicFormat.SubjectPublicKeyInfo)).decode()
    work = tempfile.mkdtemp(prefix="envmap-ca-test-")
    try:
        keyfile = _session_key(work)
        with open(keyfile + ".pub") as fh:
            pub = fh.read().strip()
        _sign_remote(row, pub, "envmap-test", "envmap:test-signing", 1)
        with open(os.path.join(work, "ca.pub"), "w") as fh:
            fh.write(row["public"] + "\n")
        row["fingerprint"] = _fingerprint(os.path.join(work, "ca.pub"))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    row.update(created=time.strftime("%Y-%m-%d %H:%M:%S"), created_by=who)
    held = bool(_row().get("private"))
    store._set_setting(KEY, row)
    if held:
        # The point of moving the key out is that a copied database no
        # longer holds it, and SQLite leaves a replaced row's bytes in freed
        # pages until the file is rewritten (see store._seal_existing).
        db.run("VACUUM")
        # In WAL mode the rewritten pages, and the old ones, are in the log
        # until a checkpoint copies them in and empties it.
        db.run("PRAGMA wal_checkpoint(TRUNCATE)")
    return config()


def describe(cert_path: str) -> str:
    """ssh-keygen's own reading of a certificate (for tests and the docs)."""
    r = subprocess.run([_keygen(), "-L", "-f", cert_path], capture_output=True,
                       text=True, timeout=15)
    return r.stdout
