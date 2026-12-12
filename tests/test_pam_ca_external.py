"""The SSH authority's key kept in Vault or AWS KMS, never in EnvMap.

WHY THIS EXISTS
    Asked for on 12 December 2026, after a reader of the SSH post asked where
    the authority's key lives: in EnvMap's database, a stolen database plus
    its sealing key is every host that trusts the authority. With
    `where = "vault"` or `"awskms"` the key stays in the service and EnvMap
    only asks for signatures (app/sshca.py, app/sshcert.py).

    Two stand-ins answer on localhost: a Vault SSH engine that signs with
    ssh-keygen, and a KMS that signs with a key held in this process. Each
    can be told to misbehave, and every misbehaviour must be REFUSED by
    `sshcert.verify`, because a Vault role looser than EnvMap's request must
    not widen what a session may do. When an sshd is on this machine, a
    certificate built here and signed by the KMS stand-in signs in to it:
    the format is the part no reading of the code can prove.

    Checked live on 12 December 2026 against Vault 1.21 (dev server) and
    moto's KMS (P-256, P-384, RSA 3072), with a real sshd: see the commit.
"""
import base64
import hashlib
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from _sandbox import data_dir  # noqa: E402

os.environ["PORTAL_DATA_DIR"] = data_dir("ca-external-")
os.environ.setdefault("PORTAL_PAM", "1")

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa  # noqa: E402

from app import auth, db, pam, sshca, sshcert, store  # noqa: E402

bad = 0


def check(what: str, ok: bool, detail: str = "") -> None:
    global bad
    if not ok:
        bad += 1
    print(("  ok    " if ok else "  FAIL  ") + what
          + (f"  [{detail}]" if detail and not ok else ""))


# ── the stand-ins ───────────────────────────────────────────────────────────
VAULT = {"mode": "good", "token": "hvs.test-token", "seen": []}
CA_DIR = tempfile.mkdtemp(prefix="fakevault-")
subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{CA_DIR}/ca"],
               check=True)
subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{CA_DIR}/other"],
               check=True)
VAULT_PUB = " ".join(open(f"{CA_DIR}/ca.pub").read().split()[:2])

KMS = {"key": ec.generate_private_key(ec.SECP256R1()), "seen": [], "spec": "ECC_NIST_P256"}


def _vault_sign(body: dict) -> str:
    mode = VAULT["mode"]
    d = tempfile.mkdtemp(dir=CA_DIR)
    with open(f"{d}/k.pub", "w") as fh:
        fh.write(body["public_key"] + "\n")
    principals = body["valid_principals"]
    if mode == "wide":
        principals += ",root"
    key_id = body["key_id"] if mode != "keyid" else "vault-token-display-name"
    ttl = "+1d" if mode == "long" else f"+{int(body['ttl'].rstrip('s'))}s"
    signer = f"{CA_DIR}/other" if mode == "othersigner" else f"{CA_DIR}/ca"
    opts = ["-O", "extension:permit-everything@example.test"] if mode == "extension" else []
    subprocess.run(["ssh-keygen", "-q", "-s", signer, "-I", key_id, "-n", principals,
                    "-V", f"-1m:{ttl}", *opts, f"{d}/k.pub"], check=True, capture_output=True)
    return open(f"{d}/k-cert.pub").read()


class _Vault(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code: int, body: str, ctype="application/json"):
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/v1/ssh/public_key":
            return self._send(200, VAULT_PUB + "\n", "text/plain")
        self._send(404, json.dumps({"errors": ["no handler for route"]}))

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        VAULT["seen"].append({"path": self.path, "token": self.headers.get("X-Vault-Token"),
                              "ns": self.headers.get("X-Vault-Namespace"), "body": body})
        if self.headers.get("X-Vault-Token") != VAULT["token"]:
            return self._send(403, json.dumps({"errors": ["permission denied"]}))
        if self.path != "/v1/ssh/sign/envmap":
            return self._send(404, json.dumps({"errors": ["unknown role"]}))
        self._send(200, json.dumps({"data": {"signed_key": _vault_sign(body)}}))


class _Kms(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        action = (self.headers.get("X-Amz-Target") or "").split(".")[-1]
        KMS["seen"].append({"action": action, "auth": self.headers.get("Authorization", ""),
                            "body": body})
        key = KMS["key"]
        if action == "GetPublicKey":
            der = key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            out = {"KeyId": body["KeyId"], "KeyUsage": KMS.get("usage", "SIGN_VERIFY"),
                   "KeySpec": KMS["spec"], "PublicKey": base64.b64encode(der).decode()}
        elif action == "Sign":
            msg = base64.b64decode(body["Message"])
            alg = body["SigningAlgorithm"]
            if isinstance(key, rsa.RSAPrivateKey):
                sig = key.sign(msg, padding.PKCS1v15(), hashes.SHA512())
            else:
                h = {"ECDSA_SHA_256": hashes.SHA256(), "ECDSA_SHA_384": hashes.SHA384(),
                     "ECDSA_SHA_512": hashes.SHA512()}[alg]
                sig = key.sign(msg, ec.ECDSA(h))
            out = {"KeyId": body["KeyId"], "SigningAlgorithm": alg,
                   "Signature": base64.b64encode(sig).decode()}
        else:
            out = {"__type": "UnknownOperationException"}
        raw = json.dumps(out).encode()
        self.send_response(200 if "__type" not in out else 400)
        self.send_header("Content-Type", "application/x-amz-json-1.1")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def _serve(handler) -> int:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


VPORT, KPORT = _serve(_Vault), _serve(_Kms)
VAULT_FORM = {"where": "vault", "vault_addr": f"http://127.0.0.1:{VPORT}",
              "vault_mount": "ssh", "vault_role": "envmap", "vault_token": VAULT["token"],
              "vault_namespace": "team-a"}
KMS_FORM = {"where": "awskms", "kms_key": "alias/envmap-ssh-ca", "kms_region": "eu-west-1",
            "kms_access_key": "AKIAEXAMPLE", "kms_secret": "kms-secret-value",
            "kms_endpoint": f"http://127.0.0.1:{KPORT}"}


def _raw_row() -> str:
    r = db.one("SELECT value FROM settings WHERE key = ?", (sshca.KEY,))
    return str(r["value"]) if r else ""


def _wal() -> bytes:
    p = str(db.FILE) + "-wal"
    return open(p, "rb").read() if os.path.exists(p) else b""


def _issue(principal="deploy", identity="envmap:ann@x.test:pt-1"):
    work = tempfile.mkdtemp()
    return sshca.issue(work, principal, identity, minutes=5)


# ── the cases ───────────────────────────────────────────────────────────────
def vault() -> None:
    print("the key kept in Vault")
    sshca.create("adm@x.test")
    ca = sshca.external("adm@x.test", dict(VAULT_FORM))
    check("set up, with Vault's own public key", ca["where"] == "vault"
          and ca["public"] == VAULT_PUB and ca["fingerprint"].startswith("SHA256:"))
    check("a test certificate was signed before anything was saved",
          any(s["body"].get("valid_principals") == "envmap-test" for s in VAULT["seen"]))
    check("the key EnvMap held before is gone from its database",
          not store._setting(sshca.KEY).get("private"))
    check("the token is not on the page's copy", "vault_token" not in ca
          and VAULT["token"] not in json.dumps(sshca.config()))
    check("and is stored sealed", VAULT["token"] not in _raw_row() and _raw_row())
    VAULT["seen"].clear()
    key, cert = _issue()
    sent = VAULT["seen"][-1]
    check("a session asks Vault, with the token and the namespace",
          sent["token"] == VAULT["token"] and sent["ns"] == "team-a")
    check("for one login name, the person, five minutes, a user certificate",
          sent["body"]["valid_principals"] == "deploy"
          and sent["body"]["key_id"] == "envmap:ann@x.test:pt-1"
          and sent["body"]["ttl"] == "300s" and sent["body"]["cert_type"] == "user")
    text = sshca.describe(cert)
    check("ssh-keygen reads what came back as that certificate",
          "user certificate" in text and "envmap:ann@x.test:pt-1" in text, text[:200])
    check("no authority key was written beside the session",
          sorted(os.listdir(os.path.dirname(key))) == ["id_cert", "id_cert-cert.pub",
                                                        "id_cert.pub"],
          str(os.listdir(os.path.dirname(key))))

    for mode, why in (("wide", "wrong accounts"), ("keyid", "instead of"),
                      ("long", "longer than"), ("othersigner", "another authority")):
        VAULT["mode"] = mode
        try:
            _issue()
            check(f"a certificate Vault signed too loosely ({mode}) is refused", False)
        except sshca.CaError as e:
            check(f"a certificate Vault signed too loosely ({mode}) is refused",
                  why in str(e), str(e))
    VAULT["mode"] = "good"

    VAULT["token"] = "hvs.rotated"
    try:
        _issue()
        check("a refused token is said in Vault's words", False)
    except sshca.CaError as e:
        check("a refused token is said in Vault's words", "permission denied" in str(e), str(e))
    VAULT["token"] = "hvs.test-token"

    f = dict(VAULT_FORM, vault_token="")
    ca2 = sshca.external("adm@x.test", f)
    check("a blank token keeps the stored one while the address is the same",
          ca2["where"] == "vault" and store._setting(sshca.KEY)["vault_token"] == "hvs.test-token")
    try:
        sshca.external("adm@x.test", dict(f, vault_addr=f"http://localhost:{VPORT}"))
        check("but never to another address", False)
    except sshca.CaError as e:
        check("but never to another address", "token" in str(e), str(e))
    try:
        sshca.external("adm@x.test", dict(VAULT_FORM, vault_addr="https://169.254.169.254"))
        check("the cloud metadata address is refused", False)
    except sshca.CaError as e:
        check("the cloud metadata address is refused", "metadata" in str(e), str(e))
    try:
        sshca.external("adm@x.test", dict(VAULT_FORM, vault_role="other"))
        check("a role Vault does not have is refused, and nothing is saved", False)
    except sshca.CaError as e:
        check("a role Vault does not have is refused, and nothing is saved",
              store._setting(sshca.KEY)["vault_role"] == "envmap", str(e))


def kms() -> None:
    print("the key kept in AWS KMS")
    for spec, key in (("ECC_NIST_P256", ec.generate_private_key(ec.SECP256R1())),
                      ("ECC_NIST_P384", ec.generate_private_key(ec.SECP384R1())),
                      ("RSA_3072", rsa.generate_private_key(65537, 3072))):
        KMS.update(key=key, spec=spec)
        KMS["seen"].clear()
        ca = sshca.external("adm@x.test", dict(KMS_FORM))
        want = sshcert.public_line(key.public_key())
        check(f"{spec}: set up with the KMS key's public half",
              ca["where"] == "awskms" and ca["public"] == " ".join(want.split()[:2]))
        check(f"{spec}: every call is signed with the access key",
              all("Credential=AKIAEXAMPLE/" in s["auth"] for s in KMS["seen"]))
        key_path, cert = _issue()
        sign = KMS["seen"][-1]
        check(f"{spec}: a session is one Sign call, RAW, on that key",
              sign["action"] == "Sign" and sign["body"]["MessageType"] == "RAW"
              and sign["body"]["KeyId"] == "alias/envmap-ssh-ca")
        text = sshca.describe(cert)
        check(f"{spec}: ssh-keygen reads it as a user certificate for deploy",
              "user certificate" in text and "\n                deploy" in text
              and "envmap:ann@x.test:pt-1" in text, text[:300])
    check("the secret is never on the page's copy, and stored sealed",
          "kms-secret-value" not in json.dumps(sshca.config())
          and "kms-secret-value" not in _raw_row())
    KMS["usage"] = "ENCRYPT_DECRYPT"
    try:
        sshca.external("adm@x.test", dict(KMS_FORM))
        check("an encryption key is refused", False)
    except sshca.CaError as e:
        check("an encryption key is refused", "SIGN_VERIFY" in str(e), str(e))
    KMS.pop("usage")
    KMS["key"] = ec.generate_private_key(ec.SECP256K1())
    try:
        sshca.external("adm@x.test", dict(KMS_FORM))
        check("a curve SSH cannot use is refused", False)
    except sshca.CaError as e:
        check("a curve SSH cannot use is refused", "cannot" in str(e), str(e))
    # The service changes its key under EnvMap: hosts trust the old one.
    KMS["key"] = ec.generate_private_key(ec.SECP256R1())
    sshca.external("adm@x.test", dict(KMS_FORM))
    KMS["key"] = ec.generate_private_key(ec.SECP256R1())
    try:
        _issue()
        check("a signature by another key than the one the hosts were given is refused", False)
    except sshca.CaError as e:
        check("a signature by another key than the one the hosts were given is refused",
              "signature" in str(e) or "another authority" in str(e), str(e))


def the_review_fixes() -> None:
    print("what an independent review found (12 December 2026)")
    KMS.update(key=ec.generate_private_key(ec.SECP256R1()), spec="ECC_NIST_P256")
    sshca.external("adm@x.test", dict(KMS_FORM))
    for region in ("eu-west-1.attacker.example/x", "EU-WEST-1", ""):
        try:
            sshca.external("adm@x.test", dict(KMS_FORM, kms_region=region, kms_secret=""))
            check(f"a region that is not a region is refused ({region!r})", False)
        except sshca.CaError as e:
            check(f"a region that is not a region is refused ({region!r})", "region" in str(e), str(e))
    try:
        sshca.external("adm@x.test", dict(KMS_FORM, kms_region="us-east-1", kms_secret=""))
        check("a stored secret does not follow the request to another region", False)
    except sshca.CaError as e:
        check("a stored secret does not follow the request to another region",
              "secret" in str(e), str(e))
    for what, form in (("Vault", dict(VAULT_FORM, vault_addr="http://vault.example.test:8200")),
                       ("KMS", dict(KMS_FORM, kms_endpoint="http://kms.example.test"))):
        try:
            sshca.external("adm@x.test", form)
            check(f"{what} over plain http to another machine is refused", False)
        except sshca.CaError as e:
            check(f"{what} over plain http to another machine is refused", "https" in str(e), str(e))
    try:
        sshca.external("adm@x.test", dict(VAULT_FORM, vault_namespace="a\r\nX-Evil: 1"))
        check("a line break in a header field is refused in words, not a 500", False)
    except sshca.CaError as e:
        check("a line break in a header field is refused in words, not a 500",
              "line break" in str(e), str(e))
    sshca.replace("adm@x.test")
    try:
        _issue(principal="deploy,root")
        check("a username with a comma is not a certificate for two accounts", False)
    except sshca.CaError as e:
        check("a username with a comma is not a certificate for two accounts",
              "one login name" in str(e), str(e))
    try:
        pam.save_target("", {"name": "cm", "protocol": "ssh", "address": "203.0.113.9",
                             "port": "22", "auth_kind": "cert", "username": "deploy,root"}, "t")
        check("and a certificate target cannot be given one", False)
    except pam.Refused as e:
        check("and a certificate target cannot be given one", "comma" in str(e), str(e))
    key, cert = _issue()
    check("a certificate EnvMap signs itself passes the same reading",
          os.path.exists(cert))
    VAULT["mode"] = "good"
    # The SEALED old row is what a copied file would give up with the sealing
    # key; it must not survive in a freed page once the key has moved out.
    old_blob = _raw_row()[20:80].encode()
    check("(the sealed old row is in the file before the move)",
          old_blob in open(db.FILE, "rb").read() + _wal())
    sshca.external("adm@x.test", dict(VAULT_FORM))
    check("moving the key out vacuums it out of the file's freed pages",
          old_blob not in open(db.FILE, "rb").read() + _wal())
    VAULT["mode"] = "extension"
    try:
        _issue()
        check("an extension EnvMap did not ask for is refused", False)
    except sshca.CaError as e:
        check("an extension EnvMap did not ask for is refused", "extensions" in str(e), str(e))
    VAULT["mode"] = "good"


def the_page() -> None:
    print("the settings page")
    from fastapi.testclient import TestClient
    from app import main
    uid = auth.create_user("boss@t.local", "N", "Admin-Pass-Word-42", role="admin")
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret=?, disabled=0 WHERE id=?",
           ("TESTSECRET", uid))
    c = TestClient(main.app)
    c.__enter__()
    c.post("/login", data={"email": "boss@t.local", "password": "Admin-Pass-Word-42"},
           follow_redirects=False)
    c.post("/mfa", data={"code": auth._totp_at(
        "TESTSECRET", int(time.time() // auth.TOTP_STEP))}, follow_redirects=False)
    r = c.post("/settings/pam/ssh-ca", data=dict(VAULT_FORM, action="external",
                                                vault_role="missing-role"),
               follow_redirects=False)
    check("a refused setup comes back as the form, not a redirect",
          r.status_code == 200 and 'class="flash err"' in r.text, str(r.status_code))
    check("with what was typed in it", "missing-role" in r.text and f"127.0.0.1:{VPORT}" in r.text)
    check("and never the token", VAULT["token"] not in r.text)
    r = c.post("/settings/pam/ssh-ca", data=dict(VAULT_FORM, action="external"),
               follow_redirects=False)
    check("a good one is saved and goes back to the card",
          r.status_code == 303 and "#ssh-ca" in r.headers.get("location", ""))
    page = c.get("/settings/pam").text
    check("the card says where the key is kept", "HashiCorp Vault" in page
          and f"127.0.0.1:{VPORT}" in page and VAULT_PUB in page)
    check("and holds no secret", VAULT["token"] not in page)
    events = [r["action"] for r in db.q("SELECT action FROM audit ORDER BY id")]
    check("both are in the audit trail", "pam_ssh_ca_external_refused" in events
          and "pam_ssh_ca_external" in events, str(events[-5:]))


def a_real_sshd() -> None:
    sshd = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else "")
    if not sshd:
        print("a real sshd: none on this machine — skipped")
        return
    print("a real sshd trusts a certificate built here and signed by KMS")
    KMS.update(key=ec.generate_private_key(ec.SECP256R1()), spec="ECC_NIST_P256")
    sshca.external("adm@x.test", dict(KMS_FORM))
    me = pwd.getpwuid(os.getuid()).pw_name
    d = tempfile.mkdtemp(prefix="caext-sshd-")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/host"], check=True)
    with open(f"{d}/ca.pub", "w") as fh:
        fh.write(sshca.config()["public"] + "\n")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with open(f"{d}/sshd_config", "w") as fh:
        fh.write(f"Port {port}\nListenAddress 127.0.0.1\nHostKey {d}/host\nPidFile {d}/pid\n"
                 f"TrustedUserCAKeys {d}/ca.pub\nAuthorizedKeysFile none\n"
                 "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                 "UsePAM no\nStrictModes no\n")
    proc = subprocess.Popen([sshd, "-D", "-e", "-f", f"{d}/sshd_config"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)

        def run(user):
            t = {"id": "pt-live", "address": "127.0.0.1", "port": port,
                 "auth_kind": "cert", "username": user}
            opts, penv = pam._ssh_auth(t, tempfile.mkdtemp(), "ann@x.test")
            opts = [o.replace("StrictHostKeyChecking=yes", "StrictHostKeyChecking=accept-new")
                    for o in opts]
            return subprocess.run(["ssh"] + opts + ["-p", str(port), f"{user}@127.0.0.1",
                                                    "echo", "signed-in"],
                                  capture_output=True, text=True, timeout=30,
                                  env={**os.environ, **penv})
        r = run(me)
        check("the session signs in", r.returncode == 0 and "signed-in" in r.stdout,
              r.stderr[-300:])
        r = run("somebody-else")
        check("and the same authority does not open another account", r.returncode != 0)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(d, ignore_errors=True)


def main_() -> int:
    vault()
    kms()
    the_review_fixes()
    the_page()
    a_real_sshd()
    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main_() else 0)
