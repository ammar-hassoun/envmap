"""SSH targets that store no credential: EnvMap signs a certificate per session.

WHY THIS EXISTS
    A PAM that holds passwords and keys has to guard them for ever. With
    `auth_kind = "cert"` a target stores only its address and login name, and
    every session gets a new key signed for minutes by the portal's own SSH
    certificate authority (app/sshca.py). This pins what the certificate says
    (one login name, the person's identity, a short validity), that the
    authority's private key never stays on disk beside a session, that the
    target form refuses the shapes that cannot work, and -- when an sshd is
    available here -- that a real sshd trusting the authority lets the session
    in, and refuses once it does not.
"""
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from _sandbox import data_dir  # noqa: E402

os.environ["PORTAL_DATA_DIR"] = data_dir("sshcert-")
os.environ.setdefault("PORTAL_PAM", "1")

from app import db, pam, sshca, store  # noqa: E402

bad = 0


def check(what: str, ok: bool, detail: str = "") -> None:
    global bad
    if not ok:
        bad += 1
    print(("  ok    " if ok else "  FAIL  ") + what
          + (f"  [{detail}]" if detail and not ok else ""))


def the_authority() -> None:
    print("the authority")
    check("there is none until somebody makes it", not sshca.ready())
    work = tempfile.mkdtemp()
    try:
        sshca.issue(work, "root", "envmap:x:y")
        check("issuing without one is refused in words", False)
    except sshca.CaError as e:
        check("issuing without one is refused in words", "Settings" in str(e), str(e))
    ca = sshca.create("adm@x.test")
    check("made, with a public line and a fingerprint",
          ca["public"].startswith("ssh-ed25519 ") and ca["fingerprint"].startswith("SHA256:"))
    try:
        sshca.create("adm@x.test")
        check("a second create is refused (replacing is its own act)", False)
    except sshca.CaError:
        check("a second create is refused (replacing is its own act)", True)
    raw = db.one("SELECT value FROM settings WHERE key = ?", (sshca.KEY,))
    check("the private key is stored sealed",
          raw is not None and "PRIVATE KEY" not in str(raw["value"]))
    check("the row is in the sealed list", sshca.KEY in store.SEALED_SETTINGS)


def the_certificate() -> None:
    print("what a session's certificate says")
    work = tempfile.mkdtemp()
    key, cert = sshca.issue(work, "deploy", "envmap:ann@x.test:pt-1", minutes=5)
    text = sshca.describe(cert)
    check("it is a user certificate", "user certificate" in text, text[:200])
    check("for that one login name", "\n                deploy\n" in text
          or "Principals: \n                deploy" in text, text)
    check("naming the person and the target", 'envmap:ann@x.test:pt-1' in text, text)
    line = next((l for l in text.splitlines() if "Valid:" in l), "")
    check("valid for minutes, not days", "from " in line and " to " in line, line)
    try:
        a, b = line.split("from ")[1].split(" to ")
        fmt = "%Y-%m-%dT%H:%M:%S"
        span = time.mktime(time.strptime(b.strip(), fmt)) - time.mktime(time.strptime(a.strip(), fmt))
        check("six minutes end to end (one back-dated)", 300 <= span <= 420, str(span))
    except Exception as e:  # noqa: BLE001
        check("six minutes end to end (one back-dated)", False, str(e))
    check("the authority's key is not left beside it",
          not os.path.exists(os.path.join(work, "ca_signing")), str(os.listdir(work)))
    key2, cert2 = sshca.issue(work, "deploy", "envmap:ann@x.test:pt-1")
    check("issuing again in the same directory does not hang on a prompt",
          os.path.exists(cert2))


def the_target_form() -> None:
    print("the target form")
    try:
        pam.save_target("", {"name": "c1", "protocol": "ssh", "address": "203.0.113.5",
                             "port": "22", "auth_kind": "cert", "username": ""}, "t")
        check("a certificate target needs a username", False)
    except pam.Refused as e:
        check("a certificate target needs a username", "login name" in str(e), str(e))
    try:
        pam.save_target("", {"name": "c2", "protocol": "rdp", "address": "203.0.113.5",
                             "port": "3389", "auth_kind": "cert", "username": "x"}, "t")
        check("and is SSH only", False)
    except pam.Refused as e:
        check("and is SSH only", "SSH" in str(e), str(e))
    tid = pam.save_target("", {"name": "c3", "protocol": "ssh", "address": "203.0.113.5",
                               "port": "22", "auth_kind": "cert", "username": "deploy",
                               "secret": "should-not-be-kept"}, "t")
    row = pam._target_raw(tid)
    check("it stores no secret, even one that was posted",
          row["auth_kind"] == "cert" and not row["secret_sealed"])
    check("and the catalogue does not claim one", not pam.target(tid)["has_secret"])
    opts, _ = pam._ssh_auth(row, tempfile.mkdtemp(), "ann@x.test")
    check("ssh is handed the session key and its certificate, publickey only",
          any(o.startswith("CertificateFile=") for o in opts)
          and "PreferredAuthentications=publickey" in opts
          and "IdentitiesOnly=yes" in opts)


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def a_real_sshd() -> None:
    sshd = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else "")
    if not sshd:
        print("a real sshd: none on this machine — skipped")
        return
    print("a real sshd that trusts the authority")
    me = pwd.getpwuid(os.getuid()).pw_name
    d = tempfile.mkdtemp(prefix="sshcert-sshd-")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/host"], check=True)
    with open(f"{d}/ca.pub", "w") as fh:
        fh.write(sshca.config()["public"] + "\n")
    port = _free_port()
    with open(f"{d}/sshd_config", "w") as fh:
        fh.write(f"""Port {port}
ListenAddress 127.0.0.1
HostKey {d}/host
PidFile {d}/pid
TrustedUserCAKeys {d}/ca.pub
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
""")
    proc = subprocess.Popen([sshd, "-D", "-e", "-f", f"{d}/sshd_config"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        target = {"id": "pt-live", "address": "127.0.0.1", "port": port,
                  "auth_kind": "cert", "username": me}

        def run(t) -> subprocess.CompletedProcess:
            work = tempfile.mkdtemp()
            opts, penv = pam._ssh_auth(t, work, "ann@x.test")
            opts = [o.replace("StrictHostKeyChecking=yes", "StrictHostKeyChecking=accept-new")
                    for o in opts]
            return subprocess.run(["ssh"] + opts + ["-p", str(port), f"{t['username']}@127.0.0.1",
                                                    "echo", "signed-in"],
                                  capture_output=True, text=True, timeout=30,
                                  env={**os.environ, **penv})
        r = run(target)
        check("the session signs in with nothing stored for the target",
              r.returncode == 0 and "signed-in" in r.stdout, r.stderr[-300:])
        r = run({**target, "username": "somebody-else"})
        check("a certificate for another login name is refused",
              r.returncode != 0, r.stdout)
        sshca.replace("adm@x.test")
        r = run(target)
        check("after the authority is replaced, the old trust no longer lets it in",
              r.returncode != 0, r.stdout)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(d, ignore_errors=True)


def main_() -> int:
    the_authority()
    the_certificate()
    the_target_form()
    a_real_sshd()
    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main_() else 0)
