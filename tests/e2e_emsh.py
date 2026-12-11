"""emsh end to end: the real client, a real portal, a real sshd.

    ./.venv/bin/python tests/e2e_emsh.py

WHAT IT STARTS, all on 127.0.0.1 and all removed at the end:
    an sshd of this machine's own OpenSSH, as the current user, trusting one
        throwaway key (and serving sftp), so a target has somewhere to go;
    the portal (uvicorn, app.main) on a free port with a fresh data directory
        holding one operator with an authenticator, and one target that
        brokers the throwaway key;
    emsh, built from cli/ for this machine, with its sign-ins kept in a
        temporary EMSH_HOME so nothing of the person running it is touched.

WHAT IT PROVES, through a pseudo-terminal where a person would type:
    sign-in with the password and the code; the target list; a one-off
    command's output and exit status; an interactive shell, keys in and screen
    out, ended by the shell's own `exit`; ~. leaving a session; a file copied
    up and back through a session emsh opened for it; the recordings listed,
    replayed and their commands read; watching a live session from a second
    emsh; sign-out ending the token on the portal.

It needs Go (to build emsh) and sshd; without either it says so and passes,
like the suite's other real-server checks.
"""
import json
import os
import pty
import re
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(__file__))
from _sandbox import data_dir  # noqa: E402

bad = 0


def check(what: str, ok: bool, detail: str = "") -> None:
    global bad
    if not ok:
        bad += 1
    print(("  ok    " if ok else "  FAIL  ") + what
          + (f"  [{detail[-600:]}]" if detail and not ok else ""))


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port: int, seconds: float = 20) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
            return True
        except OSError:
            time.sleep(0.15)
    return False


class Term:
    """emsh on a pseudo-terminal: what a person sees, and their keys."""

    def __init__(self, argv, env, rows=30, cols=100):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.execve(argv[0], argv, env)
        import fcntl
        import struct
        import termios
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        self.seen = ""
        self.code = None

    def read(self, timeout=0.2) -> str:
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return ""
        try:
            b = os.read(self.fd, 65536)
        except OSError:
            return ""
        t = b.decode("utf-8", "replace")
        self.seen += t
        return t

    def expect(self, pattern: str, timeout=20.0) -> bool:
        end = time.time() + timeout
        while time.time() < end:
            if re.search(pattern, self.seen):
                return True
            self.read(0.2)
            if self.done(0):
                self.read(0.1)
                return bool(re.search(pattern, self.seen))
        return bool(re.search(pattern, self.seen))

    def send(self, text: str) -> None:
        os.write(self.fd, text.encode())

    def done(self, wait=0.0) -> bool:
        end = time.time() + wait
        while True:
            if self.code is None:
                pid, status = os.waitpid(self.pid, os.WNOHANG)
                if pid:
                    self.code = os.waitstatus_to_exitcode(status)
            if self.code is not None or time.time() >= end:
                return self.code is not None
            self.read(0.1)

    def close(self) -> None:
        if not self.done(0):
            os.kill(self.pid, signal.SIGKILL)
            self.done(2)
        try:
            os.close(self.fd)
        except OSError:
            pass


def main_() -> int:
    go = shutil.which("go")
    sshd = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else "")
    sftp_server = next((p for p in ("/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server",
                                    "/usr/libexec/openssh/sftp-server") if os.path.exists(p)), "")
    if not go or not sshd:
        print(f"e2e emsh: needs go and sshd (go={go!r}, sshd={sshd!r}) — skipped")
        print("OK")
        return 0
    work = tempfile.mkdtemp(prefix="e2e-emsh-")
    procs = []
    try:
        return run(work, go, sshd, sftp_server, procs)
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(5)
                except subprocess.TimeoutExpired:
                    p.kill()
        if not bad:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print(f"kept for reading: {work}")


def run(work, go, sshd, sftp_server, procs) -> int:
    me = os.environ.get("USER") or os.getlogin()
    print("building emsh")
    exe = os.path.join(work, "emsh")
    r = subprocess.run([go, "build", "-o", exe, "-ldflags", "-X main.version=0.0.0-e2e",
                        "./cmd/emsh"], cwd=os.path.join(ROOT, "cli"),
                       capture_output=True, text=True)
    check("emsh builds", r.returncode == 0, r.stderr)
    if r.returncode:
        return 1

    print("an sshd for the target")
    sd = os.path.join(work, "sshd")
    os.makedirs(sd)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{sd}/host"], check=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{sd}/user"], check=True)
    shutil.copy(f"{sd}/user.pub", f"{sd}/authorized_keys")
    ssh_port = free_port()
    with open(f"{sd}/sshd_config", "w") as fh:
        fh.write(f"""Port {ssh_port}
ListenAddress 127.0.0.1
HostKey {sd}/host
PidFile {sd}/pid
AuthorizedKeysFile {sd}/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
PrintMotd no
""" + (f"Subsystem sftp {sftp_server}\n" if sftp_server else ""))
    procs.append(subprocess.Popen([sshd, "-D", "-e", "-f", f"{sd}/sshd_config"],
                                  stdout=open(f"{sd}/log", "w"), stderr=subprocess.STDOUT))
    check("sshd listens", wait_port(ssh_port))

    print("a portal with an operator and a target")
    data = os.path.join(work, "data")
    os.makedirs(data)
    env = {**os.environ, "PORTAL_DATA_DIR": data, "PORTAL_PAM": "1"}
    seed = f"""
import os, json
from app import main  # noqa: F401  -- every table, as the running portal has them
from app import auth, db, pam, rbac
pam.save_config(enabled=True, allow_connect=True, record_sessions=True,
                require_reason="off", require_approval="off", cli_enabled=True)
uid = auth.create_user("op@e2e.test", "Op", "e2e password 42", role="viewer")
db.run("UPDATE users SET mfa_enrolled=1, totp_secret='TESTSECRET', disabled=0, email_verified=1 WHERE id=?", (uid,))
rbac.set_for_user(uid, [rbac.save("", "ops", "", ["pam", "pam_connect"], [], [], [])])
tid = pam.save_target("", {{"name": "box-1", "protocol": "ssh", "address": "127.0.0.1",
    "port": "{ssh_port}", "username": "{me}", "auth_kind": "key",
    "secret_key": open("{sd}/user").read(), "env": "dev"}}, "e2e")
print(json.dumps({{"uid": uid, "tid": tid}}))
"""
    py = sys.executable
    r = subprocess.run([py, "-c", seed], cwd=ROOT, env=env, capture_output=True, text=True)
    check("the portal's data is seeded", r.returncode == 0, r.stderr)
    if r.returncode:
        return 1
    port = free_port()
    procs.append(subprocess.Popen(
        [py, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, env=env, stdout=open(f"{work}/portal.log", "w"), stderr=subprocess.STDOUT))
    check("the portal listens", wait_port(port, 40))
    base = f"http://127.0.0.1:{port}"

    home = os.path.join(work, "emsh-home")
    eenv = {**os.environ, "EMSH_HOME": home, "NO_COLOR": "1", "TERM": "xterm-256color"}
    eenv.pop("EMSH_PORTAL", None)

    def emsh(*args, stdin=subprocess.DEVNULL, timeout=60):
        return subprocess.run([exe, *args], env=eenv, stdin=stdin, capture_output=True,
                              text=True, timeout=timeout)

    sys.path.insert(0, ROOT)
    os.environ["PORTAL_DATA_DIR"] = data
    from app import auth  # the same database, for the code

    print("emsh login, typed as a person types it")
    t = Term([exe, "login", base, "--user", "op@e2e.test"], eenv)
    ok = t.expect(r"Password: ")
    t.send("e2e password 42\r")
    ok = ok and t.expect(r"Authenticator code: ")
    t.send(auth._totp_at("TESTSECRET", int(time.time() // auth.TOTP_STEP)) + "\r")
    ok = ok and t.expect(r"Signed in as op@e2e\.test")
    t.done(5)
    check("password, then the code, then signed in", ok and t.code == 0, t.seen)
    check("the password was not echoed", "e2e password 42" not in t.seen, t.seen)
    t.close()
    prof = json.load(open(os.path.join(home, "profiles.json")))
    check("the sign-in file is the owner's alone",
          oct(os.stat(os.path.join(home, "profiles.json")).st_mode & 0o777) == "0o600")
    check("it holds a token, not the password",
          "e2e password" not in json.dumps(prof) and prof["profiles"][base]["token"].startswith("emsh_"))

    print("listing and showing targets")
    r = emsh("ls")
    check("emsh ls lists the target", r.returncode == 0 and "box-1" in r.stdout
          and "127.0.0.1" in r.stdout, r.stdout + r.stderr)
    r = emsh("ls", "--json")
    rows = json.loads(r.stdout or "[]")
    check("--json is JSON", rows and rows[0]["name"] == "box-1", r.stdout)
    r = emsh("show", "box")
    check("show finds it by part of its name", "box-1" in r.stdout and "ready" in r.stdout,
          r.stdout + r.stderr)

    print("one-off commands")
    r = emsh("ssh", "box-1", "--", "echo", "hello-from-emsh")
    check("the output arrives, as lines, on stdout", r.returncode == 0
          and r.stdout == "hello-from-emsh\n", repr(r.stdout) + r.stderr)
    check("emsh's own words go to stderr", "box-1" in r.stderr and "recorded as ps-" in r.stderr,
          r.stderr)
    r = emsh("ssh", "box-1", "--", "exit 7")
    check("the remote exit status is emsh's", r.returncode == 7, f"{r.returncode} {r.stderr}")
    r = emsh("ssh", "box-1", "--", "-oProxyCommand=touch /tmp/emsh-pwned-" + secrets.token_hex(3))
    check("a command shaped like an ssh option is a command, not an option",
          not any(n.startswith("emsh-pwned-") for n in os.listdir("/tmp")), r.stderr)

    print("an interactive shell")
    t = Term([exe, "ssh", "box-1"], eenv)
    ok = t.expect(r"Connected to box-1", 20)
    time.sleep(1.5)
    t.send("echo E2E-$((6*7))\r")
    ok = ok and t.expect(r"E2E-42", 15)
    sid = (re.search(r"recorded as (ps-[0-9a-f]+)", t.seen) or [None, ""])[1]
    t.send("stty size\r")
    sized = t.expect(r"\b30 100\b", 10)
    t.send("exit\r")
    ok2 = t.expect(r"Session ps-[0-9a-f]+ closed", 15)
    t.done(5)
    check("keys in, screen out", ok, t.seen)
    check("the far side has this terminal's size", sized, t.seen[-300:])
    check("the shell's own exit ends it, with status 0", ok2 and t.code == 0, f"{t.code} {t.seen[-300:]}")
    t.close()

    t = Term([exe, "ssh", "box-1"], eenv)
    t.expect(r"Connected to box-1", 20)
    time.sleep(1.0)
    t.send("\r~.")
    left = t.expect(r"Left the session", 10)
    t.done(5)
    check("~. at the start of a line leaves", left and t.code == 130, f"{t.code} {t.seen[-200:]}")
    t.close()

    t = Term([exe, "ssh"], eenv)
    picked = t.expect(r"Connected to box-1", 20)
    time.sleep(1.0)
    t.send("exit\r")
    t.done(10)
    check("emsh ssh with no target offers what you may open (here, the one)",
          picked and t.code == 0, f"{t.code} {t.seen[-300:]}")
    t.close()
    r = emsh("ssh")
    check("and without a terminal to ask on, it says to name one",
          r.returncode != 0 and "name a target" in r.stderr, r.stderr)

    print("watching a live session from a second emsh")
    t = Term([exe, "ssh", "box-1"], eenv)
    t.expect(r"Connected to box-1", 20)
    live = (re.search(r"recorded as (ps-[0-9a-f]+)", t.seen) or [None, ""])[1]
    watcher = subprocess.Popen([exe, "watch", live], env=eenv, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    time.sleep(2.5)
    t.send("echo WATCHED-$((40+2))\r")
    t.expect(r"WATCHED-42", 10)
    time.sleep(2.0)
    t.send("exit\r")
    t.done(10)
    t.close()
    try:
        wout, werr = watcher.communicate(timeout=20)
    except subprocess.TimeoutExpired:
        watcher.kill()
        wout, werr = watcher.communicate()
    check("the watcher saw what was typed and printed", "WATCHED-42" in wout, wout[-300:] + werr)
    check("and stopped when the session ended", watcher.returncode == 0, werr)

    if sftp_server:
        print("copying files through a session emsh opens for it")
        src = os.path.join(work, "up.txt")
        payload = "line one\nlínea dos ✓\n" + secrets.token_hex(64) + "\n"
        with open(src, "w") as fh:
            fh.write(payload)
        remote_dir = tempfile.mkdtemp(prefix="emsh-remote-")
        r = emsh("cp", src, f"box-1:{remote_dir}")
        check("up: into a remote directory", r.returncode == 0
              and open(os.path.join(remote_dir, "up.txt")).read() == payload, r.stderr)
        check("and emsh said it opened a recorded session for it",
              "for the copy (recorded)" in r.stderr, r.stderr)
        r = emsh("cp", src, f"box-1:{remote_dir}/renamed.txt")
        check("up: to a new name", r.returncode == 0
              and os.path.exists(os.path.join(remote_dir, "renamed.txt")), r.stderr)
        back = os.path.join(work, "back.txt")
        r = emsh("cp", f"box-1:{remote_dir}/up.txt", back)
        check("down: the same bytes", r.returncode == 0 and open(back).read() == payload, r.stderr)
        r = emsh("cp", f"box-1:{remote_dir}/up.txt", "-")
        check("down to stdout", r.stdout == payload, repr(r.stdout[:80]) + r.stderr)
        r = emsh("files", "box-1", remote_dir)
        check("files lists the remote directory", "up.txt" in r.stdout and "renamed.txt" in r.stdout,
              r.stdout + r.stderr)
        shutil.rmtree(remote_dir, ignore_errors=True)
    else:
        print("copying files: no sftp-server on this machine — skipped")

    print("recordings")
    r = emsh("sessions", "--json")
    rows = json.loads(r.stdout or "[]")
    check("the sessions are listed", any(x["id"] == sid for x in rows), r.stdout[:300] + r.stderr)
    r = emsh("play", sid)
    check("a replay into a pipe is the session's text", "E2E-42" in r.stdout, r.stdout[-300:] + r.stderr)
    r = emsh("commands", sid)
    check("the commands typed are listed", "echo E2E-$((6*7))" in r.stdout, r.stdout + r.stderr)
    cast = os.path.join(work, "s.cast")
    r = emsh("play", sid, "--save", cast)
    first = open(cast).readline() if os.path.exists(cast) else ""
    check("--save writes an asciinema recording", r.returncode == 0 and '"version"' in first, first + r.stderr)

    print("status and sign-out")
    r = emsh("status")
    check("status says who and until when", "op@e2e.test" in r.stderr and "signed in until" in r.stderr,
          r.stderr)
    token = json.load(open(os.path.join(home, "profiles.json")))["profiles"][base]["token"]
    r = emsh("logout")
    check("logout", r.returncode == 0, r.stderr)
    import urllib.request
    req = urllib.request.Request(f"{base}/api/cli/v1/whoami",
                                 headers={"Authorization": "Bearer " + token})
    try:
        urllib.request.urlopen(req, timeout=10)
        dead = False
    except urllib.error.HTTPError as e:
        dead = e.code == 401
    check("the token is dead on the portal, not only forgotten here", dead)
    r = emsh("ls")
    check("and emsh says to sign in", r.returncode != 0 and "emsh login" in r.stderr, r.stderr)

    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main_() else 0)
