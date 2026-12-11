"""emsh's door: the command-line API, its sign-ins and its sessions.

WHY THIS EXISTS
    `emsh` is a second way into Privileged Access, from a laptop's terminal.
    A second door is only acceptable if it is no wider than the first, so this
    drives every route the way emsh does -- a bearer token, JSON -- and checks
    each against the rule the browser already lives by:

    - a sign-in takes the password AND the authenticator code, under the same
      throttle keys and audit lines as the sign-in page; one that has never
      set up its authenticator is sent to the browser to do it;
    - a token is confined to the PAM areas (an administrator's token cannot
      read Settings), dies with the account's other sign-ins (a password
      change), with its own logout and with a revoke from either side, and is
      never accepted from a cookie or a cookie from it;
    - the browser sign-in is a one-time code bound to a PKCE verifier, and the
      typed-code sign-in is approved on a page, by a person, by the code;
    - targets, requests and recordings are scoped exactly as on the pages;
    - the SSH socket answers a bearer token with control frames a browser
      never gets, runs a one-off command only for emsh, and stops OpenSSH
      reading the command as an option.

    The transport is faked (`pam.open_ssh`), as tests/test_pam_unrecorded_live.py
    does: the handler is what is under test. tests/e2e_emsh.py drives the real
    client against a real sshd.
"""
import base64
import hashlib
import html
import json
import os
import re
import secrets
import sys
import tempfile
import threading
import time
import urllib.parse
from html.parser import HTMLParser

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from _sandbox import data_dir  # noqa: E402

os.environ["PORTAL_DATA_DIR"] = data_dir("cliapi-")
os.environ.setdefault("PORTAL_PAM", "1")

from fastapi.testclient import TestClient  # noqa: E402
from starlette.websockets import WebSocketDisconnect  # noqa: E402

from app import auth, cli, db, main, pam, pam_access, rbac, throttle  # noqa: E402

bad = 0
PW = "correct horse battery 9"


def check(what: str, ok: bool, detail: str = "") -> None:
    global bad
    if not ok:
        bad += 1
    print(("  ok    " if ok else "  FAIL  ") + what
          + (f"  [{detail}]" if detail and not ok else ""))


def enrol(email: str, areas, targets=(), role: str = "viewer",
          mfa: bool = True) -> dict:
    uid = auth.create_user(email, "N", PW, role=role)
    db.run("UPDATE users SET mfa_enrolled=?, totp_secret=?, disabled=0, "
           "email_verified=1 WHERE id=?", (1 if mfa else 0,
                                          "TESTSECRET" if mfa else "", uid))
    if areas is not None:
        rbac.set_for_user(uid, [rbac.save("", email, "", areas, [], [],
                                          list(targets))])
    return auth.by_id(uid)


def code_now() -> str:
    return auth._totp_at("TESTSECRET", int(time.time() // auth.TOTP_STEP))


def fresh_code(uid: str) -> str:
    """A code that has not been used: the portal refuses a replayed one."""
    db.run("DELETE FROM totp_used WHERE uid = ?", (uid,))
    return code_now()


def api() -> TestClient:
    c = TestClient(main.app)
    c.__enter__()
    return c


def browser(email: str, uid: str) -> TestClient:
    c = api()
    c.post("/login", data={"email": email, "password": PW},
           follow_redirects=False)
    c.post("/mfa", data={"code": fresh_code(uid)}, follow_redirects=False)
    return c


def bearer(tok: str) -> dict:
    return {"Authorization": "Bearer " + tok}


def password_login(c: TestClient, email: str, uid: str) -> dict:
    r = c.post("/api/cli/v1/login", json={"email": email, "password": PW,
                                          "client": "emsh test",
                                          "host": "laptop-7", "os": "linux/amd64"})
    if r.status_code != 200:
        return {"status": r.status_code, **r.json()}
    r2 = c.post("/api/cli/v1/login/mfa",
                json={"ticket": r.json()["ticket"], "code": fresh_code(uid)})
    return {"status": r2.status_code, **r2.json()}


def audits(action: str, since: int = 0) -> list:
    return [dict(r) for r in db.q("SELECT * FROM audit WHERE action = ? AND "
                                  "id > ? ORDER BY id", (action, since))]


def last_audit_id() -> int:
    return int(db.q("SELECT COALESCE(MAX(id),0) AS n FROM audit")[0]["n"])


class Form(HTMLParser):
    """The name/value pairs a browser would post from the form at `action`:
    the page's own defaults, so a test changes one box and keeps the rest."""

    def __init__(self, action: str):
        super().__init__()
        self.action, self.inside, self.pairs = action, False, []
        self.select, self.first, self.area = None, None, None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.inside = a.get("action") == self.action
        if not self.inside or not a.get("name") and tag != "option":
            return
        if tag == "input" and a.get("type") not in ("submit", "button", "file"):
            if a.get("type") in ("checkbox", "radio") and "checked" not in a:
                return
            self.pairs.append((a["name"], a.get("value", "on")))
        elif tag == "select":
            self.select, self.first = a["name"], None
        elif tag == "option" and self.select:
            if self.first is None:
                self.first = a.get("value", "")
            if "selected" in a:
                self.pairs.append((self.select, a.get("value", "")))
                self.select = None
        elif tag == "textarea":
            self.area = [a["name"], ""]

    def handle_data(self, data):
        if self.area is not None:
            self.area[1] += data

    def handle_endtag(self, tag):
        if tag == "select" and self.select:
            self.pairs.append((self.select, self.first or ""))
            self.select = None
        elif tag == "textarea" and self.area is not None:
            self.pairs.append(tuple(self.area))
            self.area = None
        elif tag == "form":
            self.inside = False


def post_form(c: TestClient, page: str, action: str, change: dict):
    f = Form(action)
    f.feed(c.get(page).text)
    pairs = [(k, v) for k, v in f.pairs if k not in change]
    pairs += [(k, v) for k, v in change.items() if v is not None]
    data: dict = {}
    for k, v in pairs:
        data.setdefault(k, []).append(v)
    return c.post(action, data=data, follow_redirects=False), bool(f.pairs)


# ── the fake transport ─────────────────────────────────────────
OPENED: list = []


class Proc:
    def __init__(self, code):
        self.code = code

    def poll(self):
        return self.code

    def wait(self, timeout=None):
        return self.code


class Term:
    """A terminal that prints `out` and then, if `code` is set, ends with it
    the way ssh does when the far side's command exits."""

    def __init__(self, out: bytes, code):
        self.out, self.code = out, code
        self.closed = threading.Event()
        self.opened = time.time()
        self.proc = Proc(None)
        self.workdir = ""
        self.typed = b""
        self.sent = False

    def read(self, timeout):
        if not self.sent:
            self.sent = True
            return self.out
        if self.code is not None:
            self.proc = Proc(self.code)
            raise EOFError
        if self.closed.wait(timeout):
            raise EOFError
        return b""

    def write(self, data):
        self.typed += data

    def resize(self, rows, cols):
        pass

    def close(self):
        self.closed.set()


NEXT = {"out": b"fake$ ", "code": None}


def fake_open(tid, rows, cols, who, command=""):
    t = Term(NEXT["out"], NEXT["code"])
    OPENED.append({"tid": tid, "who": who, "command": command, "term": t})
    return t


pam.open_ssh = fake_open


def frames(ws, limit: int = 20, wait: float = 6.0) -> list:
    """Everything the socket says until it closes: ("text", s),
    ("control", dict) or ("closed", code)."""
    out = []
    done = threading.Event()

    def go():
        try:
            for _ in range(limit):
                m = ws.receive()
                if m.get("type") == "websocket.close":
                    out.append(("closed", m.get("code")))
                    return
                if m.get("bytes") is not None:
                    out.append(("control", json.loads(m["bytes"])))
                elif m.get("text") is not None:
                    out.append(("text", m["text"]))
        except WebSocketDisconnect as e:
            out.append(("closed", e.code))
        except Exception as e:                                   # noqa: BLE001
            out.append(("closed", repr(e)))
        finally:
            done.set()

    threading.Thread(target=go, daemon=True).start()
    done.wait(wait)
    return out


# ── the checks ─────────────────────────────────────────────────
def the_door(op) -> None:
    print("the door: JSON, a bearer token or nothing, PAM on")
    c = api()
    r = c.get("/api/cli/v1/info")
    j = r.json()
    check("info is open and says what emsh needs",
          r.status_code == 200 and j.get("api") == 1 and j.get("cli") is True
          and j["methods"]["password"] and j.get("version"), r.text[:200])
    r = c.get("/api/cli/v1/targets")
    check("anything else without a token is a 401 that says to sign in",
          r.status_code == 401 and r.json().get("relogin") is True
          and "emsh login" in r.json().get("error", ""), r.text[:200])
    b = browser(op["email"], op["id"])
    r = b.get("/api/cli/v1/whoami")
    check("a browser's cookie opens nothing here", r.status_code == 401,
          str(r.status_code))
    r = c.get("/api/cli/v1/whoami", headers=bearer("emsh_" + "x" * 40))
    check("an unknown token is a 401", r.status_code == 401)
    check("and is audited as a refused command-line sign-in",
          bool(audits("cli_denied")))
    pam.save_config(enabled=False)
    r = c.get("/api/cli/v1/info")
    check("with Privileged Access off the whole door is a 404",
          r.status_code == 404, str(r.status_code))
    pam.save_config(enabled=True)


def password_sign_in(op) -> str:
    print("signing in with the password and the authenticator code")
    c = api()
    before = last_audit_id()
    r = c.post("/api/cli/v1/login", json={"email": op["email"],
                                          "password": "wrong"})
    check("a wrong password is refused in the sign-in page's words",
          r.status_code == 401 and r.json()["error"] == "invalid email or password",
          r.text)
    check("and audited as a failed sign-in from the command line",
          any("command line" in (a.get("detail") or "")
              for a in audits("login_failed", before)))
    r = c.post("/api/cli/v1/login", json={"email": op["email"], "password": PW,
                                          "host": "laptop-7"})
    t = r.json()
    check("the right password asks for the code, with a ticket",
          r.status_code == 200 and t.get("next") == "mfa" and t.get("ticket"),
          r.text)
    r = c.post("/api/cli/v1/login/mfa", json={"ticket": t["ticket"],
                                              "code": "000000"})
    check("a wrong code is refused", r.status_code == 401, r.text)
    r = c.post("/api/cli/v1/login/mfa", json={"ticket": "nope",
                                              "code": code_now()})
    check("a made-up ticket is told to start again",
          r.status_code == 401 and r.json().get("relogin"), r.text)
    r = c.post("/api/cli/v1/login/mfa", json={"ticket": t["ticket"],
                                              "code": fresh_code(op["id"])})
    j = r.json()
    tok = j.get("token", "")
    check("the right code signs in: a token, its end, who",
          r.status_code == 200 and tok.startswith(cli.TOKEN_PREFIX)
          and j.get("expires", 0) > time.time() and j["user"]["email"] == op["email"],
          r.text[:200])
    r = c.post("/api/cli/v1/login/mfa", json={"ticket": t["ticket"],
                                              "code": fresh_code(op["id"])})
    check("the ticket is used up", r.status_code == 401, r.text)
    row = db.q("SELECT * FROM cli_tokens WHERE uid = ?", (op["id"],))
    check("only the token's hash is stored",
          row and tok not in json.dumps([dict(x) for x in row])
          and not any(tok in str(v) for x in row for v in dict(x).values()))
    check("the sign-in is audited with the machine's name",
          any("laptop-7" in (a.get("detail") or "")
              for a in audits("login", before)))
    return tok


def sign_in_refusals() -> None:
    print("who may not sign in from a terminal")
    c = api()
    novice = enrol("novice@x.test", ["pam", "pam_connect"], mfa=False)
    r = c.post("/api/cli/v1/login", json={"email": novice["email"], "password": PW})
    check("an account with no authenticator yet is sent to the browser",
          r.status_code == 403 and "browser" in r.json().get("error", ""), r.text)
    nopam = enrol("nopam@x.test", ["clusters"])
    r = c.post("/api/cli/v1/login", json={"email": nopam["email"], "password": PW})
    check("an account without Privileged Access is refused, saying why",
          r.status_code == 403 and r.json().get("error"), r.text)
    # the throttle: the sign-in page's keys, so the terminal is no faster
    victim = enrol("victim@x.test", ["pam"])
    for _ in range(throttle.LIMITS["login"]):
        c.post("/api/cli/v1/login", json={"email": victim["email"], "password": "x"})
    r = c.post("/api/cli/v1/login", json={"email": victim["email"], "password": PW})
    check("after five wrong passwords even the right one waits",
          r.status_code == 429 and "try again" in r.json().get("error", ""), r.text)
    b = TestClient(main.app)
    r = b.post("/login", data={"email": victim["email"], "password": PW},
               follow_redirects=False)
    check("and the sign-in PAGE is held by the same count",
          "too many" in urllib.parse.unquote(r.headers.get("location", "") + r.text).lower(),
          r.headers.get("location", ""))
    throttle.reset()
    cli_off = pam.config().get("cli_enabled")
    pam.save_config(cli_enabled=False)
    r = c.post("/api/cli/v1/login", json={"email": victim["email"], "password": PW})
    check("with the command line switched off, sign-in says so",
          r.status_code == 403 and "Settings" in r.json().get("error", ""), r.text)
    check("and info says it is off", c.get("/api/cli/v1/info").json()["cli"] is False)
    pam.save_config(cli_enabled=cli_off if cli_off is not None else True)


def what_a_token_may_do(admin, tok_admin) -> None:
    print("a token is Privileged Access and nothing else")
    c = api()
    me = c.get("/api/cli/v1/whoami", headers=bearer(tok_admin)).json()
    check("an administrator's token holds only the three PAM areas",
          set(me.get("areas", [])) <= cli.AREAS and "pam" in me["areas"],
          str(me.get("areas")))
    for path in ("/settings", "/clusters", "/admin/users", "/pam/settings"):
        r = c.get(path, headers=bearer(tok_admin), follow_redirects=False)
        check(f"and opens no page with it ({path} → {r.status_code})",
              r.status_code in (302, 303, 401, 403, 404)
              and "Sign in" not in r.text[:0], str(r.status_code))
    r = c.get("/api/cli/v1/whoami", headers={**bearer(tok_admin),
                                             "Cookie": "session=forged"})
    check("a cookie beside a token changes nothing", r.status_code == 200)


def ends_with_the_account(user) -> None:
    print("a token ends when the account's other sign-ins do")
    c = api()
    tok = password_login(c, user["email"], user["id"]).get("token", "")
    check("signed in", bool(tok))
    check("works", c.get("/api/cli/v1/whoami", headers=bearer(tok)).status_code == 200)
    auth.set_password(user["id"], PW)
    r = c.get("/api/cli/v1/whoami", headers=bearer(tok))
    check("a password change ends it", r.status_code == 401
          and r.json().get("relogin"), str(r.status_code))
    tok = password_login(c, user["email"], user["id"]).get("token", "")
    r = c.post("/api/cli/v1/logout", headers=bearer(tok))
    check("logout answers", r.status_code == 200, r.text)
    check("and the token is dead after it",
          c.get("/api/cli/v1/whoami", headers=bearer(tok)).status_code == 401)
    tok = password_login(c, user["email"], user["id"]).get("token", "")
    tid = db.q("SELECT id FROM cli_tokens WHERE token_hash = ?",
               (cli._hash(tok),))[0]["id"]
    b = browser(user["email"], user["id"])
    page = b.get("/pam/cli").text
    check("the browser lists the terminal's sign-in", "laptop-7" in page and tid in page)
    copies = [html.unescape(m) for m in re.findall(r'data-copy="([^"]*)"', page)]
    check("the page gives Homebrew's three lines: tap, trust, then brew install envmap",
          "brew tap ammar-hassoun/envmap\nbrew trust ammar-hassoun/envmap\nbrew install envmap" in copies, copies)
    check("and apt's and dnf's, each copying as the exact shell lines",
          any('echo "deb [signed-by=/usr/share/keyrings/envmap.gpg] https://envmap.tech/packages/apt stable main"'
              ' | sudo tee /etc/apt/sources.list.d/envmap.list >/dev/null' in c for c in copies)
          and any(c.endswith("/etc/yum.repos.d/envmap.repo https://envmap.tech/packages/rpm/envmap.repo\n"
                             "sudo dnf install envmap") for c in copies), copies)
    b.post("/pam/cli/revoke", data={"id": tid}, follow_redirects=False)
    check("and signing it out there ends it",
          c.get("/api/cli/v1/whoami", headers=bearer(tok)).status_code == 401)
    other = enrol("other@x.test", ["pam"])
    tok = password_login(c, user["email"], user["id"]).get("token", "")
    tid = db.q("SELECT id FROM cli_tokens WHERE token_hash = ?",
               (cli._hash(tok),))[0]["id"]
    ob = browser(other["email"], other["id"])
    ob.post("/pam/cli/revoke", data={"id": tid}, follow_redirects=False)
    check("nobody else can sign it out from their page",
          c.get("/api/cli/v1/whoami", headers=bearer(tok)).status_code == 200)
    db.run("UPDATE users SET disabled = 1 WHERE id = ?", (user["id"],))
    check("a disabled account's token is dead",
          c.get("/api/cli/v1/whoami", headers=bearer(tok)).status_code == 401)
    db.run("UPDATE users SET disabled = 0 WHERE id = ?", (user["id"],))


def the_switch_ends_them(admin, user) -> None:
    print("switching the command line off ends every terminal, for good")
    c = api()
    tok = password_login(c, user["email"], user["id"]).get("token", "")
    pend = c.post("/api/cli/v1/device", json={"host": "jumpbox"}).json()
    check("signed in", c.get("/api/cli/v1/whoami", headers=bearer(tok)).status_code == 200)
    adm = browser(admin["email"], admin["id"])
    before = last_audit_id()
    r, rendered = post_form(adm, "/settings/pam", "/settings/pam", {"cli_enabled": None})
    check("the settings page renders its form", rendered)
    check("the page saves with the box unticked", r.status_code == 303
          and pam.config()["cli_enabled"] is False, str(r.status_code))
    check("and nothing else on the page moved",
          pam.config()["enabled"] and pam.config()["allow_connect"])
    check("the switch is audited with how many it ended",
          any("ended" in (a.get("detail") or "") for a in audits("pam_cli_disabled", before)))
    r, _ = post_form(adm, "/settings/pam", "/settings/pam", {"cli_enabled": "1"})
    check("switched back on", pam.config()["cli_enabled"] is True)
    check("the terminal's sign-in did not come back with it",
          c.get("/api/cli/v1/whoami", headers=bearer(tok)).status_code == 401)
    time.sleep(cli.DEVICE_INTERVAL)
    r = c.post("/api/cli/v1/device/token", json={"device_code": pend.get("device_code")})
    check("nor did a typed code that was waiting", r.status_code != 200 and r.status_code != 428,
          str(r.status_code))
    tok = password_login(c, user["email"], user["id"]).get("token", "")
    check("and a new sign-in works", c.get("/api/cli/v1/whoami", headers=bearer(tok)).status_code == 200)


def browser_sign_in(user) -> None:
    print("signing in through the browser (PKCE to the loopback)")
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(16)
    q = {"port": "53682", "challenge": challenge, "state": state,
         "host": "laptop-9", "client": "emsh test", "os": "darwin/arm64"}
    anon = TestClient(main.app)
    r = anon.get("/cli/authorize?" + urllib.parse.urlencode(q),
                 follow_redirects=False)
    loc = urllib.parse.unquote(r.headers.get("location", ""))
    check("signed out, the page sends the person to sign in, keeping the link",
          r.status_code in (302, 303) and "/login" in loc and "challenge=" in loc,
          loc)
    b = browser(user["email"], user["id"])
    page = b.get("/cli/authorize?" + urllib.parse.urlencode(q)).text
    check("signed in, it asks for a yes and names the computer",
          "Sign in emsh" in page and "laptop-9" in page, page[:300])
    check("loading it approves nothing",
          not db.q("SELECT 1 FROM cli_pending WHERE kind='browser'"))
    bad_q = dict(q, port="80")
    check("a port no listener of emsh's could have is refused",
          "did not come from emsh" in b.get("/cli/authorize?" + urllib.parse.urlencode(bad_q)).text)
    r = b.post("/cli/authorize", data={**q, "action": "approve"})
    m = re.search(r'href="(http://127\.0\.0\.1:53682/callback\?[^"]+)"', r.text)
    back = urllib.parse.urlparse(m.group(1).replace("&amp;", "&")) if m else None
    got = dict(urllib.parse.parse_qsl(back.query)) if back else {}
    check("yes goes back to THIS machine's loopback with a code and the state",
          bool(got.get("code")) and got.get("state") == state, r.text[:300])
    c = api()
    r = c.post("/api/cli/v1/browser/token", json={"code": got.get("code"),
                                                  "verifier": "x" * 50})
    check("the code with the wrong verifier is refused", r.status_code == 401, r.text)
    r = c.post("/api/cli/v1/browser/token", json={"code": got.get("code"),
                                                  "verifier": verifier})
    check("the code is single-use: a wrong try spends it",
          r.status_code == 401, r.text)
    r = b.post("/cli/authorize", data={**q, "action": "approve"})
    m = re.search(r'code=([A-Za-z0-9_-]+)', r.text)
    r = c.post("/api/cli/v1/browser/token", json={"code": m.group(1) if m else "",
                                                  "verifier": verifier})
    j = r.json()
    check("a fresh code with the right verifier signs in",
          r.status_code == 200 and j.get("token", "").startswith("emsh_"), r.text)
    r = c.post("/api/cli/v1/browser/token", json={"code": m.group(1) if m else "",
                                                  "verifier": verifier})
    check("and cannot be traded twice", r.status_code == 401)
    tokrow = db.q("SELECT via, host FROM cli_tokens WHERE host = 'laptop-9'")
    check("the sign-in says it came through the browser, from laptop-9",
          len(tokrow) == 1 and tokrow[0]["via"] == "browser",
          str([dict(x) for x in tokrow]))
    r = b.post("/cli/authorize", data={**q, "action": "refuse"})
    check("cancel tells the terminal, with the state, and signs nothing in",
          "error=access_denied" in r.text and f"state={state}" in r.text)


def device_sign_in(user) -> None:
    print("signing in with a typed code (a terminal with no browser)")
    c = api()
    r = c.post("/api/cli/v1/device", json={"host": "jumpbox", "client": "emsh test"})
    d = r.json()
    check("a terminal is given a code to show and a device secret to poll with",
          r.status_code == 200 and re.fullmatch(r"[A-Z]{4}-[A-Z]{4}", d.get("user_code", ""))
          and d.get("device_code") and d["verify_url"].endswith("/cli/device"), r.text)
    check("the code has no vowels, so it spells nothing",
          not re.search(r"[AEIOU]", d["user_code"]))
    r = c.post("/api/cli/v1/device/token", json={"device_code": d["device_code"]})
    check("polling before anybody approves says pending", r.status_code == 428, str(r.status_code))
    b = browser(user["email"], user["id"])
    page = b.get("/cli/device").text
    check("the approval page asks for the code; it is never in a link",
          'name="code"' in page and d["user_code"] not in page)
    r = b.post("/cli/device", data={"code": "BBBB-BBBB"})
    check("a wrong code is told so", "not one a terminal is waiting with" in r.text)
    r = b.post("/cli/device", data={"code": d["user_code"].lower().replace("-", " ")})
    check("the right code, however typed, shows WHICH terminal it is",
          "jumpbox" in r.text and "Sign in emsh" in r.text, r.text[:300])
    r = b.post("/cli/device/decide", data={"code": d["user_code"], "action": "approve"})
    check("approving says so", "Signed in" in r.text)
    time.sleep(cli.DEVICE_INTERVAL)
    r = c.post("/api/cli/v1/device/token", json={"device_code": d["device_code"]})
    check("the next poll is the sign-in",
          r.status_code == 200 and r.json().get("token", "").startswith("emsh_"), r.text)
    time.sleep(cli.DEVICE_INTERVAL)
    r = c.post("/api/cli/v1/device/token", json={"device_code": d["device_code"]})
    check("and there is only one", r.status_code != 200, str(r.status_code))
    d2 = c.post("/api/cli/v1/device", json={"host": "evil"}).json()
    b.post("/cli/device/decide", data={"code": d2["user_code"], "action": "refuse"})
    time.sleep(cli.DEVICE_INTERVAL)
    r = c.post("/api/cli/v1/device/token", json={"device_code": d2["device_code"]})
    check("a refused code is told it was refused", r.status_code == 403
          and r.json().get("state") == "denied", r.text)


def targets_are_scoped() -> tuple:
    print("targets: the catalogue this person may see, and no more")
    pam.save_config(enabled=True, allow_connect=True, record_sessions=True,
                    require_reason="off", require_approval="off", max_concurrent=0)
    a = pam.save_target("", {"name": "web-a", "protocol": "ssh", "address": "10.9.0.1",
                             "port": "22", "auth_kind": "none"}, "t")
    b = pam.save_target("", {"name": "web-b", "protocol": "ssh", "address": "10.9.0.2",
                             "port": "22", "auth_kind": "none"}, "t")
    prod = pam.save_target("", {"name": "db-prod", "protocol": "ssh", "address": "10.9.0.3",
                                "port": "22", "auth_kind": "none", "env": "prod"}, "t")
    rdp = pam.save_target("", {"name": "desk-1", "protocol": "rdp", "address": "10.9.0.4",
                               "port": "3389", "auth_kind": "none"}, "t")
    scoped = enrol("scoped@x.test", ["pam", "pam_connect"], targets=[a, prod, rdp])
    c = api()
    tok = password_login(c, scoped["email"], scoped["id"])["token"]
    rows = c.get("/api/cli/v1/targets", headers=bearer(tok)).json()["targets"]
    names = {t["name"] for t in rows}
    check("the list holds the role's targets and not the others",
          names == {"web-a", "db-prod", "desk-1"}, str(names))
    one = {t["name"]: t for t in rows}
    check("a target says what opening it will ask: production wants its name",
          one["db-prod"]["needs_name"] is True and one["web-a"]["needs_name"] is False
          and one["web-a"]["may_connect"] is True, json.dumps(one["db-prod"]))
    r = c.get(f"/api/cli/v1/targets/{b}", headers=bearer(tok))
    r2 = c.get("/api/cli/v1/targets/pt-nothing", headers=bearer(tok))
    check("another's target and no target answer the same 404",
          r.status_code == 404 and r2.status_code == 404
          and r.json() == r2.json(), r.text)
    d = c.get(f"/api/cli/v1/targets/{rdp}", headers=bearer(tok)).json()
    check("a desktop target names where the browser opens it",
          d.get("open_url", "").endswith(f"/pam/targets/{rdp}/console"), d.get("open_url"))
    q = c.get("/api/cli/v1/targets?q=prod", headers=bearer(tok)).json()["targets"]
    check("a search narrows the list", [t["name"] for t in q] == ["db-prod"], str(q))
    return scoped, tok, a, b, prod


def the_session_socket(scoped, tok, a, b, prod) -> None:
    print("the SSH socket, as emsh opens it")
    c = api()
    OPENED.clear()
    NEXT.update(out=b"fake$ ", code=None)
    before = last_audit_id()
    with c.websocket_connect(f"/pam/ssh.ws?tid={a}&rows=40&cols=120",
                             headers=bearer(tok)) as ws:
        got = frames(ws, limit=2, wait=4)
        hello = next((f[1] for f in got if f[0] == "control"), {})
        check("emsh is greeted with a control frame naming the session",
              hello.get("t") == "hello" and hello.get("sid", "").startswith("ps-")
              and hello.get("target") == "web-a" and hello.get("recorded") is True,
              str(got))
        check("then the terminal's own output, as text",
              ("text", "fake$ ") in got, str(got))
        ws.send_text(json.dumps({"i": "uptime\r"}))
        time.sleep(0.4)
        check("keys reach the target", OPENED and OPENED[-1]["term"].typed == b"uptime\r",
              str(OPENED[-1]["term"].typed if OPENED else None))
    check("the session's audit line says it came from the command line",
          any("from the command line" in (x.get("detail") or "")
              and "laptop-7" in (x.get("detail") or "")
              for x in audits("pam_ssh", before)))

    # A ONE-OFF COMMAND: handed to the transport, its exit status returned.
    OPENED.clear()
    NEXT.update(out=b"up 3 days\r\n", code=3)
    with c.websocket_connect(f"/pam/ssh.ws?tid={a}&cmd=" + urllib.parse.quote("uptime -p"),
                             headers=bearer(tok)) as ws:
        got = frames(ws)
    ex = [f[1] for f in got if f[0] == "control" and f[1].get("t") == "exit"]
    check("a one-off command reaches the transport as itself",
          OPENED and OPENED[-1]["command"] == "uptime -p", str(OPENED[-1:]))
    check("its output comes back, then its exit status in a control frame",
          ("text", "up 3 days\r\n") in got and ex and ex[0]["code"] == 3
          and ex[0]["failed"] is False, str(got))
    sid = next((f[1]["sid"] for f in got if f[0] == "control" and f[1].get("t") == "hello"), "")
    row = pam.session(sid) or {}
    check("the command is the recording's command list",
          "uptime -p" in (row.get("commands") or ""), str(row.get("commands")))
    check("a command that exits non-zero is a closed session, not a failed one",
          row.get("status") == "closed", str(row.get("status")))

    # the browser may not ask for one
    b_ = browser(scoped["email"], scoped["id"])
    OPENED.clear()
    NEXT.update(out=b"fake$ ", code=None)
    with b_.websocket_connect(f"/pam/ssh.ws?tid={a}&cmd=id") as ws:
        got = frames(ws, limit=3, wait=3)
    check("a cookie that asks for a one-off command is refused, nothing opened",
          not OPENED and any("emsh" in f[1] for f in got if f[0] == "text"), str(got))
    with b_.websocket_connect(f"/pam/ssh.ws?tid={a}") as ws:
        got = frames(ws, limit=2, wait=2)
    check("and the browser's own terminal never gets a control frame",
          not any(f[0] == "control" for f in got), str(got))

    # the gates are the browser's
    OPENED.clear()
    with c.websocket_connect(f"/pam/ssh.ws?tid={b}", headers=bearer(tok)) as ws:
        got = frames(ws, limit=3, wait=3)
    check("another's target is refused before anything opens",
          not OPENED and any("roles" in f[1] for f in got if f[0] == "text"), str(got))
    with c.websocket_connect(f"/pam/ssh.ws?tid={prod}", headers=bearer(tok)) as ws:
        got = frames(ws, limit=3, wait=3)
    check("production without its name typed is refused",
          not OPENED and any("type its name" in f[1] for f in got if f[0] == "text"),
          str(got))
    NEXT.update(out=b"ok\r\n", code=0)
    with c.websocket_connect(f"/pam/ssh.ws?tid={prod}&confirm=db-prod&cmd=true",
                             headers=bearer(tok)) as ws:
        frames(ws)
    check("with it, it opens", OPENED and OPENED[-1]["tid"] == prod)
    OPENED.clear()
    with c.websocket_connect(f"/pam/ssh.ws?tid={a}&cmd=" + "x" * (pam.COMMAND_MAX + 1),
                             headers=bearer(tok)) as ws:
        got = frames(ws, limit=3, wait=3)
    check("a command longer than the limit is refused", not OPENED, str(got))
    with c.websocket_connect(f"/pam/ssh.ws?tid={a}&cmd=" + urllib.parse.quote("a\x00b"),
                             headers=bearer(tok)) as ws:
        got = frames(ws, limit=3, wait=3)
    check("and one carrying a NUL", not OPENED, str(got))
    with c.websocket_connect(f"/pam/ssh.ws?tid={a}", headers=bearer("emsh_" + "y" * 40)) as ws:
        got = frames(ws, limit=3, wait=3)
    check("an ended token opens nothing, and says to sign in again",
          not OPENED and any("emsh login" in f[1] for f in got if f[0] == "text"), str(got))

    print("the command is never an option to OpenSSH")
    argv = pam.remote_argv("u@h", "-oProxyCommand=x")
    check("a command is put after `--` and the destination",
          argv[-3:] == ["--", "u@h", "-oProxyCommand=x"], str(argv))
    check("and nothing after `--` but those two", argv.index("--") == len(argv) - 3)
    check("ssh's own chatter is kept out of a command's output",
          argv[:2] == ["-o", "LogLevel=ERROR"], str(argv))
    check("no command, no `--`", pam.remote_argv("u@h") == ["u@h"])


def requests_and_approvals(scoped, tok, a) -> None:
    print("access requests and approvals, as on the Requests tab")
    pam.save_config(require_approval="always")
    c = api()
    t = c.get(f"/api/cli/v1/targets/{a}", headers=bearer(tok)).json()
    check("a governed target says it needs an approval",
          t["needs_approval"] is True and t["grant"] is None, json.dumps(t))
    OPENED.clear()
    with c.websocket_connect(f"/pam/ssh.ws?tid={a}", headers=bearer(tok)) as ws:
        got = frames(ws, limit=3, wait=3)
    check("and the socket refuses without one", not OPENED, str(got))
    r = c.post("/api/cli/v1/requests", headers=bearer(tok),
               json={"target": a, "reason": "fix it", "ticket": "not a link", "minutes": 60})
    check("a ticket that is not a link is refused in words",
          r.status_code == 400 and "link" in r.json()["error"], r.text)
    r = c.post("/api/cli/v1/requests", headers=bearer(tok),
               json={"target": a, "reason": "fix the queue",
                     "ticket": "https://tickets.example/OPS-1", "minutes": 60})
    rq = r.json().get("request", {})
    check("a request is filed", r.status_code == 200 and rq.get("state") == "pending", r.text)
    mine = c.get("/api/cli/v1/requests", headers=bearer(tok)).json()["requests"]
    check("and listed as the requester's", any(x["id"] == rq["id"] for x in mine))
    r = c.post(f"/api/cli/v1/requests/{rq['id']}/decide", headers=bearer(tok),
               json={"approve": True})
    check("nobody decides without the approve grant", r.status_code == 403, r.text)
    approver = enrol("approver@x.test", ["pam", "pam_connect", "pam_approve"])
    atok = password_login(c, approver["email"], approver["id"])["token"]
    pend = c.get("/api/cli/v1/requests?scope=pending", headers=bearer(atok)).json()
    check("an approver sees it waiting",
          any(x["id"] == rq["id"] for x in pend.get("requests", [])), str(pend))
    r = c.get("/api/cli/v1/requests?scope=pending", headers=bearer(tok))
    check("a requester cannot list everyone's", r.status_code == 403)
    r = c.post(f"/api/cli/v1/requests/{rq['id']}/decide", headers=bearer(atok),
               json={"approve": True, "note": "go"})
    check("the approver approves it", r.status_code == 200
          and r.json()["request"]["state"] == "approved", r.text)
    t = c.get(f"/api/cli/v1/targets/{a}", headers=bearer(tok)).json()
    check("the target now shows the grant, with time left",
          t["grant"] and t["grant"]["seconds_left"] > 0, json.dumps(t))
    NEXT.update(out=b"fake$ ", code=None)
    with c.websocket_connect(f"/pam/ssh.ws?tid={a}", headers=bearer(tok)) as ws:
        got = frames(ws, limit=2, wait=3)
    check("and the socket opens under it",
          any(f[0] == "control" and f[1].get("t") == "hello" for f in got), str(got))
    mine_req = c.post("/api/cli/v1/requests", headers=bearer(atok),
                      json={"target": a, "reason": "mine", "minutes": 15,
                            "ticket": "https://tickets.example/OPS-2"}).json()
    rid = (mine_req.get("request") or {}).get("id", "")
    check("an approver may file a request of their own", bool(rid), str(mine_req))
    if rid:
        r = c.post(f"/api/cli/v1/requests/{rid}/decide", headers=bearer(atok),
                   json={"approve": True})
        check("nobody approves their own request", r.status_code == 400
              and "own" in r.json().get("error", ""), r.text)
        r = c.post(f"/api/cli/v1/requests/{rid}/cancel", headers=bearer(atok))
        check("a requester withdraws their own", r.status_code == 200
              and r.json()["request"]["state"] == "cancelled", r.text)
    pam.save_config(require_approval="off")


def recordings(scoped, tok, a) -> None:
    print("recordings: read as the pages read them")
    c = api()
    rows = c.get("/api/cli/v1/sessions", headers=bearer(tok)).json()["sessions"]
    check("the person's recorded sessions are listed", len(rows) >= 2, str(len(rows)))
    sid = next((r["id"] for r in rows if r["status"] == "closed"), "")
    d = c.get(f"/api/cli/v1/sessions/{sid}", headers=bearer(tok)).json()
    check("one session's detail says whether a recording is there",
          d.get("id") == sid and "has_recording" in d, json.dumps(d)[:200])
    before = last_audit_id()
    r = c.get(f"/api/cli/v1/sessions/{sid}/recording", headers=bearer(tok))
    check("its recording downloads", r.status_code == 200 and r.content[:1] == b"{",
          str(r.status_code))
    check("and the replay is audited, as the page's is",
          bool(audits("pam_session_replayed", before)))
    stranger = enrol("stranger@x.test", ["pam"], targets=["pt-none"])
    stok = password_login(c, stranger["email"], stranger["id"])["token"]
    r = c.get(f"/api/cli/v1/sessions/{sid}", headers=bearer(stok))
    check("somebody scoped elsewhere cannot read it", r.status_code == 404, r.text)
    r = c.get(f"/api/cli/v1/sessions/{sid}/recording", headers=bearer(stok))
    check("nor download it", r.status_code == 404, str(r.status_code))


def installing() -> None:
    print("installing emsh from the portal")
    c = api()
    r = c.get("/cli/install.sh")
    check("the install script is served without a sign-in, with this portal's address",
          r.status_code == 200 and "@@BASE@@" not in r.text and "http://testserver" in r.text,
          r.text[:200])
    r = c.get("/cli/install.ps1")
    check("and the PowerShell one", r.status_code == 200 and "@@VERSION@@" not in r.text)
    for name in ("../VERSION", "emsh_1.0_linux_amd64.tar.gz/../../x", "portal.db",
                 "emsh_1.0_plan9_amd64.tar.gz"):
        r = c.get("/cli/download/" + urllib.parse.quote(name, safe=""))
        check(f"a name that is not an archive is a 404 ({name})", r.status_code == 404,
              str(r.status_code))
    dist = tempfile.mkdtemp(prefix="clidist-")
    os.environ["PORTAL_CLI_DIST"] = dist
    with open(os.path.join(dist, "emsh_9.9.9_linux_amd64.tar.gz"), "wb") as fh:
        fh.write(b"archive")
    with open(os.path.join(dist, "SHA256SUMS"), "w") as fh:
        fh.write("ab" * 32 + "  emsh_9.9.9_linux_amd64.tar.gz\n")
    r = c.get("/cli/download/emsh_9.9.9_linux_amd64.tar.gz")
    check("an archive the image carries downloads", r.content == b"archive")
    check("and the script names the version the image carries",
          "VERSION=\"9.9.9\"" in c.get("/cli/install.sh").text)
    del os.environ["PORTAL_CLI_DIST"]


def main_() -> int:
    pam.save_config(enabled=True, allow_connect=True, record_sessions=True)
    admin = enrol("admin@x.test", None, role="admin")
    op = enrol("op@x.test", ["pam", "pam_connect"])
    the_door(op)
    password_sign_in(op)
    tok_admin = password_login(api(), admin["email"], admin["id"]).get("token", "")
    sign_in_refusals()
    what_a_token_may_do(admin, tok_admin)
    ends_with_the_account(op)
    the_switch_ends_them(admin, op)
    browser_sign_in(enrol("bro@x.test", ["pam"]))
    device_sign_in(enrol("dev@x.test", ["pam"]))
    scoped, tok, a, b, prod = targets_are_scoped()
    the_session_socket(scoped, tok, a, b, prod)
    requests_and_approvals(scoped, tok, a)
    recordings(scoped, tok, a)
    installing()
    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main_() else 0)
