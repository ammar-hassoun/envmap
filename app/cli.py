"""Privileged Access from a terminal: the sign-ins of `emsh`, its command line.

WHAT A COMMAND-LINE SIGN-IN IS
    The same thing a browser sign-in is, held by a different program. Each one
    is a row in `auth`'s `sessions` table -- the table every "end this
    person's sign-ins" already empties -- plus a row here naming the machine,
    the client and the bearer secret's hash. So a password change, a reset by
    an administrator, a new authenticator and a disabled account end the
    terminal's sign-in at the same moment as the browser's, with no second list
    of places to remember. It lasts as long as a browser sign-in does
    (PORTAL_SESSION_HOURS), never longer.

WHAT IT MAY DO
    Privileged Access and nothing else, whoever holds it: a bearer secret on a
    laptop is a different thing to lose than a cookie in a browser, so it is
    confined (rbac.narrowed) to the areas `emsh` has a use for. An
    administrator's token cannot open the Settings, the clusters or the users
    page, and it cannot delete a recording -- that stays in the browser, where
    it is a typed decision.

HOW SOMEBODY GETS ONE
    1. The password, then the authenticator code: the same two steps, the same
       throttle keys and the same audit lines as the sign-in page. An account
       that signs in with single sign-on has no password to give, and one that
       has not set up its authenticator is sent to the browser to do it --
       enrolment shows a QR code, which a terminal cannot.
    2. The browser, for everything else (Microsoft, any OpenID Connect
       provider, a passkey): `emsh` listens on 127.0.0.1 and the portal sends
       the browser back there with a one-time code, which `emsh` trades for a
       token by proving it holds the verifier behind the challenge it sent
       first (PKCE, RFC 7636). The code travels to the loopback of the machine
       the browser runs on, so a link somebody else sent cannot deliver a
       token to them.
    3. A code typed into a browser on another machine, for a terminal with no
       browser at all (RFC 8628). The code is TYPED on the approval page,
       never carried in a link: a link would let anybody who can make
       somebody click approve the sender's terminal.

    Every grant is a hash here and a secret on the far side only; nothing in
    this module can show a token twice.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import time

from . import auth, db, env, pam, rbac

TOKEN_PREFIX = "emsh_"

# What a command-line sign-in may reach. The catalogue and the recordings
# (`pam`), live sessions (`pam_connect`) and deciding access requests
# (`pam_approve`) -- the three things `emsh` does. Deliberately not
# `pam_delete` (recordings are evidence), `pam_targets` or anything outside
# Privileged Access.
AREAS = frozenset({"pam", "pam_connect", "pam_approve"})

TICKET_SECONDS = 300        # between the password and the code
CODE_SECONDS = 120          # a browser's one-time code, before it is traded
DEVICE_SECONDS = 600        # a typed code waiting for somebody to approve it
DEVICE_INTERVAL = 3         # how often a terminal may ask whether it has been
USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"   # no vowels: no words, no 0/O
CLIENT_MAX = 60
HOST_MAX = 80


def _migrate(c) -> None:
    c.execute("""CREATE TABLE IF NOT EXISTS cli_tokens (
        id TEXT PRIMARY KEY,
        uid TEXT NOT NULL,
        sid TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        tail TEXT NOT NULL DEFAULT '',
        client TEXT NOT NULL DEFAULT '',
        host TEXT NOT NULL DEFAULT '',
        os TEXT NOT NULL DEFAULT '',
        via TEXT NOT NULL DEFAULT '',
        ip TEXT NOT NULL DEFAULT '',
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL,
        last_used INTEGER NOT NULL DEFAULT 0,
        last_ip TEXT NOT NULL DEFAULT '',
        calls INTEGER NOT NULL DEFAULT 0)""")
    # Looked up by hash on every request, and two rows answering to one secret
    # would be an ambiguity about who is calling -- so unique as well as fast.
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS cli_tokens_hash "
              "ON cli_tokens(token_hash)")
    c.execute("CREATE INDEX IF NOT EXISTS cli_tokens_uid ON cli_tokens(uid)")
    # The half-finished sign-ins: a password waiting for its code ("ticket"),
    # a browser's one-time code waiting to be traded ("browser") and a typed
    # code waiting for somebody to approve it ("device"). Short-lived; swept
    # on every write.
    c.execute("""CREATE TABLE IF NOT EXISTS cli_pending (
        id TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        secret_hash TEXT NOT NULL,
        user_code TEXT NOT NULL DEFAULT '',
        uid TEXT NOT NULL DEFAULT '',
        challenge TEXT NOT NULL DEFAULT '',
        client TEXT NOT NULL DEFAULT '',
        host TEXT NOT NULL DEFAULT '',
        os TEXT NOT NULL DEFAULT '',
        ip TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL DEFAULT 'pending',
        decided_by TEXT NOT NULL DEFAULT '',
        polled INTEGER NOT NULL DEFAULT 0,
        created INTEGER NOT NULL,
        expires INTEGER NOT NULL)""")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS cli_pending_hash "
              "ON cli_pending(secret_hash)")
    c.execute("CREATE INDEX IF NOT EXISTS cli_pending_code "
              "ON cli_pending(user_code)")


db.register(_migrate)


class Refused(ValueError):
    """A sign-in step that cannot go on, in words a terminal can print."""


def _hash(s: str) -> str:
    return hashlib.sha256((s or "").encode()).hexdigest()


def _now() -> int:
    return int(time.time())


def _clip(s, n: int) -> str:
    """Free text from a client, made safe to print on a page and an audit
    line: one line, printable, bounded."""
    s = "".join(ch for ch in str(s or "") if ch.isprintable())
    return s.strip()[:n]


def enabled() -> bool:
    """Whether this installation lets a terminal in at all: Privileged Access
    on, and its command-line switch (Settings -> Privileged Access) on."""
    return pam.enabled() and bool(pam.config().get("cli_enabled", True))


def lifetime() -> int:
    """Seconds a command-line sign-in lasts: exactly a browser sign-in's.
    Longer would make the terminal the way to stay signed in for ever; and
    `auth.session_open` sweeps rows older than the lifetime it is given, so
    the two must agree or a browser sign-in would end a terminal's early."""
    return int(env.SESSION_HOURS * 3600)


def _sweep() -> None:
    now = _now()
    db.run("DELETE FROM cli_pending WHERE expires < ?", (now - 60,))
    db.run("DELETE FROM cli_tokens WHERE expires < ?", (now,))


# ── tokens ─────────────────────────────────────────────────────
def mint(uid: str, via: str, client: str = "", host: str = "", os_: str = "",
         ip: str = "") -> tuple[str, dict]:
    """A new command-line sign-in for `uid`. Returns (the secret, the row).

    The secret is returned once and kept nowhere -- only its hash is."""
    if not uid:
        raise Refused("a sign-in belongs to somebody")
    _sweep()
    life = lifetime()
    sid = auth.session_open(uid, life)
    secret = TOKEN_PREFIX + secrets.token_urlsafe(32)
    now = _now()
    row = {"id": f"ct-{secrets.token_hex(5)}", "uid": uid, "sid": sid,
           "token_hash": _hash(secret), "tail": secret[-4:],
           "client": _clip(client, CLIENT_MAX), "host": _clip(host, HOST_MAX),
           "os": _clip(os_, 40), "via": _clip(via, 40), "ip": _clip(ip, 45),
           "created": now, "expires": now + life}
    db.run("INSERT INTO cli_tokens (id, uid, sid, token_hash, tail, client, "
           "host, os, via, ip, created, expires) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
           tuple(row[k] for k in ("id", "uid", "sid", "token_hash", "tail",
                                  "client", "host", "os", "via", "ip",
                                  "created", "expires")))
    return secret, view(row)


def view(r) -> dict:
    """A sign-in as a page may show it -- never the hash or the session id."""
    d = {k: r[k] for k in (r.keys() if hasattr(r, "keys") else r)
         if k not in ("token_hash", "sid")}
    d["expires_at"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(d["expires"]))
    d["created_at"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(d["created"]))
    d["last_used_at"] = (time.strftime("%Y-%m-%d %H:%M UTC",
                                       time.gmtime(d["last_used"]))
                         if d.get("last_used") else "")
    return d


def resolve(presented: str) -> dict:
    """{token, user} for a presented bearer secret, or {} -- the one door.

    Every reason to refuse is checked here: unknown, past its time, its
    sign-in ended (password changed, authenticator replaced, signed out from
    the account page), its owner disabled or gone, or an account that signs
    in with a password and has no second factor -- which a token minted
    before an administrator reset the authenticator would otherwise carry
    past the reset."""
    presented = (presented or "").strip()
    if not presented.startswith(TOKEN_PREFIX):
        return {}
    r = db.one("SELECT * FROM cli_tokens WHERE token_hash = ?",
               (_hash(presented),))
    if not r or r["expires"] < _now():
        return {}
    if not auth.session_valid(r["uid"], r["sid"]):
        db.run("DELETE FROM cli_tokens WHERE id = ?", (r["id"],))
        return {}
    user = auth.by_id(r["uid"])
    if not user or user.get("disabled"):
        return {}
    if not auth.is_sso_user(user) and not user.get("mfa_enrolled"):
        return {}
    return {"token": view(r), "user": user}


def touch(tid: str, ip: str = "") -> None:
    """Counted, not audited: a listing is many calls, and what a session
    DOES is audited where it happens."""
    db.run("UPDATE cli_tokens SET calls = calls + 1, last_used = ?, last_ip = ? "
           "WHERE id = ?", (_now(), _clip(ip, 45), tid))


def tokens(uid: str = "") -> list[dict]:
    """The live command-line sign-ins, of one person or of everybody, newest
    first. A row whose sign-in has been ended elsewhere is dropped on the way:
    it can no longer be presented, so listing it would be listing a ghost."""
    _sweep()
    rows = (db.q("SELECT * FROM cli_tokens WHERE uid = ? ORDER BY created DESC",
                 (uid,)) if uid else
            db.q("SELECT * FROM cli_tokens ORDER BY created DESC"))
    out = []
    for r in rows:
        if not auth.session_valid(r["uid"], r["sid"]):
            db.run("DELETE FROM cli_tokens WHERE id = ?", (r["id"],))
            continue
        out.append(view(r))
    return out


def revoke(tid: str, uid: str = "") -> dict:
    """End one command-line sign-in. `uid` confines it to that person's own,
    which is what the account page passes so a crafted id cannot reach
    somebody else's."""
    r = db.one("SELECT * FROM cli_tokens WHERE id = ?", (tid,))
    if not r or (uid and r["uid"] != uid):
        return {}
    auth.session_close(r["sid"])
    db.run("DELETE FROM cli_tokens WHERE id = ?", (tid,))
    return view(r)


def revoke_all() -> int:
    """End every command-line sign-in and every half-finished one: the
    command line being switched off. Refusing them only while it is off would
    bring every unexpired one back the moment it is switched on again, and
    "off" is what somebody reaches for when a laptop is lost."""
    rows = db.q("SELECT id, sid FROM cli_tokens")
    for r in rows:
        auth.session_close(r["sid"])
    db.run("DELETE FROM cli_tokens")
    db.run("DELETE FROM cli_pending")
    return len(rows)


# ── the half-finished sign-ins ─────────────────────────────────
def _pending(kind: str, secret: str, seconds: int, **fields) -> str:
    _sweep()
    now = _now()
    pid = f"cp-{secrets.token_hex(6)}"
    cols = {"id": pid, "kind": kind, "secret_hash": _hash(secret),
            "created": now, "expires": now + seconds, **fields}
    db.run(f"INSERT INTO cli_pending ({', '.join(cols)}) "
           f"VALUES ({', '.join('?' for _ in cols)})", tuple(cols.values()))
    return pid


def _take(kind: str, secret: str):
    r = db.one("SELECT * FROM cli_pending WHERE secret_hash = ? AND kind = ?",
               (_hash(secret), kind))
    if not r or r["expires"] < _now():
        return None
    return r


def begin_ticket(uid: str, client: str = "", host: str = "", os_: str = "",
                 ip: str = "") -> str:
    """The password was right; this is what the code step presents. Its own
    secret rather than the account id, so the second step cannot be started
    by somebody who only knows whose account it is."""
    ticket = secrets.token_urlsafe(24)
    _pending("ticket", ticket, TICKET_SECONDS, uid=uid,
             client=_clip(client, CLIENT_MAX), host=_clip(host, HOST_MAX),
             os=_clip(os_, 40), ip=_clip(ip, 45))
    return ticket


def ticket_of(ticket: str) -> dict | None:
    r = _take("ticket", ticket or "")
    return dict(r) if r else None


def drop_ticket(ticket: str) -> None:
    db.run("DELETE FROM cli_pending WHERE secret_hash = ? AND kind = 'ticket'",
           (_hash(ticket or ""),))


def s256(verifier: str) -> str:
    """PKCE's S256: base64url(sha256(verifier)), unpadded."""
    d = hashlib.sha256((verifier or "").encode("ascii", "ignore")).digest()
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def browser_code(uid: str, challenge: str, client: str = "", host: str = "",
                 os_: str = "") -> str:
    """The one-time code the browser carries back to 127.0.0.1, once the
    person has approved the sign-in on the portal's page."""
    if not challenge or len(challenge) < 43 or len(challenge) > 128:
        raise Refused("that sign-in did not come from emsh")
    code = secrets.token_urlsafe(24)
    _pending("browser", code, CODE_SECONDS, uid=uid, challenge=challenge,
             client=_clip(client, CLIENT_MAX), host=_clip(host, HOST_MAX),
             os=_clip(os_, 40))
    return code


def trade_browser_code(code: str, verifier: str) -> dict | None:
    """The row the code was minted for, once, if the verifier answers its
    challenge. Used whether or not it matches: a code is good for one try,
    so a stolen one cannot be guessed against."""
    r = _take("browser", code or "")
    if not r:
        return None
    db.run("DELETE FROM cli_pending WHERE id = ?", (r["id"],))
    if not secrets.compare_digest(s256(verifier or ""), r["challenge"]):
        return None
    return dict(r)


def _user_code() -> str:
    raw = "".join(secrets.choice(USER_CODE_ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


def norm_code(s: str) -> str:
    """A typed code as stored: letters only, upper case, dash in the middle --
    so "bcdf ghjk", "BCDFGHJK" and "bcdf-ghjk" are the same code."""
    raw = "".join(ch for ch in str(s or "").upper() if ch.isalpha())
    return f"{raw[:4]}-{raw[4:8]}" if len(raw) == 8 else ""


def device_begin(client: str = "", host: str = "", os_: str = "",
                 ip: str = "") -> tuple[str, str]:
    """(device code, user code) for a terminal with no browser. The device
    code is the terminal's secret; the user code is what the person types."""
    device = secrets.token_urlsafe(32)
    for _ in range(5):
        code = _user_code()
        if not db.one("SELECT 1 FROM cli_pending WHERE user_code = ? "
                      "AND kind = 'device' AND expires >= ?", (code, _now())):
            break
    _pending("device", device, DEVICE_SECONDS, user_code=code,
             client=_clip(client, CLIENT_MAX), host=_clip(host, HOST_MAX),
             os=_clip(os_, 40), ip=_clip(ip, 45))
    return device, code


def device_by_code(user_code: str) -> dict | None:
    code = norm_code(user_code)
    if not code:
        return None
    r = db.one("SELECT * FROM cli_pending WHERE user_code = ? AND kind = 'device' "
               "AND state = 'pending' AND expires >= ?", (code, _now()))
    return dict(r) if r else None


def device_decide(pid: str, uid: str, approve: bool) -> bool:
    """Approve or refuse a waiting terminal. Only a pending row moves, so a
    second click cannot turn a refusal into an approval."""
    with db.tx() as c:
        r = c.execute("SELECT state, expires FROM cli_pending WHERE id = ? "
                      "AND kind = 'device'", (pid,)).fetchone()
        if not r or r["state"] != "pending" or r["expires"] < _now():
            return False
        c.execute("UPDATE cli_pending SET state = ?, uid = ?, decided_by = ? "
                  "WHERE id = ?",
                  ("approved" if approve else "denied", uid if approve else "",
                   uid, pid))
    return True


def device_poll(device: str) -> tuple[str, dict | None]:
    """What a waiting terminal is told: ("pending"|"slow"|"denied"|"expired"|
    "approved", row). An approved row is consumed by this answer, so the
    token is handed out once."""
    r = db.one("SELECT * FROM cli_pending WHERE secret_hash = ? AND kind = 'device'",
               (_hash(device or ""),))
    if not r:
        return "expired", None
    now = _now()
    if r["expires"] < now:
        return "expired", None
    if r["state"] == "denied":
        db.run("DELETE FROM cli_pending WHERE id = ?", (r["id"],))
        return "denied", None
    if r["state"] == "approved":
        db.run("DELETE FROM cli_pending WHERE id = ?", (r["id"],))
        return "approved", dict(r)
    if now - (r["polled"] or 0) < DEVICE_INTERVAL - 1:
        return "slow", None
    db.run("UPDATE cli_pending SET polled = ? WHERE id = ?", (now, r["id"]))
    return "pending", None


# ── what a sign-in may do ──────────────────────────────────────
def may_use(user: dict | None) -> str:
    """Why this person cannot use the command line, or "" -- asked before a
    token is minted, so nobody holds one that can do nothing."""
    if not user or user.get("disabled"):
        return "this account cannot sign in"
    if not rbac.may_area(user, "pam"):
        return ("your roles do not include Privileged Access, which is all "
                "emsh does")
    return ""
