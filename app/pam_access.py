"""Access requests: a session on a governed target needs somebody else's yes.

WHY THIS EXISTS
    The production gate (a typed name, a ticket, a time and a summary) is a
    record of what somebody said they were about to do. It is not a second
    person agreeing to it. Most security policies ask for the second person,
    and the comparison pages said so in as many words: "no access requests
    with approval". This is that.

THE SHAPE
    A request names a target, a reason, a ticket and a length chosen from the
    same list the gate offers (`pam.SESSION_TIMES`). Somebody holding
    `pam_approve` on that target approves or denies it, never their own. An
    approval opens a WINDOW that starts when it is approved and lasts the
    length asked for. Inside the window the requester may open sessions on
    that one target; the window's end also caps each session's length, so an
    approval for an hour is an hour, not an hour plus however long a session
    opened at minute 59 stays up.

WHEN IT APPLIES
    `require_approval` in the PAM settings: off | prod | always, the same
    three words as `require_reason`. Off by default, because an upgrade must
    not lock every operator out of production until somebody finds an
    approver.

STATE IS DERIVED, NOT STORED, FOR TIME
    A stored status says pending / approved / denied / cancelled. "Expired" is
    never written: an approved row whose window has ended is expired by the
    clock, so there is no sweeper to forget to run and no window that stays
    open because a job died.
"""
from __future__ import annotations

import datetime as _dt
import secrets

from . import db

STATUSES = ("pending", "approved", "denied", "cancelled")
APPROVAL_MODES = ("off", "prod", "always")
REASON_MIN = 4
NOTE_MAX = 300


class Refused(ValueError):
    """A request that cannot be made or decided, with the reason in words."""


def _migrate(c) -> None:
    c.execute("""CREATE TABLE IF NOT EXISTS pam_requests (
        id TEXT PRIMARY KEY,
        who TEXT NOT NULL,                  -- the requester's email
        target_id TEXT NOT NULL,
        target_name TEXT DEFAULT '',
        reason TEXT DEFAULT '', ticket TEXT DEFAULT '',
        minutes INTEGER NOT NULL DEFAULT 60,
        status TEXT NOT NULL DEFAULT 'pending',
        created TEXT NOT NULL,
        decided_by TEXT DEFAULT '', decided TEXT DEFAULT '',
        note TEXT DEFAULT '',
        starts TEXT DEFAULT '', ends TEXT DEFAULT '')""")
    for stmt in ("CREATE INDEX IF NOT EXISTS idx_pam_req_who "
                 "ON pam_requests(who, target_id)",
                 "CREATE INDEX IF NOT EXISTS idx_pam_req_status "
                 "ON pam_requests(status)"):
        c.execute(stmt)
    # AN AI AGENT'S REQUEST is a row here too (see app/pam_agents.py), so it
    # is decided, expired and listed by the same rules: `agent_id` says whose,
    # and `command` is set when the yes is for one exact command rather than
    # a window.
    have = {r["name"] for r in c.execute("PRAGMA table_info(pam_requests)")}
    for col in ("agent_id", "command"):
        if col not in have:
            c.execute(f"ALTER TABLE pam_requests ADD COLUMN {col} TEXT DEFAULT ''")


db.register(_migrate)


def _now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


def _iso(t: _dt.datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(s: str) -> _dt.datetime | None:
    try:
        return _dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=_dt.timezone.utc)
    except (TypeError, ValueError):
        return None


def required(is_prod, mode: str | None = None) -> bool:
    """Whether a session on a target like this needs an approved request."""
    if mode is None:
        from . import pam
        mode = pam.config().get("require_approval", "off")
    return mode == "always" or (mode == "prod" and bool(is_prod))


def _view(row) -> dict | None:
    """A request as pages read it, with the state the clock decides."""
    if not row:
        return None
    r = dict(row)
    state = r["status"]
    left = 0
    if state == "approved":
        end = _parse(r.get("ends", ""))
        left = int((end - _now()).total_seconds()) if end else 0
        if left <= 0:
            state, left = "expired", 0
    r["state"] = state
    r["seconds_left"] = left
    return r


def get(rid: str) -> dict | None:
    return _view(db.one("SELECT * FROM pam_requests WHERE id = ?", (rid,)))


def file_request(who: str, target: dict, reason: str, ticket: str,
                 minutes: int) -> dict:
    """File a request. Refused, in words, when it is not one an approver
    could act on: no reason, a ticket that is not a link, a length nobody
    offered, or one already waiting for the same target."""
    from . import pam
    reason = (reason or "").strip()
    ticket = (ticket or "").strip()
    allowed = {m for m, _ in pam.SESSION_TIMES}
    if len(reason) < REASON_MIN:
        raise Refused("say what the session is for")
    # A LINK, ALWAYS. The approved request also stands in for the gate's
    # justification (see `justification_of`), and the gate demands a ticket
    # URL, so a request without one would approve a session the gate then
    # refuses.
    if not ticket.lower().startswith(("http://", "https://")) or len(ticket) < 10:
        raise Refused("give the ticket as a link (http or https)")
    try:
        minutes = int(minutes)
    except (TypeError, ValueError):
        minutes = 0
    if minutes not in allowed:
        raise Refused("choose how long the access is for from the list")
    waiting = db.one("SELECT id FROM pam_requests WHERE who = ? AND "
                     "target_id = ? AND status = 'pending'",
                     (who, target["id"]))
    if waiting:
        raise Refused("you already have a request waiting for this target")
    rid = "rq-" + secrets.token_hex(6)
    db.run("INSERT INTO pam_requests (id, who, target_id, target_name, reason, "
           "ticket, minutes, status, created) VALUES (?,?,?,?,?,?,?,?,?)",
           (rid, who, target["id"], target.get("name", ""), reason[:300],
            ticket[:400], minutes, "pending", _iso(_now())))
    return get(rid)


def decide(rid: str, approver: str, approve: bool, note: str = "",
           minutes: int | None = None) -> dict:
    """Approve or deny a pending request. The window starts now, and lasts
    what was asked unless the approver chose a length (`minutes`), which an
    agent's owner does."""
    r = get(rid)
    if not r:
        raise Refused("that request is gone")
    if r["state"] != "pending":
        raise Refused(f"that request is already {r['state']}")
    if (approver or "").lower() == (r["who"] or "").lower():
        raise Refused("nobody may approve their own request")
    now = _now()
    starts, ends = "", ""
    length = int(minutes) if approve and minutes else int(r["minutes"])
    if approve:
        starts = _iso(now)
        ends = _iso(now + _dt.timedelta(minutes=length))
    db.run("UPDATE pam_requests SET status = ?, decided_by = ?, decided = ?, "
           "note = ?, starts = ?, ends = ?, minutes = ? WHERE id = ? AND "
           "status = 'pending'",
           ("approved" if approve else "denied", approver, _iso(now),
            (note or "").strip()[:NOTE_MAX], starts, ends, length, rid))
    return get(rid)


def cancel(rid: str, who: str) -> dict:
    """The requester withdraws a request, or ends an approval early."""
    r = get(rid)
    if not r:
        raise Refused("that request is gone")
    if (r["who"] or "").lower() != (who or "").lower():
        raise Refused("only the person who asked can withdraw it")
    if r["state"] not in ("pending", "approved"):
        raise Refused(f"that request is already {r['state']}")
    now = _iso(_now())
    db.run("UPDATE pam_requests SET status = 'cancelled', ends = CASE WHEN "
           "status = 'approved' THEN ? ELSE ends END WHERE id = ?", (now, rid))
    return get(rid)


def grant_for(who: str, tid: str) -> dict | None:
    """The approval this person may open a session under on this target
    right now, the one ending last when there are several, or None."""
    rows = db.q("SELECT * FROM pam_requests WHERE who = ? AND target_id = ? "
                "AND status = 'approved' ORDER BY ends DESC", (who, tid))
    for row in rows:
        r = _view(row)
        if r and r["state"] == "approved":
            return r
    return None


def mine(who: str, limit: int = 50) -> list:
    return [_view(r) for r in db.q(
        "SELECT * FROM pam_requests WHERE who = ? ORDER BY created DESC "
        "LIMIT ?", (who, limit))]


def pending(visible=None) -> list:
    """Requests waiting for a decision, oldest first. `visible`, when given,
    is the set of target ids the reader's role reaches (None means all)."""
    # An agent's requests are answered on their own card (pam_agents), by
    # its owner or a second person under a different rule, so not here.
    rows = [_view(r) for r in db.q(
        "SELECT * FROM pam_requests WHERE status = 'pending' "
        "AND COALESCE(agent_id, '') = '' ORDER BY created")]
    return [r for r in rows if visible is None or r["target_id"] in visible]


def recent(visible=None, limit: int = 50) -> list:
    """Decided requests, newest first, for the approver's record."""
    rows = [_view(r) for r in db.q(
        "SELECT * FROM pam_requests WHERE status != 'pending' "
        "AND COALESCE(agent_id, '') = '' "
        "ORDER BY COALESCE(NULLIF(decided, ''), created) DESC LIMIT ?",
        (limit,))]
    return [r for r in rows if visible is None or r["target_id"] in visible]


def mark_session(sid: str, rid: str) -> None:
    """Note on a session's row which approval it was opened under."""
    if sid and rid:
        db.run("UPDATE pam_sessions SET request_id = ? WHERE id = ?", (rid, sid))


def justification_of(grant: dict) -> dict:
    """The gate's three parts, taken from the approved request, so somebody
    who already explained themselves to an approver is not asked again."""
    from . import pam
    label = dict(pam.SESSION_TIMES).get(int(grant.get("minutes") or 0), "")
    return {"ticket": grant.get("ticket", "") or "",
            "session_time": label,
            "summary": grant.get("reason", "") or ""}
