"""A session on a governed target needs somebody else's yes.

WHY THIS EXISTS
    The production gate records what an operator says they are about to do;
    it is not a second person agreeing to it. `require_approval` (off | prod |
    always) makes a session on a governed target need an approved access
    request, decided by someone holding `pam_approve` -- never the requester.
    An approval is a window from the moment of the yes, and every session
    opened inside it ends when it does.

    This pins the module rules, the new grant's declaration, both doors (the
    page and the socket, because a socket is reachable without the page) and
    the routes, with roles on both sides of each line.
"""
import os
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from _sandbox import data_dir  # noqa: E402

os.environ["PORTAL_DATA_DIR"] = data_dir("pamapprove-")
os.environ.setdefault("PORTAL_PAM", "1")

from fastapi.testclient import TestClient  # noqa: E402

from app import answers, auth, db, main, pam, pam_access, rbac  # noqa: E402

bad = 0


def check(what: str, ok: bool, detail: str = "") -> None:
    global bad
    if not ok:
        bad += 1
    print(("  ok    " if ok else "  FAIL  ") + what
          + (f"  [{detail}]" if detail and not ok else ""))


def enrol(email: str, pw: str, role_ids, role: str = "viewer") -> dict:
    uid = auth.create_user(email, "N", pw, role=role)
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret=?, disabled=0, "
           "email_verified=1 WHERE id=?", ("TESTSECRET", uid))
    rbac.set_for_user(uid, role_ids)
    return auth.by_id(uid)


def signed_in(email: str, pw: str) -> TestClient:
    c = TestClient(main.app)
    c.__enter__()
    c.post("/login", data={"email": email, "password": pw},
           follow_redirects=False)
    c.post("/mfa", data={"code": auth._totp_at(
        "TESTSECRET", int(time.time() // auth.TOTP_STEP))},
        follow_redirects=False)
    return c


def audits(action: str) -> list:
    return [dict(r) for r in db.q("SELECT * FROM audit WHERE action = ? "
                                  "ORDER BY id", (action,))]


def loc(r) -> str:
    return urllib.parse.unquote(r.headers.get("location", ""))


def target(name: str, prod: bool) -> str:
    return pam.save_target("", {"name": name, "protocol": "ssh",
                                "address": "203.0.113.9", "port": "22",
                                "auth_kind": "none",
                                "is_prod": "1" if prod else ""}, "t")


TICKET = "https://tickets.example.com/browse/CHG-1"


def the_grant() -> None:
    print("approve is one new escalating grant, next to the others")
    a = rbac.AREAS.get("pam_approve")
    check("it is declared with a label and a note", bool(a and a[0] and a[1]))
    check("its prefix is empty, so the handlers enforce it", a and a[2] == ())
    check("only an administrator may hand it out", "pam_approve" in rbac.ESCALATING)
    check("it exists in a PAM-only installation", "pam_approve" in rbac.PAM_ONLY_AREAS)
    check("a question cannot use it",
          "pam_approve" in answers.NOT_ANSWERABLE
          and not answers.coverage()["missing"], str(answers.coverage()["missing"]))


def the_rules() -> None:
    print("the request rules")
    tid = target("rules-host", True)
    t = pam.target(tid)
    for why, args in (("a reason too short", ("x", TICKET, 60)),
                      ("a ticket that is not a link", ("restart nginx", "CHG-1", 60)),
                      ("no ticket", ("restart nginx", "", 60)),
                      ("a length nobody offered", ("restart nginx", TICKET, 7))):
        try:
            pam_access.file_request("ann@x.test", t, *args)
            check(f"refuses {why}", False)
        except pam_access.Refused:
            check(f"refuses {why}", True)
    r = pam_access.file_request("ann@x.test", t, "restart nginx", TICKET, 30)
    check("files a good one, waiting", r["state"] == "pending")
    try:
        pam_access.file_request("ann@x.test", t, "again", TICKET, 30)
        check("refuses a second waiting request for the same target", False)
    except pam_access.Refused:
        check("refuses a second waiting request for the same target", True)
    try:
        pam_access.decide(r["id"], "ANN@x.test", True)
        check("nobody approves their own, whatever the case of the address", False)
    except pam_access.Refused:
        check("nobody approves their own, whatever the case of the address", True)
    check("there is no grant before a yes", pam_access.grant_for("ann@x.test", tid) is None)
    r = pam_access.decide(r["id"], "bob@x.test", True, "ok for tonight")
    check("an approval opens a window", r["state"] == "approved"
          and 29 * 60 <= r["seconds_left"] <= 30 * 60, str(r))
    g = pam_access.grant_for("ann@x.test", tid)
    check("which is the requester's grant on that target", g and g["id"] == r["id"])
    check("and nobody else's", pam_access.grant_for("bob@x.test", tid) is None)
    j = pam_access.justification_of(g)
    check("the approved request stands in for the gate's justification",
          pam.justification(j["ticket"], j["session_time"], j["summary"]) is not None, str(j))
    try:
        pam_access.decide(r["id"], "bob@x.test", False)
        check("a decided request cannot be decided again", False)
    except pam_access.Refused:
        check("a decided request cannot be decided again", True)
    # EXPIRED BY THE CLOCK, never by a job that might not run.
    db.run("UPDATE pam_requests SET ends = '2000-01-01T00:00:00Z' WHERE id = ?",
           (r["id"],))
    check("a window that has ended reads as expired",
          pam_access.get(r["id"])["state"] == "expired")
    check("and grants nothing", pam_access.grant_for("ann@x.test", tid) is None)
    r2 = pam_access.file_request("ann@x.test", t, "second go", TICKET, 15)
    try:
        pam_access.cancel(r2["id"], "bob@x.test")
        check("only the requester can withdraw", False)
    except pam_access.Refused:
        check("only the requester can withdraw", True)
    check("the requester can", pam_access.cancel(r2["id"], "ann@x.test")["state"] == "cancelled")
    r3 = pam_access.file_request("ann@x.test", t, "third go", TICKET, 15)
    pam_access.decide(r3["id"], "bob@x.test", True)
    pam_access.cancel(r3["id"], "ann@x.test")
    check("ending an approval early closes the window",
          pam_access.grant_for("ann@x.test", tid) is None)

    print("when approvals apply")
    check("off: never", not pam_access.required(True, "off"))
    check("prod: production only", pam_access.required(True, "prod")
          and not pam_access.required(False, "prod"))
    check("always: every target", pam_access.required(False, "always"))
    check("and it is off unless someone turns it on",
          pam.DEFAULTS["require_approval"] == "off")


def the_doors() -> None:
    print("the page and the socket both ask")
    pam.save_config(enabled=True, allow_connect=True, record_sessions=True,
                    require_approval="prod", require_reason="prod")
    ops = rbac.save("", "operators", "", ["pam", "pam_connect"], [], [], [])
    apr = rbac.save("", "approvers", "", ["pam", "pam_approve"], [], [], [])
    both = rbac.save("", "both", "", ["pam", "pam_connect", "pam_approve"], [], [], [])
    enrol("op@pa.test", "Operator-Pass-42-xyz", [ops])
    enrol("ap@pa.test", "Approver-Pass-42-xyz", [apr])
    enrol("self@pa.test", "Selfish-Pass-42-xyz", [both])
    prod = target("door-prod", True)
    dev = target("door-dev", False)
    op = signed_in("op@pa.test", "Operator-Pass-42-xyz")
    ap = signed_in("ap@pa.test", "Approver-Pass-42-xyz")
    me = signed_in("self@pa.test", "Selfish-Pass-42-xyz")

    page = op.get(f"/pam/targets/{prod}/terminal?confirm=door-prod").text
    check("a production terminal shows the request form, not a shell",
          "Ask for access to door-prod" in page and 'action="/pam/requests/new"' in page)
    page = op.get(f"/pam/targets/{dev}/terminal").text
    check("a non-production target is not governed in 'prod' mode",
          "Ask for access" not in page)

    with op.websocket_connect(f"/pam/ssh.ws?tid={prod}&confirm=door-prod") as ws:
        said = ws.receive_text()
    check("the socket refuses without an approval, in words",
          "approved access request" in said, said)

    r = op.post("/pam/requests/new", data={"tid": prod, "reason": "x",
                                           "ticket": TICKET, "minutes": "60"},
                follow_redirects=False)
    check("a refused request comes back as the form, not a redirect",
          r.status_code == 200 and "say what the session is for" in r.text)
    check("with what was typed still in it", TICKET in r.text)
    r = op.post("/pam/requests/new", data={"tid": prod, "reason": "rotate the certs",
                                           "ticket": TICKET, "minutes": "60"},
                follow_redirects=False)
    check("a good request files and goes to Requests",
          r.status_code == 303 and "sec=requests" in loc(r), loc(r))
    check("and is audited", audits("pam_request_created"))
    rid = pam_access.mine("op@pa.test")[0]["id"]
    page = op.get(f"/pam/targets/{prod}/terminal?confirm=door-prod").text
    check("the gate then says it is waiting", "waiting for a decision" in page)

    page = ap.get("/pam?sec=requests").text
    check("the approver sees it waiting", f'id="rq-{rid}"' in page
          and "rotate the certs" in page)
    r = op.post(f"/pam/requests/{rid}/decide", data={"action": "approve"},
                follow_redirects=False)
    check("an operator without the grant cannot decide",
          "approve" in loc(r) and pam_access.get(rid)["state"] == "pending", loc(r))
    check("and the refusal is audited", audits("pam_request_decide_denied"))
    r = ap.post(f"/pam/requests/{rid}/decide",
                data={"action": "approve", "note": "go ahead"},
                follow_redirects=False)
    check("the approver approves", pam_access.get(rid)["state"] == "approved", loc(r))
    check("and that is audited with the note",
          any("go ahead" in (a.get("detail") or "") for a in audits("pam_request_approved")))
    page = op.get(f"/pam/targets/{prod}/terminal?confirm=door-prod").text
    check("with an approval the terminal page opens, no justification asked again",
          "Ask for access" not in page and 'name="summary"' not in page)

    print("nobody approves their own")
    r = me.post("/pam/requests/new", data={"tid": prod, "reason": "my own work",
                                           "ticket": TICKET, "minutes": "15"},
                follow_redirects=False)
    own = pam_access.mine("self@pa.test")[0]["id"]
    page = me.get("/pam?sec=requests").text
    check("the page offers no decision on one's own request",
          "yours — another approver decides" in page)
    r = me.post(f"/pam/requests/{own}/decide", data={"action": "approve"},
                follow_redirects=False)
    check("and the route refuses it", pam_access.get(own)["state"] == "pending"
          and "own" in loc(r), loc(r))


def main_() -> int:
    the_grant()
    the_rules()
    the_doors()
    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main_() else 0)
