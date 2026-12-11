"""AI agents through the PAM: one command, one target, a yes, a recording.

WHAT THIS PINS
    * the allow list is matched only for a PLAIN command: every shell
      metacharacter and environment trick that could make the remote shell
      run more than the prefix said is not allow-listed (it asks instead);
    * the yes: the first command waits for the owner, a "no" stands, the
      owner chooses the window under the installation's cap, production asks
      for its name, and a target under the approval rule needs somebody else;
    * the limits: output cap, time cap, one command at a time per target, a
      rate per agent;
    * the kill switch refuses the next call, closes windows and stops a
      running command;
    * every command is filed as an ordinary PAM session, marked with the
      agent, checksummed and verified;
    * the door: an agent token at /mcp sees two tools and nothing else, works
      with the MCP server switched off, and works in a PAM-only installation.

    `ssh` is replaced by a stand-in that runs the command locally (PORTAL_SSH),
    so the broker's own code runs end to end without a server; the real sshd
    run is in reports/features/feat-pam-agents-E2E.md.
"""
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from _sandbox import data_dir  # noqa: E402

PAM_ONLY = "--pam-only" in sys.argv
os.environ["PORTAL_DATA_DIR"] = data_dir("pamagents-")
os.environ.setdefault("PORTAL_PAM", "1")
if PAM_ONLY:
    os.environ["PORTAL_MODE"] = "pam"

# A stand-in for ssh: every option is ignored and the LAST argument (the
# command) runs under /bin/sh here, which is what sshd would do there.
_FAKE = os.path.join(tempfile.mkdtemp(prefix="fakessh-"), "ssh")
with open(_FAKE, "w") as fh:
    fh.write('#!/bin/sh\nfor last; do :; done\nexec /bin/sh -c "$last"\n')
os.chmod(_FAKE, os.stat(_FAKE).st_mode | stat.S_IEXEC)
os.environ["PORTAL_SSH"] = _FAKE

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main, mcp, pam, pam_access, pam_agents, rbac  # noqa: E402

bad = 0


def check(what: str, ok: bool, detail: str = "") -> None:
    global bad
    if not ok:
        bad += 1
    print(("  ok    " if ok else "  FAIL  ") + what
          + (f"  [{detail}]" if detail and not ok else ""))


def enrol(email: str, role_ids, role: str = "viewer") -> dict:
    uid = auth.create_user(email, "N", "Correct-Horse-9", role=role)
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret=?, disabled=0, "
           "email_verified=1 WHERE id=?", ("TESTSECRET", uid))
    rbac.set_for_user(uid, role_ids)
    return auth.by_id(uid)


def target(name: str, prod: bool = False) -> str:
    return pam.save_target("", {"name": name, "protocol": "ssh",
                                "address": "127.0.0.1", "port": "22",
                                "auth_kind": "none", "username": "ops",
                                "is_prod": "1" if prod else ""}, "t")


def refused(fn, *a, **k) -> str:
    try:
        fn(*a, **k)
    except pam_agents.Refused as e:
        return str(e) or "refused"
    return ""


def settings(**kw) -> None:
    pam.save_config(**kw)


# ── the allow list ─────────────────────────────────────────────
def the_allow_list() -> None:
    print("an allow-listed command must be plain")
    pre = ["systemctl status", "journalctl", "kubectl get"]
    for cmd in ("systemctl status nginx", "journalctl -u nginx --since=-1h -n 50",
                "kubectl get pods -n kube-system -o wide",
                "systemctl   status   nginx", "kubectl get pods --output=json"):
        check(f"plain and on the list: {cmd!r}", bool(pam_agents.allow_listed(cmd, pre)))
    bypasses = {
        "semicolon": "systemctl status nginx; rm -rf /tmp/x",
        "and-and": "systemctl status nginx && id",
        "or-or": "systemctl status nginx || id",
        "pipe": "journalctl | sh",
        "background": "journalctl & id",
        "command substitution": "journalctl $(id)",
        "dollar variable": "journalctl $HOME",
        "backticks": "journalctl `id`",
        "newline": "journalctl\nid",
        "carriage return": "journalctl\rid",
        "tab": "journalctl\t-u x",
        "redirect out": "journalctl > /etc/passwd",
        "append": "journalctl >> /tmp/x",
        "redirect in": "journalctl < /etc/shadow",
        "fd redirect": "journalctl 2>&1",
        "here-string": "journalctl <<< x",
        "glob star": "journalctl /var/log/*",
        "glob question": "journalctl /var/log/?",
        "glob class": "journalctl /var/log/[a]",
        "brace expansion": "journalctl {a,b}",
        "tilde": "journalctl ~root",
        "single quotes": "journalctl 'x'",
        "double quotes": 'journalctl "x"',
        "backslash": "journalctl \\x",
        "comment": "journalctl # x",
        "history bang": "journalctl !x",
        "subshell": "(journalctl)",
        "env assignment in front": "PAGER=sh journalctl",
        "LD_PRELOAD in front": "LD_PRELOAD=/tmp/x.so journalctl",
        "env command": "env PAGER=sh journalctl",
        "unicode semicolon": "journalctl； id",
        "non-breaking space": "journalctl -x",
        "NUL": "journalctl\x00id",
        "word glued to prefix": "journalctlx -u y",
        "longer first word": "systemctl statusx",
        "a different verb": "systemctl restart nginx",
        "path to the binary": "/bin/journalctl",
        "empty": "",
    }
    for why, cmd in bypasses.items():
        check(f"not allow-listed: {why}", not pam_agents.allow_listed(cmd, pre),
              repr(cmd))
    check("a prefix with a metacharacter is refused when saved",
          bool(refused(pam_agents.clean_prefixes, "journalctl; id")))
    check("and one in front of an assignment too",
          bool(refused(pam_agents.clean_prefixes, "X=1 journalctl")))
    check("plain prefixes are kept, once each, spaces folded",
          pam_agents.clean_prefixes("journalctl\n systemctl   status \njournalctl\n")
          == ["journalctl", "systemctl status"])


# ── the yes, the run, the record ───────────────────────────────
def flow() -> None:
    print("the yes, the run and the recording")
    ops = rbac.save("", "operators", "", ["pam", "pam_connect"], [], [], [])
    apr = rbac.save("", "approvers", "", ["pam", "pam_approve", "pam_connect"], [], [], [])
    owner = enrol("owner@x.test", [ops])
    other = enrol("other@x.test", [ops])
    approver = enrol("approver@x.test", [apr])
    tid = target("app-01")
    settings(allow_connect=True, agents=False, require_approval="off")
    check("agents cannot be made while the switch is off",
          bool(refused(pam_agents.create, owner, "laptop", 30, [tid])))
    settings(agents=True)
    check("an agent is only given targets its owner may connect to",
          bool(refused(pam_agents.create,
                       enrol("noone@x.test", []), "x", 30, [tid])))
    check("a name with shell characters is refused",
          bool(refused(pam_agents.create, owner, "a;b", 30, [tid])))
    check("a lifetime nobody offered is refused",
          bool(refused(pam_agents.create, owner, "laptop", 9999, [tid])))
    secret, a = pam_agents.create(owner, "laptop", 30, [tid])
    check("an agent is made with its own token", secret.startswith("eagt_")
          and a["live"] and a["expires"] > time.strftime("%Y-%m-%d"))
    row = dict(db.one("SELECT * FROM pam_agents WHERE id = ?", (a["id"],)))
    check("the token is stored hashed only", secret not in str(row)
          and row["token_hash"] and row["tail"] == secret[-4:])
    got = pam_agents.resolve(secret)
    check("the token resolves to the agent and its owner",
          got and got["agent"]["id"] == a["id"] and got["user"]["id"] == owner["id"])
    check("an MCP-style token is not an agent token",
          pam_agents.resolve("emcp_" + secret[5:]) == {})

    # 1. no window yet: it asks and waits, then says so cleanly
    t0 = time.monotonic()
    out = pam_agents.call(a, owner, "pam_exec",
                          {"target": "app-01", "command": "echo hi", "wait": 1})
    check("the first command waits for a yes, then says it is waiting",
          out.get("isError") and "WAITING" in out["content"][0]["text"]
          and time.monotonic() - t0 < 5, out["content"][0]["text"][:120])
    rq = db.q("SELECT * FROM pam_requests WHERE agent_id = ?", (a["id"],))
    check("one request was filed, for the agent", len(rq) == 1
          and rq[0]["who"] == "agent:" + a["id"] and rq[0]["status"] == "pending")
    pam_agents.call(a, owner, "pam_exec", {"target": "app-01", "command": "echo hi", "wait": 0})
    check("asking again files nothing new",
          len(db.q("SELECT id FROM pam_requests WHERE agent_id = ?", (a["id"],))) == 1)
    check("nothing ran and nothing was recorded",
          not db.q("SELECT id FROM pam_sessions WHERE agent_id = ?", (a["id"],)))
    check("a person's approver list does not carry it",
          all(not r.get("agent_id") for r in pam_access.pending()))
    check("the owner sees it waiting", [r["id"] for r in pam_agents.pending_for(owner)]
          == [rq[0]["id"]])
    check("somebody else does not", pam_agents.pending_for(other) == [])
    check("another person cannot answer it",
          bool(refused(pam_agents.decide, other, rq[0]["id"], True, 15)))
    check("a window longer than the cap is refused",
          bool(refused(pam_agents.decide, owner, rq[0]["id"], True, 480)))
    r = pam_agents.decide(owner, rq[0]["id"], True, 15)
    check("the owner opens a window of the length they chose",
          r["state"] == "approved" and r["minutes"] == 15
          and 14 * 60 <= r["seconds_left"] <= 15 * 60, str(r))

    # 2. inside the window
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01",
                                                 "command": "echo hi; echo oops >&2; exit 3"})
    sc = out.get("structuredContent") or {}
    check("a command runs: stdout, stderr and the exit code come back",
          sc.get("stdout") == "hi\n" and sc.get("stderr") == "oops\n"
          and sc.get("exit_code") == 3 and not out.get("isError"), str(sc)[:200])
    s = pam.session(sc.get("session", ""))
    check("it is filed as an ordinary SSH session, marked with the agent",
          s and s["protocol"] == "ssh" and s["source"] == "agent"
          and s["agent_id"] == a["id"] and s["agent_name"] == "laptop"
          and s["who"] == "owner@x.test" and s["status"] == "closed", str(s)[:300])
    check("with the command in its command list",
          s and "echo hi; echo oops >&2; exit 3" in (s.get("commands") or ""))
    check("checksummed when filed, and it verifies",
          s and s["sha256"] and pam.session_integrity(s["id"])["state"] == "verified")
    cast = open(pam.session_rec_path(s["id"])).read()
    check("the cast holds the command and its output",
          "$ echo hi; echo oops" in cast and "hi" in cast and "exit 3" in cast)
    check("the session list can show only agents",
          [x["id"] for x in pam.sessions(kind="agent")] == [s["id"]]
          and s["id"] not in [x["id"] for x in pam.sessions(kind="person")])
    check("the run is audited under the owner, naming the agent",
          any("agent laptop" in (x["detail"] or "")
              for x in db.q("SELECT * FROM audit WHERE action = 'pam_agent_exec'")))

    # 3. the allow list narrows the window
    pam_agents.set_target(a["id"], tid, "echo\nuname")
    a = pam_agents.agent(a["id"])
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01", "command": "echo allowed"})
    check("an allow-listed command runs without asking",
          (out.get("structuredContent") or {}).get("stdout") == "allowed\n")
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01",
                                                 "command": "echo x; touch /tmp/agent-pwned",
                                                 "wait": 1})
    check("a metacharacter bypass does NOT run: it asks for itself",
          out.get("isError") and "WAITING" in out["content"][0]["text"]
          and not os.path.exists("/tmp/agent-pwned"))
    one = db.one("SELECT * FROM pam_requests WHERE agent_id = ? AND command != ''",
                 (a["id"],))
    check("the owner is shown the exact command", one
          and one["command"] == "echo x; touch /tmp/agent-pwned")
    pam_agents.decide(owner, one["id"], False, note="no writes")
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01",
                                                 "command": "echo x; touch /tmp/agent-pwned"})
    check("a denied command is refused, with who said no",
          out.get("isError") and "owner@x.test said no" in out["content"][0]["text"]
          and not os.path.exists("/tmp/agent-pwned"))
    pam_agents.call(a, owner, "pam_exec", {"target": "app-01", "command": "id -u", "wait": 0})
    one = db.one("SELECT * FROM pam_requests WHERE agent_id = ? AND command = 'id -u'",
                 (a["id"],))
    pam_agents.decide(owner, one["id"], True)
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01", "command": "id -u"})
    check("a yes to one command runs it", (out.get("structuredContent") or {})
          .get("exit_code") == 0)
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01", "command": "id -u",
                                                 "wait": 0})
    check("once: the same command asks again", "WAITING" in out["content"][0]["text"])
    pam_agents.set_target(a["id"], tid, "")
    a = pam_agents.agent(a["id"])

    # 4. limits
    settings(agent_output_kb=4)
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01",
                                                 "command": "yes 0123456789 | head -c 200000"})
    sc = out.get("structuredContent") or {}
    check("output over the cap is cut, said, and the command stopped",
          sc.get("truncated") and len(sc.get("stdout", "")) <= 4096
          and sc.get("exit_code") is None and "cut at 4 KiB" in out["content"][0]["text"],
          str({k: sc.get(k) for k in ("truncated", "exit_code", "notes")}))
    settings(agent_output_kb=64, agent_timeout=5)
    t0 = time.monotonic()
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01", "command": "sleep 30",
                                                 "timeout": 1})
    sc = out.get("structuredContent") or {}
    check("a command past its time is stopped and said so",
          sc.get("timed_out") and time.monotonic() - t0 < 6 and out.get("isError"))
    results = {}

    def slow():
        results["slow"] = pam_agents.call(a, owner, "pam_exec",
                                          {"target": "app-01", "command": "sleep 2"})
    th = threading.Thread(target=slow)
    th.start()
    time.sleep(0.5)
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01", "command": "echo two"})
    check("one command at a time per target",
          out.get("isError") and "one at a time" in out["content"][0]["text"])
    th.join()
    settings(agent_rate=1)
    pam_agents._rate.clear()
    pam_agents.call(a, owner, "pam_exec", {"target": "app-01", "command": "echo 1"})
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01", "command": "echo 2"})
    check("a rate per agent", out.get("isError")
          and "commands a" in out["content"][0]["text"])
    settings(agent_rate=10, agent_timeout=60)
    pam_agents._rate.clear()

    # 5. the kill switch, mid-command
    def long():
        results["long"] = pam_agents.call(a, owner, "pam_exec",
                                          {"target": "app-01", "command": "sleep 20"})
    th = threading.Thread(target=long)
    t0 = time.monotonic()
    th.start()
    time.sleep(0.8)
    got = pam_agents.switch_off(a["id"], "owner@x.test")
    th.join(10)
    sc = (results.get("long") or {}).get("structuredContent") or {}
    check("the kill switch stops a running command", got["killed"] == 1
          and sc.get("stopped_by_switch") and time.monotonic() - t0 < 6, str(sc)[:200])
    check("and closes its windows", pam_agents.window_for(a["id"], tid) is None)
    check("and its token stops working", pam_agents.resolve(secret) == {})
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01", "command": "echo x"})
    check("and the next call is refused", out.get("isError")
          and "switched off" in out["content"][0]["text"])
    pam_agents.switch_on(a["id"])
    check("switching it on does not reopen a window",
          pam_agents.window_for(a["id"], tid) is None and pam_agents.resolve(secret))
    check("an approver on its target sees it, to switch it off; a stranger does not",
          a["id"] in [x["id"] for x in pam_agents.visible_to(approver)]
          and pam_agents.may_switch_off(approver, a)
          and not pam_agents.may_manage(approver, a)
          and a["id"] not in [x["id"] for x in pam_agents.visible_to(other)])
    check("a password reset switches the owner's agents off",
          pam_agents.off_for_user(owner["id"], "reset") == 1
          and pam_agents.resolve(secret) == {})
    pam_agents.switch_on(a["id"])

    # 6. production keeps its gate; a governed target needs somebody else
    ptid = target("db-prod", prod=True)
    pam_agents.add_target(a["id"], ptid)
    a = pam_agents.agent(a["id"])
    pam_agents.call(a, owner, "pam_exec", {"target": "db-prod", "command": "uptime", "wait": 0})
    pr = db.one("SELECT * FROM pam_requests WHERE agent_id = ? AND target_id = ? "
                "AND status = 'pending'", (a["id"], ptid))
    check("production: approving without typing its name is refused",
          "type its name" in refused(pam_agents.decide, owner, pr["id"], True, 15))
    check("and a wrong name too",
          bool(refused(pam_agents.decide, owner, pr["id"], True, 15, "db-pro")))
    r = pam_agents.decide(owner, pr["id"], True, 15, "db-prod")
    check("the owner types it, the window opens", r["state"] == "approved")
    settings(require_approval="prod")
    p2 = target("db2-prod", prod=True)
    pam_agents.add_target(a["id"], p2)
    a = pam_agents.agent(a["id"])
    pam_agents.call(a, owner, "pam_exec", {"target": "db2-prod", "command": "uptime", "wait": 0})
    pr = db.one("SELECT * FROM pam_requests WHERE agent_id = ? AND target_id = ? "
                "AND status = 'pending'", (a["id"], p2))
    check("under the approval rule the owner cannot approve their own agent",
          "second person" in refused(pam_agents.decide, owner, pr["id"], True, 15, "db2-prod"))
    check("it waits on the approver's list, not the owner's",
          pr["id"] in [x["id"] for x in pam_agents.pending_for(approver)]
          and pr["id"] not in [x["id"] for x in pam_agents.pending_for(owner)])
    r = pam_agents.decide(approver, pr["id"], True, 15, "db2-prod")
    check("somebody holding approve on it decides", r["state"] == "approved")
    settings(require_approval="off")

    # 7. reach follows the owner
    rbac.set_for_user(owner["id"], [])
    out = pam_agents.call(a, owner, "pam_exec", {"target": "app-01", "command": "echo x"})
    check("an owner who loses the target takes it from the agent",
          out.get("isError") and "no longer include" in out["content"][0]["text"])
    rbac.set_for_user(owner["id"], [ops])
    return secret


# ── the door ───────────────────────────────────────────────────
def door(secret: str) -> None:
    print("the door at /mcp")
    c = TestClient(main.app)
    hdr = {"Authorization": f"Bearer {secret}"}
    check("the MCP server switch is off", not mcp.enabled())

    def rpc(method, params=None, h=hdr):
        return c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method,
                                    "params": params or {}}, headers=h)
    r = rpc("initialize", {"protocolVersion": "2025-06-18"})
    check("an agent connects although the MCP server is off", r.status_code == 200
          and "laptop" in r.json()["result"]["instructions"], r.text[:200])
    names = [t["name"] for t in rpc("tools/list").json()["result"]["tools"]]
    check("it sees its two tools and nothing of its owner's",
          sorted(names) == ["pam_exec", "pam_targets"], str(names))
    r = rpc("tools/call", {"name": "estate", "arguments": {}})
    check("an owner's tool is refused", r.json()["result"].get("isError"))
    r = rpc("tools/call", {"name": "pam_targets", "arguments": {}})
    check("pam_targets lists its targets",
          "app-01" in r.json()["result"]["content"][0]["text"])
    check("a wrong token is 401", rpc("ping", h={"Authorization": "Bearer eagt_nope"})
          .status_code == 401)
    pam.save_config(agents=False)
    check("with agents off the endpoint is not there for it", rpc("ping").status_code == 404)
    pam.save_config(agents=True)


def pam_only_door() -> None:
    """Run in a child: PORTAL_MODE is read once, at import."""
    print("PAM-only installation")
    ops = rbac.save("", "operators", "", ["pam", "pam_connect"], [], [], [])
    owner = enrol("po@x.test", [ops])
    tid = target("box")
    settings(allow_connect=True, agents=True)
    secret, a = pam_agents.create(owner, "ci", 7, [tid])
    c = TestClient(main.app)
    h = {"Authorization": f"Bearer {secret}"}
    r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=h)
    check("in PAM-only mode an agent still reaches its tools",
          r.status_code == 200 and len(r.json()["result"]["tools"]) == 2, r.text[:200])
    rq, _ = pam_agents.ask(a, pam.target(tid), 15, "x")
    pam_agents.decide(owner, rq["id"], True, 15)
    r = c.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                             "params": {"name": "pam_exec", "arguments":
                                        {"target": "box", "command": "echo pam-only"}}},
               headers=h)
    check("and runs a command", "pam-only" in r.text, r.text[:300])


def deleted_target() -> None:
    print("a target deleted from the catalogue leaves its agents")
    ops = rbac.save("", "tidy-operators", "", ["pam", "pam_connect"], [], [], [])
    owner = enrol("tidy@x.test", [ops])
    keep, gone = target("keep-01"), target("gone-01")
    settings(allow_connect=True, agents=True)
    _secret, a = pam_agents.create(owner, "tidy", 30, [keep, gone])
    check("the agent starts with both targets",
          sorted(t["id"] for t in a["targets"]) == sorted([keep, gone]))
    pam.delete_target(gone)
    got = pam_agents.agent(a["id"])
    check("after the delete only the remaining target is its own",
          [t["id"] for t in got["targets"]] == [keep], str(got["targets"]))
    card = next(x for x in pam_agents.visible_to(owner) if x["id"] == a["id"])
    check("the Agents tab card does not list the deleted target by its id",
          gone not in [t["id"] for t in card["targets"]])


def main_() -> int:
    if PAM_ONLY:
        pam_only_door()
        return bad
    the_allow_list()
    secret = flow()
    door(secret)
    deleted_target()
    child = subprocess.run([sys.executable, __file__, "--pam-only"],
                           capture_output=True, text=True, timeout=120,
                           env={**os.environ, "PORTAL_DATA_DIR": ""})
    print(child.stdout, end="")
    check("the PAM-only run passed", child.returncode == 0, child.stderr[-500:])
    return bad


if __name__ == "__main__":
    n = main_()
    print("OK" if not n else f"{n} FAILED")
    sys.exit(min(n, 100))
