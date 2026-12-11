"""Aiming the SSH certificate authority is the Settings permission's.

WHY THIS EXISTS
    A certificate target stores no secret: each session gets a key signed by
    EnvMap's certificate authority for the target's username, and a host set up
    with `TrustedUserCAKeys` takes it for that account. So `pam_targets` on ONE
    target, even confined to a staging box, was enough to point it at any host
    trusting the authority, as root, and connect (SEC-40, 6 December 2026). The
    rule that a moved target must have its secret typed again never applied:
    there is none.

    Creating a certificate target, switching a target to the certificate, or
    changing a certificate target's address, port, protocol or username now
    needs the Settings permission, the one that creates the authority. Its
    other fields stay with `pam_targets`. A username change on a certificate
    target is audited as a redirect, since the username is the principal.

    ./.venv/bin/python tests/test_pam_cert_aim.py
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from _sandbox import data_dir  # noqa: E402

os.environ["PORTAL_DATA_DIR"] = data_dir("pamcertaim-")
os.environ.setdefault("PORTAL_PAM", "1")

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main, pam, rbac  # noqa: E402

bad = 0


def check(what: str, ok: bool, detail: str = "") -> None:
    global bad
    if not ok:
        bad += 1
    print(("  ok    " if ok else "  FAIL  ") + what + (f"  [{detail}]" if detail and not ok else ""))


def enrol(email: str, pw: str, role_ids, role: str = "viewer") -> dict:
    uid = auth.create_user(email, "N", pw, role=role)
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret=?, disabled=0, email_verified=1 WHERE id=?",
           ("TESTSECRET", uid))
    rbac.set_for_user(uid, role_ids)
    return auth.by_id(uid)


def signed_in(email: str, pw: str) -> TestClient:
    c = TestClient(main.app)
    c.__enter__()
    c.post("/login", data={"email": email, "password": pw}, follow_redirects=False)
    c.post("/mfa", data={"code": auth._totp_at("TESTSECRET", int(time.time() // auth.TOTP_STEP))},
           follow_redirects=False)
    return c


def form(tid: str, name: str, address: str, **more) -> dict:
    return {"tid": tid, "name": name, "protocol": "ssh", "address": address, "port": "22",
            "auth_kind": "cert", "username": "deploy", "secret": "", "secret_key": "", **more}


def audits(action: str) -> list:
    return [dict(r) for r in db.q("SELECT * FROM audit WHERE action=? ORDER BY id", (action,))]


def main_test() -> int:
    pam.save_config(enabled=True, allow_connect=True, record_sessions=True)
    # the staging target a confined manager was given, already on the certificate
    # (made by an administrator, as it now has to be)
    stg = pam.save_target("", {"name": "staging web", "protocol": "ssh", "address": "10.10.0.5",
                               "port": "22", "auth_kind": "cert", "username": "deploy"}, "admin")
    pw_t = pam.save_target("", {"name": "staging db", "protocol": "ssh", "address": "10.10.0.6",
                                "port": "22", "auth_kind": "none"}, "admin")
    mgr = rbac.save("", "staging managers", "", ["pam", "pam_targets", "pam_connect"], [], [], [stg, pw_t])
    enrol("mgr@certaim.test", "Cert-Aim-Manager-42", [mgr])
    m = signed_in("mgr@certaim.test", "Cert-Aim-Manager-42")

    print("a manager without Settings cannot aim the authority")
    r = m.post("/pam/target/save", data=form(stg, "staging web", "prod-db.example.internal", username="root"),
               follow_redirects=False)
    row = pam._target_raw(stg)
    check("pointing a certificate target at another host as root is refused, and nothing changes",
          row["address"] == "10.10.0.5" and row["username"] == "deploy" and r.status_code == 200
          and "Settings permission" in r.text, f"{r.status_code} {row['address']} {row['username']}")
    check("and the refused form comes back with what was typed", "prod-db.example.internal" in r.text)
    r = m.post("/pam/target/save", data=form(stg, "staging web", "10.10.0.5", username="root"),
               follow_redirects=False)
    check("changing only the account it signs in as is refused too",
          pam._target_raw(stg)["username"] == "deploy" and "Settings permission" in r.text)
    r = m.post("/pam/target/save", data=form(stg, "staging web", "10.10.0.5", port="2222"),
               follow_redirects=False)
    check("and so is its port", int(pam._target_raw(stg)["port"]) == 22)
    r = m.post("/pam/target/save", data=form(pw_t, "staging db", "10.10.0.6"), follow_redirects=False)
    check("switching a target to the certificate is refused",
          pam._target_raw(pw_t)["auth_kind"] == "none" and "Settings permission" in r.text)
    check("each refusal is audited", len(audits("pam_target_refused")) == 4, str(len(audits("pam_target_refused"))))
    r = m.post("/pam/target/save", data=form(stg, "staging web renamed", "10.10.0.5", notes="moved racks"),
               follow_redirects=False)
    check("its other fields are still the manager's to change",
          r.status_code == 303 and pam._target_raw(stg)["name"] == "staging web renamed", str(r.status_code))
    page = m.get(f"/pam/targets/{pw_t}").text
    check("the certificate is not offered on a target that does not use it, and says why",
          'value="cert"' in page and "disabled title=" in page.split('value="cert"', 1)[1].split(">", 1)[0])

    print("an administrator (Settings) may aim it, and it is audited as a redirect")
    enrol("adm@certaim.test", "Cert-Aim-Admin-Pass-42", [], role="admin")
    a = signed_in("adm@certaim.test", "Cert-Aim-Admin-Pass-42")
    r = a.post("/pam/target/save", data=form(stg, "staging web renamed", "10.10.0.5", username="ops"),
               follow_redirects=False)
    moved = audits("pam_target_redirected")
    check("a username change on a certificate target is saved and audited with old and new account",
          pam._target_raw(stg)["username"] == "ops" and moved
          and "deploy@10.10.0.5" in moved[-1]["detail"] and "ops@10.10.0.5" in moved[-1]["detail"],
          str(moved[-1:]))
    r = a.post("/pam/target/save", data=form("", "new cert target", "10.10.0.9"), follow_redirects=False)
    check("and a new certificate target can be made", any(t["name"] == "new cert target" for t in pam.targets()))

    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main_test() else 0)
