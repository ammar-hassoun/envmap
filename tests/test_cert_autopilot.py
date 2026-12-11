#!/usr/bin/env python3
"""Certificates that renew by themselves, and the CAs worth worrying about.

AGAINST THE STRICT FAKE CA, NOT A STUB THAT AGREES
    The CA is test_certs's: it verifies every JWS, refuses replayed nonces and
    validates dns-01 against what "the internet" serves. Here it also speaks
    ACME Renewal Info (RFC 9773) and checks `replaces`. The DNS provider is a
    fake Cloudflare and NS1 (tests/_fakedns.py) whose records ARE what the CA
    validates against, so a record the autopilot failed to write fails the
    order exactly as it would for real.

WHAT IS BEING PROVED
    * the switch can only be on where a DNS token provably holds the zone, and
      "renewal needs you" says why otherwise
    * it renews when a third of the life is left, or when the CA's renewal
      info says — and links the new order to the old certificate
    * the records it writes are removed afterwards, and only those
    * a restart at any point in a renewal finishes it rather than losing it
    * a revoked or expired token costs no order at the CA, and the failure
      stays on the certificate, the radar and the audit log
    * a renewal the CA fails stays visible until it is retried
    * the radar's issuer filter opens exactly what it counts, and a CA on the
      watch list is flagged with its reason and link

    ./.venv/bin/python tests/test_cert_autopilot.py
"""
from __future__ import annotations

import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_certs as tc                                        # noqa: E402  (sets the sandbox)
import _fakedns                                                # noqa: E402

from app import (acmedns, certs, certwatch, db, edge, expiry,  # noqa: E402
                 store)

bad = 0
ADMIN = {"id": "u-admin", "role": "admin", "email": "admin@test.local"}


def check(what: str, cond: bool) -> None:
    global bad
    if not cond:
        bad += 1
        print(f"  FAIL {what}")


def audits(action: str) -> list:
    return [dict(r) for r in db.q("SELECT * FROM audit WHERE action = ? "
                                  "ORDER BY rowid", (action,))]


def issue(ca, names: str, key: str = "ec256") -> str:
    """An issued certificate, the way a person gets one today: records pasted
    by hand (here: straight into what the CA sees)."""
    oid = certs.create("user-1", names, ca="custom",
                       ca_url=ca.base + "/directory", email="ops@example.com",
                       key_type=key, agreed=True)
    tc.publish(ca, certs.one(oid))
    certs.proceed(oid)
    got = tc.drive(oid)
    assert got["status"] == "ready", got.get("error")
    return oid


def drive_kid(oid: str, limit: float = 40.0) -> dict:
    """The worker, for one renewal order. Waits out a `kick` thread that is
    already carrying it (advance answers "busy" meanwhile), as the real
    worker would on its next tick."""
    end = time.time() + limit
    while time.time() < end:
        if certs.advance(oid) == "busy":
            time.sleep(0.2)
            continue
        got = certs.one(oid)
        if got["status"] in ("ready", "failed", "cancelled"):
            return got
    return certs.one(oid)


def make_due(oid: str) -> None:
    """Make ONE certificate due now, the way a CA does it: a renewal-info
    window already in the past. Jumping the clock instead would make every
    other certificate here due at the same moment."""
    now = int(time.time())
    certs._save(oid, ari={"start": now - 7200, "end": now - 3600,
                          "pick": now - 1, "next_at": now + 10 ** 7,
                          "fetched": now, "error": "", "explain": ""})


def test_watchlist() -> None:
    print("the CA watch list")
    for e in certwatch.WATCH:
        check(f"{e['key']} has a date", bool(e["announced"]))
        check(f"{e['key']} has a primary https link",
              e["link"].startswith("https://"))
        check(f"{e['key']} has one line of reason", 20 < len(e["reason"]) < 220)
    got = certwatch.match("emSign SSL CA - G1", "eMudhra Technologies Limited")
    check("an eMudhra certificate is flagged", got and got["key"] == "emudhra-exit")
    # the generic intermediate name is the reason the ORG is read too
    got = certwatch.match("Public Certification Authority - G2",
                          "Chunghwa Telecom Co., Ltd.", "2026-03-01")
    check("Chunghwa is matched by its organisation, not its generic CN",
          got and got["key"] == "chunghwa-distrust")
    check("one issued after the cutoff is not 'before the cutoff'",
          got and not got["before_cutoff"])
    got = certwatch.match("Public Certification Authority - G2",
                          "Chunghwa Telecom Co., Ltd.", "2025-06-01")
    check("one issued before it says it is trusted until it expires",
          got and got["before_cutoff"] and "before the cutoff" in got["reason"])
    for clean in (("R11", "Let's Encrypt"), ("Stub CA E1", ""),
                  ("Sectigo RSA Domain Validation Secure Server CA", "Sectigo")):
        check(f"{clean} is not flagged", certwatch.match(*clean) is None)


def test_ari_id(ca) -> None:
    print("the ACME Renewal Info certificate id")
    ca.ari = True
    oid = issue(ca, "ari-id.example.com")
    row = certs._row(oid)
    cid = certs.cert_id(row["d"]["cert_pem"])
    check(f"the id is one the CA issued, got {cid}", cid in ca.issued)
    serial_part = tc._unb64(cid.split(".")[1])
    check("and the serial keeps its DER leading zero (top bit set)",
          serial_part[0] == 0 and serial_part[1] & 0x80)
    ca.ari = False


def main() -> int:
    test_watchlist()

    ca = tc.start_ca()
    dns = tc.FakeDNS(ca)
    certs.txt_at = dns
    world = _fakedns.World(served=ca.dns)
    api = _fakedns.start_api(world)
    edge.CF_API = api + "/client/v4"
    edge.NS1_API = api + "/v1"
    world.zones["example.com"] = "zone-ex"
    world.ns1_zones.add("example.net")
    store.add_edge("", {"type": "cloudflare", "name": "Cloudflare DNS",
                        "token": world.token})
    store.add_edge("", {"type": "ns1", "name": "NS1 DNS",
                        "token": world.ns1_key})

    test_ari_id(ca)

    print("who may renew by itself: only where a token holds the exact zone")
    good = issue(ca, "example.com, www.example.com")
    other = issue(ca, "shop.example.org")
    row = certs._row(good)
    ok = certs.eligibility(row)
    check(f"a Cloudflare zone makes it eligible: {ok['why']}", ok["ok"])
    check("and the reason names the zone and the connection",
          "example.com" in ok["why"] and "Cloudflare DNS" in ok["why"])
    no = certs.eligibility(certs._row(other))
    check("a zone nobody holds a token for is not", not no["ok"])
    check(f"and says so plainly: {no['why']}",
          "no Edge & DNS connection holds a token" in no["why"]
          and "example.org" in no["why"])
    try:
        certs.set_auto(other, True, "admin@test.local")
        check("turning it on there must be refused", False)
    except certs.CertError as e:
        check("refused with 'renewal needs you'", "renewal needs you" in str(e))
    check("and the switch stays off", not certs.one(other)["auto_on"])
    # A parent zone is the zone: www.example.com lives in example.com, and a
    # token for example.com.evil is not a token for example.com.
    check("the candidate zones are suffixes, longest first",
          acmedns.candidates("_acme-challenge.a.b.example.com")
          == ["a.b.example.com", "b.example.com", "example.com"])
    world.zones["example.com.evil.test"] = "zone-evil"
    r = acmedns.route(["_acme-challenge.example.com"])
    check("a lookalike zone does not capture the record",
          r["routes"]["_acme-challenge.example.com"]["zone"] == "example.com")
    ns1 = issue(ca, "api.example.net")
    check("an NS1 zone is eligible too",
          certs.eligibility(certs._row(ns1))["ok"])

    certs.set_auto(good, True, "admin@test.local")
    check("the switch turns on", certs.one(good)["auto_on"])
    check("and the turning on is recorded on the certificate",
          any("renew by itself" in e["text"] for e in certs.one(good)["events"]))

    print("when: a third of the lifetime left, without renewal info")
    o = certs.one(good)
    facts = o["facts"]
    want = facts["not_after"] - (facts["not_after"] - facts["not_before"]) // 3
    check(f"renew_at is not_after - life/3 (off by {o['renew_at'] - want})",
          o["renew_at"] == want and o["renew_basis"] == "lifetime")
    before = len(ca.orders)
    did = certs.autopilot_pass(now=want - 3600)
    check("an hour before, nothing is started", not did["started"]
          and len(ca.orders) == before)

    print("due: it renews, writes the records, and takes them away again")
    did = certs.autopilot_pass(now=want + 60)
    check(f"one renewal started, got {did['started']}", len(did["started"]) == 1)
    kid = did["started"][0]
    check("two TXT records were written through the token",
          sum(1 for r in world.records.values() if r["type"] == "TXT") == 2)
    check("each carrying the mark that says who wrote it",
          all(r["comment"] == acmedns.MARK for r in world.records.values()))
    check("the parent says it is renewing",
          certs.one(good)["renewal_state"] == "renewing")
    got = drive_kid(kid)
    check(f"the renewal is issued, got {got['status']} {got.get('error')}",
          got["status"] == "ready")
    certs.settle(kid)
    kid_vals = {v for g in certs.one(kid)["records"] for v in g["txt"]}
    check("and every record it wrote is gone again",
          not world.records and not kid_vals & set().union(*ca.dns.values()))
    p = certs.one(good)
    check("the old certificate is marked replaced", p["replaced_by"] == kid)
    check("its switch moved to the new one",
          not p["auto_on"] and certs.one(kid)["auto_on"])
    check("the renewal was audited as the autopilot",
          audits("cert_auto_renew_started")
          and audits("cert_auto_renewed")
          and audits("cert_auto_renewed")[-1]["user"] == certs.AUTOPILOT)
    rows = [r for r in expiry.collect(ADMIN, kinds=["certificate"])["rows"]
            if r["source"] == "acme" and r["name"] == "example.com"]
    check(f"the radar counts the certificate once, not twice: {len(rows)}",
          len(rows) == 1)
    check("and as renewing by itself",
          rows and rows[0]["renewal"] == expiry.AUTOMATIC
          and "renews by itself" in rows[0]["detail"]
          and not rows[0]["note"])

    print("with renewal info: the CA's window, and `replaces`")
    ca.ari = True
    certs._dir_cache.clear()
    ari = issue(ca, "ari.example.com")
    certs.set_auto(ari, True, "admin@test.local")
    got = certs.poll_ari(ari, force=True)
    check("the window is fetched", got.get("start") and got.get("end"))
    check("the picked time is inside it",
          got["start"] <= got["pick"] <= got["end"])
    check("Retry-After is honoured for the next question",
          abs(got["next_at"] - (time.time() + 21600)) < 30)
    check("the schedule now follows the CA",
          certs.one(ari)["renew_basis"] == "ari")
    again = certs.poll_ari(ari)
    check("asked again before Retry-After, it does not ask the CA",
          again == got)
    # the CA wants it NOW: a window already in the past
    ca.ari_windows[certs.cert_id(certs._row(ari)["d"]["cert_pem"])] = (
        -7200, -3600)
    certs.poll_ari(ari, force=True)
    check("a window in the past means now",
          certs.one(ari)["renew_at"] <= time.time() + 1)
    did = certs.autopilot_pass()
    check("so the next look renews it", len(did["started"]) == 1)
    kid2 = did["started"][0]
    check("and the new order names the certificate it replaces",
          certs._row(kid2)["d"].get("replaces") in ca.replaced)
    drive_kid(kid2)
    check("issued and settled", certs.one(ari)["replaced_by"] == kid2)

    print("a restart in the middle of an automatic renewal")
    mid = issue(ca, "restart.example.com")
    certs.set_auto(mid, True, "admin@test.local")
    certs._save(mid, ari={})
    ca.ari = False
    certs._dir_cache.clear()
    o = certs.one(mid)
    # (a) stopped after the CA opened the order but before any record was
    # written: the child exists, its parent never learnt its id
    certs._save(mid, renewal={"state": "renewing",
                              "started": int(time.time()) - 60,
                              "child": "", "attempts": 1})
    child = certs._create_renewal(certs._row(mid), "test", "", True, True)
    tc.forget_everything()
    certs._busy.clear()
    check("the half-made order is waiting, nothing written",
          certs.one(child)["status"] == "awaiting_dns" and not world.records)
    make_due(mid)
    did = certs.autopilot_pass()
    check("the next look writes its records and moves it on",
          child in did["published"]
          and certs.one(child)["status"] == "checking_dns")
    check("and adopts it as the parent's renewal, rather than starting another",
          certs.one(mid)["renewal_child"] == child and not did["started"])
    # (b) stopped while the CA was validating: every cache dropped
    tc.forget_everything()
    certs._busy.clear()
    got = drive_kid(child)
    check(f"after the restart it finishes, got {got['status']}",
          got["status"] == "ready")
    certs.autopilot_pass()
    check("and the parent is replaced", certs.one(mid)["replaced_by"] == child)
    check("with the records cleaned up", not world.records)
    # (c) stopped after issuance but before the parent heard: settled by the
    # next pass alone
    mid2 = issue(ca, "restart2.example.com")
    certs.set_auto(mid2, True, "admin@test.local")
    child2 = certs.start_renewal(mid2)
    real_settle = certs.settle
    certs.settle = lambda oid: None          # the crash: advance() never settles
    try:
        drive_kid(child2)
    finally:
        certs.settle = real_settle
    check("issued but not yet settled", not certs.one(mid2)["replaced_by"]
          and world.records)
    did = certs.autopilot_pass()
    check("the next look settles it", child2 in did["settled"]
          and certs.one(mid2)["replaced_by"] == child2 and not world.records)

    print("a revoked token: no order spent, and the failure stays")
    rev = issue(ca, "revoked.example.com")
    certs.set_auto(rev, True, "admin@test.local")
    # NOT forgotten: the zone answer is still in the page's cache from a
    # moment ago, which is exactly when a revoked token used to be believed
    certs.eligibility(certs._row(rev))
    world.token_state = "revoked"
    before = len(ca.orders)
    make_due(rev)
    due = time.time()
    did = certs.autopilot_pass(now=due)
    o = certs.one(rev)
    check("no order was opened at the CA", len(ca.orders) == before)
    check(f"the certificate says renewal failed: {o['renewal_error']}",
          o["renewal_state"] == "failed" and "revoked" in o["renewal_error"])
    check("and it was audited as a failure",
          any("revoked.example.com" in a["target"]
              for a in audits("cert_auto_renew_failed")))
    rows = [r for r in expiry.collect(ADMIN, kinds=["certificate"])["rows"]
            if r["name"] == "revoked.example.com"]
    check("the radar shows it as needing a person, with the reason",
          rows and rows[0]["renewal"] == expiry.MANUAL
          and "automatic renewal failed" in rows[0]["note"])
    did = certs.autopilot_pass(now=due + 60)
    check("it does not hammer the CA or the API: no retry before the wait",
          not did["started"] and not did["failed"])
    t = due
    for _ in range(certs.MAX_ATTEMPTS + 2):
        t += certs.RETRY_AFTER + 1
        certs.autopilot_pass(now=t)
    o = certs.one(rev)
    check(f"after {certs.MAX_ATTEMPTS} attempts it stops and says so",
          o["renewal_attempts"] == certs.MAX_ATTEMPTS and o["renewal_gave_up"])
    check("and the failure is still there", o["renewal_error"])

    print("an expired token: the same, said as expired/refused")
    world.token_state = "active"
    acmedns.forget()
    exp = issue(ca, "expired.example.com")
    certs.set_auto(exp, True, "admin@test.local")
    world.token_state = "expired"
    acmedns.forget()
    make_due(exp)
    certs.autopilot_pass()
    o = certs.one(exp)
    check(f"refused, and named as the token: {o['renewal_error']}",
          o["renewal_state"] == "failed" and "token" in o["renewal_error"]
          and "refused" in o["renewal_error"])
    world.token_state = "active"
    acmedns.forget()

    print("a token revoked AFTER the order was opened: records cannot be written")
    late = issue(ca, "late.example.com")
    certs.set_auto(late, True, "admin@test.local")
    real_elig = certs.eligibility
    certs.eligibility = lambda row, conns=None, fresh=False: {
        **real_elig(row, conns), "ok": True}
    world.token_state = "revoked"
    challs = sum(1 for c in ca.calls if c.startswith("POST /chall/"))
    try:
        kid3 = certs.start_renewal(late)
    finally:
        certs.eligibility = real_elig
        world.token_state = "active"
        acmedns.forget()
    check("the order failed without asking the CA to validate",
          certs.one(kid3)["status"] == "failed"
          and challs == sum(1 for c in ca.calls
                            if c.startswith("POST /chall/")))
    check("and its parent shows the failure",
          certs.one(late)["renewal_state"] == "failed")

    print("a renewal the CA fails stays visible until retried")
    fl = issue(ca, "fails.example.com")
    certs.set_auto(fl, True, "admin@test.local")
    ca.fail_validation = True
    make_due(fl)
    did = certs.autopilot_pass()
    kid4 = did["started"][0]
    drive_kid(kid4)
    ca.fail_validation = False
    o = certs.one(fl)
    check(f"the failure is on the certificate: {o['renewal_error'][:60]}",
          o["renewal_state"] == "failed" and o["renewal_child"] == kid4)
    check("the failed order's records were still removed", not world.records)
    for _ in range(3):
        certs.autopilot_pass(now=time.time() + 60)
    check("and it is still there after more looks",
          certs.one(fl)["renewal_state"] == "failed")
    kid5 = certs.retry_now(fl, "admin@test.local")
    drive_kid(kid5)
    o = certs.one(fl)
    check("a person retries, it is issued, the failure is cleared",
          o["replaced_by"] == kid5 and not o["renewal_error"])

    print("a person's renewal of an autopilot certificate writes the records too")
    man = issue(ca, "button.example.com")
    certs.set_auto(man, True, "admin@test.local")
    kid6 = certs.renew(man, "user-1", True, "admin@test.local")
    check("the records were written, nothing to paste",
          certs.one(kid6)["status"] == "checking_dns" and world.records)
    drive_kid(kid6)
    check("and it settles like any other", certs.one(man)["replaced_by"] == kid6)

    print("a manual renewal replaces its parent too")
    plain = issue(ca, "plain.example.org")
    kid7 = certs.renew(plain, "user-1", True)
    check("the new order waits for a person", certs.one(kid7)["status"]
          == "awaiting_dns")
    tc.publish(ca, certs.one(kid7))
    certs.proceed(kid7)
    drive_kid(kid7)
    check("and once issued the old one is replaced",
          certs.one(plain)["replaced_by"] == kid7)
    check("without the autopilot having touched the DNS", not world.records)

    print("turning it off is a person taking it back")
    certs.set_auto(rev, False, "admin@test.local")
    o = certs.one(rev)
    check("off, and the failure is cleared because a person dealt with it",
          not o["auto_on"] and not o["renewal_error"])
    rows = [r for r in expiry.collect(ADMIN, kinds=["certificate"])["rows"]
            if r["name"] == "revoked.example.com"]
    check("and the radar says renewal needs you",
          rows and rows[0]["renewal"] == expiry.MANUAL
          and "renewal needs you" in rows[0]["note"])

    print("the issuer filter and the watch list on the radar")
    expiry.invalidate()
    got = expiry.collect(ADMIN, kinds=["certificate"])
    opts = got["facets"]["issuers"]
    check(f"the issuer facet lists the stub CA: {opts}",
          any(o["value"] == "Stub CA E1" for o in opts))
    for o in opts:
        n = len(expiry.collect(ADMIN, kinds=["certificate"],
                               issuer=o["value"])["rows"])
        check(f"issuer {o['label']!r} promises {o['n']} and opens {n}",
              n == o["n"])
    real = certwatch.WATCH
    certwatch.WATCH = real + ({"key": "test", "label": "Stub",
                               "announced": real[0]["announced"],
                               "cutoff": None,
                               "reason": "a test entry for the stub CA",
                               "link": "https://example.com/notice",
                               "match": ("stub ca",)},)
    try:
        expiry.invalidate()
        got = expiry.collect(ADMIN, kinds=["certificate"])
        flagged = [r for r in got["rows"] if r.get("watch")]
        check("a watched issuer flags its certificates",
              flagged and flagged[0]["watch"]["link"]
              == "https://example.com/notice")
        check("the banner count is the watch filter's length",
              got["watched"] == len(expiry.collect(
                  ADMIN, kinds=["certificate"], watch=True)["rows"]))
    finally:
        certwatch.WATCH = real
        expiry.invalidate()

    print("the pages, through the real app")
    from fastapi.testclient import TestClient
    from app import auth, main as appmain
    certs.AUTO_FIRST = 10 ** 6                 # the worker must not join in
    email, pw = "auto@test.local", "Renew-By-Itself-Please-42"
    uid = auth.create_user(email, "CI", pw, role="admin")
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret=? WHERE id=?",
           ("TESTSECRET", uid))
    with TestClient(appmain.app) as c:
        c.post("/login", data={"email": email, "password": pw},
               follow_redirects=False)
        c.post("/mfa", data={"code": auth._totp_at(
            "TESTSECRET", int(time.time() // auth.TOTP_STEP))},
            follow_redirects=False)
        page = c.get(f"/certs?id={other}").text
        check("an ineligible certificate says renewal needs you, and why",
              "Renewal needs you" in page and "example.org" in page)
        check("and its switch is disabled", "disabled" in page
              and "Renew by itself" in page)
        page = c.get(f"/certs?id={ns1}").text
        check("an eligible one offers the switch",
              'action="/certs/' + ns1 + '/auto"' in page)
        r = c.post(f"/certs/{ns1}/auto", data={"on": "1"},
                   follow_redirects=False)
        check("turning it on through the page works",
              r.status_code == 303 and certs.one(ns1)["auto_on"])
        check("and is audited with the person's name",
              audits("cert_auto_on")
              and audits("cert_auto_on")[-1]["user"] == email)
        page = c.get(f"/certs?id={rev}").text
        check("the list and page render for a failed one",
              "renews" in page)
        page = c.get(f"/certs?id={fl}").text
        check("a replaced certificate says so", "Renewed" in page)
        page = c.get("/expiry?tab=certificate&issuer=Stub+CA+E1").text
        check("the radar renders the issuer filter", 'name="issuer"' in page
              and "issued by Stub CA E1" in page)
    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(main())
