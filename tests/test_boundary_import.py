"""Coming from Boundary: its JSON becomes Privileged Access targets, without
a single secret, through a preview first and the target-create gate always.

WHY THIS EXISTS
    HashiCorp archived Boundary Community Edition, and the importer is how its
    users carry their catalogue across. It reads an uploaded file, so the
    file is hostile until proven otherwise; it creates targets, so it must be
    held to the same grant as "+ New target"; and it must never carry a
    credential, because a Boundary credential source is trust EnvMap cannot
    verify.

THE FIXTURES (tests/fixtures/boundary/) are written from Boundary's documented
JSON shapes, since no Boundary binary is available here and none may be
downloaded:
  * targets list item fields (id, scope_id, scope{parent_scope_id}, type,
    address, attributes.default_port, host_source_ids, host_sources,
    brokered_credential_source_ids, injected_application_credential_source_ids)
    https://developer.hashicorp.com/boundary/api-docs/target-service/list-targets
  * `targets list -scope-id ... -format json` printed as a bare array with
    "attributes": {"default_port": 22} on a tcp target
    https://developer.hashicorp.com/boundary/docs/concepts/filtering/resource-listing
  * tcp, ssh and rdp target types, -address, -default-port (ssh defaults to 22)
    https://developer.hashicorp.com/boundary/docs/commands/targets/create
  * host item fields (host_catalog_id, host_set_ids, attributes, type)
    https://developer.hashicorp.com/boundary/api-docs/host-service/list-hosts
  * static hosts carry their address in attributes.address (`hosts create
    static -address`)
    https://developer.hashicorp.com/boundary/docs/commands/hosts/create
  * `targets list -recursive` and its options
    https://developer.hashicorp.com/boundary/docs/commands/targets/list
The CLI's newer `{"status_code": 200, "items": [...]}` wrapper and the older
bare array are both used, on purpose.
"""
import json
import os
import pathlib
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from _sandbox import data_dir  # noqa: E402

os.environ["PORTAL_DATA_DIR"] = data_dir("bimport-")
os.environ.setdefault("PORTAL_PAM", "1")

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, boundary_import as bi, db, main, pam, rbac  # noqa: E402

bad = 0
FIX = pathlib.Path(__file__).parent / "fixtures" / "boundary"
FILES = ("targets.json", "host-sets.json", "hosts.json", "scopes.json",
         "credential-stores.json")


def check(what: str, ok: bool, detail: str = "") -> None:
    global bad
    if not ok:
        bad += 1
    print(("  ok    " if ok else "  FAIL  ") + what
          + (f"  [{detail}]" if detail and not ok else ""))


def text(*names) -> str:
    return "\n".join((FIX / n).read_text() for n in (names or FILES))


def rows_by_key(p: dict) -> dict:
    return {r["key"]: r for r in p["rows"]}


def enrol(email: str, pw: str, role_ids) -> dict:
    uid = auth.create_user(email, "N", pw, role="viewer")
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


def imported() -> list:
    return [dict(r) for r in db.q("SELECT * FROM pam_targets WHERE tags LIKE "
                                  "'%boundary%' ORDER BY name")]


def mapping() -> None:
    print("the plan maps Boundary's targets the documented way")
    p = bi.plan(text(), existing=[])
    r = rows_by_key(p)
    check("7 to create, 1 duplicate, 4 skipped",
          (p["create"], p["duplicate"], p["skip"]) == (7, 1, 4),
          str((p["create"], p["duplicate"], p["skip"])))
    a = r.get("ttcp_1a2b3c4d5e", {})
    check("a tcp target on port 22 with an address is SSH there",
          (a.get("action"), a.get("protocol"), a.get("address"), a.get("port"))
          == ("create", "ssh", "10.20.0.11", 22), str(a))
    d = r.get("ttcp_db00000001", {})
    check("a tcp target on 5432 is PostgreSQL",
          (d.get("protocol"), d.get("port")) == ("postgres", 5432), str(d))
    w = r.get("trdp_win0000001", {})
    check("an rdp target with no port takes RDP's own, 3389",
          (w.get("protocol"), w.get("port")) == ("rdp", 3389), str(w))
    lab = r.get("tssh_lab0000001", {})
    check("an ssh target keeps its default_port",
          (lab.get("protocol"), lab.get("port")) == ("ssh", 22022), str(lab))
    h1 = r.get("tssh_6f7g8h9i0j/hst_app0000001", {})
    h2 = r.get("tssh_6f7g8h9i0j/hst_app0000002", {})
    check("a host set of two static hosts becomes two targets, named by host",
          h1.get("address") == "10.20.1.21" and h1.get("name") == "shop app servers app-01"
          and h2.get("address") == "app-02.shop.internal", f"{h1} {h2}")
    check("the scope becomes tags with the org's name from `scopes list`",
          a.get("tags") == "boundary, boundary:acme-commerce/shop-prod",
          str(a.get("tags")))
    v = r.get("ttcp_vault00001", {})
    check("a raw TCP port EnvMap has no protocol for is skipped, with why",
          v.get("action") == "skip" and "8200" in v.get("reason", ""), str(v))
    pl = r.get("tssh_cloud00001/hsplg_aws00001", {})
    check("a dynamic (plugin) host set is skipped, with why",
          pl.get("action") == "skip" and "dynamic" in pl.get("reason", ""), str(pl))
    lost = r.get("tssh_lost000001/hsst_notexport1", {})
    check("a host set missing from the upload is skipped and says what to add",
          lost.get("action") == "skip" and "host-sets list" in lost.get("reason", ""),
          str(lost))
    tw = r.get("ttcp_twin000001", {})
    check("a second target at the same address:port in the file is a duplicate",
          tw.get("action") == "duplicate", str(tw))
    fl = r.get("ttcp_flag000001", {})
    check("an address shaped like an ssh option is skipped, never created",
          fl.get("action") == "skip" and "safely" in fl.get("reason", ""), str(fl))
    ho = r.get("ttcp_hostile001", {})
    check("a hostile name is cut to EnvMap's name shape",
          ho.get("action") == "create" and pam.NAME_OK.match(ho.get("name", "")) is not None
          and "<" not in ho.get("name", "") and "<" not in ho.get("tags", ""), str(ho))
    unk = bi.plan(json.dumps([{"id": "thttp_0000001", "type": "http",
                               "session_max_seconds": 60,
                               "address": "10.0.0.1"}]), existing=[])
    check("an unknown target type is skipped with its type named",
          unk["rows"] and unk["rows"][0]["action"] == "skip"
          and "http" in unk["rows"][0]["reason"], str(unk["rows"]))
    nop = bi.plan(json.dumps({"items": [{"id": "ttcp_noport01", "type": "tcp",
                                         "address": "10.0.0.2", "attributes": {}}]}),
                  existing=[])
    check("a tcp target with no port is skipped, not given 22",
          nop["rows"][0]["action"] == "skip", str(nop["rows"]))
    check("credential references are counted as left behind (2 on targets + 1 store)",
          p["credentials_dropped"] == 3, str(p["credentials_dropped"]))


def shapes() -> None:
    print("every shape the CLI prints is read")
    one = {"id": "tssh_shape0001", "type": "ssh", "name": "x", "address": "10.9.9.9",
           "attributes": {"default_port": 2200}}
    for label, doc in (("a bare array", [one]), ("items", {"items": [one]}),
                       ("status_code + item", {"status_code": 200, "item": one}),
                       ("one resource", one),
                       ("a bundle by kind", {"targets": [one]})):
        p = bi.plan(json.dumps(doc), existing=[])
        check(f"{label}", p["create"] == 1, str(p["rows"]))
    two = bi.plan(json.dumps([one]) + "\n" + json.dumps(
        [{**one, "id": "tssh_shape0002", "address": "10.9.9.8"}]), existing=[])
    check("two outputs pasted one after the other are both read",
          two["create"] == 2, str(two["create"]))
    for label, bad_text in (("not JSON", "boundary: command not found"),
                            ("empty", "   ")):
        try:
            bi.plan(bad_text, existing=[])
            check(f"{label} is refused in words", False)
        except bi.Refused as e:
            check(f"{label} is refused in words", bool(str(e)))
    try:
        bi.plan("[" + " " * (bi.MAX_BYTES + 10) + "]", existing=[])
        check("more than the cap is refused before parsing", False)
    except bi.Refused as e:
        check("more than the cap is refused before parsing", "MB" in str(e))


def no_secrets() -> None:
    print("nothing credential-shaped survives into the preview's payload")
    c = bi.compact(text())
    for needle in ("clvlt_", "csvlt_", "vault.example.invalid", "namespace"):
        check(f"{needle!r} is not carried", needle not in c)
    p1, p2 = bi.plan(text(), existing=[]), bi.plan(c, existing=[])
    check("the compact payload plans exactly as the upload did",
          [(r["key"], r["action"]) for r in p1["rows"]]
          == [(r["key"], r["action"]) for r in p2["rows"]]
          and p2["credentials_dropped"] == p1["credentials_dropped"])


def routes() -> None:
    print("the page, the preview and the import, behind the create gate")
    readers = rbac.save("", "readers", "", ["pam"], [], [], [])
    keepers = rbac.save("", "keepers", "", ["pam", "pam_targets"], [], [], [])
    enrol("reader@example.com", "pw-reader-123456", [readers])
    enrol("keeper@example.com", "pw-keeper-123456", [keepers])
    some = pam.save_target("", {"name": "existing pg", "protocol": "postgres",
                                "address": "10.20.5.40", "port": "5432",
                                "auth_kind": "none"}, "t")
    pam.save_target("", {"name": "lab bastion", "protocol": "ssh",
                         "address": "10.99.0.1", "port": "22",
                         "auth_kind": "none"}, "t")
    confined = rbac.save("", "one target", "", ["pam", "pam_targets"], [], [], [some])
    enrol("confined@example.com", "pw-confined-12345", [confined])

    rd = signed_in("reader@example.com", "pw-reader-123456")
    page = rd.get("/pam/import").text
    check("a reader sees the page read-only, with the reason",
          "Read-only" in page and "manage targets" in page)
    r = rd.post("/pam/import/preview", files={"file": ("t.json", text(), "application/json")},
                follow_redirects=False)
    check("a reader's preview is refused", r.status_code == 303
          and "manage" in urllib.parse.unquote(r.headers.get("location", "")))
    r = rd.post("/pam/import/run", data={"payload": bi.compact(text()),
                                         "pick": ["ttcp_1a2b3c4d5e"]},
                follow_redirects=False)
    check("a reader's import is refused and creates nothing",
          r.status_code == 303 and not imported())

    cf = signed_in("confined@example.com", "pw-confined-12345")
    r = cf.post("/pam/import/run", data={"payload": bi.compact(text()),
                                         "pick": ["ttcp_1a2b3c4d5e"]},
                follow_redirects=False)
    check("a role confined to some targets may not import (creating is unconfined)",
          r.status_code == 303 and not imported())

    kp = signed_in("keeper@example.com", "pw-keeper-123456")
    pam_page = kp.get("/pam").text
    check("the catalogue offers the import to somebody who may add targets",
          'href="/pam/import"' in pam_page)
    files = [("file", (n, (FIX / n).read_bytes(), "application/json")) for n in FILES]
    r = kp.post("/pam/import/preview", files=files)
    pv = r.text
    check("the preview renders (200) with what will be created",
          r.status_code == 200 and "to create" in pv and "shop web 01" in pv, str(r.status_code))
    check("an existing target at the same destination is shown as a duplicate",
          "already here as “existing pg”" in pv)
    check("a name already in use is renamed, and the preview says so",
          "lab bastion 2" in pv and "renamed" in pv)
    check("hostile names are escaped, never markup",
          "<img src=x" not in pv and "&lt;img src=x onerror=alert(1)&gt;" in pv
          and "<b onmouseover" not in pv and "<script>alert" not in pv)
    payload = pv.split('name="payload" value="', 1)[1].split('"', 1)[0] if 'name="payload"' in pv else ""
    import html as _h
    payload = _h.unescape(payload)
    check("the preview carries the compact payload, not the upload",
          payload and "clvlt_" not in payload and "csvlt_" not in payload)
    picks = [k for k in rows_by_key(bi.plan(payload))
             if rows_by_key(bi.plan(payload))[k]["action"] == "create"]
    left_out = "trdp_win0000001"
    r = kp.post("/pam/import/run", data={"payload": payload, "env": "staging",
                                         "pick": [k for k in picks if k != left_out]},
                follow_redirects=False)
    loc = urllib.parse.unquote(r.headers.get("location", ""))
    got = imported()
    check("the import creates the ticked targets and redirects with a count",
          r.status_code == 303 and "5 targets imported" in loc
          and len(got) == 5, f"{loc} {len(got)}")
    check("an unticked row is not created",
          not any(t["address"] == "10.30.0.5" for t in got))
    check("every imported target has no credential and says so",
          all(t["auth_kind"] == "none" and not t["secret_sealed"]
              and "No credential was imported" in t["notes"] for t in got))
    check("the environment chosen applies to each", all(t["env"] == "staging" for t in got))
    ssh = [t for t in got if t["name"] == "shop app servers app-01"]
    check("a target that had an injected credential says how many were left behind",
          ssh and "Boundary had 1 credential source" in ssh[0]["notes"])
    lines = audits("pam_target_imported")
    check("one audit line per created target, naming the Boundary source",
          len(lines) == 5 and all("from Boundary " in a["detail"] for a in lines),
          str(len(lines)))
    check("one summary audit line for the import",
          len(audits("pam_boundary_import")) == 1)
    again = kp.post("/pam/import/preview", files=files).text
    check("importing the same file again finds them all as duplicates",
          "already here as “shop web 01”" in again)
    p = bi.plan(payload)
    check("…and only the row left out is still to create",
          [r["key"] for r in p["rows"] if r["action"] == "create"] == [left_out],
          str([r["key"] for r in p["rows"] if r["action"] == "create"]))
    r = kp.post("/pam/import/run", data={"payload": payload, "pid": "no-such-project",
                                         "pick": [left_out]})
    check("a project that does not exist re-renders the preview with the error",
          r.status_code == 200 and "that project does not exist" in r.text
          and not any(t["address"] == "10.30.0.5" for t in imported()))
    r = kp.post("/pam/import/preview", data={"json": "{not json"})
    check("unreadable JSON re-renders the form with the paste kept",
          r.status_code == 200 and "not JSON" in r.text and "{not json" in r.text)
    r = kp.post("/pam/import/preview", content=b"x" * 10,
                headers={"content-type": "multipart/form-data; boundary=zz",
                         "content-length": str(bi.MAX_BYTES * 3)})
    check("a body declared over the cap is refused without being read",
          r.status_code == 200 and "MB" in r.text, str(r.status_code))


def main_() -> int:
    mapping()
    shapes()
    no_secrets()
    routes()
    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(main_())
