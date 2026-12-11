#!/usr/bin/env python3
"""Repository hygiene: plaintext secrets and unpinned Actions, never a value.

WHY THIS EXISTS
    The check reads the GitOps working copies the portal holds and reports a
    secret by file, line and key. Four promises, each one load-bearing:

    1. **It finds the real cases** — a password-named key with a literal, an
       `env:` item's `value:` beside a secret-named `name:`, a Secret's
       stringData, a private-key block, the well-known token shapes, a password
       in a URL, and every `uses:` that is a tag or a branch.
    2. **It leaves the safe ones alone** — sealed blocks and documents, SOPS
       files, ExternalSecret, secretKeyRef, `${VAR}` and template placeholders,
       the documented example key, `changeme`, a name that only points at a
       Secret, and a line marked `envmap:ignore`. A noisy check is switched off.
    3. **The value never leaves the file** except into kubeseal. It is not in
       the cache, the page, the /repos tile, the Security hub, the MCP tools or
       the audit trail. Every seeded secret here carries a unique marker and
       every surface is searched for it.
    4. **Seal is the values window's own path**: a real bare remote, a real
       clone through `gitrepo.sync_env`, a real `kubeseal` against a throwaway
       certificate (no cluster), the plaintext line removed, the window opened,
       and the commit pushed by the window's own commit route. The blob is
       unsealed again with the throwaway key to prove it holds the value.

    Plus the caps (a partial scan says so), the fingerprint cache, the
    project scope, and the token-less SHA lookup against a local "public" repo.

    ./.venv/bin/python tests/test_repo_hygiene.py
"""
from __future__ import annotations

import base64
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
os.environ["PORTAL_SCHEDULER"] = "0"
import _sandbox                                                # noqa: E402
os.environ["PORTAL_DATA_DIR"] = _sandbox.data_dir("hygiene-test-")
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient                      # noqa: E402

from app import (actions, answers, auth, db, gitrepo, hygiene, main, rbac,  # noqa: E402
                 repo, store, warmer)

bad = 0
WORK = pathlib.Path(tempfile.mkdtemp(prefix="hygiene-work-"))


def check(what: str, cond: bool, detail: str = "") -> None:
    global bad
    print(("  ok   " if cond else "  FAIL ") + what
          + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        bad += 1


def git(*args, cwd=None) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True,
                       env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if r.returncode != 0:
        raise RuntimeError(r.stderr)
    return r.stdout


# Every secret a test plants carries one of these, so a leak is a grep away.
MARK = ["Zq7MARKa", "Zq7MARKb", "Zq7MARKc", "Zq7MARKd", "Zq7MARKe"]

VALUES = f"""namespace: shop-dev
name: checkout
config:
  DB_HOST: db
  DB_PASSWORD: "{MARK[0]}-db"
  API_TOKEN: ${{API_TOKEN}}
  SMTP_PASSWORD: changeme
  WEBHOOK_SECRET: "<set-me>"
  REDIS_PASSWORD: "{{{{ .Values.redis.pw }}}}"
  existingSecret: db-creds
  passwordSecret: db-credentials
  tokenUrl: https://auth.example/token
  PORT_PASSWORD_LENGTH: 32
  IGNORED_PASSWORD: {MARK[4]}-ign   # envmap:ignore
secret:
  enabled: true
  secretName: checkout-secret
  SealedSecret:
    STRIPE_KEY: AgBv0sealedblobsealedblobsealedblob
    DB_ADMIN_PASSWORD: AgBy3i4OJSWKsealedsealedsealed
env:
  - name: SESSION_SECRET
    value: {MARK[1]}-sess
  - name: LOG_LEVEL
    value: debug
  - name: FROM_REF
    valueFrom:
      secretKeyRef: {{name: x, key: y}}
database:
  url: postgres://app:{MARK[2]}@db:5432/app
  url2: postgres://app:${{PW}}@db:5432/app
aws:
  example: AKIAIOSFODNN7EXAMPLE
"""

SECRET_DOC = f"""apiVersion: v1
kind: Secret
metadata:
  name: legacy
stringData:
  password: {MARK[3]}-k8s
"""

SEALED_DOC = """apiVersion: bitnami.com/v1alpha1
kind: SealedSecret
metadata:
  name: fine
spec:
  encryptedData:
    password: AgBy3i4OJSWK+PiTySYZZA==
"""

EXTERNAL_DOC = """apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
spec:
  data:
    - secretKey: password
      remoteRef:
        key: prod/db
        property: password
"""

SOPS_FILE = """db:
  password: ENC[AES256_GCM,data:abcd,iv:efgh,tag:ijkl,type:str]
sops:
  mac: ENC[AES256_GCM,data:xyz]
  version: 3.8.1
"""

KEY_FILE = ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n"
            "-----END OPENSSH PRIVATE KEY-----\n")

WORKFLOW = """name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: someone/setup-thing@main
      - uses: someone/pinned@0123456789abcdef0123456789abcdef01234567 # v2
      - uses: ./local-action
      - uses: docker://alpine:3.19
      - uses: someone/ignored@v1   # envmap:ignore
"""

GHP = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


# ── the rules, on text ─────────────────────────────────────────
def test_rules():
    print("the rules find the real cases and leave the safe ones")
    got = hygiene.scan_text("dev/checkout-values.yaml", VALUES)
    by = {(f["rule"], f["key"]): f for f in got}
    check("a password-named key with a literal is found, on its line",
          by.get(("secret-key", "config.DB_PASSWORD"), {}).get("line") == 5,
          str(got))
    check("an env item's value beside a secret-named name is found",
          ("secret-key", "env[SESSION_SECRET].value") in by)
    check("a password in a URL is found", ("url-credentials", "database.url") in by)
    keys = {f["key"] for f in got}
    for k in ("config.API_TOKEN", "config.SMTP_PASSWORD", "config.WEBHOOK_SECRET",
              "config.REDIS_PASSWORD", "config.existingSecret",
              "config.passwordSecret", "config.tokenUrl",
              "config.PORT_PASSWORD_LENGTH", "config.IGNORED_PASSWORD",
              "secret.SealedSecret.STRIPE_KEY",
              "secret.SealedSecret.DB_ADMIN_PASSWORD", "database.url2", "aws.example"):
        check(f"not a finding: {k}", k not in keys)
    check("exactly three findings in the values file", len(got) == 3,
          str([(f['rule'], f['key']) for f in got]))
    check("a finding carries no value field at all",
          all(set(f) <= {"rule", "label", "severity", "file", "line", "key",
                         "path", "in_list", "id"} for f in got))

    s = hygiene.scan_text("legacy/secret.yaml", SECRET_DOC)
    check("a Secret's stringData is found", [f["rule"] for f in s] == ["k8s-secret"])
    check("a SealedSecret document is not", hygiene.scan_text("s.yaml", SEALED_DOC) == [])
    check("an ExternalSecret is not", hygiene.scan_text("e.yaml", EXTERNAL_DOC) == [])
    check("a SOPS-encrypted file is not", hygiene.scan_text("x.enc.yaml", SOPS_FILE) == [])
    k = hygiene.scan_text("keys/deploy", KEY_FILE)
    check("a private key block is found in any file",
          [f["rule"] for f in k] == ["private-key"] and k[0]["line"] == 1)
    t = hygiene.scan_text("notes.txt", f"token is {GHP}\n")
    check("a GitHub token shape is found in a plain file",
          [f["rule"] for f in t] == ["github-token"])
    e = hygiene.scan_text(".env", f"DB_PASSWORD={MARK[0]}x\nAPI_KEY=${{KEY}}\nUSER=app\n")
    check("an env file's secret is found, its placeholder is not",
          [(f["rule"], f["key"]) for f in e] == [("env-secret", "DB_PASSWORD")])

    print("an Action pinned to a tag or branch is found; a SHA is not")
    w = hygiene.scan_text(".github/workflows/ci.yml", WORKFLOW)
    acts = [(f["action"], f["ref"], f["line"], f["severity"]) for f in w]
    check("the tag and the branch, with their lines",
          acts == [("actions/checkout", "v4", 7, "low"),
                   ("someone/setup-thing", "main", 8, "medium")], str(acts))
    check("the same text outside .github/workflows is not an Actions finding",
          not any(f["rule"] == "action-unpinned"
                  for f in hygiene.scan_text("docs/ci.yml", WORKFLOW)))


# ── the tree, the caps and the cache ───────────────────────────
def test_tree_caps_and_cache():
    print("the walk honours its caps and says when it stopped")
    root = WORK / "capped"
    (root / "a").mkdir(parents=True)
    for i in range(12):
        (root / "a" / f"f{i:02}.yaml").write_text(f"password: {MARK[0]}{i}\n")
    (root / "big.yaml").write_text("password: " + "x9" * (hygiene.MAX_FILE_BYTES) + "\n")
    (root / "bin.dat").write_bytes(b"\0\1password: " + MARK[0].encode())
    os.symlink("/etc/hosts", root / "link.yaml")
    old = hygiene.MAX_FILES
    try:
        hygiene.MAX_FILES = 5
        got = hygiene.scan_tree(root)
        check(f"stops at the file cap and says so ({got['why']})",
              got["partial"] and got["files"] == 5 and "5 files" in got["why"])
    finally:
        hygiene.MAX_FILES = old
    got = hygiene.scan_tree(root)
    # the binary is read (that is how it is known to be binary) and not scanned
    check(f"the oversized and the link are not read, the binary not scanned ({got['files']})",
          got["files"] == 13 and not got["partial"]
          and all(f["file"].startswith("a/") for f in got["findings"]))

    print("a checkout is rescanned only when it moved")
    g = WORK / "fp"
    g.mkdir()
    git("init", "-q", "-b", "main", str(g))
    (g / "v.yaml").write_text("x: 1\n")
    git("add", ".", cwd=g)
    git("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "one", cwd=g)
    a = hygiene.scan(g)
    b = hygiene.scan(g)
    check("the same fingerprint returns the cached result", a is b)
    (g / "v.yaml").write_text(f"x: 1\npassword: {MARK[0]}zz\n")
    c = hygiene.scan(g)
    check("an edit in the working copy is a new scan with the new finding",
          c is not b and len(c["findings"]) == 1)
    time.sleep(0.01)
    (g / "v.yaml").write_text("x: 1\n")
    d = hygiene.scan(g)
    check("a second edit to an already-dirty file is seen too",
          d is not c and d["findings"] == [])


# ── a real repository behind a running portal ──────────────────
def seed_remote() -> tuple[pathlib.Path, pathlib.Path]:
    remote = WORK / "shop.git"
    seed = WORK / "seed"
    git("init", "-q", "--bare", "-b", "main", str(remote))
    git("init", "-q", "-b", "main", str(seed))
    (seed / "dev").mkdir()
    (seed / "dev" / "checkout-values.yaml").write_text(VALUES)
    (seed / "dev" / "catalog-values.yaml").write_text(
        "namespace: shop-dev\nname: catalog\nconfig:\n  LOG_LEVEL: info\n")
    (seed / "manifests").mkdir()
    (seed / "manifests" / "legacy-secret.yaml").write_text(SECRET_DOC)
    (seed / "manifests" / "sealed.yaml").write_text(SEALED_DOC)
    (seed / "manifests" / "external.yaml").write_text(EXTERNAL_DOC)
    (seed / "secrets.enc.yaml").write_text(SOPS_FILE)
    (seed / ".github" / "workflows").mkdir(parents=True)
    (seed / ".github" / "workflows" / "ci.yml").write_text(WORKFLOW)
    git("add", ".", cwd=seed)
    git("-c", "user.name=seed", "-c", "user.email=seed@test.invalid", "commit",
        "-qm", "seed", cwd=seed)
    git("remote", "add", "origin", str(remote), cwd=seed)
    git("push", "-q", "origin", "main", cwd=seed)
    return remote, seed


def signed_in(email: str, areas=None, projects=None):
    role = "admin" if areas is None else "user"
    pw = "Hyg1ene-Test-Passw0rd"
    uid = auth.create_user(email, "T", pw, role=role)
    db.run("UPDATE users SET mfa_enrolled = 1, totp_secret = ? WHERE id = ?",
           ("TESTSECRET", uid))
    if areas is not None:
        rbac.set_for_user(uid, [rbac.save("", email, "", areas, projects or [], [])])
    c = TestClient(main.app, raise_server_exceptions=False)
    c.__enter__()
    c.post("/login", data={"email": email, "password": pw}, follow_redirects=False)
    c.post("/mfa", data={"code": auth._totp_at(
        "TESTSECRET", int(time.time() // auth.TOTP_STEP))}, follow_redirects=False)
    return c, uid


def no_marks(where: str, text: str) -> None:
    leaked = [m for m in MARK if m in text]
    check(f"no secret value in {where}", not leaked, str(leaked))


def test_portal_round_trip():
    remote, _seed = seed_remote()
    pid = store.add_project("Acme Commerce")
    rgid = store.add_region(pid, "eu-west")
    store.set_env_source(pid, rgid, "dev", {"url": str(remote), "branch": "main",
                                            "path": "dev", "protocol": "https"})
    gitrepo.sync_env(pid, rgid, "dev")
    root = repo.checkout(pid, rgid, "dev")
    check("the environment's checkout is a real clone", (root / ".git").is_dir())

    # a cluster to seal against, with a throwaway certificate — no cluster is
    # contacted: kubeseal seals offline with --cert
    keyd = WORK / "sealkey"
    keyd.mkdir()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(keyd / "k.pem"), "-out", str(keyd / "c.pem"),
                    "-subj", "/CN=sealed-secret", "-days", "2"],
                   capture_output=True, check=True)
    cid = store.add_cluster(pid, "acme-dev", "", "",
                            sealing_cert=(keyd / "c.pem").read_text())
    store.map_env_cluster(pid, rgid, "dev", cid)

    print("the worker's repository pass fills the cache")
    hygiene._cache.clear()
    warmer.pass_once("repos")
    got = hygiene.peek(root)
    check("the checkout was scanned by the worker", got is not None)
    rules = sorted(f["rule"] for f in (got or {}).get("findings", []))
    check(f"seeded positives found ({rules})",
          rules == ["action-unpinned", "action-unpinned", "k8s-secret",
                    "secret-key", "secret-key", "url-credentials"])
    no_marks("the cache", repr(hygiene._cache))

    admin, _ = signed_in("hyg-admin@test.invalid")
    print("the page lists them, with Seal where Seal can work")
    page = admin.get("/repos/hygiene").text
    check("the page renders its findings", "config.DB_PASSWORD" in page
          and "dev/checkout-values.yaml:5" in page and "someone/setup-thing@main" in page)
    check("Seal is offered for the mapped values file",
          "/raw/seal-finding" in page)
    check("the env list item is shown but not sealable",
          "the value sits inside a list" in page)
    no_marks("the hygiene page", page)
    no_marks("the GitOps repos page", admin.get("/repos").text)
    sec = admin.get("/security").text
    check("the Security hub carries the count", "Repository hygiene" in sec
          and "/repos/hygiene" in sec)
    no_marks("the Security hub", sec)
    me = auth.by_id(_)
    mcp = repr(actions.CATALOGUE["security_findings"]["run"](me, {}, ""))
    check("security_findings lists the hygiene findings",
          "Repository hygiene" in mcp and "config.DB_PASSWORD" in mcp
          and "seal_in" in mcp)
    no_marks("the security_findings tool", mcp)
    rp = answers.CATALOGUE["repos"]["run"](me, "repos", "")
    check("the repos tool carries the count",
          any("plaintext secret" in str(r.get("hygiene findings")) for r in rp["rows"]))

    print("Seal: through the window's own path, then the window's own commit")
    before = (root / "dev" / "checkout-values.yaml").read_text()
    r = admin.post(f"/p/{pid}/{rgid}/dev/s/checkout-values.yaml/raw/seal-finding",
                   data={"line": "5", "key": "config.DB_PASSWORD"},
                   follow_redirects=False)
    check(f"it lands on the values file ({r.status_code} {r.headers.get('location')})",
          r.status_code == 303 and r.headers.get("location", "").endswith(
              f"/p/{pid}/{rgid}/dev/s/checkout-values.yaml"))
    after = (root / "dev" / "checkout-values.yaml").read_text()
    check("the plaintext line is gone", MARK[0] not in after and before != after)
    data = repo.yaml.load(after)
    blob = str(data["secret"]["SealedSecret"].get("DB_PASSWORD", ""))
    check("the value is sealed in the file's SealedSecret block under its key",
          len(blob) > 200)
    check("the existing sealed key is untouched",
          "STRIPE_KEY: AgBv0sealedblobsealedblobsealedblob" in after)
    check("nothing was committed by Seal",
          git("status", "--porcelain", cwd=root).strip().endswith("checkout-values.yaml"))
    # the blob opens again with the throwaway key: it holds the value, scoped
    ss = WORK / "ss.yaml"
    ss.write_text("apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\n"
                  "metadata: {name: checkout-secret, namespace: shop-dev}\n"
                  f"spec:\n  encryptedData:\n    DB_PASSWORD: {blob}\n"
                  "  template: {metadata: {name: checkout-secret, namespace: shop-dev}}\n")
    un = subprocess.run(["kubeseal", "--recovery-unseal", "--recovery-private-key",
                         str(keyd / "k.pem"), "-o", "yaml"], stdin=ss.open(),
                        capture_output=True, text=True)
    dec = [ln.split(":", 1)[1].strip() for ln in un.stdout.splitlines()
           if ln.strip().startswith("DB_PASSWORD:")]
    check("the sealed blob decrypts to the original value with the key",
          dec and base64.b64decode(dec[0]).decode() == f"{MARK[0]}-db", un.stderr[:200])
    audit = repr([dict(r) for r in db.q(
        "SELECT * FROM audit WHERE action = 'secret_sealed'")])
    check("the seal is audited with the key and line",
          "config.DB_PASSWORD (line 5)" in audit and "hygiene" in audit, audit[:300])
    no_marks("the audit trail", repr([dict(r) for r in db.q("SELECT * FROM audit")]))

    page = admin.get("/repos/hygiene").text
    check("the rescan no longer reports the sealed key",
          "config.DB_PASSWORD" not in page)
    again = admin.post(f"/p/{pid}/{rgid}/dev/s/checkout-values.yaml/raw/seal-finding",
                       data={"line": "5", "key": "config.DB_PASSWORD"},
                       follow_redirects=False)
    check("a second Seal of the same finding is refused in words",
          "no%20longer%20in%20the%20file" in again.headers.get("location", ""))

    c = admin.post(f"/p/{pid}/{rgid}/dev/s/checkout-values.yaml/raw/commit",
                   data={"message": "Seal DB_PASSWORD"}).json()
    check(f"the window's commit pushes it ({c})", c.get("ok") is True)
    shown = git("show", "main:dev/checkout-values.yaml", cwd=remote)
    check("the remote holds the sealed file, not the value",
          "    DB_PASSWORD: " + blob[:40] in shown and MARK[0] not in shown, shown[:600])

    print("the scope holds: another project's person sees nothing, may seal nothing")
    other = store.add_project("Other Team")
    outsider, _o = signed_in("hyg-other@test.invalid", areas=["config"],
                             projects=[other])
    page = outsider.get("/repos/hygiene").text
    check("no findings from a project outside the role",
          "checkout-values.yaml" not in page)
    r = outsider.post(f"/p/{pid}/{rgid}/dev/s/checkout-values.yaml/raw/seal-finding",
                      data={"line": "21", "key": "env[SESSION_SECRET].value"},
                      follow_redirects=False)
    check(f"and Seal on it is refused ({r.status_code})", r.status_code == 403)
    check("and the file still holds that line, untouched",
          f"{MARK[1]}-sess" in (root / "dev" / "checkout-values.yaml").read_text())
    noconf, _n = signed_in("hyg-noconf@test.invalid", areas=["security"])
    r = noconf.get("/repos/hygiene", follow_redirects=False)
    check(f"without the Configuration area the page is refused ({r.status_code})",
          r.status_code == 403)
    mcp = repr(actions.CATALOGUE["security_findings"]["run"](auth.by_id(_n), {}, ""))
    check("and security_findings leaves the hygiene platform out",
          "Repository hygiene" not in mcp)

    print("Look up SHA: a local 'public' repository, no token")
    base = WORK / "gh"
    act = base / "someone" / "setup-thing"
    act.mkdir(parents=True)
    git("init", "-q", "-b", "main", str(act))
    (act / "action.yml").write_text("name: x\n")
    git("add", ".", cwd=act)
    git("-c", "user.name=a", "-c", "user.email=a@a", "commit", "-qm", "a", cwd=act)
    sha = git("rev-parse", "HEAD", cwd=act).strip()
    hygiene.ACTIONS_GIT_BASE = f"file://{base}"
    r = admin.post("/repos/hygiene/resolve",
                   data={"action": "someone/setup-thing", "ref": "main"},
                   follow_redirects=False)
    check("the branch resolves to its commit",
          sha[:12] in urllib_unquote(r.headers.get("location", "")))
    page = admin.get("/repos/hygiene?kind=actions").text
    check("and the page shows the SHA to pin", f"someone/setup-thing@{sha}" in page)
    r = admin.post("/repos/hygiene/resolve",
                   data={"action": "actions/checkout", "ref": "v4"},
                   follow_redirects=False)
    check("an unreachable or private one is left unresolved, in words",
          "left unresolved" in urllib_unquote(r.headers.get("location", "")),
          r.headers.get("location", ""))
    r = admin.post("/repos/hygiene/resolve",
                   data={"action": "anyone/anything", "ref": "v1"},
                   follow_redirects=False)
    check("an action no finding names cannot be looked up",
          "no such finding" in urllib_unquote(r.headers.get("location", "")))


def urllib_unquote(s: str) -> str:
    import urllib.parse
    return urllib.parse.unquote_plus(s)


def main_test() -> int:
    try:
        test_rules()
        test_tree_caps_and_cache()
        test_portal_round_trip()
    finally:
        shutil.rmtree(WORK, ignore_errors=True)
    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main_test() else 0)
