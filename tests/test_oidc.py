"""Sign in with any OpenID Connect provider (app/oidc.py).

WHY THIS EXISTS
    Microsoft was the only single sign-on, and the comparison pages said "no
    generic OIDC". This drives the whole flow against a fake provider -- the
    redirect with state, nonce and PKCE, the code exchange, and every check
    the callback must make -- because each of them is the only thing standing
    between "somebody holds an account at the provider" and "somebody is
    signed in to EnvMap as an administrator".
"""
import base64
import json
import os
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from _sandbox import data_dir  # noqa: E402

os.environ["PORTAL_DATA_DIR"] = data_dir("oidc-")

from fastapi.testclient import TestClient  # noqa: E402

from app import auth, db, main, oidc, rbac, store  # noqa: E402

bad = 0
ISS = "https://idp.example.test/realms/acme"
SECRET = "s3cret-oidc-client-value-xyz"


def check(what: str, ok: bool, detail: str = "") -> None:
    global bad
    if not ok:
        bad += 1
    print(("  ok    " if ok else "  FAIL  ") + what
          + (f"  [{detail}]" if detail and not ok else ""))


# ── a fake provider ────────────────────────────────────────────
class Fake:
    issuer_in_doc = ISS
    claims_over: dict = {}
    nonce = ""
    last_token_req = None


class _Resp:
    def __init__(self, body: dict):
        self._b = json.dumps(body).encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _jwt(claims: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return f"{enc({'alg': 'RS256'})}.{enc(claims)}.sig"


def fake_urlopen(req, timeout=0):
    url = req if isinstance(req, str) else req.full_url
    if url.endswith("/.well-known/openid-configuration"):
        return _Resp({"issuer": Fake.issuer_in_doc,
                      "authorization_endpoint": ISS + "/auth",
                      "token_endpoint": ISS + "/token",
                      "token_endpoint_auth_methods_supported":
                          ["client_secret_basic"]})
    if url == ISS + "/token":
        Fake.last_token_req = req
        claims = {"iss": ISS, "aud": "envmap", "exp": time.time() + 300,
                  "nonce": Fake.nonce, "email": "ann@acme.test",
                  "email_verified": True, "name": "Ann", "sub": "u-1"}
        claims.update(Fake.claims_over)
        return _Resp({"id_token": _jwt(claims), "access_token": "x"})
    raise AssertionError("unexpected url " + url)


oidc.urlguard.urlopen = fake_urlopen
oidc.urlguard.check = lambda u: u


def configure(**over) -> None:
    oidc.save(**{"enabled": True, "label": "Acme SSO", "issuer": ISS,
                 "client_id": "envmap", "client_secret": SECRET,
                 "domains": ["acme.test"], "auto_create": False,
                 "local_mfa": False, **over})
    oidc._DISCOVERY.clear()


def sign_in(client: TestClient, **claims_over) -> tuple:
    """Run the whole flow; return (final response, authorize url)."""
    Fake.claims_over = claims_over
    r = client.get("/login/oidc?next=/pam", follow_redirects=False)
    url = r.headers.get("location", "")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
    Fake.nonce = q.get("nonce", "")
    r = client.get(f"/auth/oidc/callback?code=abc&state={q.get('state', '')}",
                   follow_redirects=False)
    return r, url


def err(r) -> str:
    return urllib.parse.unquote(r.headers.get("location", ""))


def the_rules() -> None:
    print("what may be saved")
    base = {"enabled": True, "label": "x", "issuer": ISS, "client_id": "a",
            "client_secret": "b", "domains": ["acme.test"], "auto_create": False,
            "local_mfa": False, "redirect_override": ""}
    check("a good one", oidc.problem(base) == "")
    check("an http issuer is refused", "https" in oidc.problem({**base, "issuer": "http://x"}))
    check("no secret is refused", oidc.problem({**base, "client_secret": ""}))
    check("NO DOMAINS IS REFUSED", "domains" in oidc.problem({**base, "domains": []}))
    check("off saves anything", oidc.problem({**base, "enabled": False, "domains": []}) == "")


def the_flow() -> None:
    print("the flow")
    auth.create_user("ann@acme.test", "Ann", "Ann-Local-Pass-42-xyz", role="admin")
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret='TESTSECRET' WHERE email=?",
           ("ann@acme.test",))
    configure()
    c = TestClient(main.app)
    page = c.get("/login").text
    check("the sign-in page offers the provider by name", "Sign in with Acme SSO" in page)
    r, url = sign_in(c)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
    check("the redirect goes to the provider's authorization endpoint",
          url.startswith(ISS + "/auth?"), url)
    check("with state, nonce and a PKCE S256 challenge",
          q.get("state") and q.get("nonce") and q.get("code_challenge_method") == "S256"
          and q.get("code_challenge"))
    check("the code is exchanged with the client secret (basic)",
          Fake.last_token_req.get_header("Authorization", "").startswith("Basic "))
    body = urllib.parse.parse_qs(Fake.last_token_req.data.decode())
    check("and the PKCE verifier", bool(body.get("code_verifier")))
    check("a good sign-in lands where it was going", r.status_code == 303
          and r.headers["location"] == "/pam", err(r))
    check("and the session is signed in", c.get("/me", follow_redirects=False).status_code == 200)
    check("and audited", db.q("SELECT 1 FROM audit WHERE action='login_oidc'"))

    print("what is refused")
    for why, over, words in (
            ("another issuer in the token", {"iss": "https://evil.test"}, "different provider"),
            ("another audience", {"aud": "someone-else"}, "different application"),
            ("an expired token", {"exp": time.time() - 3600}, "too long"),
            ("an address at another domain", {"email": "mallory@evil.test"}, "not an address"),
            ("an unverified address", {"email_verified": False}, "not verified"),
            ("a token with no email", {"email": ""}, "no email")):
        r, _ = sign_in(TestClient(main.app), **over)
        check(f"refuses {why}", "/login?err=" in err(r) and words in err(r), err(r))
    Fake.claims_over = {}
    c2 = TestClient(main.app)
    r = c2.get("/login/oidc", follow_redirects=False)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(r.headers["location"]).query))
    Fake.nonce = "a-different-nonce"
    r = c2.get(f"/auth/oidc/callback?code=abc&state={q['state']}", follow_redirects=False)
    check("refuses a token whose nonce is not this browser's", "this browser" in err(r), err(r))
    r = TestClient(main.app).get("/auth/oidc/callback?code=abc&state=forged",
                                 follow_redirects=False)
    check("refuses a callback that did not start here", "did not start here" in err(r), err(r))
    Fake.issuer_in_doc = "https://elsewhere.test"
    oidc._DISCOVERY.clear()
    r = TestClient(main.app).get("/login/oidc", follow_redirects=False)
    check("refuses a discovery document naming another issuer",
          "different issuer" in err(r), err(r))
    Fake.issuer_in_doc = ISS
    oidc._DISCOVERY.clear()

    print("who gets in")
    r, _ = sign_in(TestClient(main.app), email="bob@acme.test")
    check("somebody with no account is refused while auto-create is off",
          "has no account here" in err(r) and not auth.by_email("bob@acme.test"))
    configure(auto_create=True)
    r, _ = sign_in(TestClient(main.app), email="bob@acme.test")
    bob = auth.by_email("bob@acme.test")
    check("with auto-create on, they get a plain user account",
          bob and bob.get("role") == "user" and r.headers.get("location") == "/pam")
    check("which no password can open", auth.is_sso_user(bob))
    check("and no role until an administrator grants one", not rbac.of_user(bob["id"]))
    configure(local_mfa=True)
    r, _ = sign_in(TestClient(main.app))
    check("with the extra code on, the provider's sign-in still asks for EnvMap's",
          r.headers.get("location") in ("/mfa", "/mfa/setup"), r.headers.get("location"))

    print("the secret")
    raw = db.one("SELECT value FROM settings WHERE key = 'oidc'")
    check("is stored sealed, not in the clear",
          raw is not None and SECRET not in str(raw["value"]), str(raw and raw["value"])[:80])
    check("and reads back", oidc.config()["client_secret"] == SECRET)
    check("the row is in the sealed list", "oidc" in store.SEALED_SETTINGS)


def the_form() -> None:
    print("the settings form")
    uid = auth.create_user("adm@acme.test", "Adm", "Admin-Oidc-Pass-42-xyz", role="admin")
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret='TESTSECRET' WHERE id=?", (uid,))
    c = TestClient(main.app)
    c.post("/login", data={"email": "adm@acme.test", "password": "Admin-Oidc-Pass-42-xyz"},
           follow_redirects=False)
    c.post("/mfa", data={"code": auth._totp_at("TESTSECRET", int(time.time() // auth.TOTP_STEP))},
           follow_redirects=False)
    r = c.post("/admin/oidc", data={"enabled": "on", "label": "Okta", "issuer": ISS,
                                     "client_id": "envmap", "client_secret": "",
                                     "domains": ""}, follow_redirects=False)
    check("a save with no domains comes back as the page with the reason",
          r.status_code == 200 and "domains" in r.text and 'value="Okta"' in r.text)
    r = c.post("/admin/oidc", data={"enabled": "on", "label": "Okta", "issuer": ISS,
                                     "client_id": "envmap", "client_secret": "",
                                     "domains": "acme.test"}, follow_redirects=False)
    check("a good save keeps the stored secret and tests the provider",
          r.status_code == 303 and "provider found" in err(r)
          and oidc.config()["client_secret"] == SECRET, err(r))
    page = c.get("/admin/users").text
    check("the secret is never sent back to the page", SECRET not in page)


def main_() -> int:
    the_rules()
    the_flow()
    the_form()
    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main_() else 0)
