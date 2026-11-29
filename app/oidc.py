"""Sign in with any OpenID Connect provider: Okta, Keycloak, Google Workspace,
Auth0, Authentik, Zitadel, or anything else that publishes a discovery document.

WHY, NEXT TO app/sso.py
    Microsoft sign-in is tuned to Entra ID (tenants, directory GUIDs, the
    shared-authority trap). Every other identity provider speaks the same
    standard with fewer quirks, and the comparison pages said EnvMap had "no
    generic OIDC". This is that, as one provider an administrator configures
    on the Users page. Local accounts keep working beside it, unchanged.

THE FLOW (authorization code, confidential client, with PKCE)
    /login/oidc           -> redirect to the provider's authorization endpoint
                             with state, nonce and a PKCE challenge kept in
                             the session
    /auth/oidc/callback   -> check state, exchange the code (with the client
                             secret and the PKCE verifier) at the token
                             endpoint, read the identity from the id_token

TRUST MODEL, STATED HONESTLY (the same as app/sso.py)
    The id_token's signature is NOT verified. That is safe in this flow only:
    the token is never accepted from the browser -- it arrives in the body of
    our own direct TLS response from the provider's token endpoint, in
    exchange for a code plus this app's client secret. Trusting that channel
    is the same act as trusting the JWKS document we would fetch over it.
    What is checked: the issuer is the configured one (in the discovery
    document AND the token), the audience is this client, the token is not
    expired, the nonce is this browser's, and the email is verified and at a
    domain on the list. If a later change ever accepts an id_token from
    anywhere else, signature verification becomes mandatory.

THE DOMAIN LIST IS REQUIRED
    A portal account is found by email, and the email claim is what the
    provider says. With Google or Auth0, anybody can hold an account at that
    provider; the list is what keeps sign-in to the organisation's own
    addresses. So it is not optional, and it is enforced at sign-in as well as
    on save, because a stored row can be older than the rule.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

from . import store, urlguard

TIMEOUT = 12
SENTINEL_NOTE = "single sign-on"
_DISCOVERY: dict = {}            # issuer -> (fetched_at, document)
DISCOVERY_TTL = 600
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class OidcError(Exception):
    """Shown to the person on the login page; plain and specific."""


def config() -> dict:
    c = store._setting("oidc") or {}
    return {
        "enabled": bool(c.get("enabled")),
        "label": (c.get("label") or "").strip(),
        "issuer": (c.get("issuer") or "").strip().rstrip("/"),
        "client_id": (c.get("client_id") or "").strip(),
        "client_secret": c.get("client_secret") or "",
        "domains": [d for d in (c.get("domains") or []) if d],
        "auto_create": bool(c.get("auto_create")),
        # Off by default, like Microsoft sign-in: the provider enforces the
        # organisation's own MFA. On asks for EnvMap's authenticator code
        # too, for a provider that does not.
        "local_mfa": bool(c.get("local_mfa")),
        "redirect_override": (c.get("redirect_override") or "").strip(),
    }


def label(cfg: dict | None = None) -> str:
    cfg = cfg or config()
    return cfg["label"] or "single sign-on"


def merged(**fields) -> dict:
    """What save() would store. An empty secret keeps the stored one: the
    form never echoes it back, so an untouched field must not erase it."""
    keep = config()
    if not (fields.get("client_secret") or "").strip():
        fields["client_secret"] = keep["client_secret"]
    return {**keep, **fields}


def save(**fields) -> None:
    store._set_setting("oidc", merged(**fields))


def parse_domains(text: str) -> tuple[list, list]:
    good, bad = [], []
    for w in re.split(r"[\s,;]+", text or ""):
        w = w.strip().lower().lstrip("@").rstrip(".")
        if w:
            (good if DOMAIN_RE.match(w) else bad).append(w)
    return list(dict.fromkeys(good)), bad


def problem(cfg: dict) -> str:
    """Why this configuration must not be saved, or ""."""
    if not cfg["enabled"]:
        return ""
    if not cfg["issuer"].lower().startswith("https://"):
        return "the issuer must be an https:// address"
    if not cfg["client_id"] or not cfg["client_secret"]:
        return "the client ID and the client secret are both needed"
    if not cfg["domains"]:
        return ("list the email domains people sign in with — without them "
                "anybody with an account at this provider could sign in")
    return ""


def ready() -> bool:
    c = config()
    return c["enabled"] and not problem(c)


def _same_issuer(a: str, b: str) -> bool:
    return (a or "").rstrip("/") == (b or "").rstrip("/")


def discover(issuer: str, fresh: bool = False) -> dict:
    """The provider's discovery document, checked to be the issuer's own."""
    hit = _DISCOVERY.get(issuer)
    if hit and not fresh and time.time() - hit[0] < DISCOVERY_TTL:
        return hit[1]
    url = issuer.rstrip("/") + "/.well-known/openid-configuration"
    try:
        with urlguard.urlopen(urlguard.check(url), timeout=TIMEOUT) as r:
            doc = json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raise OidcError(f"the provider answered {e.code} for its discovery "
                        "document — check the issuer address")
    except OidcError:
        raise
    except Exception as e:                                    # noqa: BLE001
        raise OidcError(f"could not reach the provider: {type(e).__name__}")
    if not _same_issuer(doc.get("issuer", ""), issuer):
        # A document that names another issuer is somebody else's provider:
        # tokens it issues would carry that issuer, not the one configured.
        raise OidcError("the provider's discovery document names a different "
                        f"issuer ({doc.get('issuer', 'none')})")
    for k in ("authorization_endpoint", "token_endpoint"):
        if not str(doc.get(k, "")).lower().startswith("https://"):
            raise OidcError(f"the provider's {k.replace('_', ' ')} is missing "
                            "or not https")
    _DISCOVERY[issuer] = (time.time(), doc)
    return doc


def test(issuer: str) -> tuple[bool, str]:
    try:
        doc = discover(issuer.rstrip("/"), fresh=True)
    except OidcError as e:
        return False, str(e)
    return True, f"provider found — {urllib.parse.urlparse(doc['authorization_endpoint']).netloc}"


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def begin(redirect_uri: str) -> tuple[str, str, str, str]:
    """(authorize_url, state, nonce, pkce_verifier)."""
    c = config()
    doc = discover(c["issuer"])
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    verifier = secrets.token_urlsafe(48)
    challenge = _b64url(hashlib.sha256(verifier.encode()).digest())
    q = urllib.parse.urlencode({
        "client_id": c["client_id"], "response_type": "code",
        "redirect_uri": redirect_uri, "scope": "openid email profile",
        "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256"})
    sep = "&" if "?" in doc["authorization_endpoint"] else "?"
    return f"{doc['authorization_endpoint']}{sep}{q}", state, nonce, verifier


def _claims(id_token: str) -> dict:
    try:
        payload = id_token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:                                         # noqa: BLE001
        raise OidcError("the provider returned a token this portal could not read")


def complete(code: str, redirect_uri: str, nonce: str, verifier: str) -> dict:
    """Exchange the code, check the claims, return {"email", "name", "sub"}."""
    c = config()
    if problem(c):
        raise OidcError("single sign-on is not set up correctly here")
    doc = discover(c["issuer"])
    form = {"grant_type": "authorization_code", "code": code,
            "redirect_uri": redirect_uri, "code_verifier": verifier}
    headers = {"Content-Type": "application/x-www-form-urlencoded",
               "Accept": "application/json"}
    methods = doc.get("token_endpoint_auth_methods_supported") or \
        ["client_secret_basic"]
    if "client_secret_basic" in methods:
        pair = (urllib.parse.quote(c["client_id"], safe="") + ":"
                + urllib.parse.quote(c["client_secret"], safe=""))
        headers["Authorization"] = "Basic " + base64.b64encode(
            pair.encode()).decode()
    else:
        form.update(client_id=c["client_id"], client_secret=c["client_secret"])
    req = urllib.request.Request(urlguard.check(doc["token_endpoint"]),
                                 data=urllib.parse.urlencode(form).encode(),
                                 headers=headers)
    try:
        with urlguard.urlopen(req, timeout=TIMEOUT) as r:
            tokens = json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode())
            detail = body.get("error_description") or body.get("error") or ""
        except Exception:                                     # noqa: BLE001
            detail = ""
        raise OidcError(f"{label(c)} rejected the sign-in: "
                        + (str(detail).split("\n")[0][:200] or f"HTTP {e.code}"))
    except Exception as e:                                    # noqa: BLE001
        raise OidcError(f"could not reach {label(c)}: {type(e).__name__}")

    claims = _claims(tokens.get("id_token", ""))
    if not _same_issuer(claims.get("iss", ""), c["issuer"]):
        raise OidcError("the token was issued by a different provider")
    aud = claims.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if c["client_id"] not in auds:
        raise OidcError("the token was issued for a different application")
    if len(auds) > 1 and claims.get("azp") not in (None, c["client_id"]):
        raise OidcError("the token was issued for a different application")
    if claims.get("exp", 0) < time.time() - 60:
        raise OidcError("the sign-in took too long — please try again")
    if claims.get("nonce") != nonce:
        raise OidcError("the sign-in did not start in this browser — please "
                        "try again")
    email = (claims.get("email") or "").strip().lower()
    if "@" not in email:
        raise OidcError(f"{label(c)} returned no email address — the client "
                        "needs the email scope")
    # A provider that says the address is NOT verified is saying anybody
    # could have typed it. Absent is accepted: many enterprise providers only
    # issue verified addresses and do not send the claim.
    if claims.get("email_verified") is False or \
            str(claims.get("email_verified")).lower() == "false":
        raise OidcError(f"{email} is not verified at {label(c)}")
    if email.rsplit("@", 1)[1] not in c["domains"]:
        raise OidcError(f"{email} is not an address that signs in here")
    return {"email": email,
            "name": (claims.get("name") or "").strip() or email,
            "sub": str(claims.get("sub") or "")}
