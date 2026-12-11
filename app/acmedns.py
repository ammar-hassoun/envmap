"""Writing an ACME challenge record through a DNS token EnvMap already holds.

WHY THIS IS NARROW ON PURPOSE
    `certs.py` explains why the challenge record is pasted by hand: the zone
    that needs it is frequently not a zone this installation holds a token for.
    That stays the default. This module is the one exception, and it applies
    only when an Edge & DNS connection (Cloudflare or NS1) demonstrably holds
    the EXACT zone the record belongs in — asked of the provider's API with
    that connection's own token, at the moment it matters, not assumed from a
    name on a settings page.

    "Demonstrably" means the provider answered for that zone with that token.
    A token that is revoked, expired or scoped to other zones answers
    differently, and each of those is reported in words, because "renewal
    needs you" is only useful when it says why.

WHAT IT WRITES, AND WHAT IT TAKES AWAY
    One TXT record per challenge value, with a short TTL, and it removes
    exactly the records it created once the order is decided either way. The
    references are kept on the order row (sealed with it), so a restart in the
    middle still knows what to clean up. A record it did not create is never
    deleted, even when it has the same name.
"""
from __future__ import annotations

import time
import urllib.parse

from . import edge, store

# the Edge & DNS provider types whose records this can write
WRITABLE = ("cloudflare", "ns1")
TTL = 60
MARK = "EnvMap ACME challenge"   # the comment on every record written here
_zone_cache: dict = {}            # (conn id, zone) -> (at, answer)
ZONE_TTL = 600


class DNSAuthError(Exception):
    """The provider refused the token itself: revoked, expired or wrong."""


class DNSWriteError(Exception):
    """The provider accepted the token but would not make the change."""


def _cf_auth_refused(code: int, doc: dict) -> bool:
    codes = {int(e.get("code") or 0) for e in (doc.get("errors") or [])
             if isinstance(e, dict)}
    # 1000/9109 invalid token, 10000 authentication error, 9106/9107 missing
    # or malformed auth headers. A 403 on its own is a scope problem, not a
    # dead token, and is answered as "this token cannot see that zone".
    return code == 401 or bool(codes & {1000, 9106, 9107, 9109, 10000})


def _cf(conn: dict, path: str, method: str = "GET", body: dict | None = None):
    return edge._call(f"{edge.CF_API}{path}",
                      {"Authorization": f"Bearer {conn.get('token', '')}"},
                      bool(conn.get("skip_tls")), method, body)


def _ns1(conn: dict, path: str, method: str = "GET", body: dict | None = None):
    return edge._call(f"{edge.NS1_API}{path}",
                      {"X-NSONE-Key": conn.get("token", "")},
                      bool(conn.get("skip_tls")), method, body)


def candidates(record: str) -> list[str]:
    """The zones a record could live in, longest first, never a bare TLD.

    `_acme-challenge.www.example.com` → www.example.com, example.com. The
    `_acme-challenge` label itself is never a zone anybody delegates.
    """
    labels = (record or "").strip().rstrip(".").lower().split(".")
    if labels and labels[0].startswith("_"):
        labels = labels[1:]
    return [".".join(labels[i:]) for i in range(0, max(len(labels) - 1, 0))]


def _zone_on(conn: dict, zone: str, fresh: bool = False) -> dict:
    """{"zone_id": ...} when this token sees this zone, {} when it does not.

    Raises DNSAuthError when the token itself is refused, and edge.EdgeError
    when the provider cannot be reached — both are answers the caller reports.
    """
    key = (conn.get("id", ""), zone)
    hit = _zone_cache.get(key)
    if hit and not fresh and time.time() - hit[0] < ZONE_TTL:
        return hit[1]
    if conn.get("type") == "cloudflare":
        code, doc = _cf(conn, "/zones?name=" + urllib.parse.quote(zone))
        if _cf_auth_refused(code, doc):
            raise DNSAuthError(edge._cf_why(doc, code))
        found = {}
        if code == 200:
            for z in doc.get("result") or []:
                if str(z.get("name", "")).lower() == zone:
                    found = {"zone_id": z.get("id", "")}
    else:
        code, doc = _ns1(conn, "/zones/" + urllib.parse.quote(zone))
        if code == 401:
            raise DNSAuthError(str((doc or {}).get("message")
                                   or "the API key was refused"))
        found = {"zone_id": zone} if code == 200 else {}
    _zone_cache[key] = (time.time(), found)
    return found


def forget() -> None:
    _zone_cache.clear()


def route(records: list[str], conns: list[dict] | None = None,
          fresh: bool = False) -> dict:
    """Which connection can write each challenge record, or why none can.

    {"ok": bool, "routes": {record: {...}}, "missing": [record],
     "refused": [{"conn", "why"}], "unreachable": [{"conn", "why"}]}

    `ok` only when EVERY record has a route: a certificate with one name the
    portal can write and one it cannot is a certificate that needs a person.

    `fresh` skips the few-minute cache, and a renewal ALWAYS asks fresh: the
    cache is for drawing a page, and a token revoked inside its lifetime would
    otherwise be believed long enough to open an order at the CA that the
    records can then never be written for — spending an order, and a rate
    limit, on a failure that was knowable first. (Found by the end-to-end
    run, not by reading.)
    """
    conns = [c for c in (store.all_edge() if conns is None else conns)
             if c.get("type") in WRITABLE and c.get("token")]
    out = {"ok": False, "routes": {}, "missing": [], "refused": [],
           "unreachable": []}
    dead: set = set()
    for rec in dict.fromkeys(records or []):
        found = None
        for zone in candidates(rec):
            for c in conns:
                if c.get("id") in dead:
                    continue
                try:
                    z = _zone_on(c, zone, fresh)
                except DNSAuthError as e:
                    dead.add(c.get("id"))
                    out["refused"].append({"conn": c.get("name", "?"),
                                           "why": str(e)[:200]})
                    continue
                except Exception as e:                        # noqa: BLE001
                    dead.add(c.get("id"))
                    out["unreachable"].append({"conn": c.get("name", "?"),
                                               "why": str(e)[:200]})
                    continue
                if z:
                    found = {"conn_id": c.get("id", ""),
                             "conn_name": c.get("name", ""),
                             "provider": c.get("type", ""),
                             "pid": c.get("pid", "") or "",
                             "zone": zone, "zone_id": z["zone_id"]}
                    break
            if found:
                break
        if found:
            out["routes"][rec] = found
        else:
            out["missing"].append(rec)
    out["ok"] = bool(out["routes"]) and not out["missing"]
    return out


def why_not(r: dict) -> str:
    """One sentence for a route that is not ok."""
    if r.get("refused"):
        x = r["refused"][0]
        return (f"the DNS token on “{x['conn']}” was refused ({x['why']}) — "
                "it may be revoked or expired")
    if r.get("unreachable"):
        x = r["unreachable"][0]
        return f"the DNS provider “{x['conn']}” could not be reached ({x['why']})"
    if r.get("missing"):
        names = [m.removeprefix("_acme-challenge.") for m in r["missing"]]
        return ("no Edge & DNS connection holds a token for the zone of "
                + ", ".join(names[:3]))
    return "no Cloudflare or NS1 connection is set up on the Edge page"


def _conn(conn_id: str) -> dict:
    c = next((x for x in store.all_edge() if x.get("id") == conn_id), None)
    if not c:
        raise DNSWriteError("the Edge & DNS connection this certificate "
                            "renews through has been removed")
    return c


def publish(rt: dict, record: str, values: list[str]) -> list[dict]:
    """Write the TXT values; return references to exactly what was created."""
    c = _conn(rt["conn_id"])
    refs: list[dict] = []
    if c.get("type") == "cloudflare":
        for v in values:
            code, doc = _cf(c, f"/zones/{rt['zone_id']}/dns_records", "POST",
                            {"type": "TXT", "name": record, "content": v,
                             "ttl": TTL, "comment": MARK})
            if _cf_auth_refused(code, doc):
                raise DNSAuthError(edge._cf_why(doc, code))
            if code < 300 and doc.get("success") is not False:
                refs.append({"provider": "cloudflare", "conn_id": c["id"],
                             "zone_id": rt["zone_id"], "name": record,
                             "id": (doc.get("result") or {}).get("id", "")})
                continue
            codes = {int(e.get("code") or 0) for e in doc.get("errors") or []}
            if 81058 in codes:
                # "An identical record already exists": ours from a run a
                # restart interrupted, or somebody's by hand. Adopted for
                # deletion only when it carries our mark.
                refs += _cf_adopt(c, rt["zone_id"], record, v)
                continue
            raise DNSWriteError(f"Cloudflare would not add the record at "
                                f"{record}: {edge._cf_why(doc, code)}")
        return refs
    path = f"/zones/{rt['zone']}/{record}/TXT"
    code, doc = _ns1(c, path)
    if code == 401:
        raise DNSAuthError("the NS1 API key was refused")
    have = []
    if code == 200:
        for a in (doc or {}).get("answers") or []:
            have += [str(x) for x in (a.get("answer") or [])]
    want = have + [v for v in values if v not in have]
    body = {"zone": rt["zone"], "domain": record, "type": "TXT", "ttl": TTL,
            "answers": [{"answer": [v]} for v in want]}
    code2, doc2 = _ns1(c, path, "POST" if code == 200 else "PUT", body)
    if code2 == 401:
        raise DNSAuthError("the NS1 API key was refused")
    if code2 >= 300:
        raise DNSWriteError(f"NS1 would not write the record at {record}: "
                            f"HTTP {code2} {str(doc2)[:160]}")
    return [{"provider": "ns1", "conn_id": c["id"], "zone": rt["zone"],
             "name": record, "values": [v for v in values if v not in have]}]


def _cf_adopt(c: dict, zone_id: str, record: str, value: str) -> list[dict]:
    code, doc = _cf(c, f"/zones/{zone_id}/dns_records?type=TXT&name="
                    + urllib.parse.quote(record))
    out = []
    for r in (doc.get("result") or []) if code == 200 else []:
        if (str(r.get("content", "")).strip('"') == value
                and str(r.get("comment") or "").startswith(MARK)):
            out.append({"provider": "cloudflare", "conn_id": c["id"],
                        "zone_id": zone_id, "name": record, "id": r.get("id")})
    return out


def withdraw(refs: list[dict]) -> list[str]:
    """Remove what `publish` created. Returns the problems, never raises: a
    record left behind is untidy, and must not turn an issued certificate
    into a failed renewal."""
    problems = []
    for ref in refs or []:
        try:
            c = _conn(ref.get("conn_id", ""))
            if ref.get("provider") == "cloudflare":
                if not ref.get("id"):
                    continue
                code, doc = _cf(c, f"/zones/{ref['zone_id']}/dns_records/"
                                   f"{ref['id']}", "DELETE")
                if code >= 300 and code != 404:
                    problems.append(f"{ref['name']}: {edge._cf_why(doc, code)}")
                continue
            path = f"/zones/{ref['zone']}/{ref['name']}/TXT"
            code, doc = _ns1(c, path)
            if code == 404:
                continue
            left = []
            for a in (doc or {}).get("answers") or []:
                left += [str(x) for x in (a.get("answer") or [])
                         if str(x) not in (ref.get("values") or [])]
            if left:
                code, doc = _ns1(c, path, "POST", {
                    "zone": ref["zone"], "domain": ref["name"], "type": "TXT",
                    "answers": [{"answer": [v]} for v in left]})
            else:
                code, doc = _ns1(c, path, "DELETE")
            if code >= 300 and code != 404:
                problems.append(f"{ref['name']}: HTTP {code}")
        except Exception as e:                                # noqa: BLE001
            problems.append(f"{ref.get('name', '?')}: {e}")
    return problems
