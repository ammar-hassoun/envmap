"""Certificate authorities that are leaving the business or losing browser trust.

WHY A LIST IN THE CODE
    A CA exit or a browser distrust is announced once, with a date, and then
    every certificate that CA issued becomes somebody's problem on that date —
    usually discovered when a browser starts refusing a site. The radar already
    reads every certificate's issuer, so the missing piece is only "which
    issuers should worry me", and that is a short, slow-moving list. It lives
    here, versioned with the release, rather than fetched: an installation with
    no route to the internet must flag the same certificates as one with, and a
    list somebody else can change is a list that can be made to say nothing.

WHAT AN ENTRY MUST HAVE
    A date, one neutral sentence of what was announced, and a link to the
    announcement itself (the CA's own notice or the root program's). Nothing
    that is opinion, nothing that is a forecast. An entry without a primary
    source does not go in.

HOW A CERTIFICATE IS MATCHED
    By the ISSUER of the leaf — its organisation first, its common name second
    — against lower-case substrings. The organisation is the reliable half: an
    intermediate's common name is often generic ("Public Certification
    Authority - G2" is Chunghwa Telecom's), while its O names the operator.
    A match is a reason to look, not a verdict: the reason line says what was
    announced and the link lets the reader check it.

`cutoff` is the date after which newly issued certificates are affected, when
the announcement has one. A certificate issued on or before it is reported
too, but as "issued before the cutoff" — it is trusted until it expires, and
its renewal will not be.
"""
from __future__ import annotations

from datetime import date, datetime, timezone

# Each: key, label, the date it was announced, cutoff (or None), one line, the
# link, and the issuer substrings (organisation or common name, lower-case).
WATCH = (
    {"key": "emudhra-exit",
     "label": "eMudhra (emSign)",
     "announced": date(2026, 10, 22),
     "cutoff": None,
     "reason": "eMudhra announced on 22 October 2026 that it is leaving the "
               "public TLS certificate business; it says it will contact "
               "customers to replace their certificates",
     "link": "https://emudhra.com/en/press-release/"
             "emudhra-to-exit-global-ssl-tls-certificate-business",
     "match": ("emudhra", "emsign")},
    {"key": "chunghwa-distrust",
     "label": "Chunghwa Telecom",
     "announced": date(2025, 5, 30),
     "cutoff": date(2025, 7, 31),
     "reason": "Chrome 139 and later no longer trust TLS certificates from "
               "Chunghwa Telecom's roots issued after 31 July 2025",
     "link": "https://blog.google/security/"
             "sustaining-digital-certificate-security-chrome-root-store-changes/",
     "match": ("chunghwa telecom",)},
    {"key": "netlock-distrust",
     "label": "NetLock",
     "announced": date(2025, 5, 30),
     "cutoff": date(2025, 7, 31),
     "reason": "Chrome 139 and later no longer trust TLS certificates from "
               "NetLock's root issued after 31 July 2025",
     "link": "https://blog.google/security/"
             "sustaining-digital-certificate-security-chrome-root-store-changes/",
     "match": ("netlock",)},
    {"key": "entrust-distrust",
     "label": "Entrust",
     "announced": date(2024, 6, 27),
     "cutoff": date(2024, 11, 11),
     "reason": "Chrome and Firefox stopped trusting new TLS certificates from "
               "Entrust's own roots in November 2024",
     "link": "https://security.googleblog.com/2024/06/"
             "sustaining-digital-certificate-security.html",
     "match": ("entrust, inc", "entrust certification authority",
               "entrust ov tls issuing", "entrust ev tls issuing",
               "entrust dv tls issuing")},
)


def _day(value) -> date | None:
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, timezone.utc).date()
        except (OverflowError, OSError, ValueError):
            return None
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def match(issuer: str = "", org: str = "", issued=None) -> dict | None:
    """The watch-list entry this issuer falls under, decorated for a row.

    `issued` is the certificate's notBefore (epoch, date or ISO text), used
    only to say whether it falls after the entry's cutoff.
    """
    hay = f"{org or ''} \x1f {issuer or ''}".lower()
    if not hay.strip(" \x1f"):
        return None
    for e in WATCH:
        if not any(m in hay for m in e["match"]):
            continue
        when = _day(issued)
        before = bool(e["cutoff"] and when and when <= e["cutoff"])
        return {"key": e["key"], "label": e["label"], "link": e["link"],
                "announced": e["announced"].isoformat(),
                "reason": e["reason"]
                + (" — this one was issued before the cutoff, so it is "
                   "trusted until it expires, but its renewal will not be"
                   if before else ""),
                "before_cutoff": before}
    return None


def entries() -> list[dict]:
    """The list as the docs and the page print it, newest first."""
    return [{**e, "announced": e["announced"].isoformat(),
             "cutoff": e["cutoff"].isoformat() if e["cutoff"] else ""}
            for e in sorted(WATCH, key=lambda e: e["announced"], reverse=True)]
