"""Coming from Boundary: turn Boundary's own JSON into Privileged Access targets.

WHY THIS EXISTS
    HashiCorp archived Boundary Community Edition (the repository's README
    says so, dated 8 October 2026), so the people running it get no more
    security fixes. Their catalogue of targets is the part worth carrying:
    re-typing two hundred hosts is the reason nobody moves.

WHAT IT READS, AND WHY NOTHING LIVE
    The output of the Boundary CLI with `-format json`: `targets list
    -recursive`, and where targets use host sets, `host-sets list` and
    `hosts list` (plus `host-catalogs list` and `scopes list`, which only add
    names). No connection to a Boundary controller: that would mean holding a
    Boundary token here for a one-off move, and the files say everything the
    import needs. Several outputs may be pasted one after another or chosen as
    several files; each item is sorted by its id prefix (ttcp_, hsst_, hst_,
    ...), which is how Boundary itself names them.

WHAT IT NEVER CARRIES
    Secrets. Credential stores, libraries and credentials are recognised only
    to be counted and dropped, and a target's credential-source ids are counted
    and dropped too. Every imported target arrives with no credential and says
    so in its notes. A Boundary credential is a Vault path or a sealed blob the
    file does not contain anyway; pretending to map it would invent trust.

PREVIEW, THEN IMPORT, AND THE PLAN IS MADE TWICE
    `plan()` is pure: what would be created, what is a duplicate of a target
    already here (same address, port and protocol, the way a credential's
    destination is compared in `pam.destination`), and what is skipped with
    the reason. The import re-plans from the same JSON rather than trusting
    the preview's rows, so a target added in between is a duplicate then too.

THE CONTENT IS UNTRUSTED
    It is a file somebody uploaded. Names are cut to EnvMap's name shape,
    addresses must pass the same check a typed target does, everything is
    rendered escaped by the template, and the whole thing is size-capped
    before it is parsed.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from . import pam

MAX_BYTES = 2 * 1024 * 1024      # what one import will read, all documents together
MAX_ROWS = 500                   # targets one import may create
DESC_MAX = 300

# Boundary's own id prefixes (see the "IDs" notes in its domain model docs).
# A prefix decides what a thing IS, because the CLI's list output carries no
# kind field of its own and the `type` words overlap (`static` is a catalog, a
# host and a host set all at once).
TARGET_PREFIXES = ("ttcp_", "tssh_", "trdp_")
HOST_PREFIXES = ("hst_", "hplg_")
HOST_SET_PREFIXES = ("hsst_", "hsplg_")
CATALOG_PREFIXES = ("hcst_", "hcplg_")
SCOPE_PREFIXES = ("o_", "p_")
# Credential material: recognised so it can be named in the preview as
# dropped, never parsed further. cs = credential store, cl = library,
# cred = credential.
CREDENTIAL_PREFIXES = ("csst_", "csvlt_", "clvlt_", "clvsclt_", "credup_",
                       "credspk_", "credjson_", "credupd_", "cred_", "cs_", "cl_")

# A TCP target is a port, not a protocol. These are the ports whose protocol
# EnvMap can name with confidence; anything else is skipped with the reason
# rather than guessed, because a guessed protocol is a broken session later.
TCP_PORTS = {22: "ssh", 3389: "rdp", 5900: "vnc", 5432: "postgres",
             3306: "mysql", 443: "https", 80: "http"}
NATIVE = {"ssh": "ssh", "rdp": "rdp"}


class Refused(ValueError):
    """The upload cannot be read at all, with the reason in words."""


def _s(v, cap: int = 200) -> str:
    return v.strip()[:cap] if isinstance(v, str) else ""


def documents(text: str) -> list:
    """Every JSON value in `text`, one after another -- so the outputs of
    several commands pasted into one box read as several documents."""
    if len(text.encode("utf-8", "replace")) > MAX_BYTES:
        raise Refused(f"that is more than {MAX_BYTES // (1024 * 1024)} MB of "
                      "JSON — import a project at a time")
    dec, i, out = json.JSONDecoder(), 0, []
    n = len(text)
    while True:
        while i < n and text[i] in " \t\r\n,":
            i += 1
        if i >= n:
            break
        try:
            val, i = dec.raw_decode(text, i)
        except ValueError as e:
            line = text.count("\n", 0, getattr(e, "pos", i)) + 1
            raise Refused(f"that is not JSON Boundary wrote (line {line}: "
                          f"{getattr(e, 'msg', 'unreadable')}) — paste the "
                          "output of a `-format json` command") from None
        out.append(val)
    if not out:
        raise Refused("nothing to import — choose a file or paste the JSON")
    return out


def _items(doc) -> list:
    """The resources in one document, whatever shape the CLI printed: a bare
    array (older releases), {"items": [...]} or {"item": {...}} (with or
    without "status_code"), one resource, or a bundle keyed by kind."""
    if isinstance(doc, list):
        return [x for x in doc if isinstance(x, dict)]
    if not isinstance(doc, dict):
        return []
    if isinstance(doc.get("items"), list):
        return [x for x in doc["items"] if isinstance(x, dict)]
    if isinstance(doc.get("item"), dict):
        return [doc["item"]]
    if isinstance(doc.get("id"), str):
        return [doc]
    got = []
    for k in ("targets", "hosts", "host_sets", "host_catalogs", "scopes"):
        if isinstance(doc.get(k), list):
            got += [x for x in doc[k] if isinstance(x, dict)]
    return got


def sort_items(docs: list) -> dict:
    """Every item, sorted into Boundary's kinds by id prefix."""
    kinds = {"targets": [], "hosts": {}, "host_sets": {}, "catalogs": {},
             "scopes": {}, "credentials": 0, "unknown": 0}
    for doc in docs:
        if isinstance(doc, dict) and isinstance(doc.get("credential_items"), int):
            # compact()'s own count of the credential things it left out
            kinds["credentials"] += max(0, min(doc["credential_items"], 100000))
        for it in _items(doc):
            iid = _s(it.get("id"), 120)
            if iid.startswith(TARGET_PREFIXES) or (
                    iid.startswith("t") and "_" in iid
                    and ("host_source_ids" in it or "session_max_seconds" in it)):
                kinds["targets"].append(it)
            elif iid.startswith(HOST_SET_PREFIXES):
                kinds["host_sets"][iid] = it
            elif iid.startswith(HOST_PREFIXES):
                kinds["hosts"][iid] = it
            elif iid.startswith(CATALOG_PREFIXES):
                kinds["catalogs"][iid] = it
            elif iid.startswith(SCOPE_PREFIXES) or iid == "global":
                kinds["scopes"][iid] = it
            elif iid.startswith(CREDENTIAL_PREFIXES):
                kinds["credentials"] += 1
            else:
                kinds["unknown"] += 1
    return kinds


def clean_name(raw: str, fallback: str) -> str:
    """A Boundary name cut to EnvMap's name shape (pam.NAME_OK)."""
    s = re.sub(r"[^A-Za-z0-9 ._-]+", "-", raw or "").strip(" .-_")
    s = re.sub(r"-{2,}", "-", s)[:63].rstrip(" .-_")
    if not s or not pam.NAME_OK.match(s):
        s = re.sub(r"[^A-Za-z0-9._-]+", "-", fallback or "boundary")[:63]
    return s


def _tag(v: str) -> str:
    return re.sub(r"[^A-Za-z0-9 ._:/-]+", "-", v or "").strip()[:60]


def _port(v) -> int:
    try:
        p = int(v)
    except (TypeError, ValueError):
        return 0
    return p if 1 <= p <= 65535 else 0


def _scope_words(t: dict, scopes: dict) -> tuple:
    """(org, project) names for a target: from its own scope object, then
    from a `scopes list` output if one was included, else the ids."""
    sc = t.get("scope") if isinstance(t.get("scope"), dict) else {}
    pid = _s(t.get("scope_id"), 80) or _s(sc.get("id"), 80)
    pname = _s(sc.get("name"), 80) or _s((scopes.get(pid) or {}).get("name"), 80) or pid
    oid = (_s(sc.get("parent_scope_id"), 80)
           or _s((scopes.get(pid) or {}).get("scope_id"), 80))
    oname = _s((scopes.get(oid) or {}).get("name"), 80) or oid
    return oname, pname


def _protocol(t: dict) -> tuple:
    """(protocol, port, note) for a target, or ("", 0, reason) to skip it."""
    kind = _s(t.get("type"), 20).lower()
    attrs = t.get("attributes") if isinstance(t.get("attributes"), dict) else {}
    port = _port(attrs.get("default_port"))
    if kind in NATIVE:
        proto = NATIVE[kind]
        return proto, port or pam.PROTOCOLS[proto]["port"], ""
    if kind == "tcp":
        if not port:
            return "", 0, "a TCP target with no default port — nothing says what to connect to"
        if port not in TCP_PORTS:
            return "", 0, (f"a TCP target on port {port} — EnvMap catalogues SSH, "
                           "RDP, VNC, web and database targets, not raw TCP tunnels")
        proto = TCP_PORTS[port]
        return proto, port, f"TCP on port {port}, read as {pam.PROTOCOLS[proto]['label']}"
    return "", 0, (f"a target of type “{kind or 'none'}” — this import "
                   "understands tcp, ssh and rdp targets")


def _sources(t: dict) -> list:
    ids = t.get("host_source_ids")
    if not isinstance(ids, list):
        ids = [hs.get("id") for hs in (t.get("host_sources") or [])
               if isinstance(hs, dict)]
    return [_s(i, 80) for i in ids if _s(i, 80)]


def _cred_count(t: dict) -> int:
    n = 0
    for k in ("brokered_credential_source_ids",
              "injected_application_credential_source_ids"):
        if isinstance(t.get(k), list):
            n += len(t[k])
    return n


def _hosts_of(hsid: str, kinds: dict) -> tuple:
    """(hosts, reason): the static hosts behind one host set, or why not."""
    hs = kinds["host_sets"].get(hsid)
    if hsid.startswith("hsplg_") or (hs and _s(hs.get("type"), 20) == "plugin"):
        plug = _s(((hs or {}).get("plugin") or {}).get("name"), 40) if hs else ""
        return [], (f"host set {hsid} is dynamic{' (' + plug + ')' if plug else ''} — "
                    "its hosts are found at connect time, and EnvMap needs fixed addresses")
    ids = []
    if hs and isinstance(hs.get("host_ids"), list):
        ids = [_s(h, 80) for h in hs["host_ids"] if _s(h, 80)]
    # A host set's list output may leave host_ids out; the hosts' own
    # host_set_ids say the same thing from the other side.
    for hid, h in kinds["hosts"].items():
        if hid not in ids and hsid in (h.get("host_set_ids") or []):
            ids.append(hid)
    if not hs and not ids:
        return [], (f"host set {hsid} is not in the upload — add the output of "
                    "`boundary host-sets list` and `boundary hosts list` for its catalog")
    if not ids:
        return [], f"host set {hsid} has no hosts"
    return [(hid, kinds["hosts"].get(hid)) for hid in ids], ""


def plan(text: str, existing: list | None = None) -> dict:
    """What an import of `text` would do. Pure: nothing is written."""
    kinds = sort_items(documents(text))
    if existing is None:
        existing = pam.targets()
    have_dest = {pam.destination({"address": e.get("address"), "port": e.get("port"),
                                  "protocol": e.get("protocol")}): e
                 for e in existing}
    have_names = {(e.get("name") or "").lower() for e in existing}
    rows, seen_dest, taken = [], {}, set(have_names)

    def add(row: dict) -> None:
        rows.append(row)

    for t in kinds["targets"]:
        tid = _s(t.get("id"), 80)
        tname = _s(t.get("name"), 120) or tid
        org, proj = _scope_words(t, kinds["scopes"])
        creds = _cred_count(t)
        base = {"source_id": tid, "source_name": tname,
                "boundary_type": _s(t.get("type"), 20) or "?",
                "scope": " / ".join(x for x in (org, proj) if x), "creds": creds,
                "description": _s(t.get("description"), DESC_MAX)}
        proto, port, why = _protocol(t)
        if not proto:
            add({**base, "key": tid, "action": "skip", "reason": why}); continue
        attrs = t.get("attributes") if isinstance(t.get("attributes"), dict) else {}
        address = _s(t.get("address"), 260) or _s(attrs.get("address"), 260)
        places = []                 # (key, host_id, host_name, address)
        if address:
            places.append((tid, "", "", address))
        else:
            srcs = _sources(t)
            if not srcs:
                add({**base, "key": tid, "action": "skip",
                     "reason": "no address and no host set — nothing to connect to"})
                continue
            for hsid in srcs:
                hosts, hwhy = _hosts_of(hsid, kinds)
                if hwhy:
                    add({**base, "key": f"{tid}/{hsid}", "action": "skip",
                         "reason": hwhy})
                    continue
                for hid, h in hosts:
                    if not h:
                        add({**base, "key": f"{tid}/{hid}", "action": "skip",
                             "reason": f"host {hid} is in host set {hsid} but not in "
                                       "the upload — add `boundary hosts list` for its catalog"})
                        continue
                    ha = h.get("attributes") if isinstance(h.get("attributes"), dict) else {}
                    places.append((f"{tid}/{hid}", hid, _s(h.get("name"), 80),
                                   _s(ha.get("address"), 260)))
        many = len(places) > 1
        for key, hid, hname, addr in places:
            row = {**base, "key": key, "host_id": hid, "protocol": proto,
                   "port": port, "address": addr, "note": why,
                   "proto_label": pam.PROTOCOLS[proto]["label"]}
            if not addr or not pam.ADDR_OK.match(addr):
                add({**row, "action": "skip",
                     "reason": "no address" if not addr else
                     "the address is not one EnvMap reaches safely — a host name or IP, no spaces or flags"})
                continue
            want = clean_name(f"{tname} {hname or hid}" if many else tname, tid)
            dest = pam.destination({"address": addr, "port": port, "protocol": proto})
            if dest in have_dest:
                d = have_dest[dest]
                add({**row, "name": want, "action": "duplicate",
                     "reason": f"already here as “{d.get('name', '')}”",
                     "dup_id": d.get("id", "")})
                continue
            if dest in seen_dest:
                add({**row, "name": want, "action": "duplicate",
                     "reason": f"the same address as {seen_dest[dest]} in this upload"})
                continue
            name, n = want, 2
            while name.lower() in taken:
                sfx = f" {n}"
                name = want[:63 - len(sfx)].rstrip() + sfx
                n += 1
            renamed = name != want
            taken.add(name.lower())
            seen_dest[dest] = key
            add({**row, "name": name, "action": "create",
                 "reason": ("renamed — the name was already in use" if renamed else ""),
                 # TWO TAGS, not one per scope level: the catalogue prints
                 # tags under the name, and three long ones made every
                 # imported row four lines tall.
                 "tags": "boundary" + (
                     f", boundary:{'/'.join(_tag(x) for x in (org, proj) if x)}"
                     if (org or proj) else "")})
    creates = [r for r in rows if r["action"] == "create"]
    return {"rows": rows,
            "create": len(creates), "over_cap": max(0, len(creates) - MAX_ROWS),
            "duplicate": sum(1 for r in rows if r["action"] == "duplicate"),
            "skip": sum(1 for r in rows if r["action"] == "skip"),
            "targets_read": len(kinds["targets"]),
            "hosts_read": len(kinds["hosts"]), "host_sets_read": len(kinds["host_sets"]),
            "credentials_dropped": kinds["credentials"]
            + sum(_cred_count(t) for t in kinds["targets"]),
            "unknown": kinds["unknown"]}


def compact(text: str) -> str:
    """The upload cut down to what `plan` reads, for the preview's hidden
    field: the import re-plans from this, so the page never carries the
    credential-source lists or anything else the import does not use back
    and forth."""
    kinds = sort_items(documents(text))
    keep_t = ("id", "name", "description", "type", "scope_id", "scope",
              "address", "attributes", "host_source_ids", "host_sources")
    targets = []
    for t in kinds["targets"]:
        c = {k: t[k] for k in keep_t if k in t}
        n = _cred_count(t)
        if n:
            # The count survives so the notes can say what was dropped; the
            # ids do not.
            c["brokered_credential_source_ids"] = ["dropped"] * n
        if isinstance(c.get("attributes"), dict):
            c["attributes"] = {k: v for k, v in c["attributes"].items()
                               if k in ("default_port", "address")}
        targets.append(c)
    return json.dumps({
        "credential_items": kinds["credentials"],
        "targets": targets,
        "hosts": [{k: h[k] for k in ("id", "name", "type", "attributes",
                                     "host_set_ids") if k in h}
                  for h in kinds["hosts"].values()],
        "host_sets": [{k: h[k] for k in ("id", "name", "type", "plugin",
                                         "host_ids") if k in h}
                      for h in kinds["host_sets"].values()],
        "scopes": [{k: s[k] for k in ("id", "name", "scope_id") if k in s}
                   for s in kinds["scopes"].values()]},
        separators=(",", ":"))


def _notes(row: dict, when: str) -> str:
    bits = [f"Imported from HashiCorp Boundary on {when}: {row['boundary_type']} "
            f"target {row['source_id']} (“{row['source_name']}”)"]
    if row.get("scope"):
        bits.append(f"scope {row['scope']}")
    if row.get("host_id"):
        bits.append(f"host {row['host_id']}")
    text = ", ".join(bits) + "."
    if row.get("note"):
        text += f" {row['note']}."
    text += (" No credential was imported"
             + (f" (Boundary had {row['creds']} credential source"
                f"{'s' if row['creds'] != 1 else ''} for it)" if row.get("creds") else "")
             + " — add one on this page before the first session.")
    if row.get("description"):
        text += f" Boundary description: {row['description']}"
    return text[:1200]


def run(text: str, picks, fields: dict, who: str) -> dict:
    """Create the picked rows of a fresh plan. Each target is saved through
    `pam.save_target`, the same door the form uses, with no credential.
    Returns what was created and what was refused, per row."""
    # Placement is checked before anything is written: a bad project refuses
    # the whole import rather than half of it.
    pid, rgid = pam.place_of(fields)
    env = pam.env_norm(fields.get("env"))
    picked = set(picks or [])
    p = plan(text)
    created, failed = [], []
    when = datetime.now(timezone.utc).strftime("%-d %B %Y")
    for row in p["rows"]:
        if row["action"] != "create" or row["key"] not in picked:
            continue
        if len(created) >= MAX_ROWS:
            failed.append({**row, "reason": f"over the {MAX_ROWS}-target limit for one import"})
            continue
        try:
            tid = pam.save_target("", {
                "name": row["name"], "protocol": row["protocol"],
                "address": row["address"], "port": str(row["port"]),
                "pid": pid, "rgid": rgid, "env": env, "tags": row["tags"],
                "auth_kind": "none", "notes": _notes(row, when)}, who)
        except pam.Refused as e:
            failed.append({**row, "reason": str(e)})
            continue
        created.append({**row, "id": tid})
    return {"created": created, "failed": failed, "plan": p}
