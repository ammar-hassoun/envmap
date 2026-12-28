"""A stdio bridge for MCP clients that can only start stdio servers.

`python -m app.mcp_stdio` reads one JSON-RPC message per line from stdin, posts
it to ``$ENVMAP_URL/mcp`` with ``Authorization: Bearer $ENVMAP_TOKEN``, and
writes one line of JSON-RPC reply per request to stdout. Notifications carry no
``id``, get a 202 from the portal and produce no line on stdout. HTTP failures
come back as JSON-RPC errors carrying the portal's message, with the token
redacted from anything this process prints.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.parse

import httpx

from . import urlguard

PARSE_ERROR = -32700
HTTP_ERROR = -32000
TIMEOUT = 120.0


def _redact(text: str, token: str) -> str:
    if token:
        text = text.replace(token, "[redacted]")
        quoted = urllib.parse.quote(token, safe="")
        if quoted != token:
            text = text.replace(quoted, "[redacted]")
    return text


def _error(rid, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": rid,
            "error": {"code": code, "message": message}}


def _emit(obj, token: str) -> str:
    return _redact(json.dumps(obj, separators=(",", ":")), token)


def _portal_message(response: httpx.Response) -> str:
    try:
        data = response.json()
    except ValueError:
        data = None
    if isinstance(data, dict):
        err = data.get("error")
        message = err.get("message") if isinstance(err, dict) else err
        if not isinstance(message, str):
            message = data.get("message") or data.get("detail") or ""
        if isinstance(message, str) and message.strip():
            return message.strip()
    return (response.text or "").strip() or response.reason_phrase


def forward(client: httpx.Client, url: str, raw: str, token: str) -> str | None:
    try:
        msg = json.loads(raw)
    except ValueError:
        return _emit(_error(None, PARSE_ERROR, "invalid JSON"), token)
    rid = msg.get("id") if isinstance(msg, dict) else None
    try:
        response = client.post(url, content=raw.encode("utf-8"))
    except httpx.HTTPError as e:
        if rid is None:
            return None
        return _emit(_error(rid, HTTP_ERROR, f"MCP request failed: {e}"), token)
    if response.status_code == 202 or not response.content.strip():
        return None
    if response.status_code >= 400:
        if rid is None:
            return None
        message = _portal_message(response)[:1000]
        return _emit(_error(rid, HTTP_ERROR,
                            f"HTTP {response.status_code}: {message}"), token)
    try:
        reply = response.json()
    except ValueError:
        if rid is None:
            return None
        return _emit(_error(rid, HTTP_ERROR,
                            "invalid response from portal"), token)
    return _emit(reply, token)


def main() -> int:
    base = (os.environ.get("ENVMAP_URL") or "").strip()
    token = os.environ.get("ENVMAP_TOKEN") or ""
    if not base or not token:
        print("ENVMAP_URL and ENVMAP_TOKEN must be set", file=sys.stderr)
        return 2
    try:
        url = urlguard.check(base.rstrip("/") + "/mcp")
    except urlguard.BlockedURL as e:
        print(_redact(str(e), token), file=sys.stderr)
        return 2
    headers = {"Authorization": f"Bearer {token}",
               "Content-Type": "application/json",
               "Accept": "application/json"}
    with httpx.Client(headers=headers, timeout=TIMEOUT) as client:
        for line in sys.stdin:
            raw = line.strip()
            if not raw:
                continue
            out = forward(client, url, raw, token)
            if out is not None:
                sys.stdout.write(out + "\n")
                sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
