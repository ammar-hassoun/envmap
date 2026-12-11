"""Fake DNS for certificate renewal tests: a provider API and a nameserver.

Two halves, sharing one dict of what "the internet" serves (`served`, name ->
set of TXT values), which is also what the fake CA in test_certs reads when it
validates:

* `start_api()` — Cloudflare's v4 and NS1's v1 record endpoints, speaking the
  shapes they really answer with, including the refusals: a revoked token is a
  401 with error 1000, an expired one a 403 with error 9109 (Cloudflare reports
  expiry as an authentication failure, not as a scope problem), and a token
  that cannot see a zone simply gets an empty zone list back.
* `start_udp()` — a nameserver on a high port that answers TXT from `served`,
  and the root NS question the portal uses to probe a resolver. The portal is
  pointed at it with PORTAL_DNS_RESOLVERS=127.0.0.1:<port>.
"""
from __future__ import annotations

import http.server
import json
import os
import re
import socket
import socketserver
import struct
import threading
import urllib.parse


class World:
    def __init__(self, served: dict | None = None) -> None:
        self.served = served if served is not None else {}
        self.zones: dict[str, str] = {}            # name -> id (Cloudflare)
        self.ns1_zones: set[str] = set()
        self.records: dict[str, dict] = {}         # id -> record
        self.ns1_records: dict[tuple, list] = {}   # (zone, domain) -> values
        self.token = "cf-test-token"
        self.ns1_key = "ns1-test-key"
        self.token_state = "active"                # active | revoked | expired
        self.calls: list[str] = []
        self.lock = threading.Lock()

    def _serve(self, name: str, value: str, on: bool) -> None:
        got = self.served.setdefault(name, set())
        (got.add if on else got.discard)(value)


def _cf_err(code: int, msg: str) -> dict:
    return {"success": False, "errors": [{"code": code, "message": msg}],
            "messages": [], "result": None}


def _ok(result) -> dict:
    return {"success": True, "errors": [], "messages": [], "result": result}


class APIHandler(http.server.BaseHTTPRequestHandler):
    world: World = None                                        # set per server

    def log_message(self, *a):                                 # noqa: D102
        pass

    def _send(self, code: int, doc) -> None:
        body = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}") if n else {}

    def do_GET(self):                                          # noqa: N802
        self._route("GET")

    def do_POST(self):                                         # noqa: N802
        self._route("POST")

    def do_PUT(self):                                          # noqa: N802
        self._route("PUT")

    def do_DELETE(self):                                       # noqa: N802
        self._route("DELETE")

    def _route(self, method: str) -> None:
        w = self.world
        w.calls.append(f"{method} {self.path}")
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path.startswith("/client/v4"):
            return self._cloudflare(method, u.path[len("/client/v4"):], q)
        if u.path.startswith("/v1"):
            return self._ns1(method, u.path[len("/v1"):])
        return self._send(404, {})

    # ---- Cloudflare ----
    def _cloudflare(self, method: str, path: str, q: dict) -> None:
        w = self.world
        auth = self.headers.get("Authorization", "")
        if auth != f"Bearer {w.token}" or w.token_state == "revoked":
            return self._send(401, _cf_err(1000, "Invalid API Token"))
        if w.token_state == "expired":
            return self._send(403, _cf_err(9109, "Invalid access token"))
        with w.lock:
            if path == "/user/tokens/verify":
                return self._send(200, _ok({"status": "active"}))
            if path == "/zones" and method == "GET":
                rows = [{"id": i, "name": n, "status": "active",
                         "paused": False, "type": "full",
                         "plan": {"name": "Free"},
                         "name_servers": ["ns1.example.net"],
                         "modified_on": "2026-11-01T00:00:00Z"}
                        for n, i in w.zones.items()
                        if not q.get("name") or q["name"] == n]
                return self._send(200, {**_ok(rows), "result_info": {
                    "total_count": len(rows)}})
            m = re.match(r"^/zones/([^/]+)/dns_records(?:/([^/]+))?$", path)
            if m and m.group(1) in w.zones.values():
                zid, rid = m.group(1), m.group(2)
                if method == "GET" and not rid:
                    rows = [dict(r, id=k) for k, r in w.records.items()
                            if r["zone_id"] == zid
                            and (not q.get("name") or r["name"] == q["name"])
                            and (not q.get("type") or r["type"] == q["type"])]
                    return self._send(200, {**_ok(rows), "result_info": {
                        "total_count": len(rows)}})
                if method == "POST" and not rid:
                    b = self._body()
                    for r in w.records.values():
                        if (r["zone_id"], r["type"], r["name"], r["content"]) \
                                == (zid, b.get("type"), b.get("name"),
                                    b.get("content")):
                            return self._send(400, _cf_err(
                                81058, "An identical record already exists."))
                    k = os.urandom(8).hex()
                    w.records[k] = {"zone_id": zid, "type": b.get("type"),
                                    "name": b.get("name"),
                                    "content": b.get("content"),
                                    "ttl": b.get("ttl"),
                                    "comment": b.get("comment", "")}
                    if b.get("type") == "TXT":
                        w._serve(b["name"], b["content"], True)
                    return self._send(200, _ok(dict(w.records[k], id=k)))
                if method == "DELETE" and rid:
                    r = w.records.pop(rid, None)
                    if not r:
                        return self._send(404, _cf_err(81044,
                                                       "Record not found"))
                    if r["type"] == "TXT":
                        w._serve(r["name"], r["content"], False)
                    return self._send(200, _ok({"id": rid}))
            if re.match(r"^/zones/[^/]+/", path):
                # the inventory's other reads: settings, packs, cache
                return self._send(200, _ok([]))
        return self._send(404, _cf_err(7003, "Could not route"))

    # ---- NS1 ----
    def _ns1(self, method: str, path: str) -> None:
        w = self.world
        if self.headers.get("X-NSONE-Key") != w.ns1_key \
                or w.token_state != "active":
            return self._send(401, {"message": "Unauthorized"})
        with w.lock:
            if path == "/zones" and method == "GET":
                return self._send(200, [{"zone": z, "records": 0, "ttl": 3600}
                                        for z in sorted(w.ns1_zones)])
            m = re.match(r"^/zones/([^/]+)$", path)
            if m and method == "GET":
                if m.group(1) in w.ns1_zones:
                    return self._send(200, {"zone": m.group(1)})
                return self._send(404, {"message": "zone not found"})
            m = re.match(r"^/zones/([^/]+)/([^/]+)/TXT$", path)
            if m and m.group(1) in w.ns1_zones:
                key = (m.group(1), m.group(2))
                if method == "GET":
                    if key not in w.ns1_records:
                        return self._send(404, {"message": "record not found"})
                    return self._send(200, {"answers": [
                        {"answer": [v]} for v in w.ns1_records[key]]})
                if method in ("PUT", "POST"):
                    if method == "PUT" and key in w.ns1_records:
                        return self._send(400, {"message":
                                                "record already exists"})
                    if method == "POST" and key not in w.ns1_records:
                        return self._send(404, {"message": "record not found"})
                    vals = [a["answer"][0] for a in
                            self._body().get("answers") or []]
                    for v in w.ns1_records.get(key, []):
                        w._serve(key[1], v, False)
                    w.ns1_records[key] = vals
                    for v in vals:
                        w._serve(key[1], v, True)
                    return self._send(200, {"domain": key[1]})
                if method == "DELETE":
                    for v in w.ns1_records.pop(key, []):
                        w._serve(key[1], v, False)
                    return self._send(200, {})
        return self._send(404, {"message": "not found"})


def start_api(world: World, port: int = 0) -> str:
    """Serve the fake APIs; return the base URL."""
    handler = type("H", (APIHandler,), {"world": world})
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{srv.server_address[1]}"


# ── a nameserver on a high port ─────────────────────────────────
def _name(buf: bytes, pos: int) -> tuple[str, int]:
    out = []
    while buf[pos]:
        n = buf[pos]
        out.append(buf[pos + 1:pos + 1 + n].decode())
        pos += 1 + n
    return ".".join(out), pos + 1


def answer(world: World, packet: bytes) -> bytes:
    qid, _flags, qd = struct.unpack(">HHH", packet[:6])
    name, end = _name(packet, 12)
    qtype = struct.unpack(">H", packet[end:end + 2])[0]
    question = packet[12:end + 4]
    rrs = b""
    count = 0
    if qtype == 16:
        for v in sorted(world.served.get(name.lower(), set())):
            raw = v.encode()
            rdata = bytes([len(raw)]) + raw
            rrs += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 5, len(rdata)) \
                + rdata
            count += 1
    elif qtype == 2 and not name:
        rdata = b"\x01a\x0croot-servers\x03net\x00"
        rrs += b"\xc0\x0c" + struct.pack(">HHIH", 2, 1, 60, len(rdata)) + rdata
        count = 1
    head = struct.pack(">HHHHHH", qid, 0x8180, 1, count, 0, 0)
    return head + question + rrs


def start_udp(world: World, port: int = 0) -> int:
    class H(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            try:
                sock.sendto(answer(world, data), self.client_address)
            except Exception:                                  # noqa: BLE001
                pass

    srv = socketserver.ThreadingUDPServer(("127.0.0.1", port), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
