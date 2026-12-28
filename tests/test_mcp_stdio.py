#!/usr/bin/env python3
"""The stdio bridge: `python -m app.mcp_stdio` against the real portal.

The app is started with Starlette's TestClient, as tests/test_mcp.py does, and
served on loopback so the bridge can run as the subprocess a stdio MCP client
starts. It checks the three replies that matter: initialize, tools/list and a
notification that gets 202 and no line on stdout; that an HTTP error comes back
as a JSON-RPC error carrying the portal's message; and that the token is never
printed, not even when the portal's error echoes it.

    ./.venv/bin/python tests/test_mcp_stdio.py
"""
from __future__ import annotations

import http.server
import json
import os
import pathlib
import shutil
import subprocess
import sys
import threading

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
os.environ["PORTAL_SCHEDULER"] = "0"
import _sandbox                                                # noqa: E402
os.environ["PORTAL_DATA_DIR"] = _sandbox.data_dir("mcp-stdio-")
if not shutil.which("kubectl") and not os.environ.get("PORTAL_KUBECTL"):
    stub = pathlib.Path(os.environ["PORTAL_DATA_DIR"]) / "kubectl"
    stub.write_text("#!/bin/sh\necho 'gitVersion: v1.34.1'\n")
    stub.chmod(0o755)
    os.environ["PORTAL_KUBECTL"] = str(stub)
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient                      # noqa: E402
from app import auth, db, main, mcp, mcp_stdio                  # noqa: E402

bad = 0


def check(what: str, cond: bool, detail: str = "") -> None:
    global bad
    if not cond:
        bad += 1
        print(f"  FAIL {what}" + (f"  [{detail}]" if detail else ""))


class Portal(http.server.BaseHTTPRequestHandler):
    client: TestClient | None = None
    seen: list = []
    statuses: list = []
    echo_token: str = ""

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        auth_header = self.headers.get("Authorization") or ""
        self.seen.append((self.path, auth_header))
        if self.echo_token:
            payload = json.dumps({"error": "upstream echoed Bearer "
                                           + self.echo_token}).encode()
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            self.statuses.append(500)
            return
        r = self.client.post(self.path, content=body,
                             headers={"Authorization": auth_header,
                                      "Content-Type": "application/json"})
        self.statuses.append(r.status_code)
        self.send_response(r.status_code)
        self.send_header("Content-Type",
                         r.headers.get("content-type", "application/json"))
        self.send_header("Content-Length", str(len(r.content)))
        self.end_headers()
        self.wfile.write(r.content)

    def log_message(self, *args):
        pass


def bridge(url: str, token: str, messages: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "ENVMAP_URL": url, "ENVMAP_TOKEN": token}
    return subprocess.run([sys.executable, "-m", "app.mcp_stdio"],
                          input=messages, capture_output=True, text=True,
                          cwd=ROOT, env=env, timeout=60)


def lines(out: str) -> list:
    return [json.loads(ln) for ln in out.splitlines() if ln.strip()]


def main_test() -> int:
    uid = auth.create_user("stdio@t.local", "N", "Stdio-Test-Password-42",
                           role="admin")
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret=?, disabled=0, "
           "email_verified=1 WHERE id=?", ("TESTSECRET", uid))
    mcp.save_config(enabled=True, allow_actions=False, row_limit=50,
                    token_days=90)
    secret, _row = mcp.mint(uid, "stdio bridge", 30)

    Portal.client = TestClient(main.app)
    Portal.client.__enter__()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Portal)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        print("initialize, a notification and tools/list over stdio")
        init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": mcp.LATEST, "capabilities": {},
                           "clientInfo": {"name": "stdio-test", "version": "1"}}}
        note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        listed = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
        messages = "\n".join(json.dumps(m) for m in (init, note, listed)) + "\n"
        got = bridge(url, secret, messages)
        check("the bridge exits cleanly", got.returncode == 0,
              got.stderr[:300])
        replies = lines(got.stdout)
        check("two replies on stdout: one per request with an id",
              len(replies) == 2 and not any("error" in r for r in replies),
              got.stdout[:300])
        check("initialize comes back from the portal",
              len(replies) > 0
              and replies[0]["id"] == 1
              and replies[0]["result"]["protocolVersion"] == mcp.LATEST
              and replies[0]["result"]["serverInfo"]["name"])
        check("tools/list comes back with the catalogue",
              len(replies) > 1
              and replies[1]["id"] == 2
              and len(replies[1]["result"]["tools"]) > 10)
        check("the notification got 202 and took no line on stdout",
              Portal.statuses == [200, 202, 200], str(Portal.statuses))
        check("every line was posted to /mcp with the bearer token",
              len(Portal.seen) == 3
              and all(p == "/mcp" and a == f"Bearer {secret}"
                      for p, a in Portal.seen))
        check("the token is nowhere in stdout or stderr",
              secret not in got.stdout and secret not in got.stderr)

        print("an HTTP error becomes a JSON-RPC error with the portal's message")
        wrong = secret + "x"
        Portal.seen.clear()
        Portal.statuses.clear()
        got = bridge(url, wrong, json.dumps(init) + "\n")
        err = lines(got.stdout)
        check(f"a bad token is a JSON-RPC error ({Portal.statuses})",
              len(err) == 1 and err[0]["id"] == 1
              and err[0]["error"]["code"] == mcp_stdio.HTTP_ERROR,
              got.stdout[:300])
        check("and it carries the portal's message",
              len(err) == 1 and "that token is not valid"
              in err[0]["error"]["message"], got.stdout[:300])
        check("the token is not printed in the error",
              wrong not in got.stdout and wrong not in got.stderr
              and secret not in got.stdout and secret not in got.stderr)

        print("even an error that echoes the token never prints it")
        Portal.echo_token = secret
        got = bridge(url, secret, json.dumps(init) + "\n")
        err = lines(got.stdout)
        check("the portal's message survives, redacted",
              len(err) == 1 and "upstream echoed" in err[0]["error"]["message"]
              and "[redacted]" in err[0]["error"]["message"],
              got.stdout[:300])
        check("the token is not in stdout or stderr",
              secret not in got.stdout and secret not in got.stderr,
              got.stdout + got.stderr[:300])
        Portal.echo_token = ""

        print("malformed input is a parse error")
        got = bridge(url, secret, "{not json\n")
        err = lines(got.stdout)
        check("invalid JSON is answered as a JSON-RPC parse error",
              len(err) == 1
              and err[0]["error"]["code"] == mcp_stdio.PARSE_ERROR,
              got.stdout[:300])
    finally:
        Portal.echo_token = ""
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        Portal.client.__exit__(None, None, None)

    print("\nFAILED" if bad else "\nOK")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main_test())
