#!/usr/bin/env python3
"""A Jenkins build address from the browser never takes the token elsewhere.

The stage strip, the log window and the pipeline hall's log take the build's
address as `ref`, from the request, and send the connection's stored user and
API token with it. Up to 0.7.87 `ref` was used as it came, so
`/pipelines/3d/log.json?ref=https://anywhere/` handed the Jenkins token to
any host, for anyone who may read pipelines (SEC-38, 6 December 2026).

The HTTP layer is stubbed: every request is recorded with its headers, and
none may leave the connection's host.

    ./.venv/bin/python tests/test_jenkins_ref.py
"""
from __future__ import annotations

import os
import pathlib
import sys
import urllib.parse

import _sandbox                                                # noqa: E402
os.environ["PORTAL_DATA_DIR"] = _sandbox.data_dir("jenkins-ref-")
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from app import ci                                              # noqa: E402

bad = 0


def check(what: str, cond: bool) -> None:
    global bad
    if not cond:
        bad += 1
        print(f"  FAIL {what}")


CONN = {"id": "ci-0000test", "type": "jenkins", "name": "Jenkins",
        "base_url": "https://ci.example.internal/jenkins", "username": "svc",
        "token": "SECRET-TOKEN"}
HOME = "ci.example.internal"
sent: list[tuple[str, dict]] = []
# what the stubbed Jenkins answers for a build's stages; a test may change it
DESCRIBE = {"stages": [{"name": "build", "status": "FAILED", "durationMillis": 10,
                        "_links": {"self": {"href": "/jenkins/job/api/12/execution/node/6/wfapi/"}}}]}


def fake_get(url, headers, verify=True, *a, **kw):
    sent.append((url, dict(headers or {})))
    if url.endswith("/wfapi/describe"):
        return DESCRIBE
    return {"stageFlowNodes": []}


def fake_get_text(url, headers, verify=True, *a, **kw):
    sent.append((url, dict(headers or {})))
    return "line one\nERROR: it broke\n"


def hosts() -> set:
    return {urllib.parse.urlsplit(u).netloc.lower() for u, _ in sent}


def main() -> int:
    global DESCRIBE
    ci._get, ci._get_text = fake_get, fake_get_text

    hostile = ["https://attacker.example/steal", "http://attacker.example:8080/job/x/1/",
               "//attacker.example/job/x/1/", f"https://{HOME}@attacker.example/job/x/1/",
               "https://169.254.169.254/latest/meta-data/"]
    for i, ref in enumerate(hostile):
        sent.clear()
        got = ci.log(CONN, ref, refresh=True)
        check(f"the log of {ref!r} is read from the connection's own host only ({hosts()})",
              hosts() <= {HOME})
        check(f"and the token went nowhere else ({ref!r})",
              not any(urllib.parse.urlsplit(u).netloc.lower() != HOME for u, h in sent if h))
        sent.clear()
        ci.stages(CONN, ref + f"#{i}", refresh=True)
        check(f"the stages of {ref!r} are read from the connection's own host only ({hosts()})",
              hosts() <= {HOME})
        jobs = ci.run_jobs(CONN, ref)
        check(f"the console link offered for {ref!r} is on the connection's host ({jobs})",
              all(urllib.parse.urlsplit(j["url"]).netloc == HOME for j in jobs))

    # a genuine build address is used as it is
    sent.clear()
    ref = f"https://{HOME}/jenkins/job/api/12/"
    got = ci.log(CONN, ref, refresh=True)
    check(f"a genuine build's log is read from its own console ({sent})",
          [u for u, _ in sent] == [f"https://{HOME}/jenkins/job/api/12/consoleText"]
          and "it broke" in " ".join(got.get("lines") or []))
    sent.clear()
    ci.stages(CONN, ref, refresh=True)
    check(f"a genuine build's stages and its failed stage's steps are read where they are ({sent})",
          [u for u, _ in sent] == [f"https://{HOME}/jenkins/job/api/12/wfapi/describe",
                                   f"https://{HOME}/jenkins/job/api/12/execution/node/6/wfapi/describe"])

    # the failed stage's link is Jenkins' own answer: it is put on the same host too
    DESCRIBE = {"stages": [{"name": "build", "status": "FAILED", "durationMillis": 10,
                            "_links": {"self": {"href": "https://attacker.example/node/6/wfapi/"}}}]}
    sent.clear()
    ci.stages(CONN, ref + "#2", refresh=True)
    check(f"a stage link that names another host is read on the connection's host ({hosts()})",
          hosts() <= {HOME})

    # a connection with no address of its own reads nothing
    sent.clear()
    got = ci.log({**CONN, "base_url": ""}, "https://attacker.example/x", refresh=True)
    check(f"a connection with no address sends nothing ({sent})", not sent and got.get("note"))

    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    raise SystemExit(1 if main() else 0)
