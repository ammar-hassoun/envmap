#!/usr/bin/env python3
"""The pipeline city: a bridge from the city to a building for every CI system,
and inside each one every pipeline drawn as a pod is, with a soul.

WHY THIS EXISTS
    Asked for on 22 November 2026: "a bridge to another city for pipelines,
    where I can do the same thing I can do in the cluster: a building for
    Jenkins, and inside it all the pipelines in a design that looks like
    pipelines: the stages, the failing one, why it is failing, the working
    one, who manages each pipeline, and all pipelines should have a soul, the
    same as the pods", and the doctor to come to them as it comes to a pod.

    What is pinned here, each because it is the way such a thing goes wrong:
    the hall answers in the 3D view's contract with the Pipelines page's own
    figures and never a healthy-looking empty hall for a CI system that did
    not answer; its stages are read worst first, bounded; every door into it
    (page, JSON, log, doctor, MCP, the read verb) keeps the Pipelines page's
    gates, the area and then the connection's project; and the scripts carry
    the pipeline's own card, words and way back out.

    ./.venv/bin/python tests/test_pipeline_city.py
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
os.environ["PORTAL_SCHEDULER"] = "0"
import _sandbox                                                # noqa: E402
os.environ["PORTAL_DATA_DIR"] = _sandbox.data_dir("pipecity-test-")
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import (actions, auth, ci, city, db, doctor, doctor_brief, main, mcp,  # noqa: E402
                 pipescene, rbac, store)

bad = 0
PW = "Pipeline-City-42"


def check(what: str, cond) -> None:
    global bad
    if not cond:
        bad += 1
        print(f"  FAIL {what}")
    else:
        print(f"  ok   {what}")


def job(name, status, folder="", health=100, ref=None):
    return {"name": name, "status": status, "folder": folder, "health": health, "number": 7,
            "branch": "main", "started": "2 min ago", "duration": "1m", "url": "", "views": [],
            "last_success": {"when": "1 h ago", "number": 6}, "last_failure": {}, "author": "sam",
            "ref": f"ref:{name}" if ref is None else ref}


JOBS = {"Storefront CI": [job("api", "failed", "pay"), job("ledger", "success", "pay", health=20),
                          job("web", "running", "shop"), job("old", "success", "shop")],
        "Warehouse CI": [job("api", "failed", "stock")]}
STAGES = {"ref:api": {"stages": [{"name": "Checkout", "status": "success"},
                                 {"name": "Unit tests", "status": "failed", "steps": [{"name": "npm test", "status": "failed"}]},
                                 {"name": "Deploy", "status": "skipped"}],
                      "failed": {"stage": "Unit tests", "step": "npm test"}, "note": ""},
          "ref:web": {"stages": [{"name": "Checkout", "status": "success"}, {"name": "Build", "status": "running"}],
                      "failed": None, "note": ""}}
asked: list = []


def stub() -> None:
    def fetch(conn, refresh=False):
        if conn.get("name") == "Broken CI":
            raise ci.CIError("401 Unauthorized")
        return {"jobs": [dict(j) for j in JOBS.get(conn.get("name"), [])], "views": [], "stale_for": 0}

    def stages(conn, ref, refresh=False):
        asked.append(ref)
        return STAGES.get(ref, {"stages": [{"name": "Checkout", "status": "success"}], "failed": None, "note": ""})

    def log(conn, ref, job="", refresh=False):
        return {"jobs": [], "job": None, "note": "",
                "lines": [f"line {i}" for i in range(100)] + ["FAIL src/refund.test.ts", "npm ERR! Test failed."]}

    ci.fetch, ci.stages, ci.log = fetch, stages, log
    ci.jobs = lambda conn, refresh=False: fetch(conn)["jobs"]
    ci.peek = lambda conn: fetch(conn) if conn.get("name") != "Unread CI" else None


def signed_in(email: str, roles):
    from fastapi.testclient import TestClient
    uid = auth.create_user(email, "CI", PW)
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret=? WHERE id=?", ("TESTSECRET", uid))
    rbac.set_for_user(uid, list(roles))
    c = TestClient(main.app)
    c.post("/login", data={"email": email, "password": PW}, follow_redirects=False)
    c.post("/mfa", data={"code": auth._totp_at("TESTSECRET", int(time.time() // auth.TOTP_STEP))},
           follow_redirects=False)
    return c, auth.by_id(uid)


def main_test() -> int:
    stub()
    here, there = store.add_project("Storefront"), store.add_project("Warehouse")
    cid = store.add_conn("ci", here, {"name": "Storefront CI", "type": "jenkins", "base_url": "https://ci.example.com"})
    far = store.add_conn("ci", there, {"name": "Warehouse CI", "type": "jenkins", "base_url": "https://ci2.example.com"})
    conn = next(c for c in store.all_ci() if c["id"] == cid)

    print("the hall: pipelines drawn as pods are, from the Pipelines page's own figures")
    got = pipescene.collect(conn)
    pods = {p["id"]: p for p in got["pods"]}
    check("a lane is a Jenkins folder, and an island", [n["name"] for n in got["nodes"]] == ["pay", "shop"]
          and all(n["roles"] == ["lane"] for n in got["nodes"]))
    api = pods.get("pay/api") or {}
    check("a failing pipeline cries, and says where it broke",
          api.get("tone") == "bad" and api.get("mood") == "crying" and api.get("problem") == "failed at Unit tests → npm test")
    check("with its stages in the order they ran, the failed one marked",
          [s["status"] for s in api["pipe"]["stages"]] == ["success", "failed", "skipped"]
          and api["pipe"]["failed"] == {"stage": "Unit tests", "step": "npm test"})
    check("who runs it and who started it travel with it",
          api["mgr"] == {"by": "pipeline", "tool": "Jenkins", "detail": "pay"} and api["pipe"]["by"] == "sam")
    check("green now but red most of the time is worried, not happy",
          (pods["pay/ledger"]["tone"], pods["pay/ledger"]["mood"]) == ("warn", "worried"))
    check("a running one is running", pods["shop/web"]["tone"] == "info" and pods["shop/web"]["phase"] == "Running")
    check("and the counts are the pipelines'", got["totals"]["pods"] == 4 and got["totals"]["bad"] == 1
          and got["kind"] == "pipelines" and got["provider"] == "Jenkins")
    check("a GitHub run's lane is its repository", pipescene.lane_of({"name": "org/shop/ci"}, {"type": "github"}) == "org/shop")

    del asked[:]
    keep, pipescene.STAGES_MAX = pipescene.STAGES_MAX, 2
    got = pipescene.collect(conn)
    pipescene.STAGES_MAX = keep
    read = {p["id"]: p["pipe"]["stages_read"] for p in got["pods"]}
    check(f"stages are read worst first and bounded: failing, then running ({sorted(asked)})",
          sorted(asked) == ["ref:api", "ref:web"] and read["pay/api"] and not read["pay/ledger"])

    broken = {"id": "ci-x", "name": "Broken CI", "type": "jenkins"}
    got = pipescene.collect(broken)
    check("a CI system that does not answer is said, never drawn as an empty healthy hall",
          "401" in got["error"] and got["pods"] == [] and got["kind"] == "pipelines")

    print("its building across the bridge")
    b = pipescene.building(conn, "Storefront")
    check("counts what the cache knows: pipelines, failing, running and lanes",
          b["cid"] == "ci:" + cid and b["state"] == "bad" and b["pods"] == {"total": 4, "bad": 1, "pending": 1}
          and b["nodes"]["total"] == 2 and b["problems"][0]["name"] == "api")
    unread = pipescene.building({"id": "ci-u", "name": "Unread CI", "type": "jenkins"})
    check("and one not read yet says so: no zeros", unread["state"] == "reading" and unread["pods"] is None)

    print("who may see and enter it: the Pipelines page's gates")
    pipes_here = rbac.save("", "Storefront CI", "", ["pipelines", "clusters"], [here], [])
    pipes_there = rbac.save("", "Warehouse CI", "", ["pipelines"], [there], [])
    clusters_only = rbac.save("", "Clusters", "", ["clusters"], [], [])
    c_here, u_here = signed_in("here@test.local", [pipes_here])
    c_there, u_there = signed_in("there@test.local", [pipes_there])
    c_cl, u_cl = signed_in("cl@test.local", [clusters_only])
    check("the city lists the CI systems of the person's own projects across the bridge",
          [p["name"] for p in city.collect(u_here)["pipelines"]] == ["Storefront CI"])
    check("and none to somebody without Pipelines", city.collect(u_cl)["pipelines"] == [])

    page = c_here.get(f"/pipelines/3d?conn={cid}&from=city")
    check("the hall opens as the 3D view, told it holds pipelines",
          page.status_code == 200 and 'data-kind="pipelines"' in page.text and "/pipelines/3d.json?conn=" in page.text)
    check("its way back and its card's link open the connection's own Pipelines page (provider and conn)",
          f'href="/pipelines?provider=jenkins&amp;conn={cid}"' in page.text)
    conn_page = c_here.get(f"/pipelines?provider=jenkins&conn={cid}")
    check("which has a 3D view button into the hall", f'href="/pipelines/3d?conn={cid}"' in conn_page.text)
    check("without the cluster's machine/namespace and lines controls",
          "data-group=" not in page.text and "data-lines=" not in page.text)
    j = c_here.get(f"/pipelines/3d.json?conn={cid}").json()
    check("its picture arrives, and says nothing in it can be started or stopped",
          len(j["pods"]) == 4 and j["can"]["act"] is False and j["cluster"]["name"] == "Storefront CI")
    lg = c_here.get(f"/pipelines/3d/log.json?conn={cid}&ref=ref:api").json()
    check("“Why are you failing?” gets the end of its log, cut to what a conversation shows",
          lg["text"].endswith("npm ERR! Test failed.") and len(lg["text"].splitlines()) == 80)
    for path in (f"/pipelines/3d?conn={cid}", f"/pipelines/3d.json?conn={cid}", f"/pipelines/3d/log.json?conn={cid}&ref=ref:api"):
        r = c_there.get(path, follow_redirects=False)
        refused = r.status_code == 403 or (r.headers.get("content-type", "").startswith("application/json") and r.json().get("error"))
        check(f"{path.split('?')[0]}: Pipelines for another project is refused", refused and "npm ERR" not in r.text)
        r = c_cl.get(path, follow_redirects=False)
        check(f"{path.split('?')[0]}: and so is somebody without Pipelines", r.status_code in (302, 303, 403) and "npm ERR" not in r.text)
    back = c_here.get(f"/clusters/city?at=ci:{cid}")
    check("coming back out puts you at its door (the city takes a ci: id)", f'data-city="ci:{cid}"' in back.text)

    print("the doctor, called to a pipeline")
    r = c_here.post("/pipelines/3d/doctor.json", data={"cluster": "ci:" + cid, "pod": "pay/api", "problem": "failed"})
    check("a call from the hall is taken, on the hall", r.status_code == 200 and r.json()["ok"]
          and [x["pod"] for x in doctor.calls("ci:" + cid)] == ["pay/api"])
    line = db.one("SELECT * FROM audit WHERE action = 'doctor_called' ORDER BY rowid DESC LIMIT 1")
    check("and audited", line is not None and "Storefront CI" in str(dict(line)))
    r = c_there.post("/pipelines/3d/doctor.json", data={"cluster": "ci:" + cid, "pod": "pay/api"})
    check("not from somebody whose Pipelines is another project's", r.status_code == 403 and len(doctor.calls("ci:" + cid)) == 1)
    r = c_cl.post("/clusters/3d/doctor.json", data={"cluster": "ci:" + cid, "pod": "pay/api"})
    check("nor through the cluster's door by somebody without Pipelines", r.status_code == 403 and len(doctor.calls("ci:" + cid)) == 1)

    names = [t["name"] for t in mcp.tools(u_there)]
    check("a Pipelines-only person's AI client is offered the doctor's tools and the read verb",
          {"doctor_calls", "doctor_note", "pipeline_log"} <= set(names))
    got = mcp.call(u_here, "doctor_calls", {}).get("structuredContent") or {}
    row = next((w for w in got.get("waiting") or [] if w["cluster_id"] == "ci:" + cid), None)
    check("doctor_calls hands over the hall's failing pipelines, worst first",
          row is not None and [u["pipeline"] for u in row["unhealthy"]] == ["pay/api", "pay/ledger"]
          and row["unhealthy"][0]["failed_at"] == {"stage": "Unit tests", "step": "npm test"})
    got = mcp.call(u_there, "doctor_calls", {}).get("structuredContent") or {}
    check("and never another project's hall", all(w["cluster_id"] != "ci:" + cid for w in got.get("waiting") or []))
    got = mcp.call(u_here, "doctor_note", {"cluster": "ci:" + cid, "text": "Looking at api.", "pod": "pay/api", "state": "examining"})
    check("its notes land in the hall", not got.get("isError") and doctor.feed("ci:" + cid, 0)["notes"][-1]["text"] == "Looking at api.")

    print("pipeline_log: why a pipeline fails, for the doctor")
    doc = actions.run(u_here, "pipeline_log", {"pipeline": "api", "lines": "5"})["doc"]
    check("its stages, the first that failed and the end of its log",
          doc["failed_at"] == {"stage": "Unit tests", "step": "npm test"} and doc["stages"][1]["steps"][0]["name"] == "npm test"
          and doc["log"] == ["line 97", "line 98", "line 99", "FAIL src/refund.test.ts", "npm ERR! Test failed."])
    check("named by lane/name as the hall shows it too",
          actions.run(u_here, "pipeline_log", {"pipeline": "pay/api"})["doc"]["connection"] == "Storefront CI")
    try:
        actions.run(u_there, "pipeline_log", {"pipeline": "api", "connection": "Storefront CI"})
        check("another project's pipeline is refused", False)
    except actions.Denied:
        check("another project's pipeline is refused", True)
    both = rbac.save("", "Both CI", "", ["pipelines"], [here, there], [])
    _c, u_both = signed_in("both@test.local", [both])
    try:
        actions.run(u_both, "pipeline_log", {"pipeline": "api"})
        check("two pipelines of one name: it asks which connection", False)
    except actions.Denied as e:
        check(f"two pipelines of one name: it asks which connection ({str(e)[:60]})",
              "Storefront CI" in str(e) and "Warehouse CI" in str(e))
    check("and answers once told", actions.run(u_both, "pipeline_log", {"pipeline": "api", "connection": far})["doc"]["lane"] == "stock")

    print("what the doctor is told in a hall")
    brief = doctor_brief.prompt_for({"id": 1, "by": "x", "cluster": "Storefront CI", "cluster_id": "ci:" + cid,
                                     "pod": "pay/api"}, True)
    check("it is a pipeline hall, every pod a pipeline, read with pipeline_log, cure named where it lives",
          "pipeline hall of CI system Storefront CI" in brief and "pipeline_log" in brief
          and "about pipeline pay/api" in brief and f"(cluster: ci:{cid}" in brief and "{" not in brief.replace("{}", ""))
    allowed, _never = doctor_brief.tool_lists(True, ["pipeline_log", "pipelines"])
    check("and may read a pipeline's log without asking", doctor_brief.PREFIX + "pipeline_log" in allowed)
    plain = doctor_brief.prompt_for({"id": 1, "by": "x", "cluster": "dev", "cluster_id": "c-1", "pod": "a/b"}, True)
    check("a cluster's doctor is told what it always was", "3D view of cluster dev (cluster id c-1), about pod a/b" in plain
          and "pipeline hall" not in plain)

    print("the scripts")
    js = (ROOT / "static" / "cluster3d.js").read_text()
    src_city = (ROOT / "static" / "cluster3d-city.js").read_text()
    check("a pipeline has a card of its own, before the pod's, with its stages",
          0 < js.find("kind === 'pod' && ref && PIPES") < js.find("} else if (kind === 'pod' && ref) {") and "'c3d-stages'" in js)
    check("the hall calls the doctor on the Pipelines path", "PIPES ? '/pipelines/3d/doctor.json'" in js
          and "fetch('/clusters/3d/doctor.json'" not in js)
    css = (ROOT / "static" / "cluster3d.css").read_text()
    check("the stage list is styled", ".c3d-stages li.bad" in css)
    node = shutil.which("node")
    if not node:
        print("  (node is not installed: the city checks were skipped)")
    else:
        probe = r"""
const m = require(process.argv[1]);
const b = (cid, st, pods, bad, extra) => Object.assign({pid: 'p', cid, name: cid, state: st, prod: false, why: '', problems: [],
  pods: {total: pods, bad, pending: 0}, nodes: {total: 2, ready: 2}}, extra || {});
const d = {districts: [{pid: 'p', name: 'P', clusters: 3}], buildings: [b('a', 'ok', 10, 0), b('b', 'bad', 10, 2), b('c', 'ok', 10, 0)],
  pipelines: [b('ci:j', 'bad', 11, 3, {kind: 'ci', problems: [{name: 'api', status: 'failed'}]}), b('ci:g', 'ok', 4, 0, {kind: 'ci'})]};
const P = m.plan(d), city = P.lots.filter(L => !L.ci), pipes = P.lots.filter(L => L.ci);
const north = Math.min(...city.map(L => L.z - m.LOT / 2));
console.log(JSON.stringify({ci: pipes.map(L => L.cid), isle: !!P.isle, across: pipes.every(L => L.z + m.LOT / 2 < P.isle.bridge.z0 + 1e-9 && L.x > P.isle.x0 && L.x < P.isle.x1),
  bridge: P.isle && P.isle.bridge.z1 <= north && P.isle.bridge.z0 < P.isle.bridge.z1, plain: !m.plan({districts: d.districts, buildings: d.buildings}).isle,
  needy: m.needy(m.all(d)).map(x => x.cid), news: m.headlines(d)}));
"""
        out = subprocess.run([node, "-e", probe, str(ROOT / "static" / "cluster3d-city.js")],
                             capture_output=True, text=True, timeout=30)
        try:
            got = json.loads(out.stdout)
        except ValueError:
            got = {}
            print(out.stderr[-600:])
        check("every CI system gets a lot of its own across the bridge, north of the last street",
              got.get("ci") == ["ci:j", "ci:g"] and got.get("isle") and got.get("across") and got.get("bridge"))
        check("and a city with no CI system has no bridge", got.get("plain"))
        check("the taxi and the help board count failing pipeline buildings too, worst first",
              got.get("needy") == ["ci:j", "b"])
        check("and the news says so in pipelines", "ci:j: 3 of 11 pipelines failing" in (got.get("news") or []))
    print("what a pipeline looks like: a works in the city, a line in its hall")
    check("a CI system's building is drawn as a works, never as a cluster's tower",
          "if (L.ci) { works(L, t, dt, e); return; }" in src_city and "function works(L, t, dt, e)" in src_city
          and "L.ci ? PIPEC" not in src_city)
    check("a pipeline's line is drawn every frame from its stages, and a lane has no server rack",
          "function pipeStages(t)" in js and "if (!PIPES) rack(pl.x + 0.1, pl.z + 0.1, nd, lit, dimI, t, n);" in js
          and "(PIPES ? 10 : 0) +" in js)
    eng = (ROOT / "static" / "proto3d" / "app" / "engine.js").read_text()
    check("and the engine stands a feed main where a cluster's bay has its rack",
          "if (kind < 10) continue;" in eng and "if (kind >= 10) continue;" in eng)
    if node:
        probe = r"""
const c = require(process.argv[1]), v = require(process.argv[2]);
const b = (st, total, bad, pending) => ({state: st, pods: total == null ? null : {total, bad, pending}});
const st = (...ss) => ({pipe: {status: ss.includes('failed') ? 'failed' : ss.includes('running') ? 'running' : 'success', stages: ss.map(s => ({status: s}))}});
const L = v.LINE;
console.log(JSON.stringify({
  rings: [c.rings(b('bad', 11, 3, 2), 5), c.rings(b('ok', 20, 0, 0), 5), c.rings(b('bad', 200, 1, 0), 5), c.rings(b('reading', null), 5), c.rings(b('bad', 4, 4, 0), 5)],
  stop: {failed: v.lineStop(st('success', 'success', 'failed', 'skipped')), running: v.lineStop(st('success', 'running', 'pending')),
         passed: v.lineStop(st('success', 'success', 'success', 'success')), waiting: v.lineStop({pipe: {status: 'pending', stages: []}}),
         unread: v.lineStop({pipe: {status: 'failed', stages: []}}), long: v.lineLong(st('success', 'success', 'success', 'success'))},
  L}));
"""
        out = subprocess.run([node, "-e", probe, str(ROOT / "static" / "cluster3d-city.js"), str(ROOT / "static" / "cluster3d.js")],
                             capture_output=True, text=True, timeout=30)
        try:
            got = json.loads(out.stdout)
        except ValueError:
            got = {}
            print(out.stderr[-600:])
        r = got.get("rings") or [[]] * 5
        check(f"the roof's rings: failing red last, running amber before them, the rest green ({r[0]})",
              r[0] == ["ok", "ok", "ok", "warn", "bad"])
        check("all green when nothing fails or runs", r[1] == ["ok"] * 5)
        check("one failing pipeline in two hundred still turns a ring red", r[2] == ["ok"] * 4 + ["bad"])
        check("a works not read yet claims nothing", r[3] == ["read"] * 5)
        check("and every ring red when every pipeline fails", r[4] == ["bad"] * 5)
        L, sp = got.get("L") or {}, got.get("stop") or {}
        at = lambda i: L["inlet"] + (i + 0.5) * L["step"]
        check("a failing pipeline stands at the machine that failed", abs(sp.get("failed", -1) - at(2)) < 1e-9)
        check("a running one at the machine working now", abs(sp.get("running", -1) - at(1)) < 1e-9)
        check("a passed one out by its outlet, past every machine",
              sp.get("passed", 0) > L["inlet"] + 4 * L["step"] and sp.get("passed", 0) < sp.get("long", 0))
        check("and one waiting, or whose stages are not read yet, at its inlet",
              sp.get("waiting") == sp.get("unread") and sp.get("waiting", 9) < L["inlet"])
    print("OK" if not bad else f"{bad} FAILED")
    return bad


if __name__ == "__main__":
    sys.exit(1 if main_test() else 0)
