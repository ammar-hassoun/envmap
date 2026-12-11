"""A CI connection drawn as the 3D view draws a cluster: the pipeline hall.

WHY THIS EXISTS
    Asked for on 22 November 2026: a bridge from the city to a second city of
    pipelines, a building for each CI system, and inside it "all the pipelines
    but in a design that looks like pipelines: the stages, the failing one, why
    it is failing, the working ones, who manages each pipeline, and all
    pipelines should have a soul, the same as we have done with the pod".

HOW: THE SAME VIEW, NOT A SECOND ONE
    The soul of a pod (it speaks, blinks, cries, turns to watch you, can be
    talked to, called the doctor for, danced with) is thousands of lines of
    `static/cluster3d.js`, and copying any of it would leave two to keep alive.
    So this answers in the 3D view's own contract (`scene.collect`'s shape) and
    the view draws pipelines where it draws pods: a lane (a Jenkins folder or
    view, a repository) is an island, and every pipeline is a character on it,
    with its mood from its last run. What is different is added, never copied:
    `kind: "pipelines"`, the stages each pipeline carries (`pipe.stages`), and
    what a pipeline can be asked (cluster3d.js, `PIPES`).

WHAT IT NEVER INVENTS
    Every figure is the Pipelines page's own: `ci.fetch` for the pipelines,
    `ci.stages` for one run's stages and the first that failed, `ci.log` for
    the words. Stages are read for the pipelines most worth looking at first
    (failing, then running, then the rest), a bounded few at a time under a
    deadline, and a pipeline whose stages were not read in time says so rather
    than being drawn without any.
"""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait

from . import ci

STAGES_AT_ONCE = 6
STAGES_MAX = 40            # the pipelines whose stages are read per answer, worst first
STAGES_WAIT = 6.0          # seconds the answer waits for them; the rest arrive on the next poll
_ORDER = {"failed": 0, "running": 1, "pending": 2, "cancelled": 3, "unknown": 4, "success": 5}
# A pipeline's last run, as the 3D view's tones and faces
_LOOK = {"success": ("ok", "happy"), "failed": ("bad", "crying"), "running": ("info", "happy"),
         "pending": ("warn", "sleeping"), "cancelled": ("idle", "done"), "unknown": ("idle", "done")}


def lane_of(job: dict, conn: dict) -> str:
    """Where a pipeline stands: its Jenkins folder or first view, or the
    repository of an Actions/GitLab/Bitbucket run, else the connection."""
    if job.get("folder"):
        return str(job["folder"])
    views = job.get("views") or []
    if views:
        return str(views[0])
    name = str(job.get("name") or "")
    if "/" in name and conn.get("type") != "jenkins":
        return name.rsplit("/", 1)[0]
    return ci.PROVIDERS.get(conn.get("type"), {}).get("label", "pipelines")


def _problem(job: dict, failed: dict | None) -> str:
    st = job.get("status")
    if st == "failed":
        if failed:
            return "failed at " + failed["stage"] + (" → " + failed["step"] if failed.get("step") else "")
        return "failed"
    if st == "pending":
        return "queued" + (": " + job["queue_why"] if job.get("queue_why") else "")
    if st == "cancelled":
        return "cancelled"
    return ""


def _stages_for(conn: dict, jobs: list) -> dict:
    """{ref: stages answer} for the pipelines most worth reading, bounded."""
    want = sorted((j for j in jobs if j.get("ref")),
                  key=lambda j: (_ORDER.get(j.get("status"), 9), j.get("name", "")))[:STAGES_MAX]
    out = {}
    pool = ThreadPoolExecutor(max_workers=STAGES_AT_ONCE)
    futs = {pool.submit(ci.stages, conn, j["ref"]): j["ref"] for j in want}
    done, _ = wait(futs, timeout=STAGES_WAIT)
    for f in done:
        try:
            out[futs[f]] = f.result()
        except Exception:                          # noqa: BLE001 - one pipeline is not the hall
            pass
    pool.shutdown(wait=False, cancel_futures=True)
    return out


def collect(conn: dict, refresh: bool = False) -> dict:
    """The pipeline hall for one CI connection, in the 3D view's contract."""
    try:
        got = ci.fetch(conn, refresh=refresh)
    except Exception as e:                         # noqa: BLE001 - said in the view, never a blank hall
        return {"error": str(e)[:200], "kind": "pipelines", "nodes": [], "pods": [], "services": [],
                "routes": [], "claims": [], "links": [], "namespaces": [], "techs": {}, "totals": {}}
    jobs = got.get("jobs") or []
    stages = _stages_for(conn, jobs)
    label = ci.PROVIDERS.get(conn.get("type"), {}).get("label", conn.get("type", ""))
    pods, lanes = [], {}
    for j in jobs:
        lane = lane_of(j, conn)
        st = stages.get(j.get("ref") or "")
        failed = (st or {}).get("failed")
        tone, mood = _LOOK.get(j.get("status"), ("idle", "done"))
        if j.get("status") == "success" and isinstance(j.get("health"), int) and j["health"] < 40:
            tone, mood = "warn", "worried"        # green now, red most of the time before
        pid = f"{lane}/{j.get('name', '?')}"
        pods.append({
            "id": pid, "ns": lane, "name": str(j.get("name", "?")), "node": lane,
            "phase": {"success": "Succeeded", "failed": "Failed", "running": "Running",
                      "pending": "Pending"}.get(j.get("status"), "Unknown"),
            "problem": _problem(j, failed), "mood": mood, "tone": tone,
            "ready": "", "restarts": 0, "age": j.get("started") or "",
            "workload": str(j.get("name", "?")), "wl": pid, "kind": "Pipeline",
            "images": [b for b in [j.get("branch")] if b], "tech": "",
            "cpu": None, "mem": None, "qos": "", "ip": "", "last_exit": None,
            "mgr": {"by": "pipeline", "tool": label, "detail": lane},
            "pipe": {"status": j.get("status"), "number": j.get("number"), "branch": j.get("branch") or "",
                     "health": j.get("health"), "duration": j.get("duration") or "",
                     "started": j.get("started") or "", "url": j.get("url") or "",
                     "ref": j.get("ref") or "",
                     "by": j.get("author") or "", "cause": j.get("cause") or "",
                     "last_success": j.get("last_success") or {}, "last_failure": j.get("last_failure") or {},
                     "stages": [{"name": s.get("name", "?"), "status": s.get("status", "unknown"),
                                 "duration": s.get("duration") or ""} for s in (st or {}).get("stages") or []],
                     "failed": failed, "stages_read": st is not None,
                     "stages_note": (st or {}).get("note", "")}})
        lanes.setdefault(lane, 0)
        lanes[lane] += 1
    totals = {k: 0 for k in ("ok", "warn", "bad", "info", "idle")}
    for p in pods:
        totals[p["tone"]] = totals.get(p["tone"], 0) + 1
    totals.update(pods=len(pods), nodes=len(lanes), nodes_ready=len(lanes), services=0, claims=0,
                  routes=0, links=0, unlimited=0)
    return {
        "error": "", "kind": "pipelines", "at": int(time.time()), "truncated": 0, "metrics": False,
        "nodes": [{"name": n, "ready": True, "roles": ["lane"], "schedulable": True, "pressure": [],
                   "version": "", "ip": "", "age": "", "cpu_pct": None, "mem_pct": None,
                   "cpu_cap": None, "mem_cap": None, "pods": c, "pods_cap": c} for n, c in sorted(lanes.items())],
        "pods": pods, "services": [], "routes": [], "claims": [], "links": [],
        "namespaces": [{"name": n, "system": False} for n in sorted(lanes)], "techs": {},
        "totals": totals,
        "provider": label,
    }


def halls(user: dict | None) -> list:
    """Every pipeline hall this person may stand in, as the doctor's tools list
    a cluster: (project id, the hall's id `ci:<connection>`, the connection).
    The gates are the Pipelines page's: the area, then the connection's project."""
    from . import rbac, store
    if not rbac.may_area(user, "pipelines"):
        return []
    return [(c.get("pid") or "", "ci:" + str(c.get("id")), c) for c in store.all_ci()
            if rbac.may_project(user, c.get("pid") or "", "pipelines")]


def sick(conn: dict) -> dict:
    """What a doctor called to this hall is handed: every pipeline that is
    failing or needs a look, with where it broke, worst first."""
    got = collect(conn)
    rows = [{"pipeline": p["id"], "problem": p["problem"] or p["phase"], "status": p["pipe"]["status"],
             "build": p["pipe"]["number"], "branch": p["pipe"]["branch"], "lane": p["ns"],
             "failed_at": p["pipe"]["failed"], "managed_by": p["mgr"]["tool"],
             "fix_in": "the pipeline's own repository, unless its log says otherwise"}
            for p in got.get("pods") or [] if p["tone"] in ("bad", "warn")]
    rows.sort(key=lambda r: (_ORDER.get(r["status"], 9), r["pipeline"]))
    return {"unhealthy": rows, "could_not_read": got.get("error", "")}


_warming: set = set()
_warm_guard = threading.Lock()


def _warm(conn: dict) -> None:
    """Read a connection the city has not seen yet, once, behind the page: the
    next poll then finds it in the cache instead of a building still reading."""
    key = conn.get("id")
    with _warm_guard:
        if key in _warming:
            return
        _warming.add(key)

    def go():
        try:
            ci.fetch(conn)
        except Exception:                          # noqa: BLE001 - the building says it could not be read
            pass
        finally:
            with _warm_guard:
                _warming.discard(key)
    threading.Thread(target=go, name=f"pipecity-{key}", daemon=True).start()


def building(conn: dict, project_name: str = "") -> dict:
    """One CI connection as a building across the bridge: what the cache
    already knows (`ci.peek`), never a wait. Not read yet is said, never zeros,
    and the first look starts the read behind the page."""
    seen = ci.peek(conn)
    label = ci.PROVIDERS.get(conn.get("type"), {}).get("label", conn.get("type", ""))
    row = {"cid": "ci:" + str(conn.get("id")), "id": conn.get("id"), "name": conn.get("name") or label,
           "provider": label, "type": conn.get("type", ""), "pid": conn.get("pid") or "",
           "project": project_name, "kind": "ci", "prod": False, "why": "", "serves": [],
           "cpu": None, "mem": None, "cpu_src": ""}
    if seen is None:
        _warm(conn)
        return {**row, "state": "reading", "pods": None, "nodes": None, "problems": []}
    jobs = seen.get("jobs") or []
    bad = [j for j in jobs if j.get("status") == "failed"]
    lanes = {lane_of(j, conn) for j in jobs}
    return {**row, "state": "bad" if bad else "ok",
            "pods": {"total": len(jobs), "bad": len(bad),
                     "pending": sum(1 for j in jobs if j.get("status") in ("running", "pending"))},
            "nodes": {"total": max(1, len(lanes)), "ready": max(1, len(lanes))},
            "problems": [{"name": j.get("name", "?"), "ns": lane_of(j, conn), "status": "failed",
                          "restarts": 0} for j in bad[:6]]}
