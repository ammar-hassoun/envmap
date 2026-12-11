#!/usr/bin/env python3
"""The upgrade and end-of-life radar finds each case, and never calls an
unread check clear.

WHY THIS EXISTS
    The radar's whole value is the difference between "nothing to fix" and
    "nothing could be checked", and that difference is exactly what an API
    error erases: a Forbidden list and an empty list both look like no rows.
    So the clusters here are played by a fake kubectl answering with recorded
    API documents, one context per shape:

      seeded  every finding the radar knows, on a v1.31 cluster
      denied  a read-only token that may not list pods, ingresses, ingress
              classes, events or /metrics
      clean   a v1.35 cluster with nothing to fix
      down    an API server that does not answer

    The radar is read through the real path (kubectl arguments, the cluster
    page's cached parts, the error text), then through the Upgrades tab, the
    Expiry radar's summary and the MCP query.

    ./.venv/bin/python tests/test_eolradar.py
"""
from __future__ import annotations

import json
import os
import pathlib
import stat
import sys
import tempfile
import time

import _sandbox                                                # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORK = pathlib.Path(tempfile.mkdtemp(prefix="eolradar-test-"))
FIX = WORK / "fixtures"

# ── the recorded answers ───────────────────────────────────────
def node(name, os_image, runtime, kubelet, ready=True):
    return {"metadata": {"name": name, "labels": {},
                         "creationTimestamp": "2026-01-01T00:00:00Z"},
            "spec": {},
            "status": {"nodeInfo": {"osImage": os_image,
                                    "containerRuntimeVersion": runtime,
                                    "kubeletVersion": kubelet,
                                    "kernelVersion": "6.1.0",
                                    "architecture": "amd64"},
                       "conditions": [{"type": "Ready",
                                       "status": "True" if ready else "False"}],
                       "allocatable": {"cpu": "4", "memory": "8Gi"},
                       "capacity": {"cpu": "4", "memory": "8Gi", "pods": "110"},
                       "addresses": []}}


def pod(ns, name, images, owner=("ReplicaSet", None), init=()):
    kind, oname = owner
    return {"metadata": {"namespace": ns, "name": name,
                         "creationTimestamp": "2026-01-01T00:00:00Z",
                         "ownerReferences": [{"kind": kind,
                                              "name": oname or name.rsplit("-", 1)[0]}]},
            "spec": {"nodeName": "n1",
                     "containers": [{"name": f"c{i}", "image": im}
                                    for i, im in enumerate(images)],
                     "initContainers": [{"name": f"i{i}", "image": im}
                                        for i, im in enumerate(init)]},
            "status": {"phase": "Running",
                       "containerStatuses": [{"ready": True, "restartCount": 0}
                                             for _ in images]}}


def ingress(ns, name, annotations):
    return {"metadata": {"namespace": ns, "name": name,
                         "annotations": annotations}, "spec": {}}


def apis(groups):
    return {"kind": "APIGroupList", "groups": [
        {"name": g, "versions": [{"groupVersion": f"{g}/{v}", "version": v}
                                 for v in vs]} for g, vs in groups.items()]}


DIGEST = "d56f135b6462cfc476447cfe564b83a45e8bb7da2774963b00d12161112270b7"
FORBID = ("Error from server (Forbidden): {what} is forbidden: User "
          "\"system:serviceaccount:ro:reader\" cannot list resource \"{res}\"")

SEEDED = {
    "version": {"gitVersion": "v1.31.4", "major": "1", "minor": "31"},
    "nodes": {"items": [
        node("old-ubuntu", "Ubuntu 20.04.6 LTS", "containerd://1.7.22", "v1.31.4"),
        node("talos-a", "Talos (v1.8.3)", "containerd://2.0.0", "v1.31.4"),
        node("centos-legacy", "CentOS Linux 7 (Core)", "containerd://1.6.33",
             "v1.31.4"),
        node("mystery", "Homegrown OS 3", "cri-o://1.31.0", "v1.31.4"),
    ]},
    "pods": {"items": [
        pod("ingress-nginx", "ingress-nginx-controller-7d9f8b6c5d-abcde",
            ["registry.k8s.io/ingress-nginx/controller:v1.11.2@sha256:" + DIGEST]),
        pod("ingress-nginx", "ingress-nginx-controller-7d9f8b6c5d-fghij",
            ["registry.k8s.io/ingress-nginx/controller:v1.11.2@sha256:" + DIGEST]),
        pod("cache", "redis-master-0", ["bitnami/redis:7.2.4"],
            owner=("StatefulSet", "redis-master")),
        pod("db", "postgres-0", ["docker.io/bitnamilegacy/postgresql:16.1.0"],
            owner=("StatefulSet", "postgres"), init=["bitnami/os-shell:12"]),
        pod("queue", "kafka-0", ["mirror.example.test/proxy/bitnami/kafka:3.7"],
            owner=("StatefulSet", "kafka")),
        pod("kubernetes-dashboard", "kubernetes-dashboard-5c8bd6b59-xyzab",
            ["kubernetesui/dashboard:v2.7.0"]),
        # NOT findings: NGINX Inc's own controller, Bitnami's secure catalogue,
        # and an image merely named like one
        pod("edge", "nginx-ingress-6f7d9c8b7-qwert", ["nginx/nginx-ingress:3.6.1"]),
        pod("apps", "api-6f7d9c8b7-zxcvb",
            ["docker.io/bitnamisecure/nginx:latest",
             "registry.example.test/team/bitnami-tools:1.0"]),
    ]},
    "apis": apis({"networking.k8s.io": ["v1"],
                  "flowcontrol.apiserver.k8s.io": ["v1", "v1beta3"],
                  "apps": ["v1"]}),
    "gv_flow": {"kind": "APIResourceList",
                "groupVersion": "flowcontrol.apiserver.k8s.io/v1beta3",
                "resources": [{"name": "flowschemas"},
                              {"name": "flowschemas/status"},
                              {"name": "prioritylevelconfigurations"}]},
    "flowschemas": {"items": [{"metadata": {"name": f"fs-{i}"}} for i in range(3)],
                    "metadata": {"remainingItemCount": 7}},
    "prioritylevelconfigurations": {"items": [{"metadata": {"name": "p"}}],
                                    "metadata": {}},
    "ingresses": {"items": [
        ingress("shop", "storefront", {
            "nginx.ingress.kubernetes.io/rewrite-target": "/",
            "nginx.ingress.kubernetes.io/proxy-body-size": "8m"}),
        ingress("shop", "admin", {
            "traefik.ingress.kubernetes.io/router.tls": "true"}),
    ]},
    "ingressclasses": {"items": [
        {"metadata": {"name": "nginx"},
         "spec": {"controller": "k8s.io/ingress-nginx"}},
        {"metadata": {"name": "traefik"},
         "spec": {"controller": "traefik.io/ingress-controller"}}]},
    "events": {"items": [
        {"reason": "CgroupV1", "type": "Warning",
         "involvedObject": {"kind": "Node", "name": "centos-legacy"}}]},
    "metrics": "\n".join([
        "# HELP apiserver_requested_deprecated_apis [STABLE] Gauge of deprecated APIs",
        'apiserver_requested_deprecated_apis{group="flowcontrol.apiserver.k8s.io",'
        'removed_release="1.32",resource="flowschemas",subresource="",version="v1beta3"} 1',
        'apiserver_requested_deprecated_apis{group="",removed_release="1.40",'
        'resource="endpoints",subresource="",version="v1"} 1',
        "apiserver_request_total{code=\"200\"} 12",
    ]) + "\n",
}

DENIED = {
    "version": {"gitVersion": "v1.34.1"},
    "nodes": {"items": [node("talos-b", "Talos (v1.11.0)",
                             "containerd://2.1.4", "v1.34.1")]},
    "pods": FORBID.format(what="pods", res="pods"),
    "apis": apis({"networking.k8s.io": ["v1"], "apps": ["v1"]}),
    "ingresses": FORBID.format(what="ingresses.networking.k8s.io",
                               res="ingresses"),
    "ingressclasses": FORBID.format(what="ingressclasses.networking.k8s.io",
                                    res="ingressclasses"),
    "events": FORBID.format(what="events", res="events"),
    "metrics": ("Error from server (Forbidden): forbidden: User "
                "\"system:serviceaccount:ro:reader\" cannot get path \"/metrics\""),
}

CLEAN = {
    "version": {"gitVersion": "v1.35.0"},
    "nodes": {"items": [node("cp-1", "Talos (v1.12.0)", "containerd://2.1.5",
                             "v1.35.0"),
                        node("w-1", "Some Unlisted OS 9", "containerd://2.1.5",
                             "v1.35.0")]},
    "pods": {"items": [pod("apps", "api-6f7d9c8b7-aaaaa",
                           ["ghcr.io/example/api:1.0"])]},
    "apis": apis({"networking.k8s.io": ["v1"]}),
    "ingresses": {"items": []},
    "ingressclasses": {"items": []},
    "events": {"items": []},
    "metrics": "apiserver_request_total{code=\"200\"} 1\n",
}

FAKE = r'''#!/usr/bin/env python3
import json, os, pathlib, sys
a = sys.argv[1:]
if "--context" not in a:                 # the portal's startup tool check
    print(json.dumps({"clientVersion": {"gitVersion": "v1.35.0"}}))
    sys.exit(0)
ctx = a[a.index("--context") + 1] if "--context" in a else ""
d = pathlib.Path(os.environ["EOL_FIXTURES"]) / ctx
with open(pathlib.Path(os.environ["EOL_FIXTURES"]) / "calls.log", "a") as fh:
    fh.write(ctx + " " + " ".join(x for x in a if not x.startswith("--")
                                  and x not in (ctx,) and not x.endswith(".yaml")) + "\n")
def serve(name):
    p = d / name
    if (d / (name + ".err")).exists():
        sys.stderr.write((d / (name + ".err")).read_text()); sys.exit(1)
    if not p.exists():
        sys.stderr.write("Error from server (NotFound): the server could not "
                         "find the requested resource\n"); sys.exit(1)
    sys.stdout.write(p.read_text()); sys.exit(0)
if (d / "down").exists():
    sys.stderr.write("Unable to connect to the server: dial tcp: i/o timeout\n")
    sys.exit(1)
if "version" in a and "--raw" not in a:
    print(json.dumps({"serverVersion": {"gitVersion": "v1"}})); sys.exit(0)
if "--raw" in a:
    path = a[a.index("--raw") + 1]
    if path.startswith("/apis/metrics.k8s.io") or "/proxy/" in path:
        serve("none")
    key = {"/version": "version", "/apis": "apis",
           "/apis/networking.k8s.io/v1/ingresses": "ingresses",
           "/apis/networking.k8s.io/v1/ingressclasses": "ingressclasses",
           "/metrics": "metrics",
           "/apis/flowcontrol.apiserver.k8s.io/v1beta3": "gv_flow",
           "/apis/flowcontrol.apiserver.k8s.io/v1beta3/flowschemas?limit=500": "flowschemas",
           "/apis/flowcontrol.apiserver.k8s.io/v1beta3/prioritylevelconfigurations?limit=500": "prioritylevelconfigurations",
           "/api/v1/pods?limit=1": "pods", "/api/v1/nodes?limit=1": "nodes",
           }.get(path, "")
    if path.startswith("/api/v1/events"):
        key = "events"
    serve(key or "none")
if "get" in a:
    what = a[a.index("get") + 1]
    serve({"nodes": "nodes", "pods": "pods"}.get(what, "none"))
serve("none")
'''


def seed():
    for ctx, docs in (("seeded", SEEDED), ("denied", DENIED), ("clean", CLEAN)):
        d = FIX / ctx
        d.mkdir(parents=True, exist_ok=True)
        for name, doc in docs.items():
            if isinstance(doc, str) and doc.startswith("Error from server"):
                (d / f"{name}.err").write_text(doc + "\n")
            elif isinstance(doc, str):
                (d / name).write_text(doc)
            else:
                (d / name).write_text(json.dumps(doc))
    (FIX / "down").mkdir(parents=True, exist_ok=True)
    (FIX / "down" / "down").write_text("")
    # A shell wrapper rather than a shebang naming this Python: a shebang
    # cannot hold the spaces a virtualenv's path may have.
    (WORK / "fake_kubectl.py").write_text(FAKE)
    fake = WORK / "kubectl"
    fake.write_text(f'#!/bin/sh\nexec "{sys.executable}" '
                    f'"{WORK / "fake_kubectl.py"}" "$@"\n')
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    return fake


os.environ["PORTAL_DATA_DIR"] = _sandbox.data_dir("eolradar-test-")
os.environ["PORTAL_KUBECTL"] = str(seed())
os.environ["EOL_FIXTURES"] = str(FIX)
sys.path.insert(0, str(ROOT))

from app import eolradar, store                                # noqa: E402

bad = 0


def check(what: str, cond: bool) -> None:
    global bad
    print(f"  {'ok  ' if cond else 'FAIL'} {what}")
    if not cond:
        bad += 1


def by_key(rep):
    return {c["key"]: c for c in rep["checks"]}


def main() -> int:
    pid = store.add_project("Acme Commerce")
    cids = {ctx: store.add_cluster(pid, f"acme-{ctx}", "apiVersion: v1\n", ctx)
            for ctx in ("seeded", "denied", "clean", "down")}
    cl = {ctx: {**store.get_cluster(pid, cid), "id": cid}
          for ctx, cid in cids.items()}

    print("seeded: every finding, with its date, reason, link and fix")
    rep = eolradar.radar(cl["seeded"])
    c = by_key(rep)
    check("version read, next minor is v1.32",
          rep["version"] == "v1.31.4" and rep["next"] == 32)
    ing = c["ingress-nginx"]
    objs = {i["object"]: i for i in ing["items"]}
    check("the controller is found once per workload, not per pod",
          sum(1 for o in objs if o.startswith("ingress-nginx/")) == 1
          and "2 pods" in objs["ingress-nginx/ingress-nginx-controller"]["detail"])
    check("its IngressClass is found",
          "IngressClass nginx" in objs and "IngressClass traefik" not in objs)
    check("the Ingress with nginx annotations is found, the Traefik one is not",
          "shop/storefront" in objs and "shop/admin" not in objs)
    check("NGINX Inc's own controller is not ingress-nginx",
          not any("edge/" in o for o in objs))
    check("the controller is high and the check is found",
          ing["status"] == "found" and ing["severity"] == "high")
    check("each check carries a date, a reason, a fix and a primary link",
          all(x["date"] and x["reason"] and x["fix"] and x["links"]
              and x["links"][0][1].startswith("https://") for x in rep["checks"]))
    check("ingress-nginx cites the kubernetes.io retirement post",
          ing["links"][0][1] == "https://kubernetes.io/blog/2025/11/11/"
                                "ingress-nginx-retirement/")

    cg = c["cgroup-v1"]
    cgo = {i["object"]: i for i in cg["items"]}
    check("CentOS 7 with a CgroupV1 event is confirmed cgroup v1",
          "centos-legacy" in cgo and "likely" not in cgo["centos-legacy"]["detail"])
    check("Ubuntu 20.04 is likely cgroup v1, and says likely",
          "old-ubuntu" in cgo and "likely" in cgo["old-ubuntu"]["detail"])
    check("Talos is not flagged", "talos-a" not in cgo)
    check("the next minor is not 1.35, so the cgroup findings are high",
          cg["severity"] == "high")
    check("an unknown OS is named as could-not-check beside the findings",
          "mystery" in cg["note"] and cg["note"].startswith("could not check"))

    cd = c["containerd-1"]
    check("containerd 1.7 and 1.6 nodes are found, 2.0 and cri-o are not",
          sorted(i["object"] for i in cd["items"])
          == ["centos-legacy", "old-ubuntu"])

    bn = c["bitnami"]
    bno = {i["object"]: i for i in bn["items"]}
    check("docker.io/bitnami (no registry written) is high",
          bno.get("cache/redis-master", {}).get("severity") == "high")
    check("bitnamilegacy is found, and an init container counts",
          "db/postgres" in bno and "os-shell" in json.dumps(bn["items"]))
    check("a mirrored copy is found as medium and says it is a copy",
          bno.get("queue/kafka", {}).get("severity") == "medium"
          and "another registry" in bno["queue/kafka"]["detail"])
    check("bitnamisecure and look-alike names are not Bitnami's public images",
          "apps/api" not in bno)

    check("the Dashboard is found",
          [i["object"] for i in c["dashboard"]["items"]]
          == ["kubernetes-dashboard/kubernetes-dashboard"])

    ap = c["removed-apis"]
    apo = {i["object"]: i for i in ap["items"]}
    check("the title names the next minor", ap["title"].endswith("v1.32"))
    check("flowcontrol v1beta3 flowschemas: still served, 10 objects",
          "10 object" in apo.get("flowcontrol.apiserver.k8s.io/v1beta3 "
                                 "flowschemas", {}).get("detail", ""))
    check("a client calling it (the metric) is high",
          any(i["severity"] == "high" and "called by a client" in i["detail"]
              for i in ap["items"]))
    check("an API removed later than the next minor is not this upgrade's",
          not any("endpoints" in o for o in apo))
    check("the cluster's worst is high",
          rep["worst"] == "high" and rep["counts"]["found"] == 6)

    print("denied: a token that may not list is 'could not check', never clear")
    rep = eolradar.radar(cl["denied"])
    c = by_key(rep)
    for key in ("ingress-nginx", "bitnami", "dashboard"):
        check(f"{key} is could-not-check", c[key]["status"] == "unknown")
    check("the API table ran (nothing removed in v1.35), so it is clear, "
          "and the refused metric is still named",
          c["removed-apis"]["status"] == "clear"
          and c["removed-apis"]["note"].startswith("could not check"))
    check("kubectl's own reason is shown",
          "Forbidden" in c["bitnami"]["note"] and "pods" in c["bitnami"]["note"])
    check("ingress names all three reads it could not make",
          all(w in c["ingress-nginx"]["note"]
              for w in ("pods:", "ingress classes:", "ingresses:")))
    check("the metric refusal is named",
          "/metrics" in c["removed-apis"]["note"])
    check("what it could read is still answered: Talos on containerd 2.1",
          c["cgroup-v1"]["status"] == "clear"
          and c["containerd-1"]["status"] == "clear")
    check("no check is 'clear' that read nothing",
          rep["counts"] == {"found": 0, "unknown": 3, "clean": 3})

    print("clean: a v1.35 cluster with nothing to fix")
    rep = eolradar.radar(cl["clean"])
    c = by_key(rep)
    check("every check is clear",
          all(x["status"] == "clear" for x in rep["checks"]))
    check("an unlisted OS on a running 1.35 kubelet counts as cgroup v2",
          not c["cgroup-v1"]["note"])

    print("down: an API server that does not answer")
    rep = eolradar.radar(cl["down"])
    check("the error is kept", "Unable to connect" in rep["error"])
    check("every check is could-not-check",
          all(x["status"] == "unknown" for x in rep["checks"]))

    print("pure checks on recorded inputs")
    one = {"version": ({"gitVersion": "v1.33.2"}, ""),
           "nodes": ({"nodes": [{"name": "n", "os": "Plan 9", "ready": True,
                                 "version": "v1.33.2",
                                 "runtime": "containerd://1.7.1"}]}, ""),
           "pods": ({"pods": []}, ""), "apis": ({"groups": []}, ""),
           "ingresses": ({"items": []}, ""), "ingressclasses": ({"items": []}, ""),
           "cgroup_events": ({"items": []}, ""), "metric": ([], "")}
    got = by_key(eolradar.assess(one))
    check("one node of unknown OS on 1.33: cgroup could not check, not clear",
          got["cgroup-v1"]["status"] == "unknown")
    check("next minor 1.34 means containerd 1.x is high, not yet critical",
          got["containerd-1"]["severity"] == "high")
    one["version"] = ({"gitVersion": "v1.34.0"}, "")
    got = by_key(eolradar.assess(one))
    check("on 1.34 the next upgrade is 1.35, so cgroup... and containerd high",
          got["containerd-1"]["severity"] == "high")
    one["version"] = ({"gitVersion": "v1.35.1"}, "")
    got = by_key(eolradar.assess(one))
    check("on 1.35 containerd 1.x blocks the next upgrade: critical",
          got["containerd-1"]["severity"] == "critical")
    one["version"] = ({"gitVersion": f"v1.{eolradar.TABLE_COVERS}.0"}, "")
    got = by_key(eolradar.assess(one))
    check("past the table's reach the API check says so, not clear",
          got["removed-apis"]["status"] == "unknown"
          and eolradar.CHECKED in got["removed-apis"]["note"])
    check("image references parse: registry, owner, tag and digest",
          eolradar._image_parts("bitnami/redis:7") == ("docker.io", "bitnami/redis")
          and eolradar._image_parts("redis") == ("docker.io", "library/redis")
          and eolradar._image_parts("localhost:5000/a/b:1@sha256:x")
          == ("localhost:5000", "a/b"))

    print("the cache: never read more often than its lifetime")
    calls = FIX / "calls.log"
    before = calls.read_text().count("seeded ")
    eolradar.radar(cl["seeded"])
    eolradar.radar(cl["seeded"], refresh=True)       # inside RERUN_FLOOR
    eolradar.peek(cl["seeded"])
    time.sleep(0.3)
    check("a second look, a Re-run within the floor and a peek read nothing",
          calls.read_text().count("seeded ") == before)

    print("the Upgrades tab, the Expiry radar summary and the MCP query")
    from fastapi.testclient import TestClient
    from app import auth, db, main as appmain, answers
    email, pw = "eol@test.local", "End-Of-Life-Radar-42"
    uid = auth.create_user(email, "EOL", pw, role="admin")
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret=? WHERE id=?",
           ("TESTSECRET", uid))
    with TestClient(appmain.app) as tc:
        tc.post("/login", data={"email": email, "password": pw},
                follow_redirects=False)
        tc.post("/mfa", data={"code": auth._totp_at(
            "TESTSECRET", int(time.time() // auth.TOTP_STEP))},
            follow_redirects=False)
        r = tc.get(f"/clusters?project={pid}&cluster={cids['seeded']}&tab=upgrades")
        check("the seeded cluster's Upgrades tab renders",
              r.status_code == 200 and "Upgrade and end-of-life radar" in r.text)
        check("it shows a finding, its fix and its source link",
              "ingress-nginx/ingress-nginx-controller" in r.text
              and "Gateway API" in r.text
              and "https://github.com/bitnami/containers/issues/83267" in r.text)
        r = tc.get(f"/clusters?project={pid}&cluster={cids['denied']}&tab=upgrades")
        check("the denied cluster's tab says could not check, with the reason",
              r.status_code == 200 and "could not check" in r.text
              and "Forbidden" in r.text)
        r = tc.get("/expiry")
        check("the Expiry radar carries the summary",
              r.status_code == 200 and 'id="eol-radar"' in r.text
              and "acme-seeded" in r.text)
        check("it links each cluster to its Upgrades tab",
              f"cluster={cids['seeded']}&amp;tab=upgrades" in r.text)
    user = auth.by_id(uid)
    got = answers.q_upgrades(user, "upgrade blockers", cids["denied"])
    check("the MCP query lists could-not-check rows for the denied cluster",
          any(r["state"] == "could not check" for r in got["rows"])
          and not any(r["state"] == "found" for r in got["rows"]))
    got = answers.q_upgrades(user, "upgrade blockers", cids["seeded"])
    check("and the findings for the seeded one, worst first, with a source",
          got["rows"] and got["rows"][0]["state"] == "found"
          and got["rows"][0]["source"].startswith("https://"))
    check("the query is in the catalogue the MCP server offers",
          "upgrades" in answers.CATALOGUE)

    print(f"\n{'OK' if not bad else f'{bad} FAILED'}")
    return bad


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        import shutil
        shutil.rmtree(WORK, ignore_errors=True)
