"""The upgrade and end-of-life radar: what in a cluster runs out, and when.

WHY THIS EXISTS
    Several hard deadlines land on Kubernetes estates in the same year, and each
    is announced somewhere different: ingress-nginx retired, the Dashboard
    archived, Bitnami's public images moved, cgroup v1 refused by the kubelet,
    containerd 1.x dropped, beta APIs removed. Nobody has the list for their own
    clusters. This makes it, per cluster, from the Kubernetes API alone.

READ-ONLY, NOTHING INSTALLED, NO NEW READ CADENCE
    Every call is a get through the cluster's own kubeconfig, like the Scan tab.
    The nodes and pods come from the cluster page's own cached parts
    (`cluster.part`), so a cluster somebody is looking at costs nothing extra
    for them; the radar's own reads (version, discovery, ingresses, ingress
    classes, one event selector, the API server's deprecated-API metric) are
    cached here for FRESH seconds and served stale behind a refresh after that,
    so a cluster is never read more often than that whatever the page traffic.

"COULD NOT CHECK" IS AN ANSWER, NEVER A PASS
    A token that may not list Ingresses must not produce "no Ingresses use nginx
    annotations". Every check returns one of three states, `found`, `clear` or
    `unknown`, and `unknown` carries kubectl's own reason. The cgroup version is
    not in the node API at all, so a node is only ever called cgroup v2 on
    evidence (a 1.35+ kubelet that is running, which refuses v1 by default, or
    an OS image whose default is known); otherwise that node is "could not
    check", not clear.

EVERY DATE IS CITED
    The table below was checked against the primary source on the date in
    CHECKED, and each finding links to it. A claim that could not be verified
    against a primary source is not here: the "10 June 2026" Bitnami date that
    circulated is Broadcom's removal of AWS channels, not of docker.io/bitnami,
    so the date used is Bitnami's own catalogue change.
"""
from __future__ import annotations

import json
import re
import subprocess
import threading
import time
from datetime import datetime, timezone

from . import kube

# When the dates and the removal table were last checked against their sources.
CHECKED = "3 December 2026"

# How long a radar stays fresh, and how long a stale one may still be shown
# while a new one is read behind it. FRESH is above the cluster page's own
# refresh (cluster.TTL, 20s, and the warmer's 200s pass), so the radar never
# reads a cluster more often than the page already does.
FRESH = 600.0
STALE = 6 * 3600.0
# A person's Re-run is honoured at most this often per cluster: the cluster
# page's own part lifetime.
RERUN_FLOOR = 20.0
# Background collections at once, across the estate. The Expiry radar can ask
# for every cluster at once; this keeps that from being a burst of kubectl.
BACKGROUND = 2
# A finding lists at most this many objects; the count says how many there are.
ITEMS_MAX = 40
TIMEOUT = 20

SOURCES = {
    "ingress-nginx": ("Kubernetes blog, 11 November 2025: Ingress NGINX retirement",
                      "https://kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/"),
    "gateway": ("Gateway API guides",
                "https://gateway-api.sigs.k8s.io/guides/"),
    "cgroup": ("Kubernetes blog, 6 October 2026: the cgroup v2 shift",
               "https://kubernetes.io/blog/2026/10/06/kubernetes-cgroups-v2-shift/"),
    "v135": ("Kubernetes v1.35 release, 17 December 2025",
             "https://kubernetes.io/blog/2025/12/17/kubernetes-v1-35-release/"),
    "containerd": ("containerd releases: support table",
                   "https://github.com/containerd/containerd/blob/main/RELEASES.md"),
    "bitnami": ("Bitnami: changes to the catalogue, effective 28 August 2025",
                "https://github.com/bitnami/containers/issues/83267"),
    "dashboard": ("kubernetes/dashboard: archived 21 January 2026",
                  "https://github.com/kubernetes/dashboard"),
    "headlamp": ("Kubernetes blog, 1 June 2026: from Dashboard to Headlamp",
                 "https://kubernetes.io/blog/2026/06/01/dashboard-to-headlamp/"),
    "apis": ("Kubernetes deprecated API migration guide",
             "https://kubernetes.io/docs/reference/using-api/deprecation-guide/"),
}

# Removed beta APIs, from the deprecation guide (SOURCES["apis"]), read on
# CHECKED. (minor removed in, group, version, resources, replacement). Kept to
# the releases a running cluster can still be one minor away from; the guide
# lists nothing removed after v1.32 on that date.
REMOVALS = [
    (25, "batch", "v1beta1", ("cronjobs",), "batch/v1"),
    (25, "discovery.k8s.io", "v1beta1", ("endpointslices",), "discovery.k8s.io/v1"),
    (25, "events.k8s.io", "v1beta1", ("events",), "events.k8s.io/v1"),
    (25, "autoscaling", "v2beta1", ("horizontalpodautoscalers",), "autoscaling/v2"),
    (25, "policy", "v1beta1", ("poddisruptionbudgets",), "policy/v1"),
    (25, "policy", "v1beta1", ("podsecuritypolicies",),
     "Pod Security Admission (no direct replacement)"),
    (25, "node.k8s.io", "v1beta1", ("runtimeclasses",), "node.k8s.io/v1"),
    (26, "flowcontrol.apiserver.k8s.io", "v1beta1",
     ("flowschemas", "prioritylevelconfigurations"),
     "flowcontrol.apiserver.k8s.io/v1beta3 or v1"),
    (26, "autoscaling", "v2beta2", ("horizontalpodautoscalers",), "autoscaling/v2"),
    (27, "storage.k8s.io", "v1beta1", ("csistoragecapacities",), "storage.k8s.io/v1"),
    (29, "flowcontrol.apiserver.k8s.io", "v1beta2",
     ("flowschemas", "prioritylevelconfigurations"),
     "flowcontrol.apiserver.k8s.io/v1"),
    (32, "flowcontrol.apiserver.k8s.io", "v1beta3",
     ("flowschemas", "prioritylevelconfigurations"),
     "flowcontrol.apiserver.k8s.io/v1"),
]
# The newest minor the table can speak for. Removals are listed in the guide
# releases ahead, so on CHECKED it speaks through the release then being cut;
# past that the table is too old to call "nothing removed" and says so.
TABLE_COVERS = 38

# OS images whose cgroup default is known. The API never reports the cgroup
# version, so this is evidence, labelled as such; a boot option can override
# either way. Order matters: the first match wins.
CGROUP_BY_OS = [
    (r"Talos", 2), (r"Bottlerocket", 2), (r"Flatcar", 2), (r"Fedora CoreOS", 2),
    (r"Amazon Linux 2023", 2), (r"Amazon Linux 2\b", 1),
    (r"Ubuntu (2[2-9]|[3-9]\d)\.", 2), (r"Ubuntu 21\.10", 2),
    (r"Ubuntu (1\d|20|21\.04)\.?", 1),
    (r"Debian GNU/Linux (1[1-9]|[2-9]\d)\b", 2),
    (r"Debian GNU/Linux ([1-9]|10)\b", 1),
    (r"(Red Hat Enterprise Linux|Rocky Linux|AlmaLinux|Oracle Linux Server|CentOS Stream)\D*(9|1\d)\b", 2),
    (r"(Red Hat Enterprise Linux|Rocky Linux|AlmaLinux|Oracle Linux Server|CentOS Linux|CentOS Stream)\D*[78]\b", 1),
]

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ── reading ────────────────────────────────────────────────────
def _reason(stderr: str, rc: int) -> str:
    """kubectl's own sentence, trimmed: "Forbidden: ... cannot list ..." is the
    whole diagnosis, and it is what "could not check" must show."""
    said = " ".join((stderr or "").split())
    said = re.sub(r"^Error from server \(([^)]+)\):\s*", r"\1: ", said)
    return said[:220] or f"kubectl exited {rc}"


def _read(cluster: dict, path: str, timeout: int = TIMEOUT):
    """(document, reason): GET one API path. Never raises."""
    base = kube.base_args(cluster)
    if not base:
        return None, "this cluster has no kubeconfig or context set"
    alive, why = kube.reachable(cluster)
    if not alive:
        return None, why or "the cluster did not answer"
    try:
        r = subprocess.run(base + ["get", "--raw", path,
                                   f"--request-timeout={max(3, timeout - 3)}s"],
                           capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, f"no answer within {timeout}s"
    except Exception as e:                                    # noqa: BLE001
        return None, type(e).__name__
    if r.returncode != 0:
        return None, _reason(r.stderr, r.returncode)
    try:
        return json.loads(r.stdout), ""
    except json.JSONDecodeError:
        return None, "the API server's answer was not JSON"


def _deprecated_metric(cluster: dict, timeout: int = TIMEOUT):
    """(lines, reason): only the apiserver_requested_deprecated_apis samples.

    /metrics is megabytes on a busy API server; it is streamed and filtered a
    line at a time so the radar never holds the whole text."""
    base = kube.base_args(cluster)
    if not base:
        return None, "this cluster has no kubeconfig or context set"
    alive, why = kube.reachable(cluster)
    if not alive:
        return None, why or "the cluster did not answer"
    keep: list = []
    try:
        p = subprocess.Popen(base + ["get", "--raw", "/metrics",
                                     f"--request-timeout={max(3, timeout - 3)}s"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True)
    except Exception as e:                                    # noqa: BLE001
        return None, type(e).__name__
    killer = threading.Timer(timeout, p.kill)
    killer.start()
    try:
        for line in p.stdout:
            if line.startswith("apiserver_requested_deprecated_apis{"):
                keep.append(line.strip())
        err = p.stderr.read()
        rc = p.wait()
    finally:
        killer.cancel()
    if rc != 0:
        return None, _reason(err, rc) if rc > 0 else f"no answer within {timeout}s"
    return keep, ""


def _items(doc) -> list:
    return (doc or {}).get("items") or []


def _minor(git_version: str):
    m = re.match(r"v?(\d+)\.(\d+)", git_version or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def gather(cluster: dict) -> dict:
    """Every input the checks need, as {name: (document, reason)}.

    The nodes and pods are the cluster page's own parts. A part answers
    "unreachable" for any failure, which is not a reason anybody can act on,
    so on a failure one small read (`limit=1`) asks the API server why."""
    from . import cluster as clusterview
    from .fleet import _pmap

    def part(name, path):
        got = clusterview.part(cluster, name) or {}
        if got.get("error") or got.get("collecting"):
            _doc, why = _read(cluster, path)
            return None, why or "could not be read"
        return got, ""

    reads = {
        "nodes": lambda: part("nodes", "/api/v1/nodes?limit=1"),
        "pods": lambda: part("pods", "/api/v1/pods?limit=1"),
        "version": lambda: _read(cluster, "/version"),
        "apis": lambda: _read(cluster, "/apis"),
        "ingresses": lambda: _read(cluster, "/apis/networking.k8s.io/v1/ingresses"),
        "ingressclasses": lambda: _read(
            cluster, "/apis/networking.k8s.io/v1/ingressclasses"),
        # Node events are recorded in "default"; the selector keeps this to the
        # one reason the kubelet gives for starting on cgroup v1.
        "cgroup_events": lambda: _read(
            cluster, "/api/v1/events?fieldSelector=reason%3DCgroupV1&limit=500"),
        "metric": lambda: _deprecated_metric(cluster),
    }
    names = list(reads)
    got = _pmap(lambda n: reads[n](), names, workers=4)
    inputs = {n: (g if g else (None, "the read did not finish"))
              for n, g in zip(names, got)}
    # The removal table is checked only for the next minor, so only those
    # group-versions are opened, and only when discovery serves them.
    ver = _minor(((inputs["version"][0]) or {}).get("gitVersion", ""))
    served = _served_groups(inputs["apis"][0])
    wanted = []
    if ver:
        for rel, group, gv, res, _rep in REMOVALS:
            if rel == ver[1] + 1 and gv in served.get(group, ()):
                wanted.append((group, gv))
    for group, gv in dict.fromkeys(wanted):
        inputs[f"gv:{group}/{gv}"] = _read(cluster, f"/apis/{group}/{gv}")
        doc = inputs[f"gv:{group}/{gv}"][0] or {}
        for r in doc.get("resources") or []:
            name = r.get("name", "")
            if "/" in name:
                continue
            if any(rel == ver[1] + 1 and g == group and v == gv and name in res
                   for rel, g, v, res, _rep in REMOVALS):
                inputs[f"list:{group}/{gv}/{name}"] = _read(
                    cluster, f"/apis/{group}/{gv}/{name}?limit=500")
    return inputs


def _served_groups(apis_doc) -> dict:
    out: dict = {}
    for g in (apis_doc or {}).get("groups") or []:
        out[g.get("name", "")] = tuple(v.get("version", "")
                                       for v in g.get("versions") or [])
    return out


# ── the checks ─────────────────────────────────────────────────
def _check(key, title, date, reason, fix, links):
    return {"key": key, "title": title, "date": date, "reason": reason,
            "fix": fix, "links": [SOURCES[k] for k in links],
            "status": "clear", "items": [], "note": "", "severity": ""}


def _settle(c: dict, unknown: str = "", partly: str = "") -> dict:
    """Decide the state. Findings win; an unread input with no findings is
    "could not check", never clear; a partial read keeps its note.

    `partly` is a supporting read that could not be made while the check
    itself was: it is named, but does not turn a check that ran into one that
    did not."""
    c["items"].sort(key=lambda i: (SEV_ORDER.get(i["severity"], 9), i["object"]))
    if c["items"]:
        c["status"] = "found"
        c["severity"] = c["items"][0]["severity"]
        c["count"] = len(c["items"])
        c["items"] = c["items"][:ITEMS_MAX]
    elif unknown:
        c["status"] = "unknown"
    c.setdefault("count", 0)
    said = "; ".join(x for x in (unknown, partly) if x)
    if said:
        c["note"] = f"could not check: {said}"
    return c


def _image_parts(ref: str) -> tuple:
    """(registry, path) of an image reference, tag and digest removed. A name
    with no registry is Docker Hub's, and a one-part name is in library/."""
    name = ref.split("@", 1)[0]
    head, _, rest = name.partition("/")
    if rest and ("." in head or ":" in head or head == "localhost"):
        registry, path = head, rest
    else:
        registry, path = "docker.io", name
    if ":" in path.rsplit("/", 1)[-1]:
        path = path.rsplit(":", 1)[0]
    if registry in ("index.docker.io", "registry-1.docker.io"):
        registry = "docker.io"
    if registry == "docker.io" and "/" not in path:
        path = "library/" + path
    return registry, path


def _pod_images(pods: dict):
    """(namespace, workload, image) once per workload and image, with a pod
    count: a Deployment of twelve replicas is one thing to fix."""
    seen: dict = {}
    for p in (pods or {}).get("pods") or []:
        for ref in p.get("refs") or []:
            k = (p.get("namespace", ""), p.get("workload") or p.get("name", ""),
                 ref)
            seen[k] = seen.get(k, 0) + 1
    return seen


def check_ingress_nginx(inp: dict) -> dict:
    c = _check("ingress-nginx", "ingress-nginx controller and its annotations",
               "March 2026",
               "The Ingress NGINX project stopped in March 2026: no further "
               "releases, bug fixes or security fixes. Existing installs keep "
               "running, unpatched. Its nginx.ingress.kubernetes.io annotations "
               "are not understood by other controllers.",
               "Move to Gateway API or another maintained Ingress controller, "
               "and rewrite each annotation for the new controller before "
               "switching traffic.",
               ["ingress-nginx", "gateway"])
    pods, pods_why = inp.get("pods", (None, "not read"))
    classes, classes_why = inp.get("ingressclasses", (None, "not read"))
    ings, ings_why = inp.get("ingresses", (None, "not read"))
    gaps = []
    if pods is not None:
        for (ns, wl, ref), n in _pod_images(pods).items():
            _reg, path = _image_parts(ref)
            # The community controller only. NGINX Inc's own controller
            # (nginx/nginx-ingress, nginx.org/ingress-controller) is a different
            # project and is maintained.
            if re.search(r"(^|/)ingress-nginx/controller(-chroot)?$", path):
                c["items"].append({
                    "severity": "high", "object": f"{ns}/{wl}",
                    "detail": f"runs {ref} ({n} pod{'s' if n != 1 else ''})"})
    else:
        gaps.append(f"pods: {pods_why}")
    if classes is not None:
        for ic in _items(classes):
            if (ic.get("spec") or {}).get("controller") == "k8s.io/ingress-nginx":
                c["items"].append({
                    "severity": "medium",
                    "object": f"IngressClass {ic['metadata'].get('name', '')}",
                    "detail": "names the k8s.io/ingress-nginx controller"})
    else:
        gaps.append(f"ingress classes: {classes_why}")
    controller = any(i["severity"] == "high" for i in c["items"])
    if ings is not None:
        for i in _items(ings):
            meta = i.get("metadata") or {}
            keys = sorted(k for k in (meta.get("annotations") or {})
                          if k.startswith("nginx.ingress.kubernetes.io/"))
            if keys:
                c["items"].append({
                    "severity": "medium" if controller else "low",
                    "object": f"{meta.get('namespace', '')}/{meta.get('name', '')}",
                    "detail": f"{len(keys)} nginx.ingress.kubernetes.io "
                              f"annotation{'s' if len(keys) != 1 else ''}: "
                              + ", ".join(k.split('/', 1)[1] for k in keys[:6])
                              + (" …" if len(keys) > 6 else "")})
    else:
        gaps.append(f"ingresses: {ings_why}")
    return _settle(c, "; ".join(gaps))


def _cgroup_of_node(n: dict, confirmed: set):
    """(version or None, evidence)."""
    if n.get("name") in confirmed:
        return 1, "the kubelet reported a CgroupV1 event"
    ver = _minor(n.get("version", ""))
    if ver and ver >= (1, 35) and n.get("ready"):
        return 2, "a 1.35+ kubelet is running, and it refuses cgroup v1 by default"
    for pat, v in CGROUP_BY_OS:
        if re.search(pat, n.get("os", "")):
            return v, f"the default of {n.get('os')}"
    return None, n.get("os") or "OS not reported"


def check_cgroup(inp: dict, next_minor) -> dict:
    c = _check("cgroup-v1", "Nodes on cgroup v1",
               "Kubernetes v1.35, 17 December 2025",
               "From v1.35 the kubelet does not start on a cgroup v1 node "
               "(failCgroupV1 defaults to true). Setting it to false is a "
               "temporary escape only.",
               "Move these nodes to an OS image or boot setting with cgroup v2 "
               "(the unified hierarchy) before upgrading to v1.35.",
               ["cgroup", "v135"])
    nodes, why = inp.get("nodes", (None, "not read"))
    if nodes is None:
        return _settle(c, f"nodes: {why}")
    events, ev_why = inp.get("cgroup_events", (None, ""))
    confirmed = {((e.get("involvedObject") or {}).get("name") or "")
                 for e in _items(events)
                 if (e.get("involvedObject") or {}).get("kind") == "Node"}
    sev = "critical" if next_minor and next_minor >= 35 else "high"
    unknown = []
    for n in nodes.get("nodes") or []:
        v, evidence = _cgroup_of_node(n, confirmed)
        if v == 1:
            likely = "" if n.get("name") in confirmed else "likely "
            c["items"].append({"severity": sev, "object": n.get("name", ""),
                               "detail": f"{likely}cgroup v1: {evidence}"})
        elif v is None:
            unknown.append(n.get("name", ""))
    note = ""
    if unknown:
        note = (f"the Kubernetes API does not report the cgroup version, and "
                f"{len(unknown)} node(s) run an OS whose default is not known "
                f"here ({', '.join(unknown[:5])}{' …' if len(unknown) > 5 else ''})")
        if events is None and ev_why:
            note += f"; node events: {ev_why}"
    return _settle(c, note)


def check_containerd(inp: dict, minor) -> dict:
    c = _check("containerd-1", "Nodes on containerd 1.x",
               "Kubernetes v1.35 (17 December 2025) is the last release to "
               "support it; containerd 1.7 reached end of life on 30 September 2026",
               "SIG Node named v1.35 the last Kubernetes release to support the "
               "containerd 1.x series; the next minor needs containerd 2.0 or "
               "later. containerd 1.7 itself gets no more releases.",
               "Upgrade the node image or containerd to 2.x before the "
               "Kubernetes upgrade past v1.35.",
               ["v135", "containerd"])
    nodes, why = inp.get("nodes", (None, "not read"))
    if nodes is None:
        return _settle(c, f"nodes: {why}")
    sev = "critical" if minor and minor >= 35 else "high"
    unreported = []
    for n in nodes.get("nodes") or []:
        rt = n.get("runtime") or ""
        if not rt:
            unreported.append(n.get("name", ""))
        elif re.match(r"containerd://v?1\.", rt):
            c["items"].append({"severity": sev, "object": n.get("name", ""),
                               "detail": rt})
    return _settle(c, (f"{len(unreported)} node(s) report no container runtime"
                       if unreported else ""))


def check_bitnami(inp: dict) -> dict:
    c = _check("bitnami", "Images from Bitnami's public catalogue",
               "28 August 2025",
               "From 28 August 2025 docker.io/bitnami keeps only a small set of "
               "latest-tag images for development; versioned tags moved to "
               "docker.io/bitnamilegacy, which gets no updates. A pod that "
               "pulls again (a new node, an evicted pod) can fail, and nothing "
               "here gets security fixes.",
               "Switch each workload to a maintained image (the project's own, "
               "or a supported catalogue) and pin it by digest.",
               ["bitnami"])
    pods, why = inp.get("pods", (None, "not read"))
    if pods is None:
        return _settle(c, f"pods: {why}")
    for (ns, wl, ref), n in _pod_images(pods).items():
        reg, path = _image_parts(ref)
        owner = path.split("/", 1)[0] if reg == "docker.io" else ""
        segs = path.split("/")
        if owner in ("bitnami", "bitnamilegacy"):
            sev = "high" if owner == "bitnami" else "medium"
            where = ""
        elif reg != "docker.io" and any(s in ("bitnami", "bitnamilegacy")
                                        for s in segs[:-1]):
            sev, where = "medium", " (a copy in another registry: it still pulls, "\
                                   "but gets no updates)"
        else:
            continue
        c["items"].append({"severity": sev, "object": f"{ns}/{wl}",
                           "detail": f"{ref}{where} ({n} pod{'s' if n != 1 else ''})"})
    return _settle(c)


def check_dashboard(inp: dict) -> dict:
    c = _check("dashboard", "Kubernetes Dashboard installed",
               "archived 21 January 2026",
               "The kubernetes/dashboard repository was archived on 21 January "
               "2026 and is no longer maintained, so it gets no security fixes; "
               "it usually runs with broad rights.",
               "Remove it, or replace it with Headlamp (the project's own "
               "recommendation) or another maintained UI.",
               ["dashboard", "headlamp"])
    pods, why = inp.get("pods", (None, "not read"))
    if pods is None:
        return _settle(c, f"pods: {why}")
    for (ns, wl, ref), n in _pod_images(pods).items():
        _reg, path = _image_parts(ref)
        if re.search(r"(^|/)kubernetesui/(dashboard|metrics-scraper)"
                     r"|(^|/)kubernetes-dashboard(-amd64|-arm64)?$", path):
            c["items"].append({"severity": "medium", "object": f"{ns}/{wl}",
                               "detail": f"runs {ref} ({n} pod{'s' if n != 1 else ''})"})
    return _settle(c)


def check_apis(inp: dict, minor, next_minor) -> dict:
    c = _check("removed-apis", "APIs removed in the next minor release",
               f"removal table checked {CHECKED}",
               "A removed API version stops being served on upgrade: manifests, "
               "charts and clients that still name it fail. Stored objects are "
               "kept and served under the newer version.",
               "Change every manifest, chart and client to the replacement "
               "version before upgrading (kubectl convert can rewrite a file).",
               ["apis"])
    if next_minor is None:
        _d, why = inp.get("version", (None, "not read"))
        return _settle(c, f"server version: {why or 'not recognised'}")
    c["title"] = f"APIs removed in v1.{next_minor}"
    gaps = []
    apis, apis_why = inp.get("apis", (None, "not read"))
    if next_minor > TABLE_COVERS:
        gaps.append(f"the removal table in this EnvMap release was checked on "
                    f"{CHECKED} and does not cover v1.{next_minor}")
    elif apis is None:
        gaps.append(f"API discovery: {apis_why}")
    else:
        served = _served_groups(apis)
        for rel, group, gv, res, rep in REMOVALS:
            if rel != next_minor or gv not in served.get(group, ()):
                continue
            _gvdoc, gv_why = inp.get(f"gv:{group}/{gv}", (None, ""))
            if gv_why:
                gaps.append(f"{group}/{gv}: {gv_why}")
                continue
            for name in res:
                doc, why = inp.get(f"list:{group}/{gv}/{name}", (None, ""))
                if doc is None and why:
                    gaps.append(f"{group}/{gv} {name}: {why}")
                    continue
                if doc is None:
                    continue                # the group-version does not serve it
                n = len(_items(doc)) + int((doc.get("metadata") or {})
                                           .get("remainingItemCount") or 0)
                c["items"].append({
                    "severity": "medium", "object": f"{group}/{gv} {name}",
                    "detail": f"still served, {n} object(s) exist; removed in "
                              f"v1.{rel}, use {rep}"})
    lines, m_why = inp.get("metric", (None, "not read"))
    partly = ""
    if lines is None:
        # Supporting evidence only: the table and discovery are the check,
        # and a read-only token is seldom allowed /metrics.
        partly = (f"which clients still call deprecated APIs "
                  f"(apiserver /metrics): {m_why}")
    else:
        for line in lines:
            labels = dict(re.findall(r'(\w+)="([^"]*)"', line))
            rel = _minor("v" + labels.get("removed_release", ""))
            if not rel or rel[1] > next_minor:
                continue                    # removed later: not this upgrade
            g = labels.get("group") or "core"
            res = labels.get("resource", "")
            sub = labels.get("subresource")
            c["items"].append({
                "severity": "high",
                "object": f"{g}/{labels.get('version', '')} {res}"
                          + (f"/{sub}" if sub else ""),
                "detail": f"called by a client since the API server last "
                          f"started; removed in v{labels.get('removed_release')}"})
    return _settle(c, "; ".join(gaps), partly)


def assess(inputs: dict) -> dict:
    """The radar from recorded inputs. Pure: tests feed it API answers."""
    ver_doc, ver_why = inputs.get("version", (None, "not read"))
    ver = _minor((ver_doc or {}).get("gitVersion", ""))
    minor = ver[1] if ver else None
    nxt = minor + 1 if minor is not None else None
    checks = [
        check_ingress_nginx(inputs),
        check_cgroup(inputs, nxt),
        check_containerd(inputs, minor),
        check_bitnami(inputs),
        check_dashboard(inputs),
        check_apis(inputs, minor, nxt),
    ]
    # `clean`, not `clear`: Jinja reads `counts.clear` as the dict's method
    counts = {"found": sum(1 for c in checks if c["status"] == "found"),
              "unknown": sum(1 for c in checks if c["status"] == "unknown"),
              "clean": sum(1 for c in checks if c["status"] == "clear")}
    worst = min((c["severity"] for c in checks if c["status"] == "found"),
                key=lambda s: SEV_ORDER.get(s, 9), default="")
    return {"error": "", "version": (ver_doc or {}).get("gitVersion", ""),
            "minor": minor, "next": nxt, "checks": checks, "counts": counts,
            "worst": worst, "partial": sum(1 for c in checks
                                           if c["status"] != "unknown" and c["note"]),
            "at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "checked": CHECKED}


def unreachable(why: str) -> dict:
    """Every check "could not check", with the reason — never an empty radar."""
    inputs = {k: (None, why) for k in ("nodes", "pods", "version", "apis",
                                       "ingresses", "ingressclasses", "metric")}
    got = assess(inputs)
    got["error"] = why
    return got


# The reads, for "where does this come from" — every one is a get anybody can
# run with the same kubeconfig.
READS = [
    ("kubectl get nodes -o json", "kubelet version, OS image, container runtime"),
    ("kubectl get pods -A -o json", "the images running (containers and init containers)"),
    ("kubectl get --raw /version", "the server's minor release"),
    ("kubectl get --raw /apis", "which API group-versions are served"),
    ("kubectl get ingressclasses,ingresses -A -o json",
     "the ingress-nginx controller class and nginx annotations"),
    ("kubectl get events -A --field-selector reason=CgroupV1",
     "kubelets that reported starting on cgroup v1"),
    ("kubectl get --raw /metrics | grep apiserver_requested_deprecated_apis",
     "deprecated APIs clients actually called since the API server started"),
]


# ── the cache ──────────────────────────────────────────────────
_cache: dict = {}            # cid -> (time, result)
_busy: set = set()
_guard = threading.Lock()
_slots = threading.Semaphore(BACKGROUND)


def _key(cluster: dict) -> str:
    return cluster.get("id") or cluster.get("context", "")


def _collect(cluster: dict) -> dict:
    alive, why = kube.reachable(cluster)
    if not kube.base_args(cluster):
        return unreachable("this cluster has no kubeconfig or context set")
    if not alive:
        return unreachable(why or "the cluster did not answer")
    return assess(gather(cluster))


def _behind(cluster: dict) -> None:
    key = _key(cluster)
    with _guard:
        if key in _busy:
            return
        _busy.add(key)

    def run():
        try:
            with _slots:
                _cache[key] = (time.time(), _collect(cluster))
        except Exception:                                     # noqa: BLE001
            pass
        finally:
            with _guard:
                _busy.discard(key)

    threading.Thread(target=run, name=f"eol-{key}", daemon=True).start()


def peek(cluster: dict) -> dict | None:
    """What is cached, at any age up to STALE; starts a refresh when it is past
    FRESH or missing. Never waits."""
    hit = _cache.get(_key(cluster))
    age = time.time() - hit[0] if hit else None
    if hit is None or age >= FRESH:
        _behind(cluster)
    if hit and age < STALE:
        return {**hit[1], "age": int(age)}
    return None


def radar(cluster: dict, refresh: bool = False) -> dict:
    """For the cluster page: the cached radar, or read now when there is none.
    A Re-run reads again, but never more often than RERUN_FLOOR."""
    key = _key(cluster)
    hit = _cache.get(key)
    age = time.time() - hit[0] if hit else None
    if hit and age < STALE and not (refresh and age >= RERUN_FLOOR):
        return peek(cluster) or {**hit[1], "age": int(age)}
    got = _collect(cluster)
    _cache[key] = (time.time(), got)
    return {**got, "age": 0}


def forget(cluster: dict | None = None) -> None:
    if cluster is None:
        _cache.clear()
    else:
        _cache.pop(_key(cluster), None)


def summary(user) -> dict:
    """Every cluster this person may open, from the cache only: for the Expiry
    radar, which must not wait on twenty clusters. Missing ones are read
    behind the page and named as still reading."""
    from . import rbac, store
    seen = rbac.visible_clusters(user, "clusters")
    rows, reading = [], 0
    for pid, proj in store.projects().items():
        for cid, c in (proj.get("clusters") or {}).items():
            if seen is not None and cid not in seen:
                continue
            got = peek({**c, "id": cid})
            href = f"/clusters?project={pid}&cluster={cid}&tab=upgrades"
            if got is None:
                reading += 1
                rows.append({"cid": cid, "name": c.get("name", cid),
                             "href": href, "reading": True})
                continue
            rows.append({"cid": cid, "name": c.get("name", cid), "href": href,
                         "reading": False, "error": got.get("error", ""),
                         "found": got["counts"]["found"],
                         "unknown": got["counts"]["unknown"],
                         "worst": got.get("worst", ""),
                         "version": got.get("version", ""),
                         "titles": [ch["title"] for ch in got["checks"]
                                    if ch["status"] == "found"]})
    # worst first; a cluster that could not be checked before a clear one,
    # because "unknown" is the one that still needs somebody
    rows.sort(key=lambda r: (r["reading"], SEV_ORDER.get(r.get("worst") or "", 9),
                             -(r.get("found") or 0), -(r.get("unknown") or 0),
                             r["name"].lower()))
    return {"rows": rows, "reading": reading,
            "found": sum(r.get("found") or 0 for r in rows),
            "unknown": sum(r.get("unknown") or 0 for r in rows),
            "clusters": len(rows),
            "affected": sum(1 for r in rows if r.get("found"))}
