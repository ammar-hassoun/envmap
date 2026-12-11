"""Repository hygiene: plaintext secrets and unpinned GitHub Actions, found in
the GitOps working copies the portal already holds.

WHY IT IS SHAPED LIKE THIS
    Coding agents write passwords into values files, and a workflow that says
    `uses: someone/action@v3` runs whatever that tag points at on the day it
    runs. Both are visible in a checkout EnvMap has on disk anyway, so the check
    reads those checkouts and nothing else:

    * **Read-only, local, capped.** No clone of its own, no external scanner,
      no upload. It walks the working copies `repo.checkout` already resolves,
      at most MAX_FILES files and MAX_BYTES bytes per checkout, and skips a file
      bigger than MAX_FILE_BYTES. A checkout that hits a cap says so
      (`partial`), never a silent short answer.
    * **A finding never carries the value.** File, line, key and rule — that
      is the whole record, and it is the only thing cached, rendered, sent to
      an MCP client or written to the audit trail. The value is read again from
      the file at the moment somebody presses Seal, handed to kubeseal, and
      dropped.
    * **It runs on the worker's repository cadence** (`warmer._sync_repos`
      runs first, so the scan sees what was just fetched) and a page view only
      reads the cache. A checkout is rescanned when its fingerprint moves —
      HEAD, the porcelain status and the modification time of every dirty
      file — so an idle estate costs a few `git` reads per pass.

WHAT IS NOT A FINDING
    Everything already sealed, encrypted or referenced: a SealedSecret block or
    document, `encryptedData`, a SOPS-encrypted file, an ExternalSecret,
    `secretKeyRef`/`valueFrom`, `${VAR}`-style and Helm-template placeholders,
    and the obvious examples (`changeme`, `example`, `<...>`). A line carrying
    `envmap:ignore` in a comment is the escape hatch for anything else, and it
    lives in the file, so the decision is reviewed in git like any other.

The parser is a line scanner with an indentation stack rather than a YAML
loader, on purpose: Helm templates in the same repository are not valid YAML,
a duplicate key must not hide the line after it, and the line number is the
whole point of a finding.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import threading
import time
from pathlib import Path

from .env import GIT, TOOL_PATH

# ── limits ─────────────────────────────────────────────────────
MAX_FILES = 5000              # files read per checkout, per scan
MAX_BYTES = 64 * 1024 * 1024  # bytes read per checkout, per scan
MAX_FILE_BYTES = 512 * 1024   # a bigger file is skipped (lock files, bundles)
MAX_FINDINGS = 500            # findings kept per checkout
SKIP_DIRS = {".git", "node_modules", ".terraform", "__pycache__", ".venv"}

# What each rule is called on the page, and how bad it is.
RULES = {
    "secret-key": ("Plaintext secret", "high",
                   "a key named like a password, token or secret has a literal value"),
    "k8s-secret": ("Kubernetes Secret in git", "high",
                   "a Secret's data or stringData holds a value in the clear"),
    "env-secret": ("Plaintext secret", "high",
                   "an environment file sets a password, token or secret"),
    "private-key": ("Private key", "critical",
                    "a private key block is committed"),
    "aws-access-key": ("AWS access key", "critical", "an AWS access key id"),
    "github-token": ("GitHub token", "critical", "a GitHub token"),
    "gitlab-token": ("GitLab token", "critical", "a GitLab personal access token"),
    "slack-token": ("Slack token", "high", "a Slack token"),
    "slack-webhook": ("Slack webhook", "high", "a Slack incoming webhook address"),
    "google-api-key": ("Google API key", "high", "a Google API key"),
    "stripe-key": ("Stripe live key", "critical", "a Stripe live secret key"),
    "url-credentials": ("Password in a URL", "high",
                        "an address carries user:password@"),
    "action-unpinned": ("Action not pinned to a commit", "medium",
                        "a GitHub Action is used by tag or branch, not by commit SHA"),
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SECRET_RULES = {k for k in RULES if k != "action-unpinned"}

# ── what counts as a secret-shaped key ─────────────────────────
# Compared with every non-alphanumeric removed and lower-cased, so
# DB_PASSWORD, dbPassword and db-password are one name. A SUFFIX, not a
# substring: `secretName`, `tokenUrl` and `passwordPolicy` do not end in one.
_SECRET_SUFFIXES = (
    "password", "passwd", "pwd", "passphrase", "secret", "token", "apikey",
    "secretkey", "accesskey", "privatekey", "clientsecret", "credential",
    "credentials", "authkey", "masterkey", "encryptionkey", "signingkey",
    "webhookurl",
)
# ...unless it is plainly the NAME of somewhere a secret lives.
_NOT_SECRET_PREFIXES = ("existing", "use", "enable", "create", "generate")

# Any ancestor key with one of these names puts the line out of scope: the
# value under it is sealed, encrypted, or a reference to a secret elsewhere.
_SKIP_PARENTS = {"sealedsecret", "sealedsecrets", "encrypteddata", "secretkeyref",
                 "valuefrom", "externalsecret", "externalsecrets", "remoteref",
                 "secretref", "secretstoreref", "sops", "existingsecret",
                 "vault", "vaultannotations"}
# Whole documents that are themselves the sealed or referenced form.
_SKIP_KINDS = {"sealedsecret", "externalsecret", "clusterexternalsecret",
               "secretstore", "clustersecretstore", "pushsecret",
               "vaultstaticsecret", "vaultdynamicsecret", "infisicalsecret",
               "onepassworditem"}

# ── what counts as an example, a placeholder or a reference ────
_PLACEHOLDER_RX = [
    re.compile(r"^\$\{[^}]*\}$"),            # ${VAR}
    re.compile(r"^\$\([^)]*\)$"),            # $(VAR)
    re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$"),  # $VAR
    re.compile(r"\{\{.*\}\}"),               # a Helm/Jinja template anywhere
    re.compile(r"^<[^>]*>$"),                # <your-password>
    re.compile(r"^%\([^)]*\)s$"),            # %(name)s
    re.compile(r"^\*+$"),                    # *****
    re.compile(r"^(.)\1{3,}$"),              # xxxx, 0000
]
_PLACEHOLDER_PREFIXES = ("enc[", "vault:", "ref+", "secret://", "sm://",
                         "arn:aws:secretsmanager", "arn:aws:ssm", "akv://",
                         "op://", "gcp:secretmanager", "env:", "file:",
                         "${", "#{")
_PLACEHOLDER_WORDS = ("changeme", "change_me", "change-me", "changethis",
                      "example", "placeholder", "dummy", "redacted", "replaceme",
                      "replace_me", "replace-me", "your_", "your-", "yourpass",
                      "notset", "not-set", "fixme", "todo", "tbd", "fake",
                      "sample", "xxxx", "<", ">")
_PLACEHOLDER_EXACT = {"password", "secret", "token", "test", "none", "null", "nil",
                      "true", "false", "yes", "no", "on", "off", "n/a", "na",
                      "empty", "default", "unset", "required", "optional", "~",
                      "''", '""'}

IGNORE_MARK = re.compile(r"envmap:\s*ignore", re.I)

# ── token shapes, checked on every text line of every file ─────
_TOKEN_RX = [
    ("private-key", re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("slack-webhook", re.compile(
        r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b")),
    ("url-credentials", re.compile(
        r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@'\"]{1,64}:([^\s@/'\"]{3,128})@[^\s/'\"]+")),
]

_YAML_EXT = (".yaml", ".yml")
_KEY_RX = re.compile(
    r"""^(?P<indent>\s*)(?P<dash>(?:-\s+)*)(?P<key>"[^"]+"|'[^']+'|[^\s:#'"{\[][^:#]*?)\s*:(?:\s+(?P<rest>.*))?$""")
_USES_RX = re.compile(r"""^\s*(?:-\s+)?uses:\s*["']?([^\s"'#]+)""")
_SHA_RX = re.compile(r"^[0-9a-f]{40}$")
_ENV_RX = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$")


# ── the rules ──────────────────────────────────────────────────
def _norm(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def secret_key(key: str) -> bool:
    """Is this key NAMED like something that holds a secret?"""
    n = _norm(key)
    if not n or n.startswith(_NOT_SECRET_PREFIXES):
        return False
    return n.endswith(_SECRET_SUFFIXES)


def placeholder(value: str) -> bool:
    """Is this value an example, a placeholder or a reference, not a secret?"""
    v = (value or "").strip()
    if len(v) < 4:
        return True
    low = v.lower()
    if low in _PLACEHOLDER_EXACT:
        return True
    if re.fullmatch(r"-?\d+(?:\.\d+)?", v):          # a number, a port, a ttl
        return True
    if low.startswith(_PLACEHOLDER_PREFIXES):
        return True
    if any(w in low for w in _PLACEHOLDER_WORDS):
        return True
    return any(rx.search(v) for rx in _PLACEHOLDER_RX)


def _strip_comment(rest: str) -> tuple[str, str]:
    """(value, comment) — a `#` starts a comment only outside quotes and after
    whitespace, which is YAML's own rule."""
    q = ""
    for i, ch in enumerate(rest):
        if q:
            if ch == q:
                q = ""
            continue
        if ch in ("'", '"') and (i == 0 or rest[i - 1] in " \t:"):
            q = ch
        elif ch == "#" and (i == 0 or rest[i - 1] in " \t"):
            return rest[:i].rstrip(), rest[i:]
    return rest.rstrip(), ""


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def _reference_name(key: str, value: str) -> bool:
    """`passwordSecret: db-credentials` names a Secret; it is not one."""
    n = _norm(key)
    return (n.endswith("secret") and n not in ("secret", "clientsecret")
            and bool(re.fullmatch(r"[a-z0-9]([-a-z0-9.]*[a-z0-9])?", value))
            and "-" in value)


def _finding(rule: str, rel: str, line: int, key: str, **extra) -> dict:
    label, sev, _why = RULES[rule]
    out = {"rule": rule, "label": label, "severity": sev, "file": rel,
           "line": line, "key": key}
    out.update(extra)
    out["id"] = hashlib.sha1(f"{rel}\n{line}\n{rule}\n{key}".encode()).hexdigest()[:12]
    return out


def _tokens(rel: str, n: int, line: str, key: str) -> list[dict]:
    out = []
    for rule, rx in _TOKEN_RX:
        m = rx.search(line)
        if not m:
            continue
        hit = m.group(1) if rule == "url-credentials" else m.group(0)
        if rule == "url-credentials":
            if placeholder(_unquote(hit)):
                continue
        elif rule != "private-key" and ("EXAMPLE" in hit.upper()
                                         or re.search(r"(.)\1{7,}", hit)):
            continue
        out.append(_finding(rule, rel, n, key or ""))
        break                      # one finding per line is enough to act on
    return out


def _doc_kinds(lines: list[str]) -> list[str]:
    """The `kind:` of the YAML document each line belongs to, lower-cased."""
    kinds, start, cur = [""] * len(lines), 0, ""

    def close(end):
        for i in range(start, end):
            kinds[i] = cur

    for i, ln in enumerate(lines):
        if ln.startswith("---"):
            close(i)
            start, cur = i, ""
            continue
        m = re.match(r"^kind:\s*['\"]?([A-Za-z]+)", ln)
        if m:
            cur = m.group(1).lower()
    close(len(lines))
    return kinds


def scan_yaml(rel: str, text: str) -> list[dict]:
    """Secrets in one YAML file. Each finding carries `path`, the keys from the
    document root to the line, which is what Seal needs to remove it."""
    if re.search(r"(?m)^sops:\s*$", text) and "ENC[" in text:
        return []                  # a SOPS-encrypted file: sealed by definition
    lines = text.split("\n")
    kinds = _doc_kinds(lines)
    out: list[dict] = []
    stack: list[tuple[int, str, bool]] = []   # (indent, key, in a list)
    block_at, block_key = None, ""           # inside a | or > scalar
    item_names: dict[int, str] = {}          # list-item depth -> its `name:`
    for i, ln in enumerate(lines):
        n = i + 1
        if ln.startswith("---"):
            stack, block_at, item_names = [], None, {}
            continue
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        ind = len(ln) - len(ln.lstrip())
        ignored = bool(IGNORE_MARK.search(ln))
        if block_at is not None:
            if ind > block_at:
                if not ignored and kinds[i] not in _SKIP_KINDS:
                    out += _tokens(rel, n, ln, block_key)
                continue
            block_at = None
        m = _KEY_RX.match(ln)
        if not m:
            if not ignored and kinds[i] not in _SKIP_KINDS:
                out += _tokens(rel, n, ln, stack[-1][1] if stack else "")
            continue
        key = _unquote(m.group("key").strip())
        depth = ind + len(m.group("dash"))
        listed = bool(m.group("dash"))
        while stack and stack[-1][0] >= depth:
            stack.pop()
        path = [k for _d, k, _l in stack] + [key]
        for d in [d for d in item_names if d > depth]:
            item_names.pop(d)              # those list items have ended
        in_list = listed or depth in item_names or any(l for _d, _k, l in stack)
        value, _comment = _strip_comment(m.group("rest") or "")
        stack.append((depth, key, listed))
        # A container's `env:` list says its secret in two lines — `- name:
        # DB_PASSWORD` then `value: hunter2` — and neither key is secret-shaped
        # on its own. The item's name is remembered for the value beside it.
        if listed:
            item_names[depth] = ""
        if key == "name":
            item_names[depth] = _unquote(value)
        if value[:1] in ("|", ">"):
            block_at, block_key = depth, key
            continue
        if ignored or kinds[i] in _SKIP_KINDS:
            continue
        if any(_norm(p) in _SKIP_PARENTS for p in path):
            continue
        if not value or value[:1] in ("&", "*", "!", "{", "["):
            out += _tokens(rel, n, ln, key) if value else []
            continue
        raw = _unquote(value)
        rule = ""
        if kinds[i] == "secret" and len(path) == 2 and path[0] in ("data", "stringData"):
            rule = "k8s-secret"
        elif secret_key(key) and not _reference_name(key, raw):
            rule = "secret-key"
        shown = ".".join(path)
        if (not rule and key == "value" and in_list
                and secret_key(item_names.get(depth) or "")):
            rule, shown = "secret-key", f"{'.'.join(path[:-1])}[{item_names[depth]}].value"
        if rule and not placeholder(raw):
            out.append(_finding(rule, rel, n, shown, path=path,
                                in_list=in_list))
            continue
        out += _tokens(rel, n, ln, ".".join(path))
    return out


def scan_env(rel: str, text: str) -> list[dict]:
    """KEY=value files (`.env`, `*.env`, `*.properties`)."""
    out = []
    for i, ln in enumerate(text.split("\n")):
        if not ln.strip() or ln.lstrip().startswith("#") or IGNORE_MARK.search(ln):
            continue
        m = _ENV_RX.match(ln)
        if m and secret_key(m.group(1)):
            value, _c = _strip_comment(m.group(2))
            if not placeholder(_unquote(value)):
                out.append(_finding("env-secret", rel, i + 1, m.group(1)))
                continue
        out += _tokens(rel, i + 1, ln, m.group(1) if m else "")
    return out


def scan_plain(rel: str, text: str) -> list[dict]:
    out = []
    for i, ln in enumerate(text.split("\n")):
        if ln.strip() and not IGNORE_MARK.search(ln):
            out += _tokens(rel, i + 1, ln, "")
    return out


def scan_workflow(rel: str, text: str) -> list[dict]:
    """`uses:` lines in a GitHub Actions workflow that are not a commit SHA."""
    out = []
    for i, ln in enumerate(text.split("\n")):
        m = _USES_RX.match(ln)
        if not m or IGNORE_MARK.search(ln):
            continue
        ref_full = m.group(1)
        if ref_full.startswith(("./", "docker://")):
            continue
        action, _, ref = ref_full.partition("@")
        if _SHA_RX.match(ref):
            continue
        owner = action.split("/")[0].lower()
        f = _finding("action-unpinned", rel, i + 1, "uses", action=action,
                     ref=ref)
        # GitHub's own actions are less of a supply-chain bet than a stranger's,
        # but a tag is still movable — so lower, not absent.
        if owner in ("actions", "github"):
            f["severity"] = "low"
        out.append(f)
    return out


def is_workflow(rel: str) -> bool:
    return rel.startswith(".github/workflows/") and rel.endswith(_YAML_EXT)


def _is_env_file(name: str) -> bool:
    return (name == ".env" or name.startswith(".env.") or name.endswith(".env")
            or name.endswith(".properties"))


def scan_text(rel: str, text: str) -> list[dict]:
    """Every finding in one file, by what kind of file it is."""
    name = rel.rsplit("/", 1)[-1]
    if rel.endswith(_YAML_EXT):
        out = scan_yaml(rel, text)
        if is_workflow(rel):
            out += scan_workflow(rel, text)
        return out
    if _is_env_file(name):
        return scan_env(rel, text)
    return scan_plain(rel, text)


def value_at(text: str, line: int, path: list[str]) -> str | None:
    """The literal on `line` if it is still the value of `path` — read at the
    moment of sealing and never kept. None when the file has moved on."""
    for f in scan_yaml("x", text):
        if f["line"] == line and f.get("path") == path and f["rule"] == "secret-key":
            ln = text.split("\n")[line - 1]
            m = _KEY_RX.match(ln)
            if not m:
                return None
            value, _c = _strip_comment(m.group("rest") or "")
            return _unquote(value)
    return None


# ── walking a checkout ─────────────────────────────────────────
def scan_tree(root: Path) -> dict:
    """Scan one working copy, within the caps. Never raises on a bad file."""
    t0 = time.monotonic()
    findings: list[dict] = []
    files = size = 0
    partial, why = False, ""
    root = Path(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            try:
                st = p.lstat()
            except OSError:
                continue
            if not p.is_file() or p.is_symlink():
                continue           # a link could point out of the checkout
            if st.st_size > MAX_FILE_BYTES:
                continue
            if files >= MAX_FILES or size + st.st_size > MAX_BYTES:
                partial = True
                why = (f"stopped at {files} files" if files >= MAX_FILES
                       else f"stopped at {size // (1024 * 1024)} MB")
                break
            try:
                data = p.read_bytes()
            except OSError:
                continue
            files += 1
            size += len(data)
            if b"\0" in data[:8192]:
                continue           # binary
            text = data.decode("utf-8", errors="replace")
            rel = p.relative_to(root).as_posix()
            try:
                findings += scan_text(rel, text)
            except Exception:                                  # noqa: BLE001
                continue           # one odd file must not end the scan
            if len(findings) >= MAX_FINDINGS:
                partial, why = True, f"stopped at {MAX_FINDINGS} findings"
                break
        if partial:
            break
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9),
                                 f["file"], f["line"]))
    return {"findings": findings[:MAX_FINDINGS], "files": files, "bytes": size,
            "partial": partial, "why": why,
            "took": round(time.monotonic() - t0, 3), "at": time.time()}


def _git(root: Path, *args: str) -> str:
    try:
        r = subprocess.run([GIT, "-C", str(root), *args], capture_output=True,
                           text=True, timeout=30,
                           env={"PATH": TOOL_PATH, "GIT_TERMINAL_PROMPT": "0"})
        return r.stdout if r.returncode == 0 else ""
    except Exception:                                          # noqa: BLE001
        return ""


def fingerprint(root: Path) -> str:
    """What has to move for a rescan to be worth it. A tree that is not a git
    repository (a hand-planted demo) has none, and is rescanned every pass —
    the caps keep that cheap."""
    root = Path(root)
    if not (root / ".git").exists():
        return ""
    head = _git(root, "rev-parse", "HEAD").strip()
    status = _git(root, "status", "--porcelain")
    parts = [head, status]
    # A file already dirty stays " M file" through a second edit, so its
    # modification time is what says it changed again.
    for line in status.splitlines():
        rel = line[3:].split(" -> ")[-1].strip().strip('"')
        try:
            parts.append(f"{rel}:{(root / rel).stat().st_mtime_ns}")
        except OSError:
            parts.append(f"{rel}:gone")
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


# ── the cache, and who fills it ────────────────────────────────
_cache: dict[str, dict] = {}       # checkout path -> scan result + "fp"
_lock = threading.Lock()
_busy: set[str] = set()


def scan(root: Path, force: bool = False) -> dict:
    """The scan of one checkout, re-run only when its fingerprint moved."""
    key = str(root)
    fp = fingerprint(root)
    with _lock:
        hit = _cache.get(key)
    if hit and not force and fp and hit.get("fp") == fp:
        return hit
    got = scan_tree(root)
    got["fp"] = fp
    with _lock:
        _cache[key] = got
    return got


def peek(root: Path) -> dict | None:
    with _lock:
        return _cache.get(str(root))


def forget(root: Path) -> None:
    with _lock:
        _cache.pop(str(root), None)


def scan_soon(roots: list[Path]) -> None:
    """Scan these in the background, one thread, no duplicates — for a page
    that found a checkout with no result yet. It never waits."""
    todo = []
    with _lock:
        for r in roots:
            if str(r) not in _busy:
                _busy.add(str(r))
                todo.append(r)
    if not todo:
        return

    def run():
        for r in todo:
            try:
                scan(r)
            except Exception:                                  # noqa: BLE001
                pass
            finally:
                with _lock:
                    _busy.discard(str(r))
    threading.Thread(target=run, name="hygiene", daemon=True).start()


def pending(root: Path) -> bool:
    with _lock:
        return str(root) in _busy


# ── which checkouts exist, and who reads each ──────────────────
def checkouts() -> list[dict]:
    """Every distinct working copy on disk, with the environments that read it.

    One row per directory, because that is the unit a scan reads: environments
    sharing a (repository, branch) share a checkout and a result.
    """
    from . import repo, store
    rows: dict[str, dict] = {}
    for pid, p in store.projects().items():
        for rgid, rg in (p.get("regions") or {}).items():
            try:
                envs = sorted(store.env_sources(pid, rgid))
            except Exception:                                  # noqa: BLE001
                continue
            for env in envs:
                try:
                    b = repo.binding(pid, rgid, env)
                    d = repo.checkout(pid, rgid, env)
                except Exception:                              # noqa: BLE001
                    continue
                if not d.is_dir():
                    continue
                row = rows.setdefault(str(d), {
                    "root": d, "url": b["url"], "branch": b["branch"],
                    "readers": []})
                row["readers"].append({"pid": pid, "rgid": rgid, "env": env,
                                       "project": p.get("name", pid),
                                       "region": rg.get("name", rgid)})
    return sorted(rows.values(), key=lambda r: (r["url"], r["branch"], str(r["root"])))


def scan_all() -> int:
    """The worker's pass: every checkout, each only if it moved. Returns how
    many were actually scanned."""
    n = 0
    for c in checkouts():
        before = peek(c["root"])
        got = scan(c["root"])
        n += got is not before
    return n


# ── the page's and the MCP tools' view ─────────────────────────
def _values_files(readers: list[dict], root: Path) -> dict:
    """checkout-relative path -> (pid, rgid, env, fname) for every values file
    an environment reads from this checkout: the files Seal can work on."""
    from . import repo
    out = {}
    for r in readers:
        try:
            files = repo.env_files(r["pid"], r["rgid"], r["env"], include_hidden=True)
        except Exception:                                      # noqa: BLE001
            continue
        for fname in files:
            try:
                rel = repo.rel_path(r["pid"], r["rgid"], r["env"], fname)
            except Exception:                                  # noqa: BLE001
                continue
            out.setdefault(rel, (r["pid"], r["rgid"], r["env"], fname))
    return out


def seal_refusal(pid: str, rgid: str, env: str, fname: str) -> str:
    """Why Seal cannot work on this file, or "" — the same three conditions
    the values window's own seal checks, named before anybody presses it."""
    from . import repo, store
    if not store.cluster_for_env(pid, rgid, env):
        return "no cluster serves this environment, so there is no sealing certificate"
    try:
        meta = repo.load_service(pid, rgid, env, fname)["meta"]
    except Exception:                                          # noqa: BLE001
        return "the file does not parse, so it cannot be sealed into"
    name = meta.get("secret_name") or (f"{meta.get('name')}-secret"
                                       if meta.get("name") else "")
    if not meta.get("namespace") or not name:
        return "the file does not say which namespace and secret to seal into"
    return ""


def report(user: dict | None, refresh: bool = False, wait: bool = False) -> dict:
    """What this person may see: one entry per checkout any of their projects
    reads, each finding joined to the values file Seal would open.

    `refresh` rescans now (the page's Rescan button); otherwise a checkout with
    no result yet is scanned in the background and reported as pending.
    """
    from . import rbac
    visible = rbac.visible_projects(user, "config")
    repos, want = [], []
    for c in checkouts():
        readers = [r for r in c["readers"]
                   if visible is None or r["pid"] in visible]
        if not readers:
            continue
        got = scan(c["root"], force=True) if refresh else (
            scan(c["root"]) if wait else peek(c["root"]))
        if got is None:
            want.append(c["root"])
        files = _values_files(readers, c["root"]) if got else {}
        refusals: dict = {}
        findings = []
        for f in (got or {}).get("findings", []):
            f = dict(f)
            f.pop("path", None)            # internal: the seal route re-derives it
            target = files.get(f["file"])
            f["seal"] = None
            if f["rule"] == "secret-key" and target:
                if target not in refusals:
                    refusals[target] = seal_refusal(*target)
                why = refusals[target] or ("the value sits inside a list, which "
                                           "Seal cannot move" if f.get("in_list") else "")
                f["seal"] = {"pid": target[0], "rgid": target[1], "env": target[2],
                             "fname": target[3], "why": why}
            f.pop("in_list", None)
            if f["rule"] == "action-unpinned":
                f["resolved"] = resolved(f.get("action", ""), f.get("ref", ""))
            findings.append(f)
        repos.append({
            "url": c["url"] or "(local files, no repository)",
            "branch": c["branch"], "key": hashlib.sha1(str(c["root"]).encode()).hexdigest()[:10],
            "readers": readers, "findings": findings,
            "pending": got is None,
            "files": (got or {}).get("files", 0), "bytes": (got or {}).get("bytes", 0),
            "took": (got or {}).get("took"), "at": (got or {}).get("at"),
            "partial": (got or {}).get("partial", False), "why": (got or {}).get("why", "")})
    if want:
        scan_soon(want)
    allf = [f for r in repos for f in r["findings"]]
    return {"repos": repos,
            "total": len(allf),
            "secrets": sum(1 for f in allf if f["rule"] in SECRET_RULES),
            "actions": sum(1 for f in allf if f["rule"] == "action-unpinned"),
            "pending": sum(1 for r in repos if r["pending"])}


def count(user: dict | None) -> dict:
    """The figures alone, from the cache — for a tile on another page."""
    r = report(user)
    return {"total": r["total"], "secrets": r["secrets"], "actions": r["actions"],
            "repos": len(r["repos"]), "pending": r["pending"]}


# ── where an unpinned action points today ──────────────────────
# Optional, and only ever without a token: `git ls-remote` against the public
# address, with every credential helper and config file switched off, so a
# private action simply fails to answer and is left unresolved. It runs when a
# person asks for one line (the page's "Look up" button), never on a schedule,
# because it is the one part of this feature that talks to the outside.
ACTIONS_GIT_BASE = os.environ.get("PORTAL_ACTIONS_GIT_BASE", "https://github.com").rstrip("/")
_resolved: dict[tuple, dict] = {}
_ACTION_RX = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?$")
_REF_RX = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]{0,99}$")


def resolved(action: str, ref: str) -> dict | None:
    return _resolved.get((action, ref))


def resolve(action: str, ref: str) -> dict:
    """{"sha", "kind"} or {"error"} for owner/repo@ref, read without a token."""
    if not _ACTION_RX.match(action or "") or not _REF_RX.match(ref or ""):
        return {"error": "that is not an action reference this can look up"}
    repo_path = "/".join(action.split("/")[:2])
    url = f"{ACTIONS_GIT_BASE}/{repo_path}"
    if not url.startswith(("https://", "file://", "/")):
        return {"error": "the lookup address must be https"}
    env = {"PATH": TOOL_PATH, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "true",
           "SSH_ASKPASS": "true", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "HOME": os.devnull}
    try:
        r = subprocess.run(
            [GIT, "-c", "credential.helper=", "ls-remote", url,
             f"refs/tags/{ref}", f"refs/tags/{ref}^{{}}", f"refs/heads/{ref}"],
            capture_output=True, text=True, timeout=20, env=env)
    except Exception as e:                                     # noqa: BLE001
        return {"error": f"could not ask: {type(e).__name__}"}
    if r.returncode != 0:
        out = {"error": "not public, or not reachable from here — left unresolved"}
    else:
        refs = dict(reversed(line.split("\t", 1)) for line in r.stdout.splitlines()
                    if "\t" in line)
        sha = (refs.get(f"refs/tags/{ref}^{{}}") or refs.get(f"refs/tags/{ref}")
               or refs.get(f"refs/heads/{ref}"))
        kind = ("tag" if (f"refs/tags/{ref}" in refs) else
                "branch" if f"refs/heads/{ref}" in refs else "")
        out = ({"sha": sha, "kind": kind, "at": time.time()} if sha else
               {"error": f"no tag or branch called {ref}"})
    _resolved[(action, ref)] = out
    return out
