"""The old copy of a moved VM keeps a name no other VM of its host has (F141).

Found on 11 December 2026 (GF73d, real ESXi 8.0.3 hosts): an AlmaLinux 8 VM
that left the same ESXi host again that day was renamed
`<name>-left-20261211`, the name two old copies there already
had, and the host held eight VMs called `...-left-20261210`. ESXi takes a
repeated name without a word, so nobody could tell the copies apart, or which
was the newest. `vmmove.left_name` adds `-2`, `-3`... and both kinds of move,
running and powered off, name the old copy through it.

What is held here:
- the plain name when it is free, the first free `-N` when it is not;
- the old VM itself is not counted (a finishing step run again after EnvMap
  restarted finds it already renamed, and keeps that name);
- the host is read afresh, never from the page's cache;
- Proxmox's name rules apply to the whole name;
- a host that cannot be read gets the plain name: an arrived move is never
  stopped by its tidying;
- on a real (fake) ESXi host, through the same read the migration page uses."""
from __future__ import annotations

import os
import pathlib
import re
import sys
import tempfile

import _sandbox                                                # noqa: E402
os.environ["PORTAL_DATA_DIR"] = _sandbox.data_dir("leftname-test-")
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ["PORTAL_ENVMOVE_DIR"] = tempfile.mkdtemp(prefix="leftname-parts-")

from _fake_esxi import FakeEsxi                                # noqa: E402
from app import store, virt, vmmove                            # noqa: E402

bad = 0


def check(what: str, cond) -> None:
    global bad
    if not cond:
        bad += 1
        print(f"  FAIL {what}")


class Side:
    def __init__(self, flavor: str):
        self.flavor, self.conn = flavor, {"type": "proxmox" if flavor == "proxmox" else "vsphere", "id": "x"}


def with_read(guests, fn, raises: Exception | None = None):
    """fn run with virt.read answering `guests` (or raising), and what it was asked."""
    asked = []
    real_read, real_forget = virt.read, virt.forget

    def read(conn, refresh=False):
        asked.append(refresh)
        if raises:
            raise raises
        return {"guests": guests}
    virt.read, virt.forget = read, (lambda conn: None)
    try:
        return fn(), asked
    finally:
        virt.read, virt.forget = real_read, real_forget


def test_rule() -> None:
    esx = Side("esxi")
    got, asked = with_read([{"id": "7", "name": "web"}], lambda: vmmove.left_name(esx, "web", "7", "20261211"))
    check(f"a free name is taken as it is ({got})", got == "web-left-20261211")
    check("the host is read afresh, not from the page's cache", asked == [True])
    got, _ = with_read([{"id": "7", "name": "web"}, {"id": "5", "name": "web-left-20261211"},
                        {"id": "6", "name": "web-left-20261211-2"}],
                       lambda: vmmove.left_name(esx, "web", "7", "20261211"))
    check(f"a name two old copies have already: the next free one ({got})", got == "web-left-20261211-3")
    got, _ = with_read([{"id": "5", "name": "web-left-20261211-2"}],
                       lambda: vmmove.left_name(esx, "web", "7", "20261211"))
    check(f"only a name in use counts, not a gap before it ({got})", got == "web-left-20261211")
    got, _ = with_read([{"id": "7", "name": "web-left-20261211"}],
                       lambda: vmmove.left_name(esx, "web", "7", "20261211"))
    check(f"the old VM itself does not count: run again, it keeps its name ({got})", got == "web-left-20261211")
    got, _ = with_read([{"id": 7, "name": "web-left-20261211"}],
                       lambda: vmmove.left_name(esx, "web", "7", "20261211"))
    check(f"a host that gives numbers, not strings, as ids ({got})", got == "web-left-20261211")
    pve = Side("proxmox")
    got, _ = with_read([{"id": "100", "name": "db_1-left-20261211"}, {"id": "101", "name": "db-1-left-20261211"}],
                       lambda: vmmove.left_name(pve, "db_1", "102", "20261211"))
    check(f"Proxmox: its name rules apply to the whole name, the taken one included ({got})",
          got == "db-1-left-20261211-2")
    try:
        got, _ = with_read([], lambda: vmmove.left_name(esx, "web", "7", "20261211"), raises=virt.VirtError("timed out"))
    except Exception as e:                                     # noqa: BLE001
        got = f"raised {e!r}"
    check(f"a host that cannot be read: the plain name, no error ({got})", got == "web-left-20261211")
    got, _ = with_read([], lambda: vmmove.left_name(esx, "web", "7"))
    check(f"today's date when none is given ({got})", re.fullmatch(r"web-left-\d{8}", got))


def test_on_a_host() -> None:
    host = FakeEsxi().start()
    try:
        conn = {"type": "vsphere", "name": "paid-a", "base_url": host.url, "username": "root",
                "token": "lab-password", "skip_tls": "1", "manage": "1"}
        conn["id"] = store.add_virt("", dict(conn))
        conn = next(c for c in store.all_virt() if c["id"] == conn["id"])
        name = host.vms["1"]["name"]
        host.vms["4"]["name"] = f"{name}-left-20261211"
        virt.read(conn)                                    # the page's cache, from before
        host.vms["2"]["name"] = f"{name}-left-20261211-2"  # named since: only a fresh read knows

        class Esx:
            flavor = "esxi"
        side = Esx()
        side.conn = conn
        got = vmmove.left_name(side, name, "1", "20261211")
        check(f"on an ESXi host, through the migration page's own read ({got})", got == f"{name}-left-20261211-3")
    finally:
        host.stop()


def test_wired() -> None:
    src = (ROOT / "app" / "vmmove.py").read_text()
    cold = (ROOT / "app" / "coldmove.py").read_text()
    arrived = src[src.index("def _arrived("):]
    arrived = arrived[:arrived.index("\ndef ")]
    check("a running move names the old copy through left_name",
          'old = left_name(src, name, job["src"].get("vm"), stamp)' in arrived)
    check("a powered-off move names the old copy through left_name",
          'old = vmmove.left_name(src, name, job["src"].get("vm"), stamp)' in cold)
    for where, text in (("vmmove.py", src), ("coldmove.py", cold)):
        made = [m for m in re.findall(r'f"\{name\}-left-[^"]*"', text) if "{stamp or" not in m]
        check(f"{where} makes no old copy's name of its own: {made}", not made)


def main() -> int:
    test_rule()
    test_on_a_host()
    test_wired()
    print("OK" if not bad else f"{bad} FAILED")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
