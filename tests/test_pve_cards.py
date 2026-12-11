"""The transfer card on a running Proxmox VM: hot-plugged on, hot-plugged off.

Seen on a real Proxmox VE 9 node on 9 December 2026, after an ESXi to Proxmox
move (M005b): the moved system let go of its transfer card nine seconds after
Proxmox asked, and Proxmox waits about five. Its task failed with
"net31: hotplug problem - error on hot-unplugging device 'net31' - still busy
in guest?", the removal stayed pending, and EnvMap's tidy-up said "not done".
Asked again a minute later, Proxmox took the card out of the configuration;
but the device was already gone by then, so it never removed the card's
network end inside QEMU, and the next hot-add under that name failed
("netdev_add failed - Duplicate ID 'net31'"). A move of that VM back, which
picks net31, would have been refused.

  1. a removal Proxmox gave up on is asked for again, and the log says what
     happened, the network end it may keep included
  2. a removal of a card that goes at once: one request, no sentence
  3. a system that never lets go: asked CARD_TRIES times, then an error that
     says the card goes when the VM next stops
  4. a removal Proxmox refused outright (nothing pending): no retry
  5. a hot-add whose name QEMU still holds: taken back, the next name used
  6. a hot-add that takes under no name: every attempt taken back, an error
     in Proxmox's words
  7. a removal Proxmox gave up on for good, the guest letting go after: the
     name, still in the running configuration with its removal pending, is
     not taken again, and the old card is never read as the new one (M018e,
     10 December 2026)
  8. another card under the chosen name, as EnvMap's add fails: not read as
     EnvMap's card

    ./.venv/bin/python tests/test_pve_cards.py
"""
from __future__ import annotations

import os
import pathlib
import sys

import _sandbox                                                # noqa: E402
os.environ["PORTAL_DATA_DIR"] = _sandbox.data_dir("pvecards-test-")
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from _fake_pve import FakePve                                  # noqa: E402
from app import moveside                                       # noqa: E402

bad = 0


def check(what: str, cond) -> None:
    global bad
    if not cond:
        bad += 1
        print(f"FAIL {what}")


class HotplugPve(FakePve):
    """A running VM's cards as Proxmox and QEMU hold them: the configuration,
    what is pending, the devices plugged in, and QEMU's network ends
    (netdevs). A removal waits for the guest to let go (`slow` requests
    before it does); when it does not in time, the task fails as Proxmox's
    does and the removal stays pending. A removal of a device already gone
    takes the card out of the configuration and leaves its netdev, which is
    what qemu-server does (vm_deviceunplug returns early)."""

    def __init__(self):
        super().__init__()
        self.vm = 100
        self.cfg = {"name": "web01", "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0"}
        self.plugged = {"net0"}
        self.netdevs = {"net0"}
        self.pend: dict = {}              # key -> {"delete": 1} or {"value": …}
        self.slow = 0                     # removals the guest is late for
        self.never = False                # a guest that never lets go
        self.refuse = False               # a request Proxmox refuses outright
        self.race = ""                    # another card lands under this name as EnvMap's add fails
        self.posts: list = []

    def fail(self, why: str) -> str:
        u = self.upid("pve-01", "qmconfig", self.vm, ok=False)
        self.tasks[u]["why"] = why
        return u

    def guest(self, m, node, kind, vmid, rest, p):
        if vmid != self.vm:
            return super().guest(m, node, kind, vmid, rest, p)
        if rest == ["config"] and m == "GET":
            cur = dict(self.cfg)
            if p.get("current") in ("1", 1):
                return 200, cur
            for k, v in self.pend.items():           # the configuration as it will be
                if v.get("delete"):
                    cur.pop(k, None)
                else:
                    cur[k] = v["value"]
            return 200, cur
        if rest == ["pending"] and m == "GET":
            return 200, ([{"key": k, "value": self.cfg[k]} for k in self.cfg if k not in self.pend]
                         + [{"key": k, **({"delete": 1, "value": self.cfg.get(k)} if v.get("delete")
                                          else {"pending": v["value"]})} for k, v in self.pend.items()])
        if rest == ["config"] and m == "POST":
            self.posts.append(dict(p))
            if self.refuse:
                return 403, {"data": None, "message": "Permission check failed (/vms/100, VM.Config.Network)"}
            if "revert" in p:
                for k in p["revert"].split(","):
                    self.pend.pop(k, None)
                return 200, None
            if "delete" in p:
                k = p["delete"]
                if k not in self.plugged:                # already gone: the netdev stays
                    self.cfg.pop(k, None)
                    self.pend.pop(k, None)
                    return 200, self.upid(node, "qmconfig", vmid)
                if self.never or self.slow > 0:
                    self.slow -= 1
                    self.pend[k] = {"delete": 1}
                    if not self.never and self.slow <= 0:
                        self.plugged.discard(k)          # the guest lets go, late
                    return 200, self.fail(f"400 Parameter verification failed. {k}: hotplug problem - error "
                                          f"on hot-unplugging device '{k}' - still busy in guest?")
                self.plugged.discard(k)
                self.netdevs.discard(k)
                self.cfg.pop(k, None)
                self.pend.pop(k, None)
                return 200, self.upid(node, "qmconfig", vmid)
            (k, v), = p.items()
            if k == self.race:
                self.cfg[k] = "virtio=BC:24:11:00:00:99,bridge=vmbr0"
                self.plugged.add(k)
                self.netdevs.add(k)
                self.pend[k] = {"value": v}
                return 200, self.fail(f"400 Parameter verification failed. {k}: hotplug problem - VM {vmid} "
                                      f"qmp command 'netdev_add' failed - Duplicate ID '{k}'")
            if k in self.netdevs:
                self.pend[k] = {"value": v}
                return 200, self.fail(f"400 Parameter verification failed. {k}: hotplug problem - VM {vmid} "
                                      f"qmp command 'netdev_add' failed - Duplicate ID '{k}'")
            self.cfg[k] = v
            self.plugged.add(k)
            self.netdevs.add(k)
            return 200, self.upid(node, "qmconfig", vmid)
        return super().guest(m, node, kind, vmid, rest, p)

    def route(self, m, path, p, raw, headers):
        parts = [x for x in path.split("/") if x]
        if len(parts) == 5 and parts[2] == "tasks" and parts[4] == "status":
            import urllib.parse
            t = self.tasks[urllib.parse.unquote(parts[3])]
            if t.get("why"):
                return 200, {"status": "stopped", "exitstatus": t["why"], "type": t["type"], "id": t["id"]}
        return super().route(m, path, p, raw, headers)


def side(pve: HotplugPve) -> moveside.Pve:
    conn = {"name": "lab", "type": "proxmox", "base_url": pve.url, "username": "root@pam!envmap",
            "token": "pve-token-secret", "skip_tls": "1"}
    return moveside.Pve(conn, "pve-01", pve.vm)


def main() -> int:
    moveside.CARD_WAIT = 0
    pve = HotplugPve().start()
    try:
        s = side(pve)
        # 1. late: Proxmox gives up twice, the third request finds it gone
        pve.cfg["net31"] = "virtio=02:57:31:E0:E5:11,bridge=vmbr1"
        pve.plugged.add("net31")
        pve.netdevs.add("net31")
        pve.slow = 2
        try:
            did = s.remove_card("net31")
        except moveside.VirtError as e:
            did = f"refused: {e}"
        check("a late removal: the card is out of the configuration", "net31" not in pve.cfg and not pve.pend)
        check(f"a late removal: the log says it was asked again and what Proxmox may keep ({did!r})",
              isinstance(did, str) and "request 3 of" in did and "network end" in did
              and "takes another name" in did)
        check("a late removal: Proxmox's network end is still there, as on the real node", "net31" in pve.netdevs)

        # 5. the next hot-add under that name: taken back, net30 used
        n0 = len(pve.posts)
        try:
            key = s.add_card("02:57:31:E0:E5:12", "vmbr1")
        except moveside.VirtError as e:
            key = f"refused: {e}"
        check(f"a hot-add where QEMU still holds net31: net30 used ({key})", key == "net30" and "net30" in pve.cfg)
        check("a hot-add where QEMU still holds net31: the pending net31 taken back",
              "net31" not in pve.pend and {"revert": "net31"} in pve.posts[n0:])

        # 2. at once: one request, no sentence
        n0 = len(pve.posts)
        did = s.remove_card("net30")
        check(f"a removal that takes at once: one request and nothing to say ({did!r})",
              did is None and len(pve.posts) - n0 == 1 and "net30" not in pve.cfg)

        # 3. never lets go
        pve.cfg["net29"] = "virtio=02:57:31:E0:E5:13,bridge=vmbr1"
        pve.plugged.add("net29")
        pve.netdevs.add("net29")
        pve.never = True
        n0 = len(pve.posts)
        try:
            s.remove_card("net29")
            check("a system that never lets go: an error", False)
        except moveside.VirtError as e:
            check(f"a system that never lets go: asked {moveside.CARD_TRIES} times ({len(pve.posts) - n0})",
                  len(pve.posts) - n0 == moveside.CARD_TRIES)
            check(f"a system that never lets go: says it goes at the next stop ({e})",
                  "next stops" in str(e) and "still busy in guest" in str(e))
        check("a system that never lets go: the removal stays pending", pve.pend.get("net29") == {"delete": 1})
        pve.never = False
        pve.pend.clear()

        # 4. refused outright: nothing pending, no retry
        pve.refuse = True
        n0 = len(pve.posts)
        try:
            s.remove_card("net29")
            check("a refused removal: an error", False)
        except moveside.VirtError as e:
            check(f"a refused removal: asked once and Proxmox's words kept ({len(pve.posts) - n0}, {e})",
                  len(pve.posts) - n0 == 1 and "Permission check failed" in str(e))
        pve.refuse = False

        # 6. no name takes
        pve.netdevs |= {"net31", "net30", "net28", "net27", "net26"}
        try:
            s.add_card("02:57:31:E0:E5:14", "vmbr1")
            check("a hot-add that never takes: an error", False)
        except moveside.VirtError as e:
            check(f"a hot-add that never takes: Proxmox's words in the error ({e})",
                  "hot-plug" in str(e) and "Duplicate ID" in str(e))
        check(f"a hot-add that never takes: nothing left pending ({pve.pend})", not pve.pend)
        tried = [list(p)[0] for p in pve.posts if list(p)[0].startswith("net") and "revert" not in p]
        check(f"a hot-add that never takes: {moveside.CARD_NAMES} names tried ({tried[-3:]})",
              tried[-moveside.CARD_NAMES:] == ["net31", "net30", "net28"])
        check("a card name is never one the VM already has", "net29" not in tried)

        # 7. Proxmox gave up CARD_TRIES times; the guest let go only after
        pve.netdevs = {"net0"}
        pve.pend.clear()
        pve.cfg["net31"] = "virtio=02:57:31:E0:E5:15,bridge=vmbr1"
        pve.plugged.add("net31")
        pve.netdevs.add("net31")
        pve.slow = moveside.CARD_TRIES + 1
        try:
            s.remove_card("net31")
        except moveside.VirtError:
            pass
        pve.plugged.discard("net31")                 # the answerer, late
        pve.slow = 0
        check("setup: net31 runs on with its removal pending", "net31" in pve.cfg and pve.pend.get("net31") == {"delete": 1})
        n0 = len(pve.posts)
        try:
            key = s.add_card("02:57:31:E0:E5:16", "vmbr1")
        except moveside.VirtError as e:
            key = f"refused: {e}"
        tried = [list(p)[0] for p in pve.posts[n0:] if list(p)[0].startswith("net")]
        check(f"a name whose removal is pending is not taken again ({tried})", "net31" not in tried)
        check(f"the new card is the one added, under a free name ({key})",
              key == "net30" and "02:57:31:E0:E5:16" in pve.cfg.get("net30", ""))
        check(f"the pending removal of net31 is left as it was ({pve.pend})", pve.pend.get("net31") == {"delete": 1})

        # 8. another card lands under the chosen name as EnvMap's add fails:
        #    the name in the running configuration is not this card
        s.remove_card("net30")
        pve.race = "net30"
        try:
            key = s.add_card("02:57:31:E0:E5:17", "vmbr1")
        except moveside.VirtError as e:
            key = f"refused: {e}"
        check(f"somebody else's card under the name is not read as ours ({key})",
              key == "net28" and "02:57:31:E0:E5:17" in pve.cfg.get("net28", ""))
        pve.race = ""
    finally:
        pve.stop()
    print("OK" if not bad else f"{bad} FAILED")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
