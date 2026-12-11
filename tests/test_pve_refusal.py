"""A Proxmox refusal names what it refused (app/pveops.py, call).

Found on a real host on 10 December 2026 (F59): a move from ESXi to a
Proxmox cluster stopped at its first step with "Proxmox refused: Parameter
verification failed." and nothing else. Proxmox had said which parameter and
why, in the answer's `errors`; `call` read `message` OR `errors`, and a 400
carries both, so the reason never reached the move's log or the page.
"""
from __future__ import annotations

import pathlib
import sys
import types

import _sandbox                                                # noqa: F401,E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import httpx                                                    # noqa: E402

from app import pveops, virt                                    # noqa: E402

FAILED = 0


def check(what: str, cond) -> None:
    global FAILED
    print(("  ok   " if cond else "  FAIL ") + what)
    if not cond:
        FAILED += 1


def refused(status: int, body, reason: str = "") -> str:
    def answer(req: httpx.Request) -> httpx.Response:
        if isinstance(body, (dict, list)):
            return httpx.Response(status, json=body, extensions={"reason_phrase": reason.encode()} if reason else {})
        return httpx.Response(status, text=body, extensions={"reason_phrase": reason.encode()} if reason else {})
    px = types.SimpleNamespace(_login=lambda: None,
                               _c=httpx.Client(base_url="https://pve.test:8006/api2/json",
                                               transport=httpx.MockTransport(answer)))
    try:
        pveops.call(px, "POST", "/nodes/pve-c/qemu", data={"vmid": "100"})
    except virt.VirtError as e:
        return str(e)
    return ""


def main() -> int:
    said = refused(400, {"data": None, "message": "Parameter verification failed.\n",
                         "errors": {"net0": "invalid format - bridge 'vmbr1' does not exist\n",
                                    "storage": "storage 'local-lvm' does not exist"}},
                   "Parameter verification failed.")
    check(f"the message and every parameter's reason ({said})",
          "Parameter verification failed" in said and "net0: invalid format - bridge 'vmbr1' does not exist" in said
          and "storage: storage 'local-lvm' does not exist" in said)
    said = refused(400, {"data": None, "errors": {"net0": "bridge 'vmbr1' does not exist"}},
                   "Parameter verification failed.")
    check(f"no message in the body: the status line's words, and the reasons ({said})",
          "Parameter verification failed" in said and "net0: bridge 'vmbr1' does not exist" in said)
    said = refused(500, {"data": None, "message": "VM 100 already running\n"})
    check(f"a message alone is kept as it is ({said})", said == "Proxmox refused: VM 100 already running")
    said = refused(403, {"data": None}, "Permission check failed (/vms/100, VM.Allocate)")
    check(f"a refused permission says so, with Proxmox's words ({said})",
          "Permission check failed" in said and "VM.Allocate" in said)
    said = refused(502, "<html>bad gateway</html>", "Bad Gateway")
    check(f"an answer that is not JSON gives the status line ({said})", said == "Proxmox refused: Bad Gateway")
    print("OK" if not FAILED else f"{FAILED} FAILED")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
