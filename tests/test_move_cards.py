"""A moved VM's network cards are connected as the old VM's were (F137).

Found on 11 December 2026 (GF71b, real ESXi 8.0.3 hosts): an AlmaLinux 8 VM
whose second card was set not to connect at power-on came out of a powered-off
move with that card connected, on a network of the estate. Every road built
every card as "connect at power-on": the Proxmox writer dropped `link_down`,
and the ESXi spec, the shell road's .vmx and the cold road's look-alike wrote
startConnected true. A card somebody disconnected, to keep a VM off a network,
came back connected on the new host.

What is held here, road by road:
- a running move builds each card as the system has it now; a powered-off
  move as the VM's own power-on setting has it;
- a running VM's card whose power-on setting is not its state now gets that
  setting on arrival: through the API (its connection untouched), or on the
  shell road by writing it not to connect at power-on and connecting it by
  hand after each start; what neither can do is said in the log;
- a card nothing could be read about stays connected, as before.

The cold road's and the shell road's whole moves are in test_coldmove.py
(6a, 6b) and test_esxshell.py (test_move)."""
from __future__ import annotations

import os
import pathlib
import sys
import tempfile

import _sandbox                                                # noqa: E402
os.environ["PORTAL_DATA_DIR"] = _sandbox.data_dir("movecards-test-")
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
os.environ["PORTAL_ENVMOVE_DIR"] = tempfile.mkdtemp(prefix="movecards-parts-")

from _fake_esxi import FakeEsxi                                # noqa: E402
from app import coldside, esxshell, moveside, store, vmmove    # noqa: E402

bad = 0
TR = {"dst_net": "vmbr1", "dst_vlan": "3999", "dst_mac": "02:aa:bb:cc:dd:ee"}
TRE = {"dst_net": "VM Network", "dst_mac": "02:aa:bb:cc:dd:ee"}


def check(what: str, cond) -> None:
    global bad
    if not cond:
        bad += 1
        print(f"  FAIL {what}")


def esx_cards(xml: str) -> list[str]:
    """startConnected of each network card in an ESXi ConfigSpec, in order."""
    out = []
    for part in xml.split('<device xsi:type="')[1:]:
        if part.startswith(("VirtualVmxnet3", "VirtualE1000")) and "02:aa:bb:cc:dd:ee" not in part:
            out.append(part.split("<startConnected>")[1].split("</startConnected>")[0])
    return out


def test_rule() -> None:
    on, differs = moveside.card_on, moveside.card_differs
    check("running: the card as the system has it now",
          on({"connected": False, "at_start": True}, True) is False and on({"connected": True, "at_start": False}, True) is True)
    check("powered off: the VM's own setting at power-on",
          on({"connected": None, "at_start": False}, False) is False and on({"connected": True, "at_start": False}, False) is False)
    check("a running VM whose state now could not be read: its setting at power-on",
          on({"connected": None, "at_start": False}, True) is False)
    check("a card nothing was read about stays connected, as before", on({}, True) and on({}, False))
    check("a running card whose setting differs from its state now is told apart, and only that",
          differs({"connected": True, "at_start": False}) and differs({"connected": False, "at_start": True})
          and not differs({"connected": True, "at_start": True}) and not differs({"connected": None, "at_start": False})
          and not differs({"connected": False, "at_start": False}))


def test_proxmox_specs() -> None:
    cfg = {"name": "app-01", "cores": 2, "sockets": 1, "memory": 2048, "ostype": "l26", "boot": "order=scsi0",
           "scsi0": "local-lvm:vm-100-disk-0,size=8G"}
    nics = [{"key": "net0", "mac": "bc:24:11:0a:00:01", "model": "virtio", "network": "vmbr0",
             "connected": True, "at_start": True, "opts": {"firewall": "1"}},
            {"key": "net1", "mac": "bc:24:11:0a:00:02", "model": "virtio", "network": "vmbr0",
             "connected": False, "at_start": False, "opts": {"link_down": "1"}}]
    facts = {"flavor": "proxmox", "config": cfg, "cpus": 2, "cores": 2, "memory_mb": 2048, "firmware": "bios",
             "disks": [{"key": "scsi0", "bytes": 8 * 1024 ** 3, "opts": {}}], "nics": nics, "cdroms": []}
    nets = [{"network": "vmbr2", "vlan": ""}] * 2
    for label, kw in (("running", {"transfer": TR, "iso": "local:iso/x.iso"}), ("powered off", {"transfer": None, "iso": None})):
        spec, _ = moveside.pve_spec(facts, "proxmox", name="app-01", storage="fast", nets=nets, **kw)
        check(f"Proxmox to Proxmox, {label}: the disconnected card stays disconnected, the other does not "
              f"({spec['net0']} / {spec['net1']})",
              spec["net1"].endswith(",link_down=1") and spec["net1"].count("link_down") == 1
              and "link_down" not in spec["net0"] and spec["net0"].endswith(",firewall=1"))
    esx = {"flavor": "esxi", "cpus": 2, "cores": 2, "memory_mb": 2048, "firmware": "bios", "guest_id": "rhel8_64Guest",
           "disks": [{"bytes": 8 * 1024 ** 3}], "cdroms": [],
           "nics": [{"key": 4000, "mac": "00:50:56:00:00:01", "model": "VirtualVmxnet3", "network": "VM Network",
                     "connected": False, "at_start": True},
                    {"key": 4001, "mac": "00:50:56:00:00:02", "model": "VirtualVmxnet3", "network": "VM Network",
                     "connected": None, "at_start": False}]}
    spec, _ = moveside.pve_spec(esx, "esxi", name="sb-01", storage="fast", nets=nets, transfer=TR, iso="local:iso/x.iso")
    check(f"ESXi to Proxmox, running: as the system has each card now ({spec['net0']} / {spec['net1']})",
          spec["net0"].endswith(",link_down=1") and spec["net1"].endswith(",link_down=1"))
    spec, _ = moveside.pve_spec(esx, "esxi", name="sb-01", storage="fast", nets=nets, transfer=None, iso=None)
    check(f"ESXi to Proxmox, powered off: as each card is set at power-on ({spec['net0']} / {spec['net1']})",
          "link_down" not in spec["net0"] and spec["net1"].endswith(",link_down=1"))
    like, _, _ = coldside.pve_like_esxi({**esx, "nics": [{**esx["nics"][1], "model": "VirtualVmxnet3"}]},
                                        name="sb-01", storage="fast", nets=nets[:1])
    check(f"…and the cold road's look-alike devices too ({like['net0']})",
          like["net0"].startswith("vmxnet3=") and like["net0"].endswith(",link_down=1"))


def test_esxi_specs(conn: dict) -> None:
    esx = moveside.Esxi(conn, "1").facts()                    # a real reading of the stand-in's VM
    esx["nics"] = [{"key": 4000, "mac": "00:50:56:00:00:01", "model": "VirtualVmxnet3", "network": "VM Network",
                    "connected": False, "at_start": True},
                   {"key": 4001, "mac": "00:50:56:00:00:02", "model": "VirtualVmxnet3", "network": "VM Network",
                    "connected": True, "at_start": False},
                   {"key": 4002, "mac": "00:50:56:00:00:03", "model": "VirtualVmxnet3", "network": "VM Network"}]
    nets = [{"network": "VM Network"}] * 3
    hot = moveside.esxi_spec(esx, name="app-01", datastore="ds1", nets=nets, transfer=TRE, iso="[ds1] envmove/x.iso")
    check(f"ESXi to ESXi, running: each card connects at the receiver's start as the system has it now ({esx_cards(hot)})",
          esx_cards(hot) == ["false", "true", "true"])
    cold = moveside.esxi_spec(esx, name="app-01", datastore="ds1", nets=nets, transfer=None, iso=None)
    check(f"ESXi to ESXi, powered off: as each card is set at power-on ({esx_cards(cold)})",
          esx_cards(cold) == ["true", "false", "true"])
    pve = {"flavor": "proxmox", "config": {"ostype": "l26"}, "cpus": 2, "cores": 2, "memory_mb": 2048,
           "firmware": "bios", "secure_boot": False, "guest_id": "", "disks": [{"key": "scsi0", "bytes": 8 * 1024 ** 3}],
           "cdroms": [], "nics": [{"key": "net0", "mac": "bc:24:11:0a:00:01", "model": "virtio",
                                   "connected": False, "at_start": False}]}
    for label, kw in (("running", {"transfer": TRE, "iso": "[ds1] envmove/x.iso"}), ("powered off", {"transfer": None, "iso": None})):
        x = moveside.esxi_spec(pve, name="app-01", datastore="ds1", nets=nets[:1], **kw)
        check(f"Proxmox to ESXi, {label}: a card whose link is down does not connect ({esx_cards(x)})", esx_cards(x) == ["false"])
    # the shell road's .vmx
    for label, iso, want in (("running", "/vmfs/volumes/ds1/envmove/x.iso", ["FALSE", "FALSE", "TRUE"]),
                             ("powered off", None, ["TRUE", "FALSE", "TRUE"])):
        vmx, _ = esxshell.vmx_text(esx, name="app-01", stem="app-01", nets=nets,
                                   transfer=TRE if iso else None, iso_file=iso, hw="19")
        got = [dict(line.split(" = ", 1) for line in vmx.splitlines() if " = " in line).get(f"ethernet{i}.startConnected", "").strip('"')
               for i in range(3)]
        check(f"the shell road, {label}: each card's setting at power-on ({got}); a card connected now and not at "
              "power-on is written not to, and connected by hand after each start", got == want)
    check("…which is the one card the shell road connects by hand",
          [esxshell.by_hand(n) for n in esx["nics"]] == [False, True, False])


def connection(host: FakeEsxi) -> dict:
    conn = {"type": "vsphere", "name": "paid-a", "base_url": host.url, "username": "root", "token": "lab-password",
            "skip_tls": "1", "manage": "1"}
    conn["id"] = store.add_virt("", dict(conn))
    return next(c for c in store.all_virt() if c["id"] == conn["id"])


def test_api_arrival(host: FakeEsxi, conn: dict) -> None:
    vm = host.vms["1"]
    nic = next(d for d in vm["devices"] if d["type"] == "VirtualVmxnet3")
    nic.update(connected=False, start_connected=True)
    side = moveside.Esxi(conn, "1")
    facts = side.facts()
    n = facts["nics"][0]
    check(f"a running VM's card: its state now and its setting at power-on, read apart ({n.get('connected')}, {n.get('at_start')})",
          n.get("connected") is False and n.get("at_start") is True)
    host.vms["4"]["devices"][-2].update(start_connected=False)
    off = moveside.Esxi(conn, "4").facts()["nics"][0]
    check(f"a powered-off VM's card: no state now (ESXi says not connected for every one), its setting at power-on "
          f"({off.get('connected')}, {off.get('at_start')})", off.get("connected") is None and off.get("at_start") is False)
    said = side.cards_at_start([{"key": "4000", "mac": nic["mac"], "connected": False, "at_start": True}])
    check(f"on arrival the setting at power-on is the old VM's, the connection now untouched ({nic}; {said})",
          nic["start_connected"] is True and nic["connected"] is False and "set to connect at power-on" in said)
    nic.update(connected=True, start_connected=True)
    said = side.cards_at_start([{"key": "4000", "mac": nic["mac"], "connected": True, "at_start": False}])
    check(f"and the other way round ({nic}; {said})",
          nic["start_connected"] is False and nic["connected"] is True and "set not to connect at power-on" in said)
    real = moveside.E.nic_set

    def keeps_other(es, moid, key, **kw):
        # the host answers the change and keeps something else: only the read-back can tell
        r = real(es, moid, key, **kw)
        nic["start_connected"] = not kw.get("start_connected")
        return r

    moveside.E.nic_set = keeps_other
    try:
        side.cards_at_start([{"key": "4000", "mac": nic["mac"], "connected": True, "at_start": True}])
        check("a setting the host did not keep is an error, read back, never taken from the answer", False)
    except moveside.VirtError as e:
        check(f"a setting the host did not keep is an error, read back, never taken from the answer ({e})",
              "did not keep" in str(e))
    finally:
        moveside.E.nic_set = real
    try:
        side.cards_at_start([{"key": "4000", "mac": "00:50:56:ff:ff:ff", "connected": True, "at_start": False}])
        check("a card the new VM does not have is an error, never a silent pass", False)
    except moveside.VirtError as e:
        check(f"a card the new VM does not have is an error, never a silent pass ({e})", "has no card" in str(e))


def test_said() -> None:
    pve = moveside.Pve.__new__(moveside.Pve)
    s = pve.cards_at_start([{"mac": "00:50:56:00:00:01", "connected": False, "at_start": True}])
    check(f"Proxmox keeps one state per card, and the move says which it kept ({s})",
          "not connected" in s and "set to connect at power-on" in s and "one state per card" in s)
    sh = esxshell.EsxiShell.__new__(esxshell.EsxiShell)
    s = sh.cards_at_start([{"mac": "00:50:56:00:00:01", "connected": True, "at_start": False},
                           {"mac": "00:50:56:00:00:02", "connected": False, "at_start": True}])
    check(f"the shell road says what it did and what it could not ({s})",
          "00:50:56:00:00:01 set not to connect at power-on" in s
          and "00:50:56:00:00:02 is not connected" in s and "Tick Connect at power on" in s)


class _Side:
    """A side that does each step and remembers which were asked."""
    def __init__(self, flavor: str, road: str = "api"):
        self.flavor, self.road, self.asked = flavor, road, []

    def __getattr__(self, name):
        def step(*a, **k):
            self.asked.append((name, a))
            return None
        return step


def test_arrival_step() -> None:
    nics = [{"key": "4000", "mac": "00:50:56:00:00:01", "network": "VM Network", "connected": True, "at_start": True},
            {"key": "4001", "mac": "00:50:56:00:00:02", "network": "VM Network", "connected": False, "at_start": True}]
    for nic_list, want in ((nics, [nics[1]]), (nics[:1], None)):
        job = {"id": f"cards000000{len(nic_list)}", "state": "finishing", "built": {"vm": "9"},
               "src": {"conn": "a", "vm": "1", "name": "web-01", "nics": nic_list}, "dst": {"conn": "b"}, "log": []}
        vmmove.save(job)
        src, dst = _Side("esxi"), _Side("esxi")
        vmmove._arrived(job, src, dst)
        got = [a[0] for name, a in dst.asked if name == "cards_at_start"]
        check(f"on arrival only the cards whose setting differs are handed over ({got})",
              got == ([want] if want else []))


def main() -> int:
    host = FakeEsxi().start()
    try:
        test_rule()
        test_proxmox_specs()
        conn = connection(host)
        test_esxi_specs(conn)
        test_api_arrival(host, conn)
        test_said()
        test_arrival_step()
    finally:
        host.stop()
    print("OK" if not bad else f"{bad} FAILED")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
