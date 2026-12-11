"""EnvMap Move on one Proxmox node: a VM's disks to another of its storages
(app/pvestore.py), by Proxmox's own disk move, nothing asked of the guest.

Asked for in the full move test of 9 December 2026 ("all possible situation
and no gap at all"): the migration page refused the same host on both sides
("both sides show the same host"), so a VM could not change storage through
EnvMap at all. Measured on a real Proxmox VE 9.3.1 node on 11 December 2026
(reports/vm-move/RESULTS.md, M031a–l): running and powered off, with a
snapshot, stopped halfway, a TPM state, a cloud-init drive.

  1. the check: the token's missing rights by name; a storage without room,
     a template, a locked VM, the storage it is on already, all refused in
     words; nothing changed by checking
  2. a running VM, two disks: each mirrored while it runs, the old disks
     removed, the VM never stopped; the page and the job know it ran, and the
     VM is "moving" on its own node, never "arriving" under its own id
  3. a powered-off VM with a snapshot: copied, never started, the old disk
     kept as an unused disk because the snapshot uses it
  4. Stop while it copies: Proxmox stops, the disk stays whole where it was;
     after one disk moved, that one stays moved and a new check moves the rest
  5. a powered-off VM stopped: it is said to be powered off, not "carrying on"
  6. Proxmox fails a disk: its words reach the page, the disk is where it was
  7. a TPM state: Proxmox moves it only while the VM is off, so a running
     move leaves it and says so first; a cloud-init drive moves, last; a
     paused VM moves and stays paused
  8. EnvMap restarted during a disk move: the task is followed to its end
  9. the pages: the job page's own steps and stop words, the scripts' modes

    ./.venv/bin/python tests/test_pvestore.py
"""
from __future__ import annotations

import os
import pathlib
import sys
import time

import _sandbox                                                # noqa: E402
os.environ["PORTAL_DATA_DIR"] = _sandbox.data_dir("pvestore-test-")
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
# no engine parts on purpose: Proxmox moves the disks, EnvMap's engine is not used
os.environ["PORTAL_ENVMOVE_DIR"] = str(pathlib.Path(_sandbox.data_dir("pvestore-noparts-")))

from fastapi.testclient import TestClient                      # noqa: E402

from _fake_pve_store import StorePve                           # noqa: E402
from app import auth, db, pvestore, rbac, store, vmmove        # noqa: E402
from app import main as portal                                # noqa: E402

bad = 0
PW = "One-Node-Two-Storages-42"


def check(what: str, cond) -> None:
    global bad
    if not cond:
        bad += 1
        print(f"  FAIL {what}")


def _user(email: str, areas: list[str]) -> None:
    uid = auth.create_user(email, "Storage Tester", PW, role="user")
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret=? WHERE id=?", ("TESTSECRET", uid))
    rbac.set_for_user(uid, [rbac.save("", f"role-{email}", "", areas, [], [])])


def _client(email: str) -> TestClient:
    c = TestClient(portal.app, raise_server_exceptions=False)
    c.__enter__()
    c.post("/login", data={"email": email, "password": PW}, follow_redirects=False)
    auth.forget_totp_use(auth.by_email(email)["id"])
    c.post("/mfa", data={"code": auth._totp_at("TESTSECRET", int(time.time() // auth.TOTP_STEP))},
           follow_redirects=False)
    return c


def until(cond, limit: float = 60) -> bool:
    t0 = time.time()
    while time.time() - t0 < limit:
        if cond():
            return True
        time.sleep(0.05)
    return False


def wait_end(jid: str, limit: float = 90) -> dict:
    if not jid:
        return {}
    until(lambda: (vmmove.load(jid) or {}).get("state") in vmmove.DONE and jid not in vmmove._running, limit)
    return vmmove.load(jid) or {}


def said(job: dict) -> str:
    return "\n".join(e["text"] for e in job.get("log") or [])


def go(c: TestClient, cp: dict, vm, **more) -> dict:
    r = c.post("/virt/migrate/go", json={"c": cp["id"], "vm": str(vm), "node": "pve-01", "to": cp["id"],
                                          "dst_node": "pve-01", **more})
    return {"_text": r.text, **r.json()}


def fresh_vm(pve: StorePve, vmid: int, status: str = "running", snaps=None, **cfg) -> None:
    base = {"name": f"db-{vmid}", "cores": 4, "sockets": 1, "memory": 4096, "ostype": "l26",
            "scsihw": "virtio-scsi-single", "boot": "order=scsi0;ide2;net0",
            "scsi0": f"local-lvm:vm-{vmid}-disk-0,iothread=1,size=64G",
            "scsi1": f"local-lvm:vm-{vmid}-disk-1,iothread=1,size=1G",
            "ide2": "local:iso/almalinux-9.4-x86_64-minimal.iso,media=cdrom,size=1499840K",
            "net0": f"virtio=BC:24:11:0C:{vmid % 256:02X}:01,bridge=vmbr0,tag=30"}
    base.update(cfg)
    pve.guests[vmid] = {"node": "pve-01", "kind": "qemu", "status": status,
                        "config": {k: v for k, v in base.items() if v is not None}, "snapshots": list(snaps or [])}


def on(pve: StorePve, vmid: int, key: str) -> str:
    return str(pve.guests[vmid]["config"].get(key, "")).split(":", 1)[0]


def main() -> int:
    pvestore.POLL = 0.1                        # the stand-in moves in seconds, not minutes
    pve = StorePve().start()
    pve.lag = 0.2
    try:
        cp = {"type": "proxmox", "name": "lab-pve", "base_url": pve.url, "username": "root@pam!envmap",
              "token": "pve-token-secret", "skip_tls": "1", "manage": "1"}
        cp["id"] = store.add_virt("", dict(cp))
        _user("mover@example.com", ["virt", "virt_admin"])
        admin = _client("mover@example.com")
        fresh_vm(pve, 108)

        # ── 1. the check ────────────────────────────────────────
        r = go(admin, cp, 108)
        check(f"without a storage chosen nothing starts, and the storage it is on is not offered ({r.get('needs')})",
              r.get("ok") and not r.get("started") and r.get("kind") == "storage"
              and "its disks are on local-lvm now" in str((r.get("needs") or {}).get("storage"))
              and "local-lvm" not in [s["name"] for s in r.get("storages") or []])
        pve.read_only = True
        r = go(admin, cp, 108, storage="fast-nvme")
        probs = " | ".join(r.get("problems") or [])
        check(f"with a read-only token nothing starts ({r.get('started')})", r.get("ok") and not r.get("started"))
        check(f"the token's missing rights are named, with where ({probs})",
              "VM.Config.Disk on /vms/108" in probs and "Datastore.AllocateSpace on /storage/fast-nvme" in probs
              and "Datastore.AllocateSpace on /storage/local-lvm" in probs)
        check(f"no guest agent is asked for on one node ({probs})", "agent" not in probs.lower())
        pve.read_only = False
        p = " | ".join(go(admin, cp, 108, storage="small-nfs").get("problems") or [])
        check(f"a storage without room for the disks is refused before Proxmox is asked ({p})",
              "small-nfs has 5.0 GiB free; the disks need 65.0 GiB" in p)
        fresh_vm(pve, 140, template=1)
        p = " | ".join(go(admin, cp, 140, storage="fast-nvme").get("problems") or [])
        check(f"a template is refused, with what to do ({p})", "this is a template" in p and "linked clone" in p)
        fresh_vm(pve, 141, lock="backup")
        p = " | ".join(go(admin, cp, 141, storage="fast-nvme").get("problems") or [])
        check(f"a VM Proxmox has locked is refused, with the lock ({p})", "locked (backup)" in p)
        fresh_vm(pve, 142, scsi0="fast-nvme:vm-142-disk-0,size=8G", scsi1="fast-nvme:vm-142-disk-1,size=1G")
        r = go(admin, cp, 142)
        check(f"a VM all on one storage is not offered that storage ({[s['name'] for s in r.get('storages') or []]})",
              "fast-nvme" not in [s["name"] for s in r.get("storages") or []])
        check("nothing was changed while checking",
              pve.move_posts == [] and on(pve, 108, "scsi0") == "local-lvm")

        # ── 2. a running VM, two disks ─────────────────────────
        pve.slow = 6
        r = go(admin, cp, 108, storage="fast-nvme")
        check(f"it starts at once ({r.get('error') or r.get('problems')})", r.get("ok") and r.get("started"))
        notes = " | ".join(r.get("notes") or [])
        check(f"it says Proxmox mirrors each disk while it runs, and nothing is asked of the guest ({notes})",
              "mirrors each disk (scsi0, scsi1) to fast-nvme" in notes and "Nothing is asked of the guest" in notes)
        check(f"the CD drive holding an ISO is not one of its disks ({notes})", "ide2" not in notes)
        jid = r.get("id", "")
        until(lambda: (vmmove.load(jid) or {}).get("state") == "copying", 30)
        row = next((v for v in admin.get(f"/virt/migrate/vms?c={cp['id']}&node=pve-01&refresh=1").json().get("vms")
                    or [] if v["id"] == "108"), {})
        check(f"on its own node the VM is moving, never arriving under its own id ({row})",
              row.get("moving") == jid and not row.get("arriving") and "arriving" not in (row.get("why") or ""))
        seen = {"pct": False}

        def watching():
            for t in admin.get("/virt/migrate/active").json().get("jobs") or []:
                if t["id"] == jid and 0 < float((t.get("progress") or {}).get("pct") or 0) < 100:
                    seen["pct"] = True
            return (vmmove.load(jid) or {}).get("state") in vmmove.DONE
        until(watching, 60)
        job = wait_end(jid)
        pve.slow = 1
        check(f"it is moved ({job.get('state')}: {said(job)[-300:]})", job.get("state") == "done")
        check("the page saw how far Proxmox was", seen["pct"])
        g = pve.guests[108]
        check(f"both disks are on fast-nvme and the old ones are gone ({g['config']})",
              on(pve, 108, "scsi0") == "fast-nvme" and on(pve, 108, "scsi1") == "fast-nvme"
              and not any(k.startswith("unused") for k in g["config"]))
        check(f"it ran all along, with its id, card and CD as they were ({g['status']})",
              g["status"] == "running" and "tag=30" in g["config"]["net0"] and on(pve, 108, "ide2") == "local"
              and not any(m_ == "POST" and "/status/" in p_ for m_, p_, *_ in pve.calls))
        check(f"Proxmox was asked once per disk, and told to remove the old one ({pve.move_posts})",
              [x.get("disk") for x in pve.move_posts] == ["scsi0", "scsi1"]
              and all(str(x.get("delete")) == "1" and x.get("storage") == "fast-nvme" for x in pve.move_posts))
        t = next((x for x in admin.get("/virt/migrate/active").json()["jobs"] if x["id"] == jid), {})
        check(f"the page's move says it ran, and is a storage move ({t.get('online')}, {t.get('mode')})",
              t.get("online") is True and t.get("mode") == "storage")
        check("the log keeps Proxmox's own lines, and not every progress line",
              "drive mirror is starting for drive-scsi0" in said(job) and said(job).count("transferred") <= 12)
        check("the move is audited as done", any("virt_vm_move_done" == a["action"] for a in db.q("SELECT action FROM audit")))
        page = admin.get(f"/virt/moves/job?id={jid}").text
        check("the details page draws a storage move with its own steps",
              'data-mode="storage"' in page and "Disks moved while it runs" in page
              and "Proxmox stops moving the disk it is on" in page)

        # ── 3. powered off, with a snapshot ───────────────────
        fresh_vm(pve, 109, status="stopped", snaps=[{"name": "pre-upgrade", "description": "", "snaptime": 1765000000}],
                 scsi1=None)
        posts0 = len(pve.move_posts)
        r = go(admin, cp, 109, storage="fast-nvme")
        notes = " | ".join(r.get("notes") or [])
        check(f"powered off it is copied and not started, and the snapshot's disk is kept, said first ({notes})",
              "powered off: Proxmox copies each disk (scsi0)" in notes and "It is not started" in notes
              and "pre-upgrade" in notes and "keeps the old one on local-lvm as an unused disk" in notes)
        job = wait_end(r.get("id", ""))
        check(f"it is moved ({job.get('state')}: {said(job)[-200:]})", job.get("state") == "done")
        g = pve.guests[109]
        check(f"the old disk is kept as an unused disk, for the snapshot ({g['config']})",
              on(pve, 109, "scsi0") == "fast-nvme" and g["config"].get("unused0") == "local-lvm:vm-109-disk-0")
        check(f"Proxmox was not asked to remove the old disk ({pve.move_posts[posts0:]})",
              [str(x.get("delete")) for x in pve.move_posts[posts0:]] == ["0"])
        check("it was never started", g["status"] == "stopped"
              and not any(m_ == "POST" and p_.endswith("/qemu/109/status/start") for m_, p_, *_ in pve.calls))
        check(f"the end says why the old disk is still there ({job.get('last')})",
              "the old disks are kept as unused disks, which its snapshots use" in said(job))
        r = go(admin, cp, 109, storage="local-lvm")
        notes = " | ".join(r.get("notes") or [])
        check(f"a disk not attached to the VM is not moved, and that is said ({notes})",
              "unused0: not attached to the VM, so not moved" in notes)

        # ── 4. Stop while it copies ───────────────────────────
        fresh_vm(pve, 110)
        pve.slow = 60
        r = go(admin, cp, 110, storage="fast-nvme")
        jid = r.get("id", "")
        until(lambda: float(((vmmove.load(jid) or {}).get("progress") or {}).get("pct") or 0) > 0, 30)
        s = admin.post("/virt/moves/decide", json={"id": jid, "what": "stop"}).json()
        check(f"the page's Stop is taken ({s})", s.get("ok") is True)
        job = wait_end(jid)
        check(f"stopped, it is not moved, and says by whom ({job.get('state')}: {job.get('why')})",
              job.get("state") == "undone" and "stopped by" in (job.get("why") or ""))
        check("Proxmox was asked to stop its task", any(m_ == "DELETE" and "/tasks/" in p_ for m_, p_, *_ in pve.calls))
        check(f"its disks are where they were, whole, and it runs ({pve.guests[110]['config']})",
              on(pve, 110, "scsi0") == "local-lvm" and on(pve, 110, "scsi1") == "local-lvm"
              and pve.guests[110]["status"] == "running")
        check(f"the end says where each disk is, and that it carries on ({job.get('last')})",
              "Each disk is whole where it is: scsi0 on local-lvm; scsi1 on local-lvm" in said(job)
              and "The VM carries on on pve-01" in said(job))

        # after the first disk
        fresh_vm(pve, 111, scsi0="local-lvm:vm-111-disk-0,size=1G", scsi1="local-lvm:vm-111-disk-1,size=64G")
        pve.slow = 2
        r = go(admin, cp, 111, storage="fast-nvme")
        jid = r.get("id", "")
        until(lambda: "scsi0" in (((vmmove.load(jid) or {}).get("built") or {}).get("moved") or []), 30)
        pve.slow = 60
        until(lambda: ((vmmove.load(jid) or {}).get("built") or {}).get("key") == "scsi1", 30)
        admin.post("/virt/moves/decide", json={"id": jid, "what": "stop"})
        job = wait_end(jid)
        pve.slow = 1
        check(f"stopped after one disk: that one stays moved, the other where it was ({job.get('state')}: "
              f"{said(job)[-200:]})", job.get("state") == "failed"
              and "scsi0 on fast-nvme; scsi1 on local-lvm" in said(job)
              and on(pve, 111, "scsi0") == "fast-nvme" and on(pve, 111, "scsi1") == "local-lvm")
        r = go(admin, cp, 111, storage="fast-nvme")
        notes = " | ".join(r.get("notes") or [])
        check(f"and the next move moves only the rest ({notes})",
              "mirrors each disk (scsi1)" in notes and "scsi0 is on fast-nvme already and stays where it is" in notes)
        wait_end(r.get("id", ""))
        check("which it does", on(pve, 111, "scsi1") == "fast-nvme")

        # ── 5. a powered-off VM, stopped ──────────────────────
        fresh_vm(pve, 112, status="stopped")
        pve.slow = 60
        r = go(admin, cp, 112, storage="fast-nvme")
        jid = r.get("id", "")
        until(lambda: float(((vmmove.load(jid) or {}).get("progress") or {}).get("pct") or 0) > 0, 30)
        admin.post("/virt/moves/decide", json={"id": jid, "what": "stop"})
        job = wait_end(jid)
        pve.slow = 1
        check(f"a powered-off VM is said to be powered off as it was, not to carry on ({said(job)[-200:]})",
              job.get("state") == "undone" and "The VM is powered off on pve-01, as it was" in said(job)
              and "carries on" not in said(job) and pve.guests[112]["status"] == "stopped")

        # ── 6. Proxmox fails a disk ───────────────────────────
        fresh_vm(pve, 113)
        pve.move_fault = "full"
        job = wait_end(go(admin, cp, 113, storage="fast-nvme").get("id", ""))
        pve.move_fault = ""
        check(f"Proxmox's own words reach the page, and the disk is where it was ({job.get('state')}: {job.get('why')})",
              job.get("state") == "undone" and "No space left on device" in said(job)
              and on(pve, 113, "scsi0") == "local-lvm")

        # ── 7. a TPM state and a cloud-init drive ─────────────
        fresh_vm(pve, 114, bios="ovmf", efidisk0="local-lvm:vm-114-disk-2,efitype=4m,size=4M",
                 tpmstate0="local-lvm:vm-114-disk-3,size=4M,version=v2.0",
                 ide0="local-lvm:vm-114-cloudinit,media=cdrom")
        r = go(admin, cp, 114, storage="fast-nvme")
        notes = " | ".join(r.get("notes") or [])
        check(f"running, the TPM state is left and that is said first; the cloud-init drive goes last ({notes})",
              r.get("started") and "its TPM state (tpmstate0) stays on local-lvm" in notes
              and "mirrors each disk (scsi0, scsi1, efidisk0, ide0)" in notes
              and "cloud-init drive (ide0) is moved last" in notes)
        job = wait_end(r.get("id", ""))
        check(f"every other disk moved, the TPM state did not, and the move is done ({job.get('state')}: "
              f"{said(job)[-250:]})", job.get("state") == "done"
              and all(on(pve, 114, k) == "fast-nvme" for k in ("scsi0", "scsi1", "efidisk0", "ide0"))
              and on(pve, 114, "tpmstate0") == "local-lvm"
              and "its TPM state stays where it was until the VM is powered off" in said(job))
        check("Proxmox was never asked to move the TPM state while it ran",
              not any(x.get("disk") == "tpmstate0" for x in pve.move_posts))
        r = go(admin, cp, 114, storage="fast-nvme")
        p, n = " | ".join(r.get("problems") or []), " | ".join(r.get("notes") or [])
        check(f"with only the TPM state left, a running move says to power it off first ({p})",
              "only its TPM state (tpmstate0) is left on local-lvm" in p and "power it off" in p)
        check(f"and promises no empty list of disks ({n})", "()" not in n and "mirrors" not in n)
        pve.guests[114]["status"] = "stopped"
        job = wait_end(go(admin, cp, 114, storage="fast-nvme").get("id", ""))
        check(f"powered off, the TPM state moves ({job.get('state')})",
              job.get("state") == "done" and on(pve, 114, "tpmstate0") == "fast-nvme")

        # a paused VM: Proxmox mirrors its disks and it stays paused (F120, as a real node did)
        fresh_vm(pve, 116)
        pve.guests[116]["qmp"] = "paused"
        r = go(admin, cp, 116, storage="fast-nvme")
        notes = " | ".join(r.get("notes") or [])
        check(f"a paused VM moves, and is said to stay paused ({r.get('error') or notes})",
              r.get("started") and "it stays paused until it is resumed" in notes)
        job = wait_end(r.get("id", ""))
        check(f"it is moved, still paused, and that is not called a fault ({job.get('state')}: {job.get('why')})",
              job.get("state") == "done" and not job.get("why") and on(pve, 116, "scsi0") == "fast-nvme"
              and pve.guests[116].get("qmp") == "paused")

        # ── 8. EnvMap restarted during a disk move ────────────
        fresh_vm(pve, 115)
        pve.slow = 20
        orig = pvestore._task

        def gone(job, src, g):
            raise SystemExit                    # the process ends here; Proxmox goes on with the disk
        pvestore._task = gone
        r = go(admin, cp, 115, storage="fast-nvme")
        jid = r.get("id", "")
        until(lambda: (vmmove.load(jid) or {}).get("state") == "copying" and jid not in vmmove._running, 30)
        pvestore._task = orig
        cur = vmmove.load(jid) or {}
        check(f"(the restart case starts with a disk move under way: {cur.get('state')})",
              cur.get("state") == "copying" and (cur.get("built") or {}).get("upid"))
        posts0 = len(pve.move_posts)
        vmmove.resume_all()
        job = wait_end(jid)
        pve.slow = 1
        check(f"after a restart the disk move is followed to its end, not asked again ({job.get('state')}: "
              f"{said(job)[-200:]})", job.get("state") == "done" and on(pve, 115, "scsi0") == "fast-nvme"
              and on(pve, 115, "scsi1") == "fast-nvme"
              and [x.get("disk") for x in pve.move_posts[posts0:]] == ["scsi1"])

        # ── 9. the pages ─────────────────────────────────────
        js = (ROOT / "static" / "vmmigrate.js").read_text()
        check("the arrow no longer refuses the same host on both sides", "both sides show the same host" not in js)
        check("the migration page knows a storage move: its words, its bar, its Stop",
              "j.mode === 'storage'" in js and "Proxmox moves its disks" in js
              and "jobs[k].mode === 'storage'" in js and "j.mode === 'cluster' || j.mode === 'storage'" in js)
        check("a storage move draws no ghost arriving on its own host",
              "listed[k] || j.mode === 'storage'" in js)
        mv = (ROOT / "static" / "vmmove.js").read_text()
        check("the VM's own Move form and job page know a storage move",
              "p.mode === 'storage'" in mv and "isStore" in mv and "Moved by Proxmox’s own disk move" in mv)
    finally:
        pve.stop()
    print("OK" if not bad else f"{bad} FAILED")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
