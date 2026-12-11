"""EnvMap Move between two nodes of one Proxmox cluster (app/pvemigrate.py):
Proxmox's own live migration, with nothing asked of the guest.

Reported on 30 November 2026 from the real preprod cluster: moving a VM from
one node to the other was refused with "the guest agent is not answering".
Every Proxmox move went through the guest, as a move between hypervisors
must, and that VM had no agent. Measured there the same day: its agent option
was off, its disk was on the node's own storage, its CD drive held an ISO of
the node's own storage, and EnvMap's token could only read.

  1. the check: a VM without a guest agent moves; everything Proxmox would
     refuse is said before the click, the token's missing rights by name
     with the pveum line that grants them
  2. a move from the arrow to the end: the CD drive emptied before Proxmox is
     asked and given the same ISO back on the new node, the disks copied to
     the chosen storage, the progress read from Proxmox's log, the downtime
     reported, the VM found on the new node
  3. a migration that fails while it copies: the VM carries on where it was,
     with its CD back, and the page says why in Proxmox's words
  4. a fault after the switch: the VM has moved, and that is what is said
  5. Stop: Proxmox is asked to stop, and the VM stays where it was
  6. EnvMap restarted during a migration: it is followed to its end
  7. a VM Proxmox HA manages: HA's own task is found and followed
  8. a powered-off VM: migrated powered off, never started
  9. refusals in words: a device of the node, a bridge the other node lacks,
     a processor the other node lacks (cpu: host)
 10. the pages: moving on the node it leaves, never "arriving" under its own id;
     a move out of the cluster still needs the agent, and says how to turn it on

    ./.venv/bin/python tests/test_pvemigrate.py
"""
from __future__ import annotations

import json
import os
import pathlib
import sys
import time

import _sandbox                                                # noqa: E402
os.environ["PORTAL_DATA_DIR"] = _sandbox.data_dir("pvemigrate-test-")
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
# no engine parts on purpose: a move inside a cluster does not use EnvMap's engine
os.environ["PORTAL_ENVMOVE_DIR"] = str(pathlib.Path(_sandbox.data_dir("pvemigrate-noparts-")))

from fastapi.testclient import TestClient                      # noqa: E402

from _fake_pve_migrate import MigratePve                       # noqa: E402
from app import auth, db, pvemigrate, rbac, store, vmmove      # noqa: E402
from app import main as portal                                # noqa: E402

bad = 0
PW = "One-Cluster-Two-Nodes-42"
ISO = "local:iso/almalinux-9.4-x86_64-minimal.iso"


def check(what: str, cond) -> None:
    global bad
    if not cond:
        bad += 1
        print(f"  FAIL {what}")


def _user(email: str, areas: list[str], role: str = "user") -> None:
    uid = auth.create_user(email, "Cluster Tester", PW, role=role)
    db.run("UPDATE users SET mfa_enrolled=1, totp_secret=? WHERE id=?", ("TESTSECRET", uid))
    if areas:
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


def go(c: TestClient, cp: dict, vm, node: str, dst: str, **more) -> dict:
    r = c.post("/virt/migrate/go", json={"c": cp["id"], "vm": str(vm), "node": node, "to": cp["id"],
                                          "dst_node": dst, **more})
    return {"_text": r.text, **r.json()}


def fresh_vm(pve: MigratePve, vmid: int, **cfg) -> None:
    """VM 100's shape as the preprod VM was: no agent option, its disk on the
    node's own storage, an ISO of the node's own storage in its CD drive."""
    base = {"name": f"intlb-{vmid}", "cores": 4, "sockets": 1, "memory": 4096, "ostype": "l26", "cpu": "host",
            "scsihw": "virtio-scsi-single", "boot": "order=scsi0;ide2;net0",
            "scsi0": f"local-lvm:vm-{vmid}-disk-0,discard=on,iothread=1,size=64G",
            "ide2": f"{ISO},media=cdrom,size=1499840K",
            "net0": f"virtio=BC:24:11:0B:{vmid % 256:02X}:68,bridge=vmbr0,tag=1103"}
    base.update(cfg)
    pve.guests[vmid] = {"node": "pve-01", "kind": "qemu", "status": "running",
                        "config": {k: v for k, v in base.items() if v is not None}, "snapshots": []}


def main() -> int:
    pvemigrate.POLL = 0.1                       # the stand-in migrates in seconds, not minutes
    pve = MigratePve().start()
    pve.lag = 0.3                               # a task's log is empty for a moment, as a real one is
    try:
        cp = {"type": "proxmox", "name": "lab-pve", "base_url": pve.url, "username": "root@pam!envmap",
              "token": "pve-token-secret", "skip_tls": "1", "manage": "1"}
        cp["id"] = store.add_virt("", dict(cp))
        _user("mover@example.com", ["virt", "virt_admin"])
        admin = _client("mover@example.com")
        fresh_vm(pve, 108)

        # ── 1. the check ────────────────────────────────────────
        pve.read_only = True
        r = go(admin, cp, 108, "pve-01", "pve-02")
        probs = " | ".join(r.get("problems") or [])
        check(f"with a read-only token nothing starts ({r.get('started')})", r.get("ok") and not r.get("started"))
        check(f"no guest agent is asked for inside one cluster ({probs})", "agent" not in probs.lower())
        check(f"the token's missing rights are named, with where ({probs})",
              "VM.Migrate on /vms/108" in probs and "VM.Config.CDROM on /vms/108" in probs)
        check(f"its disks stay on local-lvm, so no storage map is sent and no disk or storage right is asked ({probs})",
              "VM.Config.Disk" not in probs and "Datastore.AllocateSpace" not in probs)
        check(f"and the line that grants them ({probs})",
              "pveum acl modify /vms --tokens 'root@pam!envmap' --roles PVEVMAdmin" in probs)
        check(f"the panel asks only for the storage of its disks, as it is a move inside a cluster ({r.get('kind')})",
              r.get("kind") == "cluster" and r.get("local") is True and r.get("chosen", {}).get("storage") == "local-lvm"
              and all(cd["how"] == "kept" and cd["network"] == "vmbr0" and cd["vlan"] == "1103" for cd in r.get("cards") or []))
        check("nothing was changed while checking", pve.posts == [] and pve.guests[108]["config"]["ide2"].startswith(ISO))
        pve.read_only = False

        # ── 2. a move from the arrow to the end ───────────────
        calls0 = len(pve.calls)
        r = go(admin, cp, 108, "pve-01", "pve-02")
        check(f"with the rights it starts at once ({r.get('error') or r.get('problems')})", r.get("ok") and r.get("started"))
        notes = " | ".join(r.get("notes") or [])
        check(f"it says Proxmox moves it while it runs, with no guest agent ({notes})",
              "Proxmox's own live migration" in notes and "no guest agent is needed" in notes)
        check(f"and what happens to the CD drive ({notes})", ISO in notes and "puts the same ISO back in on pve-02" in notes)
        jid = r.get("id", "")
        seen = {"memory": False, "disks": False}

        def watching():
            j = admin.get("/virt/migrate/active").json()
            for t in j.get("jobs") or []:
                if t["id"] == jid:
                    step = (t.get("progress") or {}).get("step")
                    if step in seen:
                        seen[step] = True
            return (vmmove.load(jid) or {}).get("state") in vmmove.DONE
        until(watching, 60)
        job = wait_end(jid)
        check(f"it is moved ({job.get('state')}: {said(job)[-300:]})", job.get("state") == "done")
        check("the page saw the disks and then the memory being copied", seen["disks"] and seen["memory"])
        g = pve.guests[108]
        check(f"the VM runs on pve-02, with its id kept ({g['node']}, {g['status']})", g["node"] == "pve-02" and g["status"] == "running")
        check(f"its CD drive has the same ISO back on pve-02 ({g['config'].get('ide2')})", g["config"].get("ide2", "").startswith(ISO))
        posts = pve.posts
        check(f"Proxmox was asked for a live migration with its local disks, to the storage of the same name ({posts})",
              len(posts) == 1 and posts[0].get("target") == "pve-02" and posts[0].get("online") == "1"
              and posts[0].get("with-local-disks") == "1" and "targetstorage" not in posts[0])
        order = [(m_, p_) for m_, p_, _ in pve.calls[calls0:] if m_ == "POST"]
        cd_out = next((i for i, (m_, p_) in enumerate(order) if p_.endswith("/qemu/108/config")), 99)
        mig = next((i for i, (m_, p_) in enumerate(order) if p_.endswith("/qemu/108/migrate")), -1)
        check(f"the CD drive was emptied before Proxmox was asked ({order})", cd_out < mig)
        check(f"the downtime Proxmox measured is kept ({job.get('progress')})", (job.get("progress") or {}).get("downtime_ms") == 48)
        check("the log keeps Proxmox's own lines, and not every progress line",
              "starting migration of VM 108" in said(job) and "migration finished successfully" in said(job)
              and said(job).count("transferred") <= 12)
        check("the move is audited as done", any("virt_vm_move_done" == a["action"] for a in db.q("SELECT action FROM audit")))
        a = admin.get("/virt/migrate/active").json()["jobs"]
        t = next((x for x in a if x["id"] == jid), {})
        check(f"the page's move says it ran ({t.get('online')}) and names the VM's id on the new node ({t.get('new_vm')})",
              t.get("online") is True and t.get("new_vm") == "108" and t.get("mode") == "cluster")

        # ── 2b. its disks to another storage: a storage map ───
        fresh_vm(pve, 120)
        pve.no_disk_cfg = True
        p = " | ".join(go(admin, cp, 120, "pve-01", "pve-02", storage="ceph-vm").get("problems") or [])
        check(f"a storage map asks for VM.Config.Disk, and the check says so ({p})", "VM.Config.Disk on /vms/120" in p)
        pve.no_disk_cfg = False
        pve.no_iso_read = True
        p = " | ".join(go(admin, cp, 120, "pve-01", "pve-02").get("problems") or [])
        check(f"putting the ISO back takes a right on its storage, and the check says so ({p})",
              "put its ISO back" in p and "/storage/local" in p)
        pve.no_iso_read = False
        n0 = len(pve.posts)
        job = wait_end(go(admin, cp, 120, "pve-01", "pve-02", storage="ceph-vm").get("id", ""))
        check(f"with the right, its disks go to the storage chosen ({job.get('state')}, {pve.posts[n0:]}, "
              f"{pve.guests[120]['config'].get('scsi0')})",
              job.get("state") == "done" and (pve.posts[n0:] or [{}])[0].get("targetstorage") == "ceph-vm"
              and pve.guests[120]["config"]["scsi0"].startswith("ceph-vm:"))
        check("an empty log's placeholder is not taken for its first line",
              "no content" not in said(job) and "starting migration of VM 120" in said(job))

        # ── 3. a migration that fails while it copies ─────────
        fresh_vm(pve, 109)
        pve.fault = "mid"
        pve.log_after_status = True             # the task ends between two reads
        r = go(admin, cp, 109, "pve-01", "pve-02")
        job = wait_end(r.get("id", ""))
        g = pve.guests[109]
        check(f"a failed migration is undone ({job.get('state')})", job.get("state") == "undone")
        check(f"the VM carries on where it was ({g['node']}, {g['status']})", g["node"] == "pve-01" and g["status"] == "running")
        check(f"with its ISO back in its CD drive ({g['config'].get('ide2')})", g["config"].get("ide2", "").startswith(ISO))
        check(f"and the reason is Proxmox's, from its last lines ({job.get('why')})", "mirror" in (job.get("why") or ""))
        pve.fault = ""
        pve.log_after_status = False

        # ── 3b. something here fails while Proxmox still migrates ─
        fresh_vm(pve, 125)
        pve.slow = 10
        real_hear, boom = pvemigrate._hear, {"n": 0}

        def hear_once(job, g, text):
            if "transferred" in text and not boom["n"]:
                boom["n"] = 1
                raise RuntimeError("the job file could not be written")
            return real_hear(job, g, text)
        pvemigrate._hear = hear_once
        job = wait_end(go(admin, cp, 125, "pve-01", "pve-02").get("id", ""))
        pvemigrate._hear = real_hear
        pve.slow = 1
        check(f"a fault of EnvMap's own while Proxmox migrates: its task is followed again, not called undone "
              f"({job.get('state')}: {said(job)[-160:]})",
              boom["n"] == 1 and job.get("state") == "done" and "followed again" in said(job)
              and pve.guests[125]["node"] == "pve-02")

        # ── 4. a fault after the switch ───────────────────────
        fresh_vm(pve, 110)
        pve.fault = "after"
        r = go(admin, cp, 110, "pve-01", "pve-02")
        job = wait_end(r.get("id", ""))
        g = pve.guests[110]
        check(f"a fault after the switch is a move done, not undone ({job.get('state')})",
              job.get("state") == "done" and g["node"] == "pve-02")
        check(f"and the fault is said, with where to look ({job.get('why')})",
              "removing local copy" in (job.get("why") or "") and "look on pve-01" in said(job))
        pve.fault = ""
        fresh_vm(pve, 129)
        pve.left_paused = True
        job = wait_end(go(admin, cp, 129, "pve-01", "pve-02").get("id", ""))
        pve.left_paused = False
        check(f"a VM Proxmox left paused on the new node is said to be paused, not running ({job.get('why')})",
              job.get("state") == "done" and "paused" in (job.get("why") or "") and "did not resume" in (job.get("why") or "")
              and not said(job).rstrip().endswith("at the switch"))

        fresh_vm(pve, 130)
        pve.guests[130]["qmp"] = "paused"       # paused by somebody before the move: Proxmox keeps it paused
        job = wait_end(go(admin, cp, 130, "pve-01", "pve-02").get("id", ""))
        check(f"a VM that was paused before the move is not called a VM Proxmox did not resume ({job.get('why')})",
              job.get("state") == "done" and "did not resume" not in said(job))

        # ── 5. Stop ──────────────────────────────────────────
        fresh_vm(pve, 111)
        pve.slow = 60
        r = go(admin, cp, 111, "pve-01", "pve-02")
        jid = r.get("id", "")
        until(lambda: (vmmove.load(jid) or {}).get("state") == "copying", 30)
        until(lambda: ((vmmove.load(jid) or {}).get("progress") or {}).get("step") == "disks", 30)
        s = admin.post("/virt/moves/decide", json={"id": jid, "what": "stop"}).json()
        check(f"Stop is taken ({s})", s.get("ok"))
        job = wait_end(jid)
        g = pve.guests[111]
        killed = [c_ for c_ in pve.calls if c_[0] == "DELETE" and "/tasks/" in c_[1]]
        check(f"Proxmox was asked to stop its migration ({len(killed)})", len(killed) == 1)
        check(f"the move is undone, and says who stopped it ({job.get('state')}: {job.get('why')})",
              job.get("state") == "undone" and "stopped by" in (job.get("why") or ""))
        check(f"the VM stays where it was, its CD back ({g['node']}, {g['config'].get('ide2')})",
              g["node"] == "pve-01" and g["config"].get("ide2", "").startswith(ISO))
        pve.slow = 1

        # ── 5b. Stop from the memory copy on: taken, and never sent ─
        fresh_vm(pve, 126)
        pve.mem_lines = 80
        r = go(admin, cp, 126, "pve-01", "pve-02")
        jid = r.get("id", "")
        until(lambda: ((vmmove.load(jid) or {}).get("progress") or {}).get("step") == "memory", 60)
        upid = ((vmmove.load(jid) or {}).get("built") or {}).get("upid", "")
        s = admin.post("/virt/moves/decide", json={"id": jid, "what": "stop"}).json()
        job = wait_end(jid)
        check(f"while Proxmox copies the memory a stop is taken, and not sent to Proxmox ({s}, {job.get('state')})",
              s.get("ok") and job.get("state") == "done" and pve.guests[126]["node"] == "pve-02"
              and not any(c_[0] == "DELETE" and upid.split(":")[2] in c_[1] for c_ in pve.calls)
              and "it is not stopped" in said(job))
        pve.mem_lines = 0
        # a powered-off VM: once its last volume is on the new node, the same
        fresh_vm(pve, 131)
        pve.guests[131]["status"] = "stopped"
        pve.linger = 60
        r = go(admin, cp, 131, "pve-01", "pve-02")
        jid = r.get("id", "")
        # by Proxmox's own line, not by EnvMap's reading of it
        until(lambda: "on the target" in said(vmmove.load(jid) or {}), 60)
        upid = ((vmmove.load(jid) or {}).get("built") or {}).get("upid", "")
        admin.post("/virt/moves/decide", json={"id": jid, "what": "stop"})
        job = wait_end(jid)
        check(f"a powered-off VM's last volume on the new node: a stop is not sent either ({job.get('state')})",
              job.get("state") == "done" and pve.guests[131]["node"] == "pve-02"
              and not any(c_[0] == "DELETE" and upid.split(":")[2] in c_[1] for c_ in pve.calls))
        # after the switch the node stops answering: Stop is the way out, and it touches nothing
        fresh_vm(pve, 132)
        pve.linger = 400
        r = go(admin, cp, 132, "pve-01", "pve-02")
        jid = r.get("id", "")
        until(lambda: ((vmmove.load(jid) or {}).get("progress") or {}).get("step") == "switched", 60)
        quiet0, pvemigrate.QUIET = pvemigrate.QUIET, 1
        pve.down = True
        admin.post("/virt/moves/decide", json={"id": jid, "what": "stop"})
        job = wait_end(jid, 30)
        pve.down = False
        pvemigrate.QUIET = quiet0
        check(f"a move whose node stops answering after the switch can still be ended ({job.get('state')})",
              job.get("state") == "failed" and jid not in vmmove._running and "not answered" in (job.get("why") or ""))
        pve.linger = 0

        # ── 5c. Proxmox stops answering, and somebody presses Stop ─
        fresh_vm(pve, 127)
        pve.slow = 60
        quiet0, pvemigrate.QUIET = pvemigrate.QUIET, 1
        r = go(admin, cp, 127, "pve-01", "pve-02")
        jid = r.get("id", "")
        until(lambda: ((vmmove.load(jid) or {}).get("progress") or {}).get("step") == "disks", 30)
        pve.down = True
        d0 = len([c_ for c_ in pve.calls if c_[0] == "DELETE"])
        admin.post("/virt/moves/decide", json={"id": jid, "what": "stop"})
        job = wait_end(jid, 30)
        pve.down = False
        pvemigrate.QUIET = quiet0
        check(f"a move nobody can follow ends, as failed and not undone ({job.get('state')}: {job.get('why')})",
              job.get("state") == "failed" and "not answered" in (job.get("why") or "") and jid not in vmmove._running)
        check("and nothing was done to the VM in the dark: no stop sent, its CD not touched",
              len([c_ for c_ in pve.calls if c_[0] == "DELETE"]) == d0
              and "changed nothing" in said(job))
        pve.slow = 1
        until(lambda: pve.guests[127]["node"] == "pve-02", 60)

        # ── 6. EnvMap restarted during a migration ────────────
        fresh_vm(pve, 112)
        pve.slow = 20
        orig = pvemigrate.watch

        def gone(job):
            raise SystemExit                    # the process ends here; Proxmox goes on with it
        pvemigrate.watch = gone
        r = go(admin, cp, 112, "pve-01", "pve-02")
        jid = r.get("id", "")
        until(lambda: (vmmove.load(jid) or {}).get("state") == "copying" and jid not in vmmove._running, 30)
        pvemigrate.watch = orig
        cur = vmmove.load(jid) or {}
        check(f"(the restart case starts with a migration under way: {cur.get('state')})",
              cur.get("state") == "copying" and (cur.get("built") or {}).get("upid"))
        vmmove.resume_all()
        job = wait_end(jid)
        check(f"after a restart the migration is followed to its end ({job.get('state')}: {said(job)[-200:]})",
              job.get("state") == "done" and pve.guests[112]["node"] == "pve-02" and "followed again" in said(job))
        pve.slow = 1

        # ── 7. HA ────────────────────────────────────────────
        fresh_vm(pve, 113)
        pve.ha = [113]
        r = go(admin, cp, 113, "pve-01", "pve-02")
        check(f"an HA-managed VM is not refused inside a cluster ({r.get('problems')})", r.get("started"))
        job = wait_end(r.get("id", ""))
        check(f"HA's own migration task is found and followed ({job.get('state')}: {said(job)[-200:]})",
              job.get("state") == "done" and pve.guests[113]["node"] == "pve-02" and "HA took the request" in said(job))
        fresh_vm(pve, 124)
        pve.ha = [124]
        pve.no_sys_audit = True
        p = " | ".join(go(admin, cp, 124, "pve-01", "pve-02").get("problems") or [])
        check(f"HA's migration runs as a task of its own, so the check asks for Sys.Audit to follow it ({p})",
              "Sys.Audit on /nodes/pve-01" in p
              and "pveum acl modify /nodes/pve-01 --tokens 'root@pam!envmap' --roles PVEAuditor" in p)
        pve.no_sys_audit = False
        p = " | ".join(go(admin, cp, 124, "pve-01", "pve-02", storage="ceph-vm").get("problems") or [])
        check(f"HA does not pass a storage choice on, and the check says so ({p})", "HA does not pass a storage choice on" in p)
        pve.ha = []

        # ── 8. powered off ────────────────────────────────────
        fresh_vm(pve, 114)
        pve.guests[114]["status"] = "stopped"
        n0 = len(pve.posts)
        r = go(admin, cp, 114, "pve-01", "pve-02")
        job = wait_end(r.get("id", ""))
        check(f"a powered-off VM is migrated powered off ({job.get('state')}, {pve.posts[n0:]})",
              job.get("state") == "done" and pve.posts[n0:] and "online" not in pve.posts[n0]
              and pve.guests[114]["node"] == "pve-02")
        check("and it is never started", pve.guests[114]["status"] == "stopped"
              and not any(c_[1].endswith("/qemu/114/status/start") for c_ in pve.calls))
        g8 = job.get("progress") or {}
        check(f"its copy is counted from dd's own lines ({g8.get('done')} of {g8.get('total')})",
              g8.get("total") == 64 * 1024 ** 3 and g8.get("done") == g8.get("total")
              and said(job).count("copied") <= 6)

        # ── 9. refusals in words ──────────────────────────────
        fresh_vm(pve, 115, hostpci0="0000:3b:00.0,pcie=1")
        p = " | ".join(go(admin, cp, 115, "pve-01", "pve-02").get("problems") or [])
        check(f"a device of the node is named ({p})", "hostpci0" in p and "cannot move with it" in p)
        fresh_vm(pve, 116, net0="virtio=BC:24:11:0B:74:68,bridge=vmbr9,tag=12")
        pve.bridges["pve-01"] = ["vmbr0", "vmbr9"]          # its own node has it; the other does not
        p = " | ".join(go(admin, cp, 116, "pve-01", "pve-02").get("problems") or [])
        pve.bridges["pve-01"] = ["vmbr0"]
        check(f"a bridge the other node lacks is named ({p})", "vmbr9" in p and "pve-02 does not have" in p)
        fresh_vm(pve, 117)
        pve.flags["pve-02"] = "fpu sse sse2 avx avx2"
        p = " | ".join(go(admin, cp, 117, "pve-01", "pve-02").get("problems") or [])
        check(f"cpu: host and a processor without the same features: refused, with the features ({p})",
              "avx512f" in p and "power it off" in p)
        pve.guests[117]["config"]["cpu"] = "x86-64-v3"
        p = " | ".join(go(admin, cp, 117, "pve-01", "pve-02").get("problems") or [])
        check(f"with a processor type both have, the same move is fine ({p})", "avx512f" not in p)
        pve.flags["pve-02"] = pve.flags["pve-01"]
        fresh_vm(pve, 121)
        pve.guests[121]["snapshots"] = [{"name": "before-patch", "snaptime": 1763380000,
                                         "config": {"ide2": "none,media=cdrom"}}]
        p = " | ".join(go(admin, cp, 121, "pve-01", "pve-02").get("problems") or [])
        check(f"snapshots and a running VM's local disks: refused, with the names ({p})", "before-patch" in p and "snapshots" in p)
        fresh_vm(pve, 122, scsi0="ceph-vm:vm-122-disk-0,size=32G")
        pve.guests[122]["snapshots"] = [{"name": "with-iso", "snaptime": 1763380000,
                                         "config": {"ide2": f"{ISO},media=cdrom"}}]
        p = " | ".join(go(admin, cp, 122, "pve-01", "pve-02").get("problems") or [])
        check(f"a snapshot holding a local ISO: refused, it cannot be changed ({p})", "with-iso" in p and "delete the snapshot" in p)
        fresh_vm(pve, 123)
        pve.replication = [{"id": "123-0", "guest": 123, "target": "pve-03"}]
        p = " | ".join(go(admin, cp, 123, "pve-01", "pve-02").get("problems") or [])
        check(f"a replicated running VM goes only to a node it is replicated to ({p})", "replicated to pve-03" in p)
        pve.replication = []
        fresh_vm(pve, 128)
        pve.bridges["pve-02"], pve.pool_rights, pve.memfree_low = [], True, True
        r = go(admin, cp, 128, "pve-01", "pve-02", ask=1)
        r = go(admin, cp, 128, "pve-01", "pve-02")
        p, n_ = " | ".join(r.get("problems") or []), " | ".join(r.get("notes") or [])
        check(f"what Proxmox would allow is not refused: bridges it would not list, rights from a pool, memory held by "
              f"the page cache ({p})", r.get("started") and not p)
        check(f"an unreadable bridge list is said as a note ({n_})", "bridges could not be read" in n_ and "vmbr0" in n_)
        wait_end(r.get("id", ""))
        pve.bridges["pve-02"], pve.pool_rights, pve.memfree_low = ["vmbr0"], False, False
        fresh_vm(pve, 133)
        pve.bridges = {"pve-01": ["vmbr1"], "pve-02": ["vmbr1"]}       # vmbr0 hidden from the token on both
        r = go(admin, cp, 133, "pve-01", "pve-02", ask=1)
        r = go(admin, cp, 133, "pve-01", "pve-02")
        p, n_ = " | ".join(r.get("problems") or []), " | ".join(r.get("notes") or [])
        check(f"a bridge the token sees on neither node is not called missing ({p} / {n_})",
              r.get("started") and "vmbr0" not in p and "cannot see vmbr0" in n_)
        wait_end(r.get("id", ""))
        pve.bridges = {"pve-01": ["vmbr0"], "pve-02": ["vmbr0"]}

        # ── 10. the pages ────────────────────────────────────
        fresh_vm(pve, 118)
        pve.slow = 60
        r = go(admin, cp, 118, "pve-01", "pve-02")
        jid = r.get("id", "")
        until(lambda: (vmmove.load(jid) or {}).get("state") == "copying", 30)
        left = admin.get(f"/virt/migrate/vms?c={cp['id']}&node=pve-01&refresh=1").json().get("vms") or []
        row = next((v for v in left if v["id"] == "118"), {})
        check(f"on the node it leaves the VM is moving, not arriving ({row})",
              row.get("moving") == jid and not row.get("arriving"))
        right = admin.get(f"/virt/migrate/vms?c={cp['id']}&node=pve-02&refresh=1").json().get("vms") or []
        check("the node it goes to does not list it until the switch", not any(v["id"] == "118" for v in right))
        admin.post("/virt/moves/decide", json={"id": jid, "what": "stop"})
        wait_end(jid)
        pve.slow = 1
        page = admin.get(f"/virt/moves/job?id={jid}").text
        check("the details page draws a move inside a cluster with its own steps",
              'data-mode="cluster"' in page and "Switched over" in page and "Proxmox stops the migration" in page)
        js = (ROOT / "static" / "vmmigrate.js").read_text()
        check("the arrow does not wait for EnvMap's engine inside a cluster", "inCluster" in js and "!ready && !inCluster" in js)
        # a move out of the cluster still starts inside the guest, and says how to turn the agent on
        from app import moveside
        fresh_vm(pve, 119)
        f = moveside.Pve(next(c for c in store.all_virt() if c["id"] == cp["id"]), "pve-01", 119).facts()
        check("the VM's facts say the agent option is off", f.get("agent_on") is False)
        src = (ROOT / "app" / "vmmove.py").read_text()
        check("a move out of the cluster says to turn the agent on and power the VM off and on",
              "Options → QEMU Guest Agent" in src and "power the VM off and on once" in src)
    finally:
        pve.stop()
    print("OK" if not bad else f"{bad} FAILED")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
