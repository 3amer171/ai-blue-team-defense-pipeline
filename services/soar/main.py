"""M07: safe automated response, approvals, re-testing and KPI export to GRC."""
import json
import re
import threading
import time
import traceback
import uuid

import httpx
from fastapi import Body, Depends, FastAPI, HTTPException

from services.common import config
from services.common.db import audit, one, query, service_only
from services.soar import drivers, policy

app = FastAPI(title="SOAR", dependencies=[Depends(service_only)])
lock = threading.RLock()
TIME = ("detected_at", "contained_at", "resolved_at", "first_event_at")


def own_machines(action, target):
    """Which of these addresses belong to company machines? Blocking one of those is as serious as isolating it."""
    if action != "block_ip":
        return []
    return [a["hostname"] for a in query("SELECT hostname FROM assets WHERE ip_or_url=ANY(%s)", (target.split(","),))]


def blast_radius(action, target, suspects):
    """Who used this address or machine successfully in the last hour, apart from the suspects?"""
    if action == "block_ip":
        where, arg = "src_ip = ANY(%s)", target.split(",")
    elif action == "isolate_host":
        where, arg = "lower(host_id) = ANY(%s)", [target.lower()]
    else:
        return []
    rows = query(f"""SELECT DISTINCT lower("user") u FROM events WHERE event_type='auth_success' AND timestamp_utc > now() - interval '60 minutes' AND {where}""", (arg,))
    return sorted({r["u"] for r in rows if r["u"]} - {s.lower() for s in suspects})


def patch_rule(f):
    """Turn a verified finding into a firewall rule for exactly that page and parameter."""
    poc = f["verified_poc"] if isinstance(f["verified_poc"], dict) else {}
    param, value = next(iter((poc.get("params") or {}).items()), (None, ""))
    allow = {"CWE-89": r"^[\w \-]{0,40}$", "CWE-79": r"^[^<>\"'&]{0,200}$", "CWE-639": r"^\d{1,10}$", "CWE-918": r"^(?!https?://(127|10|172|192|169|localhost)).{0,200}$"}
    return {"path": poc.get("path"), "param": param, "allow": allow.get(f["cwe_id"], r"^[\w .@\-]{0,100}$")} if param else None


def execute(a, by):
    inc = one("SELECT * FROM incidents WHERE incident_id=%s", (a["incident_id"],)) if a["incident_id"] else None
    kw = {}
    if a["action"] == "virtual_patch":
        kw["rule"] = patch_rule(one("SELECT body FROM findings WHERE finding_id=%s", (a["target"],))["body"])
    results = drivers.run(a["action"], a["target"], **kw)
    good = sum(r["ok"] for r in results)
    state = "executed" if good == len(results) else "partial" if good else "failed"
    query("""UPDATE actions SET status=%s,results=%s::jsonb,executed_at=now(),decided_by=%s,decided_at=now(),expires_at=now()+make_interval(mins=>%s) WHERE id=%s""",
          (state, json.dumps(results), by, config.BLOCK_MINUTES, a["id"]))
    audit(by, "action_" + state, {"id": a["id"], "action": a["action"], "target": a["target"], "results": results})
    if state != "failed":
        query("UPDATE actions SET retest=%s::jsonb WHERE id=%s", (json.dumps(retest(a, inc)), a["id"]))
    if inc:
        refresh(inc["incident_id"])


def retest(a, inc):
    """M07-04: try the attack again. We trust the test, not the 'success' message from the firewall."""
    try:
        if a["action"] == "virtual_patch":
            f = one("SELECT body FROM findings WHERE finding_id=%s", (a["target"],))["body"]
            r = {**httpx.post(config.LAB + "/retest/web", json=f["verified_poc"], headers=config.HEADERS, timeout=15).json()}
        else:
            r = httpx.post(config.LAB + "/retest", json={"action": a["action"], "targets": a["target"].split(","), "hosts": inc["hosts"] if inc else []},
                           headers=config.HEADERS, timeout=40).json()
    except Exception as err:
        r = {"stopped": False, "detail": f"re-test could not run: {type(err).__name__}"}
    audit("soar", "retest", {"action_id": a["id"], **r})
    return r


def refresh(iid):
    """Work out the incident status from its actions."""
    acts = query("SELECT * FROM actions WHERE incident_id=%s", (iid,))
    done = [a for a in acts if a["status"] in ("executed", "partial")]
    waiting = [a for a in acts if a["status"] == "pending_approval"]
    proved = [a for a in done if (a["retest"] or {}).get("stopped")]
    if waiting:
        status, residual = "pending_approval", "partially contained" if done else "open"
    elif done and len(proved) == len(done):
        status, residual = "resolved", "mitigated"
    elif done:
        status, residual = "contained", "containment not verified"
    elif acts and all(a["status"] == "rejected" for a in acts):
        status, residual = "closed", "accepted by analyst"
    else:
        status, residual = "open", "open"
    query("""UPDATE incidents SET status=%s,residual_status=%s,exported_version=0,contained_at=CASE WHEN %s THEN coalesce(contained_at,now()) ELSE contained_at END,
        resolved_at=CASE WHEN %s THEN coalesce(resolved_at,now()) END WHERE incident_id=%s""", (status, residual, bool(done) and not waiting, status == "resolved", iid))


def propose(iid, action, target, tier, strength, suspects):
    """Create or re-check one action. Returns nothing; the result is stored and audited."""
    blast = blast_radius(action, target, suspects)
    mode, why = policy.decide(action, target, tier, strength, blast, own_machines(action, target))
    old = one("SELECT * FROM actions WHERE incident_id=%s AND action=%s AND target=%s", (iid, action, target))
    if old and old["status"] != "pending_approval":
        return
    if old:
        a = one("UPDATE actions SET tier=%s,reasons=%s::jsonb,blast=%s::jsonb WHERE id=%s RETURNING *", (tier, json.dumps(why), json.dumps(blast), old["id"]))
    else:
        state = {"refused": "refused", "human": "pending_approval", "auto": "approved"}[mode]
        a = one("INSERT INTO actions(incident_id,action,target,status,tier,reasons,blast) VALUES(%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb) RETURNING *",
                (iid, action, target, state, tier, json.dumps(why), json.dumps(blast)))
        audit("soar-policy", "decision_" + mode, {"incident": iid, "action": action, "target": target, "reasons": why})
    if mode == "auto":
        execute(a, "automatic policy")


def respond(inc):
    iid = inc["incident_id"]
    acts = policy.choose_actions(inc)
    if inc["finding_id"]:
        acts = [("virtual_patch", inc["finding_id"])]
    for action, target in acts:
        if action == "block_ip":                                 # a wider list replaces a narrower one that is still waiting
            query("DELETE FROM actions WHERE incident_id=%s AND action='block_ip' AND status='pending_approval' AND target<>%s", (iid, target))
        propose(iid, action, target, inc["criticality_tier"], inc["strength"], inc["users"])
    refresh(iid)


def open_findings():
    """A verified Red Team finding becomes an incident with a virtual patch as its response."""
    for f in query("SELECT * FROM findings WHERE incident_id IS NULL"):
        b, iid = f["body"], "INC-" + uuid.uuid4().hex[:10].upper()
        asset = one("SELECT * FROM assets WHERE asset_id=%s OR ip_or_url=%s OR lower(hostname)=lower(%s)", (b["target_asset"],) * 3) or {"asset_id": b["target_asset"], "criticality_tier": 2}
        rule = patch_rule(b)
        steps = b.get("chain_steps") or []
        query("""INSERT INTO incidents(incident_id,title,first_event_at,detected_at,target_asset,criticality_tier,severity,strength,techniques,finding_id)
            VALUES(%s,%s,%s,now(),%s,%s,'high','strong',%s::jsonb,%s)""", (iid, "Verified Red Team finding " + b["cwe_id"], f["received_at"], asset["asset_id"], asset["criticality_tier"],
                                                                       json.dumps([b["mitre_technique_id"]]), f["finding_id"]))
        exp = {"reason": f"The Red Team proved {b['cwe_id']} on {b['target_asset']}." + (f" It is part of a {len(steps)}-step chain." if steps else ""), "features": {}, "contributions": [], "detectors": ["Red Team proof"],
               "evidence": [json.dumps(b["verified_poc"])[:400]] + [json.dumps(s)[:200] for s in steps], "would_change": f"Proposed rule: {json.dumps(rule)}" if rule else "The proof has no path and params, so no rule can be made.",
               "confidence_note": "This is a verified observation, not a model prediction."}
        query("INSERT INTO detections(incident_id,technique,title,strength,votes,explanation,evidence_ids) VALUES(%s,%s,'Verified finding','strong','{\"Red Team proof\": true}',%s::jsonb,'[]')",
              (iid, b["mitre_technique_id"], json.dumps(exp)))
        query("UPDATE findings SET incident_id=%s WHERE finding_id=%s", (iid, f["finding_id"]))


def seconds(a, b):
    return round(max(0, (b - a).total_seconds()), 1) if a and b else None


def payload(i):
    """M01-05: the incident record GRC receives. The exercise tag is looked up here, after detection is finished."""
    tag = one("""SELECT exercise_run_id r FROM events WHERE exercise_run_id IS NOT NULL AND event_id IN
        (SELECT jsonb_array_elements_text(evidence_ids) FROM detections WHERE incident_id=%s) GROUP BY 1 ORDER BY count(*) DESC LIMIT 1""", (i["incident_id"],))
    if not tag and i["finding_id"]:
        tag = one("SELECT exercise_run_id r FROM findings WHERE finding_id=%s", (i["finding_id"],))
    acts = query("SELECT action,target,status,decided_by FROM actions WHERE incident_id=%s ORDER BY id", (i["incident_id"],))
    dets = query("SELECT technique,explanation FROM detections WHERE incident_id=%s ORDER BY id", (i["incident_id"],))
    return {"incident_id": i["incident_id"], "exercise_run_id": tag["r"] if tag else None, "finding_id": i["finding_id"], "target_asset": i["target_asset"],
            "mitre_technique_id": i["techniques"][0], "mitre_technique_ids": i["techniques"], "severity": i["severity"],
            "mttd_sec": seconds(i["first_event_at"], i["detected_at"]), "mttc_sec": seconds(i["detected_at"], i["contained_at"]), "mttr_sec": seconds(i["detected_at"], i["resolved_at"]),
            "containment_action": "; ".join(f"{a['action']} {a['target']} ({a['status']})" for a in acts) or "none", "residual_status": i["residual_status"],
            "explanation": " ".join(d["explanation"]["reason"] for d in dets)[:2000], **{k: i[k].isoformat() if i[k] else None for k in TIME}}


def export():
    """Send new or changed incidents. If GRC is down they stay marked and are sent later."""
    for i in query("SELECT * FROM incidents WHERE exported_version=0 ORDER BY created_at LIMIT 20"):
        query("UPDATE incidents SET exported_version=1 WHERE incident_id=%s", (i["incident_id"],))
        try:
            httpx.post(config.GRC_URL + "/api/v1/incidents", json=payload(i), headers=config.HEADERS, timeout=5).raise_for_status()
        except Exception:
            query("UPDATE incidents SET exported_version=0 WHERE incident_id=%s", (i["incident_id"],))
            raise


def loop(job, wait):
    while True:
        try:
            job()
        except Exception as err:
            print(job.__name__, "retrying:", type(err).__name__, err, flush=True)
            if not isinstance(err, httpx.HTTPError):
                traceback.print_exc()
            time.sleep(4)
        time.sleep(wait)


def work():
    open_findings()
    for inc in query("SELECT * FROM incidents WHERE version > soar_version AND status NOT IN ('resolved','closed') AND NOT archived ORDER BY created_at"):
        with lock:
            respond(inc)
        query("UPDATE incidents SET soar_version=%s WHERE incident_id=%s", (inc["version"], inc["incident_id"]))


def expire():
    for a in query("SELECT * FROM actions WHERE action='block_ip' AND status IN ('executed','partial') AND expires_at < now()"):
        undo(a, "automatic expiry")


def undo(a, by):
    results = drivers.run(a["action"], a["target"], undo=True)
    query("UPDATE actions SET status='rolled_back',results=%s::jsonb WHERE id=%s", (json.dumps(results), a["id"]))
    audit(by, "action_rolled_back", {"id": a["id"], "target": a["target"], "results": results})


@app.post("/actions/{aid}/{choice}")
def human(aid: int, choice: str, by: str = Body(embed=True)):
    with lock:
        a = one("SELECT * FROM actions WHERE id=%s", (aid,))
        if not a:
            raise HTTPException(404, "no such action")
        if choice in ("approve", "reject"):
            if a["status"] != "pending_approval":
                raise HTTPException(409, f"this action is already {a['status']}")
            if choice == "approve":
                audit(by, "human_approved", {"id": aid, "action": a["action"], "target": a["target"], "reasons_shown": a["reasons"]})
                execute(a, by)
            else:
                query("UPDATE actions SET status='rejected',decided_by=%s,decided_at=now() WHERE id=%s", (by, aid))
                audit(by, "human_rejected", {"id": aid, "action": a["action"], "target": a["target"]})
                refresh(a["incident_id"])
        elif choice == "rollback" and a["status"] in ("executed", "partial"):
            undo(a, by)
            refresh(a["incident_id"])
        else:
            raise HTTPException(409, f"cannot {choice} an action that is {a['status']}")
    return one("SELECT * FROM actions WHERE id=%s", (aid,))


@app.post("/reset")
def reset(by: str = Body(embed=True)):
    """Start a new exercise: undo every containment and archive the old incidents. The audit log keeps everything."""
    with lock:
        for a in query("SELECT * FROM actions WHERE status IN ('executed','partial')"):
            undo(a, by)
        query("UPDATE actions SET status='rejected',decided_by=%s,decided_at=now() WHERE status='pending_approval'", (by,))
        query("UPDATE incidents SET archived=true, status=CASE WHEN status='resolved' THEN 'resolved' ELSE 'closed' END WHERE NOT archived")
        audit(by, "new_exercise", {})
    return {"ok": True}


@app.post("/manual")
def manual(action: str = Body(), target: str = Body(), by: str = Body()):
    """An analyst asks for an action directly. Protected systems are still refused."""
    if action not in ("block_ip", "disable_user", "isolate_host") or not re.fullmatch(r"[\w.\-]{1,60}", target):
        raise HTTPException(422, "unknown action or unsafe target")
    with lock:
        blast = blast_radius(action, target, [])
        mode, why = policy.decide(action, target, 2, "strong", blast, own_machines(action, target))
        a = one("INSERT INTO actions(action,target,status,tier,reasons,blast,decided_by) VALUES(%s,%s,%s,2,%s::jsonb,%s::jsonb,%s) RETURNING *",
                (action, target, "refused" if mode == "refused" else "pending_approval", json.dumps(why), json.dumps(blast), by))
        audit(by, "manual_request_" + ("refused" if mode == "refused" else "pending"), {"action": action, "target": target, "reasons": why})
    return a


for job, wait in ((work, 0.5), (export, 1), (expire, 20)):
    threading.Thread(target=loop, args=(job, wait), daemon=True).start()
