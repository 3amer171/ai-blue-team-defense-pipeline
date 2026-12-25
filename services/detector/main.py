"""Live detection: reads new events, runs the engine, and groups detections into incidents."""
import json
import threading
import time
import traceback
import uuid

from fastapi import Depends, FastAPI

from services.common.db import audit, one, query, service_only
from services.detector.engine import Engine

app = FastAPI(title="Detector")
status = {"ready": False, "last_event": 0}
WEIGHT = {"T1078": 3, "T1558.003": 3, "T1021": 3, "T1071.004": 3, "T1548.003": 3, "T1078.003": 3, "T1003.008": 3, "T1059.004": 3, "T1136.001": 3, "T1602.002": 3, "T1546.003": 3, "T1547.001": 2, "T1571": 3, "T1053.003": 3, "T1557.002": 2}
STEP = ["low", "medium", "high", "critical"]


def severity(techniques, tier, strength):
    """M01-02: the GRC criticality tier raises or lowers the severity."""
    s = max(WEIGHT.get(t, 2) for t in techniques) + (len({t.split(".")[0] for t in techniques}) > 1) + {1: 1, 2: 0, 3: -1, 4: -1}[tier] - (strength != "strong")
    return STEP[max(0, min(3, s - 1))]


def find_asset(d):
    """The most critical asset involved. Unknown machines are treated as tier 2, the careful choice."""
    names = [h.lower() for h in d["hosts"]] + d["src_ips"]
    if not names:
        return {"asset_id": "unknown", "criticality_tier": 2}
    a = one("SELECT asset_id,criticality_tier FROM assets WHERE lower(hostname)=ANY(%s) OR lower(ip_or_url)=ANY(%s) ORDER BY criticality_tier LIMIT 1", (names, names))
    return a or {"asset_id": (d["hosts"] or d["src_ips"])[0], "criticality_tier": 2}


def save(d):
    # Failed logins typed on a machine itself have no source address, so we take that machine's address from the asset list.
    if d["technique"].startswith("T1110") and not d["src_ips"] and d["hosts"]:
        a = one("SELECT ip_or_url FROM assets WHERE lower(hostname)=lower(%s)", (d["hosts"][0],))
        d["src_ips"] = [a["ip_or_url"]] if a else []
    attach(d)


def attach(d):
    """Attach the detection to an open incident that shares an address, user or host; otherwise open a new one."""
    asset = find_asset(d)
    inc = one("""SELECT * FROM incidents WHERE status IN ('open','pending_approval','contained') AND updated_at > now() - interval '60 minutes' AND finding_id IS NULL AND NOT archived
        AND (src_ips ?| %s OR users ?| %s OR (hosts ?| %s AND %s)) ORDER BY updated_at DESC LIMIT 1""",
              (d["src_ips"], d["users"], d["hosts"], not d["src_ips"]))
    if inc:
        iid = inc["incident_id"]
        merge = lambda key: sorted(set(inc[key]) | set(d[key]))
        techniques = inc["techniques"] + [d["technique"]] * (d["technique"] not in inc["techniques"])
        tier = min(inc["criticality_tier"], asset["criticality_tier"])
        target = asset["asset_id"] if asset["criticality_tier"] < inc["criticality_tier"] else inc["target_asset"]
        # Two different kinds of attack are two independent pieces of evidence. T1110.001 and T1110.003 are the same kind (T1110).
        kinds = {t.split(".")[0] for t in techniques}
        strength = "strong" if "strong" in (inc["strength"], d["strength"]) or len(kinds) > 1 else "uncertain"
        title = f"Multi-stage attack ({len(kinds)} stages)" if len(kinds) > 1 else d["title"]
        query("""UPDATE incidents SET title=%s,updated_at=now(),first_event_at=least(first_event_at,%s),techniques=%s::jsonb,src_ips=%s::jsonb,users=%s::jsonb,hosts=%s::jsonb,
            criticality_tier=%s,target_asset=%s,strength=%s,severity=%s,version=version+1,exported_version=0 WHERE incident_id=%s""",
              (title, d["first_event_at"], json.dumps(techniques), json.dumps(merge("src_ips")), json.dumps(merge("users")), json.dumps(merge("hosts")),
               tier, target, strength, severity(techniques, tier, strength), iid))
    else:
        iid = "INC-" + uuid.uuid4().hex[:10].upper()
        query("""INSERT INTO incidents(incident_id,title,first_event_at,detected_at,target_asset,criticality_tier,severity,strength,src_ips,users,hosts,techniques)
            VALUES(%s,%s,%s,now(),%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s::jsonb,%s::jsonb)""",
              (iid, d["title"], d["first_event_at"], asset["asset_id"], asset["criticality_tier"],
               severity([d["technique"]], asset["criticality_tier"], d["strength"]), d["strength"],
               json.dumps(d["src_ips"]), json.dumps(d["users"]), json.dumps(d["hosts"]), json.dumps([d["technique"]])))
    query("INSERT INTO detections(incident_id,technique,title,strength,confidence,votes,explanation,evidence_ids) VALUES(%s,%s,%s,%s,%s,%s::jsonb,%s::jsonb,%s::jsonb)",
          (iid, d["technique"], d["title"], d["strength"], d["confidence"], json.dumps(d["votes"]), json.dumps(d["explanation"]), json.dumps(d["evidence_ids"])))
    audit("detector", "detection", {"incident": iid, "technique": d["technique"], "strength": d["strength"], "votes": d["votes"]})


def loop():
    while True:                                                 # wait for the database, then rebuild memory
        try:
            engine = Engine()
            row = one("SELECT value FROM state WHERE key='detector_offset'")
            offset = row["value"] if row else 0
            row = one("SELECT value FROM state WHERE key='exercise_start'")
            begin = row["value"] if row else 0
            for e in query("SELECT * FROM ml_events WHERE id<=%s AND id>%s AND received_at > now() - interval '24 hours' ORDER BY id DESC LIMIT 20000", (offset, begin))[::-1]:
                engine.process(e)
            break
        except Exception as err:
            print("starting:", err, flush=True)
            time.sleep(2)
    status["ready"] = True
    while True:
        try:
            if status.pop("reset", False):
                engine.forget()
                query("INSERT INTO state VALUES('exercise_start',%s::jsonb) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(offset),))
            # A row can commit slightly after a newer one, so only read rows older than half a second.
            rows = query("SELECT * FROM ml_events WHERE id>%s AND received_at < now() - interval '500 milliseconds' ORDER BY id LIMIT 500", (offset,))
            for e in rows:
                try:
                    for d in engine.process(e):
                        save(d)
                except Exception:
                    traceback.print_exc()                       # one bad event must not stop detection
                offset = e["id"]
            if rows:
                status["last_event"] = offset
                query("INSERT INTO state VALUES('detector_offset',%s::jsonb) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(offset),))
            else:
                time.sleep(0.5)
        except Exception as err:
            print("retrying:", err, flush=True)
            time.sleep(2)


threading.Thread(target=loop, daemon=True).start()


@app.post("/reset", dependencies=[Depends(service_only)])
def reset():
    status["reset"] = True
    return {"ok": True}


@app.get("/health")
def health():
    return {"ok": status["ready"], **status}
