"""Plays RECORDED logs into the collector, as if they were happening now.

Only the timestamp is changed. Before each log is sent we ask the simulated devices if that activity would still get through,
so a block during the replay really cuts off the rest of the recording.
"""
import json
import re
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import Depends, FastAPI, HTTPException

from services.common.config import COLLECTOR, HEADERS, LAB
from services.common.db import service_only
from services.common.parsers import parse

app = FastAPI(title="Replay")
RECORDINGS = json.load(open("services/replay/recordings.json", encoding="utf-8"))
runs = {}


def now_stamp(source, raw, seconds_ago=0):
    """Give a recorded log a current time, in the same format it already uses. Nothing else is changed."""
    t = datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
    if source == "windows" and raw.startswith("{"):
        return json.dumps({**json.loads(raw), "@timestamp": t.isoformat()})
    if source == "windows" and "EventCode=" in raw:
        return re.sub(r"^\d\d/\d\d/\d{4} \d\d:\d\d:\d\d [AP]M", t.strftime("%m/%d/%Y %I:%M:%S %p"), raw, count=1)
    if source == "windows":
        return re.sub(r"SystemTime='[^']+'", f"SystemTime='{t.isoformat()}'", raw, count=1)
    if source == "cisco":
        head, percent, rest = raw.partition("%")
        head = re.sub(r"[A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d", t.strftime("%b %d %H:%M:%S"), head)
        return re.sub(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", t.strftime("%Y-%m-%dT%H:%M:%SZ"), head) + percent + rest
    if raw.startswith("type="):                             # auditd uses seconds since 1970
        return re.sub(r"audit\([\d.]+:", f"audit({t.timestamp():.3f}:", raw, count=1)
    return re.sub(r"^\w{3} +\d+ \d\d:\d\d:\d\d", t.strftime("%b %d %H:%M:%S"), raw, count=1)


def play(run, scenario):
    logs, client = scenario["logs"], httpx.Client(timeout=15)
    span = max(logs[-1]["t"] - logs[0]["t"], 0.001)
    seconds = scenario.get("play_seconds", 40)
    began = time.time()
    try:
        for number, item in enumerate(logs):
            # keep the rhythm of the recording, but stretch or shrink it to a length people can watch
            due = began + (number / len(logs) if scenario.get("keep_spacing") else (item["t"] - logs[0]["t"]) / span) * seconds
            while time.time() < due and not run["stop"]:
                time.sleep(min(0.25, max(due - time.time(), 0.01)))
            if run["stop"]:
                run["state"] = "stopped"
                return
            run["stage"] = item.get("stage", "")
            e = parse(item["source"], item["raw"])
            gate = client.post(LAB + "/gate", json={"src_ip": e["src_ip"], "user": e["user"], "host": e["host_id"]}).json() if e else {"stopped": False}
            if gate["stopped"]:
                run["blocked"] += 1
                run["blocked_by"] = gate["by"]
                if number + 1 < len(logs) and not scenario.get("keep_spacing"):          # the attacker is cut off: do not make people wait
                    began -= 0.85 * (logs[number + 1]["t"] - item["t"]) / span * seconds
                continue
            ago = logs[-1]["t"] - item["t"] if scenario.get("keep_spacing") else 0
            r = client.post(f"{COLLECTOR}/api/v1/ingest/{item['source']}", json={"logs": [now_stamp(item["source"], item["raw"], ago)]},
                            headers={**HEADERS, "X-Exercise-Run-ID": run["run_id"], "X-Attack-Stage": item.get("stage", "")})
            r.raise_for_status()
            run["sent"] += 1
        run["state"] = "finished"
    except Exception as err:
        run["state"] = f"failed: {type(err).__name__}: {err}"[:200]


MISSION = ["normal_day", "ssh_brute_force", "router_takeover", "windows_domain", "linux_break_in"]
mission = {"state": "idle", "step": 0, "steps": MISSION, "runs": []}


def play_mission():
    for number, key in enumerate(MISSION):
        if mission["state"] != "playing":
            return
        mission["step"] = number
        run = new_run(key)
        mission["runs"].append(run["run_id"])
        play(run, RECORDINGS[key])
        for _ in range(10):                                 # a short break, so the audience can follow
            if mission["state"] == "playing" and number < len(MISSION) - 1:
                time.sleep(0.5)
    if mission["state"] == "playing":
        mission["state"] = "finished"


def new_run(key):
    run = {"run_id": f"EX-{uuid.uuid4().hex[:8]}", "key": key, "title": RECORDINGS[key]["title"], "state": "playing", "sent": 0, "blocked": 0, "blocked_by": [],
           "stage": "", "total": len(RECORDINGS[key]["logs"]), "stop": False, "started": datetime.now(timezone.utc).isoformat()}
    runs[run["run_id"]] = run
    return run


@app.post("/mission/{what}", dependencies=[Depends(service_only)])
def control(what: str):
    if what == "start":
        if any(r["state"] == "playing" for r in runs.values()):
            raise HTTPException(409, "a recording is already playing")
        mission.update(state="playing", step=0, runs=[])
        threading.Thread(target=play_mission, daemon=True).start()
    elif what == "stop":
        mission["state"] = "stopped"
        for r in runs.values():
            r["stop"] = True
    else:
        raise HTTPException(404)
    return mission


@app.get("/mission")
def mission_now():
    return mission


@app.get("/scenarios")
def scenarios():
    return [{"key": k, "title": v["title"], "about": v["about"], "origin": v["origin"], "events": len(v["logs"])} for k, v in RECORDINGS.items()]


@app.post("/play/{key}", dependencies=[Depends(service_only)])
def start(key: str):
    if key not in RECORDINGS:
        raise HTTPException(404, "unknown recording")
    if any(r["key"] == key and r["state"] == "playing" for r in runs.values()):
        raise HTTPException(409, "this recording is already playing")
    run = new_run(key)
    threading.Thread(target=play, args=(run, RECORDINGS[key]), daemon=True).start()
    return run


@app.post("/stop/{run_id}", dependencies=[Depends(service_only)])
def stop(run_id: str):
    if run_id not in runs:
        raise HTTPException(404)
    runs[run_id]["stop"] = True
    return runs[run_id]


@app.get("/runs")
def all_runs():
    return list(runs.values())[::-1][:20]
