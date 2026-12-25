"""M05 + M01-04: receives logs (HTTP and syslog), converts them to the common format, stores them once."""
import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import httpx
from fastapi import Body, Depends, FastAPI, Header, HTTPException

from services.common import config
from services.common.db import audit, one, query, service_only
from services.common.findings import read_findings
from services.common.parsers import event_id, guess_source, parse, split_tag


@asynccontextmanager
async def background(app):
    """Runs next to the web API: the syslog listener and the asset refresh."""
    listener, _ = await asyncio.get_running_loop().create_datagram_endpoint(Syslog, local_addr=("0.0.0.0", 5514))
    refresh = asyncio.create_task(refresh_assets())
    yield
    refresh.cancel()
    listener.close()


app = FastAPI(title="Collector", lifespan=background)


def store(source, raw, run_id=None, stage=None):
    """Returns 'stored', 'duplicate' or 'ignored'. Raises ValueError for unreadable logs."""
    if isinstance(raw, str):
        raw, tag_run, tag_stage = split_tag(raw.strip().replace("\x00", ""))
        run_id, stage = run_id or tag_run, stage or tag_stage
    e = parse(source, raw)
    if e is None:
        return "ignored"
    if e["timestamp_utc"] > datetime.now(timezone.utc) + timedelta(minutes=5):     # broken clock: keep, but mark it
        e["extra"]["claimed_time"] = e["timestamp_utc"].isoformat()
        e["timestamp_utc"] = datetime.now(timezone.utc)
    # Tags go into their own columns. The detector has no permission to read them.
    new = query("""INSERT INTO events(event_id,timestamp_utc,source,event_type,src_ip,dst_ip,host_id,"user",process,mitre_hint,raw_log,extra,exercise_run_id,attack_stage)
        VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s) ON CONFLICT(event_id) DO NOTHING RETURNING id""",
                (event_id(e), e["timestamp_utc"], e["source"], e["event_type"], e["src_ip"], e["dst_ip"], e["host_id"], e["user"], e["process"],
                 e["mitre_hint"], e["raw_log"], json.dumps(e["extra"]), run_id, stage))
    return "stored" if new else "duplicate"


@app.post("/api/v1/ingest/{source}", dependencies=[Depends(service_only)])
def ingest(source: str, logs: list = Body(embed=True, max_length=5000), x_exercise_run_id: str = Header(None), x_attack_stage: str = Header(None)):
    result, errors = {"stored": 0, "duplicate": 0, "ignored": 0}, []
    for i, raw in enumerate(logs):
        try:
            if not isinstance(raw, (str, dict)):
                raise ValueError("each log must be text or an object")
            result[store(source, raw, x_exercise_run_id, x_attack_stage)] += 1
        except ValueError as err:
            errors.append({"index": i, "error": str(err)})
            query("INSERT INTO dead_letters(source,raw,error) VALUES(%s,%s,%s)", (source, str(raw)[:2000].replace("\x00", ""), str(err)))
    if errors and not any(result.values()):
        raise HTTPException(422, {"message": "no log could be read", "errors": errors[:10]})
    return {**result, "rejected": errors[:10]}


@app.post("/api/v1/findings", status_code=201, dependencies=[Depends(service_only)])
def findings(body: dict = Body(...)):
    try:
        rows = read_findings(body)
    except ValueError as err:
        raise HTTPException(422, str(err))
    added = 0
    for f in rows:
        if query("INSERT INTO findings(finding_id,exercise_run_id,target_asset,body) VALUES(%s,%s,%s,%s::jsonb) ON CONFLICT DO NOTHING RETURNING finding_id",
                 (f["finding_id"], f["exercise_run_id"], f["target_asset"], json.dumps(f))):
            added += 1
            audit("red-team-api", "finding_received", {"finding_id": f["finding_id"], "target": f["target_asset"]})
    return {"accepted": added, "duplicates": len(rows) - added}


@app.get("/health")
def health():
    return {"ok": True, "events": one("SELECT count(*) n FROM events")["n"]}


class Syslog(asyncio.DatagramProtocol):
    """UDP port 5514: FortiGate and Cisco devices send their logs here."""

    def datagram_received(self, data, addr):
        asyncio.get_running_loop().run_in_executor(None, self.handle, data.decode("utf-8", "replace"))

    @staticmethod
    def handle(line):
        source = guess_source(line)
        try:
            store(source, line)
        except ValueError as err:
            query("INSERT INTO dead_letters(source,raw,error) VALUES(%s,%s,%s)", (source, line[:2000].replace("\x00", ""), str(err)))


async def refresh_assets():
    """M01-02: copy asset tiers from GRC. If GRC is down we keep using the last copy."""
    while True:
        try:
            async with httpx.AsyncClient(timeout=5) as c:
                r = await c.get(config.GRC_URL + "/api/v1/assets/profile", headers=config.HEADERS)
                r.raise_for_status()
                data = r.json()
            for a in data if isinstance(data, list) else data["assets"]:
                tier = int(a["criticality_tier"])
                if tier not in (1, 2, 3, 4):
                    raise ValueError("criticality_tier must be 1 to 4")
                await asyncio.to_thread(query, """INSERT INTO assets VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,now()) ON CONFLICT(asset_id) DO UPDATE SET hostname=excluded.hostname,
                    ip_or_url=excluded.ip_or_url,criticality_tier=excluded.criticality_tier,mtd_minutes=excluded.mtd_minutes,rpo_minutes=excluded.rpo_minutes,
                    applicable_standards=excluded.applicable_standards,owner=excluded.owner,kind=excluded.kind,refreshed_at=now()""",
                    (a["asset_id"], a.get("hostname") or a["asset_id"], a["ip_or_url"], tier, a["mtd_minutes"], a["rpo_minutes"],
                     json.dumps(a["applicable_standards"]), a.get("owner"), a.get("kind")))
        except Exception as err:
            print("GRC not available, using saved assets:", type(err).__name__, err, flush=True)
        await asyncio.sleep(30)
