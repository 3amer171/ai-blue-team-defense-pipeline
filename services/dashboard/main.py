"""The analyst's web page: login, incidents with explanations, approvals, log replay, model results and admin pages."""
import base64
import hashlib
import hmac
import json
import os
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

import httpx
from fastapi import Body, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse

from services.common import config
from services.common.db import audit, one, query, verify_audit

app = FastAPI(title="Dashboard", docs_url=None, redoc_url=None, openapi_url=None)
SECRET = os.environ["SESSION_SECRET"].encode()
USERS = {"analyst": os.environ["ANALYST_PASSWORD"], "admin": os.environ["ADMIN_PASSWORD"]}
HOURS = 8
failures = defaultdict(list)
SERVICES = {"Collector": config.COLLECTOR + "/health", "Detector": "http://detector:8000/health", "Triage": "http://triage:8000/health",
            "Devices": config.LAB + "/state", "Replay": config.REPLAY + "/runs", "Local AI": os.getenv("OLLAMA_URL", "http://ollama:11434") + "/api/tags"}


# ---------------------------------------------------------------- login
def sign(text):
    return hmac.new(SECRET, text.encode(), hashlib.sha256).hexdigest()


def user(request: Request):
    try:
        body, mark = request.cookies["session"].rsplit(".", 1)
        if hmac.compare_digest(mark, sign(body)):
            data = json.loads(base64.urlsafe_b64decode(body))
            if data["until"] > time.time():
                return data["name"]
    except (KeyError, ValueError):
        pass
    raise HTTPException(401, "please sign in")


def admin(name: str = Depends(user)):
    if name != "admin":
        raise HTTPException(403, "admin only")
    return name


@app.middleware("http")
async def protect(request: Request, call_next):
    # Other websites cannot add this header, so they cannot press our buttons (CSRF).
    if request.method != "GET" and request.headers.get("x-requested-with") != "blue-dashboard":
        return Response("missing header", 403)
    r = await call_next(request)
    r.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["Cache-Control"] = "no-store"
    return r


@app.post("/api/login")
def login(request: Request, response: Response, name: str = Body(), password: str = Body()):
    who, now = request.client.host, time.time()
    failures[who] = [t for t in failures[who] if now - t < 300]
    if len(failures[who]) >= 8:
        raise HTTPException(429, "too many attempts, wait five minutes")
    if not hmac.compare_digest(USERS.get(name, "").encode(), password.encode()) or name not in USERS:
        failures[who].append(now)
        audit("dashboard", "login_failed", {"name": name[:40]})
        raise HTTPException(401, "wrong name or password")
    body = base64.urlsafe_b64encode(json.dumps({"name": name, "until": now + HOURS * 3600}).encode()).decode()
    response.set_cookie("session", f"{body}.{sign(body)}", httponly=True, samesite="strict", max_age=HOURS * 3600)
    audit(name, "login", {})
    return {"name": name}


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie("session")
    return {}


@app.get("/api/me")
def me(name: str = Depends(user)):
    return {"name": name, "mode": config.MODE}


# ---------------------------------------------------------------- pages
def alive(url):
    try:
        return httpx.get(url, timeout=2).status_code == 200
    except httpx.HTTPError:
        return False


@app.get("/api/overview", dependencies=[Depends(user)])
def overview():
    numbers = one("""SELECT (SELECT count(*) FROM events) events, count(*) incidents, count(*) FILTER (WHERE status='pending_approval') waiting,
        count(*) FILTER (WHERE residual_status='mitigated') mitigated,
        percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM contained_at-detected_at)) mttc FROM incidents WHERE NOT archived""")
    rows = query("""SELECT incident_id,title,detected_at,target_asset,criticality_tier,severity,strength,techniques,status,residual_status,src_ips
        FROM incidents WHERE NOT archived ORDER BY (status='pending_approval') DESC, detected_at DESC LIMIT 100""")
    return {"numbers": numbers, "incidents": rows}


@app.get("/api/services", dependencies=[Depends(user)])
def services():
    with ThreadPoolExecutor(8) as pool:
        return dict(zip(SERVICES, pool.map(alive, SERVICES.values())))


@app.get("/api/incidents/{iid}", dependencies=[Depends(user)])
def incident(iid: str):
    i = one("SELECT * FROM incidents WHERE incident_id=%s", (iid,))
    if not i:
        raise HTTPException(404, "no such incident")
    names = [h.lower() for h in i["hosts"]] + [i["target_asset"]]
    return {"incident": i, "detections": query("SELECT * FROM detections WHERE incident_id=%s ORDER BY id", (iid,)),
            "actions": query("SELECT * FROM actions WHERE incident_id=%s ORDER BY id", (iid,)),
            "asset": one("SELECT * FROM assets WHERE lower(hostname)=ANY(%s) OR asset_id=ANY(%s) ORDER BY criticality_tier LIMIT 1", (names, names))}


@app.get("/api/events", dependencies=[Depends(user)])
def events(search: str = ""):
    like = "%" + search[:80].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    return query("""SELECT timestamp_utc,source,event_type,src_ip,host_id,"user",left(raw_log,300) raw_log FROM events
        WHERE %s='' OR raw_log ILIKE %s ORDER BY id DESC LIMIT 150""", (search, like))


def threat_level(incidents):
    """5 = quiet, 1 = act now. Decided by fixed rules, never by the AI."""
    waiting = {i["severity"] for i in incidents if i["status"] == "pending_approval"}
    if "critical" in waiting:
        return 1
    if "high" in waiting:
        return 2
    if waiting or any(i["status"] == "open" and i["severity"] in ("high", "critical") for i in incidents):
        return 3
    return 4 if incidents else 5


@app.get("/api/live", dependencies=[Depends(user)])
def live():
    """Everything the control room shows, in one request."""
    row = one("SELECT value FROM state WHERE key='exercise_start'")
    begin = row["value"] if row else 0
    incidents = query("""SELECT i.*, (SELECT json_agg(json_build_object('title',d.title,'technique',d.technique,'reason',d.explanation->>'reason','at',d.detected_at) ORDER BY d.id)
        FROM detections d WHERE d.incident_id=i.incident_id) detections FROM incidents i WHERE NOT archived ORDER BY detected_at DESC LIMIT 60""")
    for i in incidents:
        i["brief"] = (i["brief"] or {}).get("summary")
    ids = [i["incident_id"] for i in incidents]
    actions = query("SELECT * FROM actions WHERE incident_id=ANY(%s) OR (incident_id IS NULL AND status='pending_approval') ORDER BY id", (ids,))
    numbers = one("""SELECT count(*) logs, count(*) FILTER (WHERE received_at > now()-interval '10 seconds') recent FROM events WHERE id>%s""", (begin,))
    rate = query("""SELECT floor(extract(epoch FROM now()-received_at)/5)::int slot, count(*) n FROM events WHERE id>%s AND received_at > now()-interval '4 minutes' GROUP BY 1""", (begin,))
    feed = query("""SELECT id,received_at at,source,event_type,src_ip,host_id,"user" FROM events WHERE id>%s ORDER BY id DESC LIMIT 14""", (begin,))
    try:
        mission, runs = (httpx.get(config.REPLAY + p, timeout=2).json() for p in ("/mission", "/runs"))
    except (httpx.HTTPError, ValueError):
        mission, runs = None, []
    return {"level": threat_level(incidents), "incidents": incidents, "actions": actions, "numbers": numbers, "rate": rate, "feed": feed, "mission": mission, "runs": runs[:12]}


@app.get("/api/assets", dependencies=[Depends(user)])
def assets():
    return query("SELECT asset_id,hostname,ip_or_url,criticality_tier,kind,owner FROM assets ORDER BY criticality_tier,asset_id")


@app.post("/api/mission/{what}")
def mission(what: str, name: str = Depends(user)):
    if what == "new":
        try:
            forward("POST", config.REPLAY + "/mission/stop")
        except HTTPException:
            pass
        time.sleep(1.5)                                       # let the last logs arrive before cleaning up
        forward("POST", "http://detector:8000/reset")
        return forward("POST", config.SOAR + "/reset", json={"by": name})
    if what not in ("start", "stop"):
        raise HTTPException(422, "unknown choice")
    audit(name, "mission_" + what, {})
    return forward("POST", f"{config.REPLAY}/mission/{what}")


def forward(method, url, **kw):
    try:
        r = httpx.request(method, url, headers=config.HEADERS, timeout=60, **kw)
    except httpx.HTTPError:
        raise HTTPException(503, "this service is not running")
    if r.status_code >= 400:
        try:
            message = r.json().get("detail")
        except ValueError:
            message = "the service failed"
        raise HTTPException(r.status_code if r.status_code < 500 else 502, message)
    return r.json()


@app.post("/api/actions/{aid}/{choice}")
def act(aid: int, choice: str, name: str = Depends(user)):
    if choice not in ("approve", "reject", "rollback"):
        raise HTTPException(422, "unknown choice")
    return forward("POST", f"{config.SOAR}/actions/{aid}/{choice}", json={"by": name})


@app.post("/api/manual")
def manual(action: str = Body(), target: str = Body(), name: str = Depends(user)):
    return forward("POST", config.SOAR + "/manual", json={"action": action, "target": target, "by": name})


@app.get("/api/manual", dependencies=[Depends(user)])
def manual_list():
    return query("SELECT * FROM actions WHERE incident_id IS NULL ORDER BY id DESC LIMIT 20")


@app.get("/api/replay", dependencies=[Depends(user)])
def replay():
    return {"scenarios": forward("GET", config.REPLAY + "/scenarios"), "runs": forward("GET", config.REPLAY + "/runs"), "devices": forward("GET", config.LAB + "/state")}


@app.post("/api/replay/{key}")
def play(key: str, name: str = Depends(user)):
    if not key.replace("_", "").isalnum():
        raise HTTPException(422, "unknown recording")
    run = forward("POST", f"{config.REPLAY}/play/{key}")
    audit(name, "replay_started", {"recording": key, "run_id": run["run_id"]})
    return run


@app.get("/api/models", dependencies=[Depends(user)])
def models():
    try:
        return json.load(open("ML/results/metrics.json"))
    except FileNotFoundError:
        raise HTTPException(404, "run the evaluation first")


@app.get("/api/admin", dependencies=[Depends(admin)])
def admin_page():
    return {"audit_check": verify_audit(), "audit": query("SELECT at,actor,action,detail FROM audit ORDER BY id DESC LIMIT 60"),
            "assets": query("SELECT * FROM assets ORDER BY criticality_tier,asset_id"),
            "llm": one("""SELECT count(*) calls, coalesce(sum(prompt_tokens+output_tokens),0) tokens, round(avg(seconds)::numeric,1) avg_seconds,
                count(*) FILTER (WHERE NOT ok) fallbacks FROM llm_usage WHERE at > now()-interval '1 day'""") | {"budget": config.TOKEN_BUDGET},
            "findings": query("SELECT finding_id,target_asset,received_at,incident_id FROM findings ORDER BY received_at DESC LIMIT 30"),
            "unreadable": query("SELECT at,source,error,left(raw,200) raw FROM dead_letters ORDER BY id DESC LIMIT 20")}


@app.get("/health")
def health():
    return {"ok": True}


@app.get("/{name}")
def files(name: str):
    if name not in ("app.js", "style.css"):
        raise HTTPException(404)
    return FileResponse("services/dashboard/static/" + name)


@app.get("/")
def home():
    return FileResponse("services/dashboard/static/index.html")
