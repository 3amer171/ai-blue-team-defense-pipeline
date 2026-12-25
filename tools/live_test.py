"""Checks the RUNNING platform from outside, the way a person uses it. Run: python tools/live_test.py"""
import json
import time
import urllib.error
import urllib.request

env = dict(l.strip().split("=", 1) for l in open(".env", encoding="utf-8") if "=" in l and not l.startswith("#"))
cookie = ""


def call(path, body=None):
    global cookie
    r = urllib.request.Request("http://127.0.0.1:8080/api/" + path, None if body is None else json.dumps(body).encode(),
                               {"Content-Type": "application/json", "X-Requested-With": "blue-dashboard", "Cookie": cookie})
    try:
        with urllib.request.urlopen(r, timeout=70) as a:
            cookie = (a.headers.get("Set-Cookie") or cookie).split(";")[0]
            return a.status, json.load(a)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


print("no login:", call("overview")[0], "| wrong password:", call("login", {"name": "admin", "password": "x"})[0])
print("analyst on admin page:", call("login", {"name": "analyst", "password": env["ANALYST_PASSWORD"]})[0], call("admin")[0])
call("login", {"name": "admin", "password": env["ADMIN_PASSWORD"]})
print("new exercise:", call("mission/new", {})[1])
time.sleep(3)
print("services:", call("services")[1])
print("block DC01:", call("manual", {"action": "isolate_host", "target": "DC01"})[1]["status"])
for s in call("replay")[1]["scenarios"]:
    print("play", s["key"], call("replay/" + s["key"], {})[0])
end = time.time() + 80
while time.time() < end and any(r["state"] == "playing" for r in call("replay")[1]["runs"]):
    time.sleep(3)
time.sleep(4)
for r in call("replay")[1]["runs"]:
    print(f"{r['key']:16} {r['state']} sent {r['sent']}/{r['total']} cut off {r['blocked']} {r['blocked_by']}")
for i in call("overview")[1]["incidents"]:
    d = call("incidents/" + i["incident_id"])[1]
    print(f"\n{i['title']} | {i['target_asset']} tier {i['criticality_tier']} | {i['severity']} {i['strength']} | {i['status']} / {i['residual_status']} | {i['techniques']}")
    for a in d["actions"]:
        print("   ", a["action"], a["target"], a["status"], a["reasons"], "| retest", a["retest"])
print("audit:", call("admin")[1]["audit_check"])
