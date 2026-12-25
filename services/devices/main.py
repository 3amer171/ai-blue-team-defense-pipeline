"""SIMULATED enforcement points: FortiGate, Cisco, Linux and Windows hosts, Active Directory and a WAF.

They accept the same style of API calls as the real products, remember the rules, and answer one question: would this be let through?
Nothing here touches a real network.
"""
import json
import os
import re

from fastapi import Depends, FastAPI, Header, HTTPException

from services.common.config import API_TOKEN

app = FastAPI(title="Simulated devices")
forti_addresses, forti_block, cisco_acl, linux_drop = {}, set(), set(), set()
isolated, disabled, waf = set(), set(), {}
SAVED = "/data/devices.json"                      # real firewalls keep their rules after a restart, so these do too
SETS = {"forti_block": forti_block, "cisco_acl": cisco_acl, "linux_drop": linux_drop, "isolated": isolated, "disabled": disabled}
if os.path.exists(SAVED):
    old = json.load(open(SAVED))
    for key, rules in SETS.items():
        rules.update(old[key])
    forti_addresses.update(old["forti_addresses"])
    waf.update(old["waf"])


@app.middleware("http")
async def remember(request, call_next):
    r = await call_next(request)
    if request.method != "GET" and r.status_code == 200 and "/retest" not in request.url.path and request.url.path != "/gate":
        with open(SAVED + ".new", "w") as f:
            json.dump({**{k: sorted(v) for k, v in SETS.items()}, "forti_addresses": forti_addresses, "waf": waf}, f)
        os.replace(SAVED + ".new", SAVED)
    return r


def token(authorization: str = Header("")):
    if not API_TOKEN or authorization != f"Bearer {API_TOKEN}":
        raise HTTPException(401, "bad token")


need = [Depends(token)]


@app.post("/api/v2/cmdb/firewall/address", dependencies=need)
def address(b: dict):
    forti_addresses[b["name"]] = b["subnet"].split()[0]
    return {"status": "success"}


@app.post("/api/v2/cmdb/firewall/addrgrp/SOAR-BLOCK/member", dependencies=need)
def forti_add(b: dict):
    if b["name"] not in forti_addresses:
        raise HTTPException(424, "address object does not exist")
    forti_block.add(forti_addresses[b["name"]])
    return {"status": "success"}


@app.delete("/api/v2/cmdb/firewall/addrgrp/SOAR-BLOCK/member/{name}", dependencies=need)
def forti_remove(name: str):
    forti_block.discard(forti_addresses.get(name))
    return {"status": "success"}


ACL = "/restconf/data/Cisco-IOS-XE-native:native/ip/access-list/extended=SOAR-BLOCK"


@app.patch(ACL, dependencies=need)
def cisco_add(b: dict):
    for rule in b["access-list-seq-rule"]:
        cisco_acl.add(rule["ace-rule"]["ipv4-address"])
    return {"status": "success"}


@app.delete(ACL + "/host={ip}", dependencies=need)
def cisco_remove(ip: str):
    cisco_acl.discard(ip)
    return {"status": "success"}


@app.post("/linux/{what}", dependencies=need)
def linux(what: str, b: dict):
    {"block": linux_drop.add, "unblock": linux_drop.discard}[what](b["ip"])
    return {"status": "success"}


@app.post("/hosts/{host}/{what}", dependencies=need)
def host(host: str, what: str):
    {"isolate": isolated.add, "release": isolated.discard}[what](host.lower())
    return {"status": "success"}


@app.post("/ad/users/{user}/{what}", dependencies=need)
def ad(user: str, what: str):
    {"disable": disabled.add, "enable": disabled.discard}[what](user.lower())
    return {"status": "success"}


@app.post("/waf/rules", dependencies=need)
def waf_add(b: dict):
    re.compile(b["allow"])
    waf[b["id"]] = b
    return {"status": "success"}


@app.delete("/waf/rules/{rid}", dependencies=need)
def waf_remove(rid: str):
    waf.pop(rid, None)
    return {"status": "success"}


def stopped_by(src=None, user=None, host=None):
    by = [name for name, rules in (("FortiGate", forti_block), ("Cisco", cisco_acl), ("Linux iptables", linux_drop)) if src and src in rules]
    by += ["host isolation"] if host and host.lower() in isolated else []
    by += ["Active Directory"] if user and user.lower() in disabled else []
    return by


@app.post("/gate")
def gate(b: dict):
    by = stopped_by(b.get("src_ip"), b.get("user"), b.get("host"))
    return {"stopped": bool(by), "by": by}


@app.post("/retest")
def retest(b: dict):
    """M07-04: would the same activity get through now?"""
    key = {"block_ip": "src", "disable_user": "user", "isolate_host": "host"}[b["action"]]
    checks = {t: stopped_by(**{key: t}) for t in b["targets"]}
    ok = all(checks.values())
    return {"stopped": ok, "detail": "; ".join(f"{t}: {'stopped by ' + ', '.join(v) if v else 'STILL ALLOWED'}" for t, v in checks.items())}


@app.post("/retest/web")
def retest_web(poc: dict):
    for param, value in (poc.get("params") or {}).items():
        for r in waf.values():
            if r["path"] == poc.get("path") and r["param"] == param and not re.fullmatch(r["allow"], str(value)):
                return {"stopped": True, "detail": f"The WAF rule refuses this value of '{param}'"}
    return {"stopped": False, "detail": "The request still passes the WAF"}


@app.get("/state")
def state():
    return {"FortiGate": sorted(forti_block), "Cisco": sorted(cisco_acl), "Linux iptables": sorted(linux_drop), "Isolated hosts": sorted(isolated),
            "Disabled users": sorted(disabled), "WAF rules": sorted(waf)}
