"""Tests the models on data they never saw and writes results/metrics.json for the dashboard and the report."""
import csv
import json
import os
import re
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timezone

import joblib

sys.path[:0] = ["/app", "detection", "training"]
from rules import check_rules
from services.common.login_features import behaviour
from services.common.parsers import event_id, parse
from services.detector.engine import Engine

FEATURES = ["failed_logins", "different_users", "successful_logins"]


def read(path):
    return list(csv.DictReader(open(path)))


def result(title, about, truth, answer, limits=""):
    c = Counter((bool(t), bool(a)) for t, a in zip(truth, answer))
    tp, fn, fp, tn = c[True, True], c[True, False], c[False, True], c[False, False]
    p, r = tp / max(tp + fp, 1), tp / max(tp + fn, 1)
    return {"title": title, "about": about, "tp": tp, "fn": fn, "fp": fp, "tn": tn, "precision": p, "recall": r, "f1": 2 * p * r / max(p + r, 1e-9),
            "accuracy": (tp + tn) / max(len(truth), 1), "false_alarm_rate": fp / max(fp + tn, 1), "limits": limits}


def logins():
    import zlib
    rows = [r for r in read("data/processed/logins_real.csv") if zlib.crc32(r["group"].encode()) % 4 == 0]      # same hidden 25% as train.py
    x = [[int(r[f]) for f in FEATURES] for r in rows]
    truth = [r["label"] == "1" for r in rows]
    score = joblib.load("models/login_model.joblib").predict_proba(x)[:, 1]
    sweep = [{"threshold": t, **{k: v for k, v in result("", "", truth, score >= t).items() if k in ("tp", "fn", "fp", "tn")}} for t in (0.3, 0.5, 0.7, 0.8, 0.9)]
    odd = joblib.load("models/anomaly_model.joblib").predict([behaviour(*v) for v in x]) == -1
    tests = [result("Login model", "Random Forest, threshold 0.7, on addresses and users hidden from training.", truth, score >= 0.7,
                    "The SSH labels come from our own rule (50 or more failures and never a success). The normal logins come mostly from a different public dataset (RBA)."),
             result("Anomaly model", "Isolation Forest trained only on normal logins. It never saw an attack.", truth, odd, "It misses single-attempt minutes, so it is only used as a second opinion.")]

    # Concept drift: attackers that never exceed 5 failures in a minute, judged per address over the day
    by_ip = defaultdict(list)
    for r in read("data/processed/exam2.csv"):
        by_ip[r["ip"]].append(r)
    slow = {ip: v for ip, v in by_ip.items() if max(int(r["failed_logins"]) for r in v) <= 5}
    model = joblib.load("models/login_model.joblib")
    def caught(v):
        s = model.predict_proba([[int(r[f]) for f in FEATURES] for r in v])[:, 1]
        return any(s >= 0.7), any(check_rules(r) for r in v)
    hits = [caught(v) for v in slow.values()]
    drift = {"slow_attackers": len(slow), "caught_by_model": sum(a for a, _ in hits), "caught_by_rules": sum(b for _, b in hits), "caught_by_either": sum(a or b for a, b in hits)}
    return tests, sweep, drift


def dns():
    """Attacks: each tool is judged by a model that never saw it. Normal: hidden traffic judged by the live model."""
    from train_dns import load, unseen_tools
    tools = unseen_tools()
    x, y, group, exam = load()
    normal = exam & (y == 0)
    alarm = joblib.load("models/dns_model.joblib").predict_proba(x[normal])[:, 1] >= 0.7
    caught, n = sum(c for _, c, _ in tools), sum(n for _, _, n in tools)
    r = result("DNS theft model, on tools it never saw", f"{len(tools)} real tools. Each one was hidden from training, then used as the exam.",
               [True] * n + [False] * len(alarm), [True] * caught + [False] * (n - caught) + list(alarm),
               "Attacks were recorded in labs with real tools. Normal traffic comes from other networks than the attacks. Cobalt Strike, dns2tcp and dnsteal are the hardest when hidden.")
    r["by_tool"] = {t: {"caught": c, "of": n} for t, c, n in tools}
    r["false_by_kind"] = {str(k): {"alarms": int(alarm[group[normal] == k].sum()), "of": int((group[normal] == k).sum())} for k in sorted(set(group[normal]))}
    return r


def honeynet():
    """Real internet attackers on about 50 decoy servers. Only the three days that were NOT used to choose the daily limit."""
    import numpy as np
    rows = [r for r in read("data/processed/ssh_new.csv") if r["day"] not in ("2019-05-18", "2019-08-10")]
    x = np.array([[int(r[f]) for f in FEATURES] for r in rows])
    model = joblib.load("models/login_model.joblib").predict_proba(x)[:, 1] >= 0.7
    odd = (x[:, 0] >= 5) & (joblib.load("models/anomaly_model.joblib").predict([behaviour(*v) for v in x]) == -1)
    who = defaultdict(lambda: [0, False])
    for r, a in zip(rows, model | odd | ((x[:, 1] >= 5) & (x[:, 0] >= 5))):
        who[r["day"], r["ip"]][0] += int(r["failed_logins"]); who[r["day"], r["ip"]][1] |= bool(a)
    days = defaultdict(lambda: [0, 0])                       # normal people, per day: does the daily limit bother them?
    for r in read("data/raw/rba_logins.csv"):
        if r["attack_ip"] != "True" and r["user"] != "-4324475583306591935":
            days[r["user"], r["time"][:10]][r["success"] == "True"] += 1
    out = {}
    for limit in (20, 8):
        groups = {}
        for name, low, high in (("1-4 guesses", 1, 5), ("5-19 guesses", 5, 20), ("20+ guesses", 20, 10**9)):
            mine = [v for v in who.values() if low <= v[0] < high]
            groups[name] = {"caught": sum(a or n >= limit for n, a in mine), "of": len(mine)}
        out[str(limit)] = {"attackers": groups, "false_alarms": sum(f >= limit and g <= 0.2 * f for f, g in days.values()), "normal_days": len(days)}
    return out


def windows_and_linux():
    """The whole engine on a mix of Windows and Linux logs. One answer per machine or address and 5-minute slot."""
    import random
    exam = {r["ip"] for r in read("data/processed/exam2.csv")}
    ssh = defaultdict(list)
    for line in open("data/raw/SSH.log", encoding="utf-8", errors="replace"):
        e = parse("linux", line.strip()) if line.strip() else None
        if e and e["src_ip"] and e["event_type"].startswith("auth"):
            ssh[e["src_ip"]].append(e)
    normal_ips = {r["ip"] for r in read("data/processed/ssh_real.csv") if r["label"] == "0"} - exam
    chosen = random.Random(1).sample(sorted(exam & set(ssh)), min(40, len(exam & set(ssh)))) + sorted(normal_ips & set(ssh))
    cases = [("Linux", ip in exam, ssh[ip][:60]) for ip in chosen]
    for name in ("windows_spray_kerberos.xml", "windows_spray_ntlm.xml"):
        groups = defaultdict(list)
        for block in re.findall(r"<Event .*?</Event>", open("data/raw/" + name, encoding="utf-8").read(), re.S):     # one event can span several lines
            e = parse("windows", block)
            if e and e["event_type"].startswith("auth"):
                groups[e["src_ip"] or e["host_id"]].append(e)
        cases += [("Windows", sum(e["event_type"] == "auth_failure" for e in v) >= 10, v) for v in groups.values()]
    groups = defaultdict(list)
    for line in open("data/raw/otrf/windows_ad_attack.json", encoding="utf-8"):
        e = parse("windows", line)
        if e and e["event_type"].startswith("auth"):
            groups[e["src_ip"] or e["extra"].get("from_host") or e["host_id"]].append(e)
    cases += [("Windows", name in ("WORKSTATION5", "172.18.39.5"), v) for name, v in groups.items()]                     # one attacker machine, seen by name and by address
    engine, truth, answer, system = Engine("."), [], [], []
    for os_name, attack, events in cases:
        engine.forget()
        alert = False
        for e in sorted(events, key=lambda e: e["timestamp_utc"]):
            e["event_id"] = event_id(e)
            alert = bool(engine.process(e)) or alert
        truth.append(attack); answer.append(alert); system.append(os_name)
    count = Counter(zip(system, truth))
    r = result("Windows and Linux together (whole engine)", f"One answer per address. Linux: {count['Linux', True]} attackers, {count['Linux', False]} normal. Windows: {count['Windows', True]} attackers, {count['Windows', False]} normal.",
               truth, answer, "There are few Windows examples, because public recordings of normal Windows logins are rare.")
    r["by_system"] = {s: result(s, "", [t for t, k in zip(truth, system) if k == s], [a for a, k in zip(answer, system) if k == s]) for s in ("Linux", "Windows")}
    return r


def coverage():
    """Play every recording through the engine: does it find what is really in there?"""
    from datetime import timedelta
    expected = {"ssh_brute_force": ["T1110.001"], "slow_attack": ["T1110.001", "T1110.003"], "linux_break_in": ["T1003.008", "T1078.003"], "dns_theft": ["T1071.004"], "company_breach": ["T1003.008", "T1071.004", "T1078.003"],
                "windows_domain": ["T1021", "T1110.003", "T1558.003"], "router_takeover": ["T1136.001", "T1602.002"], "log4shell": ["T1059.004"], "windows_persistence": ["T1546.003", "T1547.001"], "normal_day": []}
    engine, rows = Engine("."), []
    for key, rec in json.load(open("/app/services/replay/recordings.json", encoding="utf-8")).items():
        engine.forget()
        found, logs, start = set(), rec["logs"], datetime(2026, 12, 1, tzinfo=timezone.utc)
        for x in logs:
            e = parse(x["source"], x["raw"])
            e["timestamp_utc"] = start + timedelta(seconds=x["t"] - logs[0]["t"])
            e["event_id"] = event_id(e)
            found |= {d["technique"] for d in engine.process(e)}
        # guessing (T1110.001) is always the first step of spraying (T1110.003), so an extra T1110.001 is not a mistake
        extra = found - set(expected[key]) - ({"T1110.001"} if "T1110.003" in expected[key] else set())
        rows.append({"title": rec["title"], "origin": rec["origin"], "expected": expected[key], "found": sorted(found), "ok": set(expected[key]) <= found and not extra})
    return rows


if __name__ == "__main__":
    with ProcessPoolExecutor(5) as pool:                     # five independent tests at the same time
        a, c, cov, net = pool.submit(logins), pool.submit(windows_and_linux), pool.submit(coverage), pool.submit(honeynet)
        (tests, sweep, drift), d, w = a.result(), dns(), c.result()
    out = {"made_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "tests": [w, tests[0], tests[1], d], "thresholds": sweep, "drift": drift, "honeynet": net.result(), "coverage": cov.result()}
    os.makedirs("results", exist_ok=True)
    json.dump(out, open("results/metrics.json", "w"), indent=1)
    for t in out["tests"]:
        print(f"{t['title']}: caught {t['tp']}, missed {t['fn']}, false alarms {t['fp']}, normal correct {t['tn']} | precision {t['precision']:.3f} recall {t['recall']:.3f} F1 {t['f1']:.3f}")
    for c in out["coverage"]:
        print("ok " if c["ok"] else "DIFFERENT", c["title"], c["found"])
    print("Windows:", {k: w["by_system"]["Windows"][k] for k in ("tp", "fn", "fp", "tn")}, "| Slow attackers:", drift)
    print("Honeynet attackers, old and new daily limit:", out["honeynet"])
