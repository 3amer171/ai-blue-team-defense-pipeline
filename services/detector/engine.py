"""M06: rules + three models + explanations. No database code here, so tests and evaluation use the SAME engine as live traffic."""
import csv
import math
import random
import re
from collections import defaultdict
from datetime import timedelta
from itertools import combinations

import joblib
import numpy as np

from services.common.config import ML_THRESHOLD
from services.common.login_features import behaviour
from services.common.dns_features import DNS_FEATURES, DNS_MIN, DNS_WINDOW, dns_features, split_domain

LOGIN_FEATURES = ["failed_logins", "different_users", "successful_logins"]
NAMES = {"failed_logins": "failed logins", "different_users": "different users", "successful_logins": "successful logins",
         "queries": "DNS queries in 5 minutes", "unique_subdomains": "different subdomains", "avg_length": "average name length",
         "avg_entropy": "name randomness", "digit_ratio": "share of digits", "txt_ratio": "share of TXT/NULL/CNAME queries"}
# ---- thresholds you can tune and defend ----
SPRAY_USERS, DAILY_FAILS, SUCCESS_RATIO = 5, 8, 0.2     # 8 failures a day: chosen on two honeynet days, checked on three others
SLOW_FAILS, SLOW_IPS = 10, 4                    # slow attack: many IPs share the guessing on one account
KERB_SERVICES, LATERAL_HOSTS = 3, 3
SHELLS = ("/bin/sh", "/bin/bash", "-exec", "visudo", "chmod +s", "chmod u+s")
SERVICE_ACCOUNTS = {"www-data", "nobody", "apache", "nginx", "mysql", "postgres", "tomcat"}
DEVICE_RULES = [
    ("T1136.001", "Backdoor administrator on a network device", r"^username \S+ (privilege 15|password|secret)", "A new account gives an attacker a permanent way back in."),
    ("T1602.002", "Network device configuration stolen", r"^copy \S*(running|startup)\S* (tftp|ftp|scp|http)|^tftp-server \S*(running|startup)", "The configuration contains passwords and the network layout."),
    ("T1685", "Security logging switched off", r"^no logging (enable|on|message|host)", "Attackers do this to hide what they do next."),
]
SAFE_PORTS = {22, 53, 80, 123, 443, 8000}


def load_rows(path, names):
    return [[float(r[n]) for n in names] for r in csv.DictReader(open(path)) if r["label"] == "0"]


class Explainer:
    """Exact Shapley values (the maths behind SHAP) for one prediction.

    Question answered: how much did each feature push the score away from the score of normal activity?
    We try every combination of features, replacing the others with values from real normal rows.
    """

    def __init__(self, model, normal_rows, names):
        self.model, self.names = model, names
        self.background = np.array(random.Random(1).sample(normal_rows, min(40, len(normal_rows))))

    def score(self, rows):
        return self.model.predict_proba(np.asarray(rows, dtype=float))[:, 1]

    def explain(self, x):
        n, bg = len(x), self.background
        groups = [frozenset(c) for k in range(n + 1) for c in combinations(range(n), k)]
        batch = np.repeat(bg[None], len(groups), axis=0)
        for i, g in enumerate(groups):
            for f in g:
                batch[i, :, f] = x[f]
        value = dict(zip(groups, self.score(batch.reshape(-1, n)).reshape(len(groups), -1).mean(axis=1)))
        result = []
        for f in range(n):
            total = 0.0
            for g in groups:
                if f not in g:
                    weight = math.factorial(len(g)) * math.factorial(n - len(g) - 1) / math.factorial(n)
                    total += weight * (value[g | {f}] - value[g])
            result.append({"feature": NAMES[self.names[f]], "value": round(float(x[f]), 2), "shap": round(float(total), 3)})
        return {"baseline": round(float(value[frozenset()]), 3), "contributions": sorted(result, key=lambda c: -abs(c["shap"]))}

    def would_change(self, x):
        """Smallest single change that would have kept the model below its threshold."""
        normal, best = np.median(self.background, axis=0), None
        for f in range(len(x)):
            steps = np.linspace(x[f], normal[f], 25)
            trial = np.repeat([x], 25, axis=0).astype(float)
            trial[:, f] = np.round(steps) if float(x[f]).is_integer() else steps
            below = np.where(self.score(trial) < ML_THRESHOLD)[0]
            if len(below) and below[0] and (best is None or below[0] < best[0]):
                best = (below[0], f, trial[below[0], f])
        if best is None:
            return "No single change would clear it: several features point to an attack."
        return f"The model would not have alerted if {NAMES[self.names[best[1]]]} had been about {best[2]:g} instead of {x[best[1]]:g}."


class Engine:
    def __init__(self, ml_dir="ML"):
        login = joblib.load(f"{ml_dir}/models/login_model.joblib")
        dns = joblib.load(f"{ml_dir}/models/dns_model.joblib")
        self.anomaly = joblib.load(f"{ml_dir}/models/anomaly_model.joblib")
        self.login = Explainer(login, load_rows(f"{ml_dir}/data/processed/logins_real.csv", LOGIN_FEATURES), LOGIN_FEATURES)
        self.dns = Explainer(dns, load_rows(f"{ml_dir}/data/processed/dns_real.csv", DNS_FEATURES), DNS_FEATURES)
        self.memory = defaultdict(list)          # recent events, grouped by key
        self.sent = {}                           # (technique, who) -> (time, strength) already reported
        self.mac_owner = {}                      # device MAC -> its real IP, learned from FortiGate logs
        self.device_login = {}                   # (router, user) -> address of the last sign-in
        self.known_hosts = defaultdict(dict)     # user -> {host: first time seen}: the lateral movement graph

    def forget(self):
        """Start a new exercise with an empty memory."""
        for memory in (self.memory, self.sent, self.mac_owner, self.device_login, self.known_hosts):
            memory.clear()

    # ------------------------------------------------------------ helpers
    def remember(self, key, e, hours=24):
        rows = self.memory[key]
        rows.append(e)
        if len(rows) > 50 and len(rows) % 50 == 0:
            newest = max(r["timestamp_utc"] for r in rows)
            rows[:] = [r for r in rows if r["timestamp_utc"] > newest - timedelta(hours=hours)][-5000:]
        return rows

    @staticmethod
    def within(rows, e, **span):
        """Events in the time window ending at e. Uses EVENT time, so late or shuffled logs still work."""
        end = e["timestamp_utc"]
        return [r for r in rows if end - timedelta(**span) < r["timestamp_utc"] <= end]

    def report(self, e, technique, title, who, votes, reason, evidence, features=None, xai=None, confidence=None, change=None, **ids):
        detectors = [k for k, v in votes.items() if v]
        strength = "strong" if len(detectors) >= 2 else "uncertain"
        old = self.sent.get((technique, who))
        now = e["timestamp_utc"]
        if old and abs(now - old[0]) < timedelta(minutes=30) and (old[1] == strength or old[1] == "strong"):
            return None                          # already reported and nothing got stronger
        self.sent[(technique, who)] = (now, strength)
        out = {"src_ips": [], "users": [], "hosts": []}
        out.update({k: [x for x in v if x] for k, v in ids.items()})
        xai = xai or {}
        return {**out, "technique": technique, "title": title, "strength": strength, "confidence": confidence, "votes": votes,
                "first_event_at": min(r["timestamp_utc"] for r in evidence), "event_at": now,
                "evidence_ids": [r.get("event_id") for r in evidence][-200:],
                "explanation": {"reason": reason, "features": features or {}, "baseline": xai.get("baseline"),
                                "contributions": xai.get("contributions", []), "would_change": change,
                                "evidence": [r["raw_log"][:400] for r in (evidence[:2] + evidence[2:][-3:])],
                                "detectors": detectors,
                                "confidence_note": "The confidence score says how sure the model is. The reason, features and logs above are the evidence."}}

    # ------------------------------------------------------------ main entry
    def process(self, e):
        found = []
        kind = e["event_type"]
        if kind in ("auth_failure", "auth_success"):
            found += self.logins(e)
        elif kind == "dns_query":
            if e["extra"].get("mac"):
                self.mac_owner[e["extra"]["mac"]] = (e["src_ip"], e["extra"].get("client"))
            found.append(self.dns_tunnel(e))
        elif kind == "kerberos_ticket":
            found.append(self.kerberoast(e))
        elif kind == "arp_conflict":
            found.append(self.arp(e))
        elif kind == "device_command":
            found.append(self.device(e))
        elif kind in ("sudo", "persistence", "outbound_socket", "process_start"):
            found.append(self.host_rules(e))
        return [f for f in found if f]

    # ------------------------------------------------------------ logins: 2 models + 4 rules
    @staticmethod
    def count(rows):
        fails = sum(r["extra"].get("count", 1) for r in rows if r["event_type"] == "auth_failure")
        wins = sum(1 for r in rows if r["event_type"] == "auth_success")
        return fails, len({(r["user"] or "").lower() for r in rows}), wins

    def login_votes(self, x):
        """Shared by live detection and evaluation."""
        score = float(self.login.score([x])[0])
        strange = sum(x) - x[1] >= 5 and self.anomaly.predict([behaviour(*x)])[0] == -1
        return score, {"login model": score >= ML_THRESHOLD, "anomaly model": bool(strange)}

    def logins(self, e):
        found = [self.lateral(e)]
        if e["source"] == "cisco" and e["event_type"] == "auth_success" and e["src_ip"]:
            self.device_login[(e["host_id"], e["user"])] = e["src_ip"]
        origin = e["extra"].get("from_host") or e["host_id"]                    # local attacks have no address, only a machine
        ip, user = e["src_ip"] or origin, (e["user"] or "").lower()
        if ip:
            rows = self.remember(("ip", ip), e)
            minute, day = self.within(rows, e, seconds=60), self.within(rows, e, hours=24)
            x = list(self.count(minute))
            fails, users, wins = x
            day_fails, day_users, day_wins = self.count(day)
            score, votes = self.login_votes(x)
            spray = users >= SPRAY_USERS and fails >= SPRAY_USERS and fails > wins
            daily = day_fails >= DAILY_FAILS and day_wins <= day_fails * SUCCESS_RATIO
            votes["spraying rule"], votes["daily failures rule"] = spray, daily
            if any(votes.values()):
                many = users >= SPRAY_USERS or (not votes["login model"] and day_users >= SPRAY_USERS)
                stolen = fails < wins and not spray and not daily
                tech, title = (("T1078", "Unusual successful logins") if stolen else ("T1110.003", "Password spraying") if many else ("T1110.001", "Brute force"))
                why = (f"{ip} made {fails} failed and {wins} successful logins on {users} account(s) within one minute, and {day_fails} failures in 24 hours. "
                       + ("Trying many accounts a few times each is typical of password spraying." if many and not stolen else
                          "This pattern does not look like normal activity seen in training." if stolen else
                          "Many failed guesses in a short time are typical of brute force."))
                found.append(self.report(e, tech, title, ip, votes, why, (day if daily else minute), dict(zip(LOGIN_FEATURES, x)),
                                         self.login.explain(x), round(score, 3), self.login.would_change(x) if votes["login model"] else None,
                                         src_ips=[e["src_ip"]], users=[user] if users == 1 else [], hosts=[origin]))
            if e["event_type"] == "auth_success":                       # did the guessing work?
                mine = [r for r in self.within(rows, e, minutes=30) if (r["user"] or "").lower() == user]
                if self.count(mine)[0] >= 5 or (day_fails >= DAILY_FAILS and daily):
                    found.append(self.report(e, "T1078", "Account compromised", (ip, user), {"guess-then-success rule": True},
                                             f"'{user}' logged in from {ip} right after that address failed {day_fails} times. The password was probably guessed.",
                                             (mine if len(mine) > 1 else day), src_ips=[e["src_ip"]], users=[user], hosts=[e["host_id"]]))
        if user and e["event_type"] == "auth_failure":                  # slow attack spread over many IPs
            rows = self.within(self.remember(("target", e["host_id"], user), e), e, hours=24)
            ips = sorted({r["src_ip"] for r in rows if r["src_ip"]})
            fails = self.count(rows)[0]
            if fails >= SLOW_FAILS and len(ips) >= SLOW_IPS:
                found.append(self.report(e, "T1110.001", "Slow distributed brute force", ("slow", e["host_id"], user), {"slow attack rule": True},
                                         f"'{user}' on {e['host_id']} failed {fails} times from {len(ips)} different addresses in 24 hours. Each address stays quiet, "
                                         "so the per-minute model sees nothing. Only one detector agrees, so a human should decide.",
                                         rows, {"failed_logins": fails, "different_ips": len(ips)}, src_ips=ips, users=[user], hosts=[e["host_id"]]))
        return found

    def lateral(self, e):
        """Graph of user -> machines. Reaching several NEW machines quickly is suspicious."""
        if e["source"] != "windows" or e["event_type"] != "auth_success" or e["extra"].get("logon_type") != "3":
            return None
        user, graph, now = (e["user"] or "").lower(), self.known_hosts[(e["user"] or "").lower()], e["timestamp_utc"]
        graph.setdefault(e["host_id"], now)
        rows = self.within(self.remember(("lateral", user), e), e, minutes=10)
        new = sorted({r["host_id"] for r in rows if abs(graph[r["host_id"]] - now) < timedelta(minutes=10)})
        if len(new) < LATERAL_HOSTS:
            return None
        return self.report(e, "T1021", "Lateral movement", user, {"movement graph": True},
                           f"'{user}' connected to {len(new)} machines it had not used before within 10 minutes: {', '.join(new)}.", rows,
                           {"new_machines": len(new), "machines_known_before": len(graph) - len(new)}, src_ips=[e["src_ip"]], users=[user], hosts=new)

    # ------------------------------------------------------------ DNS: 1 model + 1 rule
    def dns_tunnel(self, e):
        domain = split_domain(e["extra"]["qname"])[1]
        rows = self.within(self.remember(("dns", e["src_ip"], domain), e, 1), e, seconds=DNS_WINDOW)
        if len(rows) < DNS_MIN:
            return None
        x = dns_features([(r["extra"]["qname"], r["extra"]["qtype"]) for r in rows])
        score = float(self.dns.score([x])[0])
        votes = {"DNS model": score >= ML_THRESHOLD, "long unique names rule": x[1] >= 10 and x[2] >= 30}
        if not any(votes.values()):
            return None
        return self.report(e, "T1071.004", "DNS tunneling", (e["src_ip"], domain), votes,
                           f"{e['src_ip']} asked {domain} for {x[1]} different names averaging {x[2]:.0f} characters within 5 minutes. Data is probably hidden inside the names.",
                           rows, dict(zip(DNS_FEATURES, [round(v, 2) for v in x])), self.dns.explain(x), round(score, 3),
                           self.dns.would_change(x) if votes["DNS model"] else None, src_ips=[e["src_ip"]], hosts=[e["extra"].get("client")])

    # ------------------------------------------------------------ clear-pattern rules
    def kerberoast(self, e):
        service = e["extra"].get("service") or ""
        if e["extra"].get("encryption") != "0x17" or service.endswith("$") or service.lower() == "krbtgt":
            return None
        user = (e["user"] or "").lower()
        rows = self.within(self.remember(("kerb", user), e, 1), e, minutes=5)
        services = sorted({r["extra"]["service"] for r in rows})
        if len(services) < KERB_SERVICES:
            return None
        return self.report(e, "T1558.003", "Kerberoasting", user, {"Kerberoasting rule": True},
                           f"'{user}' requested weakly encrypted (RC4, 0x17) tickets for {len(services)} service accounts in 5 minutes: {', '.join(services)}. "
                           "These tickets can be cracked offline to get passwords.", rows, {"services": len(services), "encryption": "0x17"},
                           src_ips=[e["src_ip"]], users=[user], hosts=[e["host_id"]])

    def arp(self, e):
        x = e["extra"]
        ip, host = self.mac_owner.get(x["mac"], (None, None))
        rows = self.within(self.remember(("arp", x["mac"]), e, 1), e, minutes=5)
        if len(rows) < 3:
            return None
        return self.report(e, "T1557.002", "ARP spoofing", x["mac"], {"ARP rule": True},
                           f"Device {x['mac']} on port {x['port']} claimed to be {x['claimed_ip']} {len(rows)} times, but the switch knows this is false. "
                           "It is probably trying to intercept traffic.", rows, {"false_claims": len(rows)}, src_ips=[ip], hosts=[host])

    def device(self, e):
        """Someone typed a command on a router or firewall."""
        cmd, user, host = e["extra"]["command"], e["user"], e["host_id"]
        ip = e["src_ip"] or self.device_login.get((host, user))                 # routers log the address only at sign-in
        rows = self.within(self.remember(("device", host, user), e), e, minutes=30)
        for technique, title, pattern, why in DEVICE_RULES:
            if re.search(pattern, cmd):
                match = [r for r in rows if re.search(pattern, r["extra"]["command"])]
                return self.report(e, technique, title, (host, user), {"network device rule": True}, f"'{user}' typed \"{cmd[:110]}\" on {host}. {why}",
                                   match, {"matching_commands": len(match)}, src_ips=[ip], users=[user], hosts=[host])
        return None

    def host_rules(self, e):
        x, user, host = e["extra"], e["user"], e["host_id"]
        ids = dict(users=[user] if user != "root" else [], hosts=[host])
        if e["event_type"] == "sudo":
            cmd = x.get("command") or ""
            if x.get("switch_from") in SERVICE_ACCOUNTS:
                return self.report(e, "T1078.003", "Service account became a user", (host, user, "su"), {"service account rule": True},
                                   f"The service account '{x['switch_from']}' switched to '{user}' on {host}. A web server never does this normally, so someone probably controls it.",
                                   [e], {"from": x["switch_from"], "to": user}, **ids)
            if "/etc/shadow" in cmd:
                return self.report(e, "T1003.008", "Password file read", (host, user, "shadow"), {"password file rule": True},
                                   f"'{user}' used sudo to read the file that stores password hashes: {cmd[:120]}", [e], {"command": cmd[:120]}, **ids)
            if x.get("denied") or any(s in cmd for s in SHELLS):
                return self.report(e, "T1548.003", "Sudo abuse", (host, user), {"sudo rule": True},
                                   f"'{user}' ran sudo in a way that can open a root shell: {cmd[:120]}", [e], {"command": cmd[:120]}, **ids)
        elif e["event_type"] == "process_start":
            exe = (e["process"] or "").rsplit("/", 1)[-1]
            if e["source"] == "linux" and user in SERVICE_ACCOUNTS and exe in ("sh", "bash", "dash", "nc", "ncat"):
                return self.report(e, "T1059.004", "Web server opened a command shell", (host, user, "shell"), {"service shell rule": True},
                                   f"The service account '{user}' started {exe} on {host} ({x.get('command')}). Web software should not open a shell, so an attacker is probably running commands through it.",
                                   [e], {"program": exe}, **ids)
            return None
        elif e["event_type"] == "persistence":
            return self.report(e, e["mitre_hint"], "Persistence added", (host, user, x.get("what")), {"persistence rule": True},
                               f"{repr(user) if user else 'Someone'} added something that runs automatically on {host}: {x.get('what')}. Attackers use this to keep access.", [e], **ids)
        elif x.get("dst_port") and x["dst_port"] not in SAFE_PORTS:
            return self.report(e, "T1571", "Unusual outbound connection", (host, e["dst_ip"]), {"outbound rule": True},
                               f"{host} opened a connection to {e['dst_ip']} on unusual port {x['dst_port']}.", [e], {"dst_port": x["dst_port"]}, **ids)
        return None
