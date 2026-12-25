"""Cut short pieces out of the REAL logs so they can be replayed live. Nothing is written by hand."""
import json
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, "/app")
from services.common.parsers import parse

def load(path, source, keep=lambda line: True):
    rows = []
    for number, line in enumerate(open(path, encoding="utf-8", errors="replace"), 1):
        line = line.strip()
        if line and keep(line):
            try:
                e = parse(source, line)
            except ValueError:
                continue
            if e:
                # these logs have no year: when December turns into January, move on one year
                if source == "linux" and rows and (rows[-1][1]["timestamp_utc"] - e["timestamp_utc"]).days > 200:
                    e["timestamp_utc"] = e["timestamp_utc"].replace(year=e["timestamp_utc"].year + 1)
                rows.append((number, e, line))
    return rows

def logs(rows, source, stage):
    return [{"t": e["timestamp_utc"].timestamp(), "source": source, "stage": stage, "raw": line} for _, e, line in rows]

def after(first, second, gap=3):
    """Join two recordings: the second starts a few seconds after the first ends."""
    shift = first[-1]["t"] + gap - second[0]["t"]
    return first + [{**x, "t": x["t"] + shift} for x in second]

out = {}

# 1. SSH brute force: the busiest three minutes of one attacker that the login model never trained on
import csv
exam = {r["ip"] for r in csv.DictReader(open("data/processed/exam2.csv"))}
ssh = load("data/raw/SSH.log", "linux", lambda l: "Failed password" in l)
by_ip = defaultdict(list)
for row in ssh:
    if row[1]["src_ip"] in exam:
        by_ip[row[1]["src_ip"]].append(row)
def when(row):
    return row[1]["timestamp_utc"].timestamp()

def busiest(rows, span=180):
    """The part of the log with the most attempts inside `span` seconds."""
    best, left = (0, 0), 0
    for right in range(len(rows)):
        while when(rows[right]) - when(rows[left]) > span:
            left += 1
        if right - left > best[1] - best[0]:
            best = (left, right)
    return rows[best[0]:best[1] + 1]

ip = max((i for i in by_ip if len(busiest(by_ip[i])) <= 150), key=lambda i: len(busiest(by_ip[i])))
out["ssh_brute_force"] = dict(play_seconds=60, title="SSH brute force", origin="Loghub OpenSSH, real server log", about=f"{ip} guesses passwords on a Linux server",
                              logs=logs(busiest(by_ip[ip]), "linux", "1-credential-access"))

# 2. The quietest attacker that still made 25+ attempts within one day. Original spacing is kept.
def peak(rows):
    minutes = Counter()
    for r in rows:
        minutes[int(when(r)) // 60] += r[1]["extra"]["count"]
    return max(minutes.values())
quiet = [i for i in by_ip if sum(r[1]["extra"]["count"] for r in by_ip[i]) >= 25 and when(by_ip[i][-1]) - when(by_ip[i][0]) < 22 * 3600]
if quiet:
    ip = min(quiet, key=lambda i: peak(by_ip[i]))
    rows = by_ip[ip][:80]
    out["slow_attack"] = dict(title="Changed attack: slow guessing", origin="Loghub OpenSSH, real server log", keep_spacing=True, play_seconds=25,
                              about=f"{ip} makes at most {peak(rows)} attempts a minute to stay hidden. Tests concept drift (E02).", logs=logs(rows, "linux", "1-credential-access"))

# 3. Linux break-in, labelled by the dataset authors: web server account -> user -> root
auth = load("data/raw/ait/santos/auth.log", "linux")
marked = {json.loads(l)["line"] for l in open("data/raw/ait/santos/auth.log.labels")}
hit = [r for r in auth if r[0] in marked]
dns = load("data/raw/ait/santos/dnsmasq.log", "linux", lambda l: "query[" in l)
out["linux_break_in"] = dict(play_seconds=16, title="Linux break-in: web server to root", origin="AIT Log Data Set V2.0 (Santos), labelled testbed attack",
                             about="A hijacked web server account becomes a user, then reads the password file as root", logs=logs(hit, "linux", "2-privilege-escalation"))

# 4. DNS data theft hidden in five minutes of normal traffic of the whole company
from services.common.dns_features import split_domain
theft = json.loads(open("data/raw/ait/santos/dnsmasq.labels").readline())["line"]
bad_domain = split_domain(next(e for n, e, _ in dns if n >= theft)["extra"]["qname"])[1]
slots = defaultdict(set)                                   # five-minute slots: which machines were active?
stealing = Counter()
for _, e, _ in dns:
    slot = int(e["timestamp_utc"].timestamp()) // 300
    slots[slot].add(e["src_ip"])
    stealing[slot] += split_domain(e["extra"]["qname"])[1] == bad_domain
t0 = max((s for s in slots if stealing[s] >= 15), key=lambda s: len(slots[s])) * 300
out["dns_theft"] = dict(play_seconds=60, title="Data theft through DNS", origin="AIT Log Data Set V2.0 (Santos), labelled testbed attack", about="One machine hides stolen data in DNS names while the company works normally",
                        logs=logs([r for r in dns if t0 <= r[1]["timestamp_utc"].timestamp() < t0 + 300], "linux", "4-exfiltration"))

# 5. A second company: both stages of the same attack, in the order they really happened. Only the waiting time between them is shortened.
fox_auth = load("data/raw/ait/fox/auth.log", "linux")
fox_marked = {json.loads(l)["line"] for l in open("data/raw/ait/fox/auth.log.labels")}
break_in = [r for r in fox_auth if r[0] in fox_marked]
fox_dns = load("data/raw/ait/fox/dnsmasq.log", "linux", lambda l: "query[" in l)
fox_theft = json.loads(open("data/raw/ait/fox/dnsmasq.labels").readline())["line"]
fox_domain = split_domain(next(e for n, e, _ in fox_dns if n >= fox_theft)["extra"]["qname"])[1]
steals = [r for r in fox_dns if split_domain(r[1]["extra"]["qname"])[1] == fox_domain]
print("fox: theft from", steals[0][1]["timestamp_utc"], "to", steals[-1][1]["timestamp_utc"], "| break-in at", break_in[0][1]["timestamp_utc"], "| from", Counter(r[1]["src_ip"] for r in steals))
theft_part = [r for r in fox_dns if when(steals[0]) <= when(r) < when(steals[0]) + 120][:150]
stages = [(when(theft_part[0]), logs(theft_part, "linux", "exfiltration")), (when(break_in[0]), logs(break_in, "linux", "privilege-escalation"))]
stages.sort(key=lambda x: x[0])
first = "data theft through DNS, then" if when(theft_part[0]) < when(break_in[0]) else "first"
second = "a hijacked web account becomes a user and reads the password file as root" + ("" if "theft" in first else ", then data theft through DNS")
out["company_breach"] = dict(play_seconds=30, title="Company breach: three techniques", origin="AIT Log Data Set V2.0 (Fox), labelled testbed attack",
                             about=f"One attack on one company: {first} {second}. The waiting time between the stages is shortened.", logs=after(stages[0][1], stages[1][1], 5))

# 6. Windows domain: ONE recorded attack, start to finish (OTRF / PurpleSharp playbook).
#    It really took 14 seconds. We keep the order but space the logs evenly, so people can follow it.
ad = [r for r in load("data/raw/otrf/windows_ad_attack.json", "windows") if not (r[1]["user"] or "").endswith("$")]
ad.sort(key=lambda r: r[1]["timestamp_utc"])
stage = {"auth_failure": "1-password-spraying", "kerberos_ticket": "2-kerberoasting", "auth_success": "3-lateral-movement"}
out["windows_domain"] = dict(title="Windows domain takeover", origin="OTRF Security-Datasets, one recorded lab attack", play_seconds=40,
                             about="One attacker sprays passwords, steals Kerberos tickets, then moves to three machines",
                             logs=[{**x, "t": i, "stage": stage[r[1]["event_type"]]} for i, r in enumerate(ad) for x in logs([r], "windows", "")])

# 6b. Network device: ONE recorded attack on a Cisco router. The log file is newest-first, so we sort by the device's own message number.
router = load("data/raw/network/cisco_router_takeover.log", "cisco", lambda l: "SEC_LOGIN" in l or "LOGGEDCMD" in l)
router = [r for r in router if when(r) >= when(min((x for x in router if "21:21:14" in x[2]), key=when))]
router.sort(key=lambda r: int(re.search(r" (\d+): \d{6}: ", r[2])[1]))
base = when(router[0])
first_login = next(r for r in router if "SEC_LOGIN" in r[2])
router = [first_login] + [r for r in router if r is not first_login]
out["router_takeover"] = dict(title="Cisco router takeover", origin="Splunk attack_data, one recorded lab attack", play_seconds=40,
                              about="An attacker signs in to a router, steals its configuration and adds secret administrator accounts",
                              logs=[{**x, "t": i} for i, r in enumerate(router) for x in logs([r], "cisco", "network-device")])

# 6c. Linux web server hit by Log4Shell: the web software opens a command shell
shell = load("data/raw/otrf/linux_log4shell_auditd.log", "linux")
out["log4shell"] = dict(title="Log4Shell on a web server", origin="OTRF Security-Datasets, recorded lab attack", play_seconds=20,
                        about="An attacker abuses the Log4j flaw. The web server opens a shell and runs whoami", logs=logs(shell, "linux", "1-exploit"))

# 6d. Windows persistence: two recordings from the same kind of lab
keep = [r for name in ("windows_wmi_persistence", "windows_registry_persistence") for r in load(f"data/raw/otrf/{name}.json", "windows") if r[1]["event_type"] == "persistence"]
out["windows_persistence"] = dict(title="Windows hidden autostart", origin="OTRF Security-Datasets, two recorded lab attacks", play_seconds=8,
                                  about="Malware makes itself start again through WMI and a registry Run key", logs=[{**x, "t": i} for i, r in enumerate(keep) for x in logs([r], "windows", "persistence")])

# 7. Normal day: nothing here should cause a block
quiet_dns = load("data/raw/ait/shaw/dnsmasq.log", "linux", lambda l: "query[" in l)
t0 = quiet_dns[0][1]["timestamp_utc"].timestamp() + 9 * 3600
out["normal_day"] = dict(play_seconds=15, title="Normal activity (false alarm test)", origin="AIT Log Data Set V2.0 (Shaw), normal traffic", about="Five minutes of ordinary company traffic. A good detector stays quiet.",
                         logs=logs([r for r in quiet_dns if t0 <= r[1]["timestamp_utc"].timestamp() < t0 + 300], "linux", "benign"))

for key, v in out.items():
    print(f"{key}: {len(v['logs'])} logs over {v['logs'][-1]['t'] - v['logs'][0]['t']:.0f} seconds")
json.dump(out, open("../services/replay/recordings.json", "w", encoding="utf-8"))
