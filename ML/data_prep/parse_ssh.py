import csv
import re
from collections import defaultdict

# The pattern: pull the useful parts out of one log line
PATTERN = re.compile(
    r"^(?P<minute>\w+ +\d+ \d+:\d+):\d+ .*?"
    r"(?:message repeated (?P<times>\d+) times: \[ )?"
    r"(?P<result>Failed|Accepted) password for (?:invalid user )?"
    r"(?P<user>.*) from (?P<ip>[\d.]+) port")

# One "bucket" for each IP + minute
buckets = defaultdict(lambda: {"failed": 0, "users": set(), "success": 0})
total_failed = defaultdict(int)
total_success = defaultdict(int)

# 1. Read the log line by line
for line in open("data/raw/SSH.log", encoding="utf-8", errors="replace"):
    m = PATTERN.search(line)
    if not m:
        continue                       # not a login line, skip it
    times = int(m["times"] or 1)
    bucket = buckets[(m["ip"], m["minute"])]
    bucket["users"].add(m["user"])
    if m["result"] == "Failed":
        bucket["failed"] += times
        total_failed[m["ip"]] += times
    else:
        bucket["success"] += times
        total_success[m["ip"]] += times

# 2. Label using the IP's behaviour over the WHOLE log
def label(ip):
    if total_success[ip] > 0:
        return 0                       # logged in at least once: normal
    if total_failed[ip] >= 50:
        return 1                       # 50+ fails and never got in: attacker
    return None                        # not sure: leave it out

# 3. Save one row per bucket
count = {0: 0, 1: 0, None: 0}
with open("data/processed/ssh_real.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["ip", "minute", "failed_logins", "different_users", "successful_logins", "label"])
    for (ip, minute), b in buckets.items():
        answer = label(ip)
        count[answer] += 1
        if answer is not None:
            w.writerow([ip, minute, b["failed"], len(b["users"]), b["success"], answer])

print("Attack rows:", count[1])
print("Normal rows:", count[0])
print("Not sure (left out):", count[None])