"""Real login dataset. No random numbers are used to invent activity.

ATTACK  SSH server logs from Loghub: addresses that failed 50+ times and never got in (our labelling rule).
NORMAL  RBA dataset (synthesized by its authors from a real single sign-on service): addresses not on their attacker list.
        SSH addresses that logged in successfully.
OFFICE  All RBA logins of one minute counted together, like a company whose staff share one internet address.
"""
import csv
from collections import defaultdict

UNKNOWN_USER = "-4324475583306591935"       # RBA puts every login with an unknown username under this ID

out = []
for row in csv.DictReader(open("data/processed/ssh_real.csv")):
    out.append(["ssh", row["ip"], row["failed_logins"], row["different_users"], row["successful_logins"], row["label"]])

person, office = defaultdict(lambda: [0, 0]), defaultdict(lambda: [0, 0, set()])
for row in csv.DictReader(open("data/raw/rba_logins.csv")):
    if row["user"] == UNKNOWN_USER or row["attack_ip"] == "True":
        continue
    minute, ok = row["time"][:16], row["success"] == "True"
    person[(row["user"], minute)][ok] += 1
    office[minute][ok] += 1
    office[minute][2].add(row["user"])
for (user, minute), (failed, good) in person.items():
    out.append(["rba", user, failed, 1, good, 0])
for minute, (failed, good, users) in office.items():
    out.append(["office", minute[:13], failed, len(users), good, 0])

with open("data/processed/logins_real.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["source", "group", "failed_logins", "different_users", "successful_logins", "label"])
    w.writerows(out)
for source in ("ssh", "rba", "office"):
    part = [r for r in out if r[0] == source]
    print(f"{source}: {len(part)} rows, {sum(str(r[5]) == '1' for r in part)} attack")
