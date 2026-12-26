"""Real SSH attacks from the CyberLab honeynet (Zenodo 3687527, CC BY 4.0): about 50 decoy servers at universities and companies.
A decoy has no real users, so everyone who connects is an attacker, and every password they try is a wrong guess.
One row = one attacker address during one minute, in the same format as ssh_real.csv, plus the SSH program used."""
import csv
import glob
import gzip
import json
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor


def tool(version):
    v = (version or "").lower()
    for name in ("libssh2", "libssh", "paramiko", "go", "putty", "openssh", "jsch", "nmap", "sshlib", "asyncssh"):
        if name in v:
            return name
    return "other" if v else "unknown"


def one_day(path):
    day, rows, tools = path[-18:-8], defaultdict(lambda: [0, set()]), defaultdict(Counter)
    read, text = json.JSONDecoder(), ""
    with gzip.open(path, "rt", encoding="utf-8") as f:
        text = f.read(1 << 22).lstrip("[ \n")
        while text:
            try:
                sessions, end = read.raw_decode(text)
            except ValueError:
                more = f.read(max(1 << 22, len(text)))        # read twice as much each time
                if not more:
                    break
                text += more
                continue
            text = text[end:].lstrip(", \n]")
            for events in sessions.values():
                version = next((e["ssh_client_version"] for e in events if e.get("ssh_client_version")), None)
                for e in events:
                    if e["eventid"] in ("cowrie.login.failed", "cowrie.login.success") and e["src_ip_identifier"]:
                        ip = e["src_ip_identifier"][:10]
                        row = rows[(ip, e["timestamp"][:16])]
                        row[0] += 1
                        row[1].add(e["username"])
                        tools[ip][tool(version)] += 1
    return [[day, ip, tools[ip].most_common(1)[0][0], minute, n, len(users), 0, 1] for (ip, minute), (n, users) in rows.items()]


if __name__ == "__main__":
    with ProcessPoolExecutor(5) as pool, open("data/processed/ssh_new.csv", "w", newline="") as out:
        w = csv.writer(out)
        w.writerow(["day", "ip", "tool", "minute", "failed_logins", "different_users", "successful_logins", "label"])
        for part in pool.map(one_day, sorted(glob.glob("data/raw/new/cyberlab/*.gz"))):
            w.writerows(part)
            total = Counter()
            for r in part:
                total[r[1]] += r[4]
            print(part[0][0], len(part), "rows", len(total), "attackers |", sum(v >= 20 for v in total.values()), "made 20+ guesses |", Counter({r[1]: r[2] for r in part}.values()).most_common(7))
