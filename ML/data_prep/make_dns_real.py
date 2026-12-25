"""Real DNS dataset from the AIT Log Data Set V2.0 (Zenodo 5789064, CC BY-NC-SA 4.0).
One row = one machine asking one domain during 5 minutes. Labels come from the dataset authors, not from us."""
import csv
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, "/app")
from services.common.dns_features import DNS_FEATURES, DNS_MIN, DNS_WINDOW, dns_features, split_domain
from services.common.parsers import parse

ROOT = "data/raw/ait"
with open("data/processed/dns_real.csv", "w", newline="") as out:
    w = csv.writer(out)
    w.writerow(["company"] + DNS_FEATURES + ["label"])
    for company in sorted(os.listdir(ROOT)):
        stolen = set()                                      # line numbers the authors marked as DNS data theft
        for line in open(f"{ROOT}/{company}/dnsmasq.labels"):
            mark = json.loads(line)
            if "dnsteal" in mark["labels"]:
                stolen.add(mark["line"])
        groups, attack = defaultdict(list), set()
        for number, line in enumerate(open(f"{ROOT}/{company}/dnsmasq.log", errors="replace"), 1):
            if "query[" not in line:
                continue
            e = parse("linux", line.strip())
            if not e:
                continue
            key = (e["src_ip"], split_domain(e["extra"]["qname"])[1], int(e["timestamp_utc"].timestamp()) // DNS_WINDOW)
            groups[key].append((e["extra"]["qname"], e["extra"]["qtype"]))
            if number in stolen:
                attack.add(key)
        rows = [(k, v) for k, v in groups.items() if len(v) >= DNS_MIN]
        for key, queries in rows:
            w.writerow([company] + [round(x, 4) for x in dns_features(queries)] + [int(key in attack)])
        print(f"{company}: {len(rows)} rows, {sum(k in attack for k, _ in rows)} attack")
