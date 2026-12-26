"""More real DNS traffic: 11 data-theft tools and normal traffic, from two public recordings sets (GraphTunnel, and the "fusing" paper).
One row = one machine asking one domain, with the same numbers as the live detector uses. Labels come from the dataset authors.

Two kinds of rows:
  window  everything within 5 minutes (as in make_dns_real.py)
  part    3, 5, 10, 30 or 100 questions in a row. The live detector decides while the traffic is still arriving, so it must also work on these.
The "part" column (0, 1 or 2) splits normal domains into groups, so a domain never appears in both training and exam.
"""
import csv
import glob
import os
import re
import sys
import zlib
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor

sys.path[:0] = ["/app", "data_prep"]
from read_pcap import questions
from services.common.dns_features import DNS_FEATURES, DNS_MIN, DNS_WINDOW, dns_features, split_domain

TOOLS = {"iodine": "iodine", "dnscat": "dnscat2", "dns2tcp": "dns2tcp", "dns-shell": "dns-shell", "dnsshell": "dns-shell", "cobal": "cobaltstrike", "ozyman": "ozymandns",
         "tcp-over-dns": "tcp-over-dns", "dnspot": "dnspot", "tuns": "tuns", "det_": "det", "dnsexfil": "dnsexfiltrator"}


def one_file(path):
    name = os.path.basename(path).lower()
    attack = "malicious" in path or "unnel/" in path.replace("graphtunnel/", "") or "crossEndPoint" in path
    group = next((t for k, t in TOOLS.items() if k in name), "?") if attack else "campus" if "daily" in name else "wildcard" if "wildcard" in name else "top-million"
    pairs = defaultdict(list)
    for t, client, q, kind in questions(path):
        pairs[client, split_domain(q)[1]].append((t, q, kind))
    main = Counter({k: len(v) for k, v in pairs.items()}).most_common(1)[0][0][1] if pairs else None      # the attacker's own domain
    out = []
    for (client, domain), v in pairs.items():
        if attack and domain != main:
            continue                                                # a few ordinary questions in an attack recording: leave them out
        sets, slots = [], defaultdict(list)
        for t, q, kind in v:
            slots[int(t - v[0][0]) // DNS_WINDOW].append((q, kind))
        sets += [("window", s) for s in slots.values()]
        for size in (3, 5, 10, 30, 100):
            starts = range(0, len(v) - size + 1, max(size, len(v) // 40))
            sets += [("part", [(q, k) for _, q, k in v[i:i + size]]) for i in starts if v[i + size - 1][0] - v[i][0] < DNS_WINDOW]
        out += [[group, name, zlib.crc32(domain.encode()) % 3 if not attack else 0, kind] + [round(x, 4) for x in dns_features(s)] + [int(attack)] for kind, s in sets if len(s) >= DNS_MIN]
    return out


if __name__ == "__main__":
    files = glob.glob("data/raw/new/fusion/repo/datasets/*/**/*.pcap*", recursive=True) + glob.glob("data/raw/new/graphtunnel/repo/normal/**/*.pcap", recursive=True)
    files += [f for d in ("tunnel", "unkownTunnel", "crossEndPoint", "wildcard") for f in glob.glob(f"data/raw/new/graphtunnel/repo/{d}/*.pcap")]      # subfolders repeat the same traffic
    count = Counter()
    with ProcessPoolExecutor(8) as pool, open("data/processed/dns_new.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["group", "file", "part", "kind"] + DNS_FEATURES + ["label"])
        for rows in pool.map(one_file, sorted(files, key=lambda p: -os.path.getsize(p))):
            w.writerows(rows)
            count.update((r[-1], r[0], r[3]) for r in rows)
    for k, n in sorted(count.items()):
        print("attack" if k[0] else "normal", k[1], k[2], n)
