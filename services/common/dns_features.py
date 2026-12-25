"""Numbers that describe DNS behaviour. Used for BOTH training and live detection, so they always match."""
import math
from collections import Counter

DNS_WINDOW, DNS_MIN = 300, 3      # real attackers send only about 4 queries a minute, so one minute is too short
DNS_FEATURES = ["queries", "unique_subdomains", "avg_length", "avg_entropy", "digit_ratio", "txt_ratio"]


def entropy(text):
    """Randomness of the letters: 'mail' is about 2, random data is about 4 to 5."""
    if not text:
        return 0.0
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def split_domain(name):
    parts = name.lower().rstrip(".").split(".")
    keep = 3 if len(parts) > 2 and len(parts[-1]) == 2 and len(parts[-2]) <= 3 else 2     # example.co.uk
    return ".".join(parts[:-keep]), ".".join(parts[-keep:])


def dns_features(queries):
    """queries = [(name, type), ...] sent by one machine to one domain during DNS_WINDOW seconds."""
    subs = [split_domain(q)[0] for q, _ in queries]
    n = len(queries)
    text = "".join(subs)
    return [n, len(set(subs)), sum(map(len, subs)) / n, sum(entropy(s.replace(".", "")) for s in subs) / n,
            sum(c.isdigit() for c in text) / max(len(text), 1), sum(t in ("TXT", "NULL", "CNAME") for _, t in queries) / n]
