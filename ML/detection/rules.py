from collections import defaultdict

DAILY_FAILS = 8                         # was 20: real attackers stay quiet (see training/evaluate.py)
SPRAY_USERS = 5

daily_fails = defaultdict(int)         # memory: failures per IP per day

def check_rules(row):
    """Return the name of the rule that matched, or None."""
    failed = int(row["failed_logins"])
    users = int(row["different_users"])
    success = int(row["successful_logins"])

    day = row["minute"][:6]            # "Dec 10 06:55" -> "Dec 10"
    daily_fails[(row["ip"], day)] += failed

    # Rule 1: many users tried in one minute, and mostly failing
    if users >= SPRAY_USERS and failed > success:
        return "T1110.003 password spraying"

    # Rule 2: failures from one IP keep adding up during the day
    if daily_fails[(row["ip"], day)] >= DAILY_FAILS:
        return "T1110.001 brute force"

    return None