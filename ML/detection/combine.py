import csv
from collections import Counter

import joblib

from rules import check_rules

THRESHOLD = 0.7
FEATURES = ["failed_logins", "different_users", "successful_logins"]
model = joblib.load("models/login_model.joblib")

def decide(rows):
    """Ask the model AND the rules about every row, then combine the answers."""
    scores = model.predict_proba([[int(r[n]) for n in FEATURES] for r in rows])[:, 1]
    results = Counter()
    for row, score in zip(rows, scores):
        ml = score >= THRESHOLD
        rule = check_rules(row) is not None
        if ml and rule:
            results["both agree"] += 1
        elif ml:
            results["only model"] += 1
        elif rule:
            results["only rules"] += 1
        else:
            results["no alert"] += 1
    return results

def show(title, rows):
    print("\n" + title, "-", len(rows), "rows")
    results = decide(rows)
    for name in ["both agree", "only model", "only rules", "no alert"]:
        print(f"  {name}: {results[name]}")

attacks = list(csv.DictReader(open("data/processed/exam2.csv")))
real = list(csv.DictReader(open("data/processed/ssh_real.csv")))
normal = [row for row in real if row["label"] == "0"]

show("NEW ATTACKERS (we want alerts)", attacks)
show("REAL NORMAL USERS (we want no alerts)", normal)