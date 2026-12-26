"""Train the DNS model on REAL data from 12 data-theft tools.

Exam: hide ONE tool completely, train on the others, then test on the hidden tool. This shows what happens with a tool nobody has seen yet.
Normal exam traffic is also hidden: one full day of the campus, one third of the other domains, and the companies used in the demo."""
import csv
from concurrent.futures import ProcessPoolExecutor

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier

THRESHOLD = 0.7
FEATURES = ["queries", "unique_subdomains", "avg_length", "avg_entropy", "digit_ratio", "txt_ratio"]
DEMO = ("santos", "fox", "shaw")            # the final model never sees these companies


def load():
    """x = the six numbers, y = attack or not, group = tool or kind of normal traffic, exam = never used for training."""
    x, y, group, exam = [], [], [], []
    for r in csv.DictReader(open("data/processed/dns_real.csv")):
        attack = r["label"] == "1"
        group.append("dnsteal" if attack else "office"); exam.append(r["company"] in DEMO)
        x.append([float(r[f]) for f in FEATURES]); y.append(int(attack))
    for r in csv.DictReader(open("data/processed/dns_new.csv")):
        attack = r["label"] == "1"
        group.append(r["group"]); exam.append(not attack and ("00003" in r["file"] if r["group"] == "campus" else r["part"] == "0"))
        x.append([float(r[f]) for f in FEATURES]); y.append(int(attack))
    return np.array(x), np.array(y), np.array(group), np.array(exam)


def train(x, y, group):
    """Every tool counts the same, however many rows it has. Attack and normal also count the same."""
    weight = np.zeros(len(y))
    for label in (0, 1):
        kinds = set(group[y == label])
        for k in kinds:
            mine = (y == label) & (group == k)
            weight[mine] = len(y) / 2 / len(kinds) / mine.sum()
    return RandomForestClassifier(n_estimators=100, max_depth=6, min_samples_leaf=5, random_state=1).fit(x, y, sample_weight=weight)


def hide(tool):
    """Train without this tool. Returns (caught rows, all rows) of the hidden tool."""
    x, y, group, exam = load()
    known = ~exam & (group != tool)
    hidden = group == tool
    score = train(x[known], y[known], group[known]).predict_proba(x[hidden])[:, 1]
    return tool, int((score >= THRESHOLD).sum()), int(hidden.sum())


def unseen_tools():
    _, y, group, _ = load()
    with ProcessPoolExecutor(6) as pool:
        return list(pool.map(hide, sorted(set(group[y == 1]))))


if __name__ == "__main__":
    for tool, caught, n in unseen_tools():
        print(f"  hidden tool {tool:15} caught {caught:5} of {n:5}  ({caught / n:.0%})")
    x, y, group, exam = load()
    model = train(x[~exam], y[~exam], group[~exam])
    alarm = model.predict_proba(x)[:, 1] >= THRESHOLD
    for kind in sorted(set(group[exam & (y == 0)])):
        mine = exam & (y == 0) & (group == kind)
        print(f"  false alarms on hidden normal traffic, {kind:12} {alarm[mine].sum():3} of {mine.sum()}")
    theft = exam & (y == 1)
    print(f"  demo companies: caught {alarm[theft].sum()} of {theft.sum()}")
    for name, w in sorted(zip(FEATURES, model.feature_importances_), key=lambda p: -p[1]):
        print(f"  {name}: {w:.2f}")
    joblib.dump(model, "models/dns_model.joblib")
    print("Model saved")
