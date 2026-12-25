"""Train the DNS model on REAL data. Exam: train on some companies, test on a company it has never seen."""
import csv

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix

FEATURES = ["queries", "unique_subdomains", "avg_length", "avg_entropy", "digit_ratio", "txt_ratio"]
rows = list(csv.DictReader(open("data/processed/dns_real.csv")))

def numbers(part):
    return [[float(row[name]) for name in FEATURES] for row in part]

def labels(part):
    return [int(row["label"]) for row in part]

def train(part):
    # class_weight="balanced": attacks are rare, so each one counts more during training
    model = RandomForestClassifier(n_estimators=100, max_depth=6, min_samples_leaf=5, class_weight="balanced", random_state=1)
    return model.fit(numbers(part), labels(part))

companies = sorted({row["company"] for row in rows})
print("Exam: each company is tested by a model that never saw it")
for company in companies:
    known = [row for row in rows if row["company"] != company]
    unseen = [row for row in rows if row["company"] == company]
    tn, fp, fn, tp = confusion_matrix(labels(unseen), train(known).predict(numbers(unseen)), labels=[0, 1]).ravel()
    print(f"  {company:16} caught {tp:4} | missed {fn:3} | false alarms {fp:3} | normal correct {tn}")

# The final model never sees the companies used in the replays, so the demo attacks are new to it.
DEMO = ("santos", "fox", "shaw")
known = [row for row in rows if row["company"] not in DEMO]
unseen = [row for row in rows if row["company"] in DEMO]
model = train(known)
tn, fp, fn, tp = confusion_matrix(labels(unseen), model.predict(numbers(unseen)), labels=[0, 1]).ravel()
print(f"Final model on the 3 demo companies: caught {tp} | missed {fn} | false alarms {fp} | normal correct {tn}")
for name, weight in sorted(zip(FEATURES, model.feature_importances_), key=lambda p: -p[1]):
    print(f"  {name}: {weight:.2f}")
joblib.dump(model, "models/dns_model.joblib")
print("Model saved")
