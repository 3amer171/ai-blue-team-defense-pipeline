"""Train the login model on REAL logins."""
import csv
import zlib

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix

THRESHOLD = 0.7
FEATURES = ["failed_logins", "different_users", "successful_logins"]

def numbers(rows):
    return [[int(row[name]) for name in FEATURES] for row in rows]

def labels(rows):
    return [int(row["label"]) for row in rows]

# 1. Load the data
rows = list(csv.DictReader(open("data/processed/logins_real.csv")))

# 2. Hide 25% of the attackers and users. Everything from one address stays on the same side,
#    so the exam only contains attackers and users the model has never seen.
def hidden(row):
    return zlib.crc32(row["group"].encode()) % 4 == 0

train = [row for row in rows if not hidden(row)]
test = [row for row in rows if hidden(row)]
print("Training rows:", len(train), "| Exam rows:", len(test))

# 3. Train. class_weight="balanced" makes both classes count equally, so we can keep all the data.
model = RandomForestClassifier(n_estimators=100, max_depth=6, min_samples_leaf=20, class_weight="balanced", random_state=1)
model.fit(numbers(train), labels(train))

# 4. Exam at several thresholds
scores = model.predict_proba(numbers(test))[:, 1]
print("\nThreshold | Caught | Missed | False alarms | Normal correct")
for threshold in (0.3, 0.5, 0.7, 0.8, 0.9):
    tn, fp, fn, tp = confusion_matrix(labels(test), [int(s >= threshold) for s in scores]).ravel()
    print(f"   {threshold}    | {tp:6} | {fn:6} | {fp:12} | {tn}")

# 5. Which kind of row does it get wrong at the chosen threshold?
for source in ("ssh", "rba", "office"):
    normal = [s for s, row in zip(scores, test) if row["source"] == source and row["label"] == "0"]
    print(f"False alarms on {source} normal rows: {sum(s >= THRESHOLD for s in normal)} of {len(normal)}")

# 6. Save the model, and the hidden attackers for the rules exam
joblib.dump(model, "models/login_model.joblib")
exam_ips = {row["group"] for row in test if row["source"] == "ssh" and row["label"] == "1"}
real = list(csv.DictReader(open("data/processed/ssh_real.csv")))
with open("data/processed/exam2.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=real[0].keys())
    w.writeheader()
    w.writerows(row for row in real if row["ip"] in exam_ips)
print("\nModel saved")
