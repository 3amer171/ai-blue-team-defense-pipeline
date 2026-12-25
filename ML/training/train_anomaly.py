import csv
import sys
import zlib

import joblib
from sklearn.ensemble import IsolationForest

sys.path.insert(0, "/app")
from services.common.login_features import behaviour

FEATURES = ["failed_logins", "different_users", "successful_logins"]

def load(path):
    return list(csv.DictReader(open(path)))

def numbers(rows):
    return [behaviour(*[int(row[name]) for name in FEATURES]) for row in rows]

# 1. Keep ONLY normal rows. This model never sees an attack.
rows = load("data/processed/logins_real.csv")
normal = [row for row in rows if row["label"] == "0"]

# 2. Hide the same 25% of addresses and users as train.py, so no exam row was ever used for training
def hidden(row):
    return zlib.crc32(row["group"].encode()) % 4 == 0
train = [row for row in normal if not hidden(row)]
test = [row for row in normal if hidden(row)]

# 3. Train: learn what normal looks like
model = IsolationForest(n_estimators=200, contamination=0.005, random_state=1)
model.fit(numbers(train))

# 4. Exam: predict() returns -1 for "strange" and 1 for "normal"
def strange(rows_as_numbers):
    return sum(1 for answer in model.predict(rows_as_numbers) if answer == -1)

print("Trained on", len(train), "normal rows and 0 attacks")
print("False alarms:", strange(numbers(test)), "of", len(test), "normal rows")
attacks = load("data/processed/exam2.csv")
print("Attacks flagged:", strange(numbers(attacks)), "of", len(attacks))

# 5. Compare a few hand-written cases
for name, case in {"one typo": (1, 1, 1), "busy office": (14, 45, 32), "30 fails on one user": (30, 1, 0), "20 users, all fail": (20, 20, 0)}.items():
    print(f"  {name}: {'STRANGE' if strange([behaviour(*case)]) else 'normal'}")

# 6. Save the model
joblib.dump(model, "models/anomaly_model.joblib")
print("\nModel saved")
