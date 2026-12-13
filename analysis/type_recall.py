"""Attack types found by each strategy, from saved V56 runs that contain `inspected_rows`. Read-only.

Usage:
  python3 type_recall.py RESULT_DIR WINDOWS_CSV [--dataset modbuswin]
Needs runs made with the runner that stores inspected_rows (windows.csv row numbers). Prints, per strategy,
the mean number of windows of each attack type inspected, the share of the attacks found, and the
number of seeds in which every attack type was found at least once.
"""
import json, sys, argparse
from pathlib import Path
import numpy as np
import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("result_dir"); ap.add_argument("windows_csv"); ap.add_argument("--dataset", default="modbuswin")
a = ap.parse_args()
W = pd.read_csv(a.windows_csv, usecols=["label", "cat"])
cats = sorted(c for c in W[W.label == 1].cat.unique())
print("attack windows in the benchmark:", W[W.label == 1].cat.value_counts().to_dict())
rows = []
for f in sorted(Path(a.result_dir, a.dataset).glob("run_*.json")):
    r = json.loads(f.read_text())
    ir = r.get("inspected_rows")
    if not ir:
        continue
    sub = W.iloc[ir]
    sub = sub[sub.label == 1]
    row = dict(strategy=r["strategy"], seed=r["seed"], attacks=len(sub))
    for c in cats:
        row[c] = int((sub.cat == c).sum())
    rows.append(row)
if not rows:
    sys.exit("no run files with inspected_rows; rerun with the updated run_v56.py")
df = pd.DataFrame(rows)
m = df.groupby("strategy")[["attacks"] + cats].mean().round(1)
print("\nMean attack windows inspected, by type:")
print(m.to_string())
share = m[cats].div(m["attacks"], axis=0).mul(100).round(1)
print("\nShare of the attacks found (%):")
print(share.to_string())
allfound = df.assign(ok=(df[cats] > 0).all(axis=1)).groupby("strategy").ok.agg(["sum", "count"])
print("\nSeeds in which every attack type was found at least once:")
print(allfound.to_string())
