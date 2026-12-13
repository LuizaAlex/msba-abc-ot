"""Summarise any one-parameter sweep (beta, lambda, gamma, ...) from saved V56 run files. Read-only.

Usage:
  python3 sweep_table.py FOLDER=LABEL [FOLDER=LABEL ...]
The FIRST pair is the reference setting. FOLDER is the run folder (the script adds /modbuswin).
Prints, per strategy and setting: mean attacks, cost, attacks per 100 cost, final macro-F1,
and paired differences versus the reference (same seeds) with t-based 95% half-widths.
"""
import json, sys
from pathlib import Path
import numpy as np
import pandas as pd
from scipy import stats

pairs = [a.split("=", 1) for a in sys.argv[1:] if "=" in a]
if len(pairs) < 2:
    sys.exit("give at least two FOLDER=LABEL pairs; the first is the reference")
STRATS = ["greedy", "topb", "abc", "bams_abc", "ga"]
rows = []
for k, (d, lab) in enumerate(pairs):
    for f in Path(d, "modbuswin").glob("run_*.json"):
        r = json.loads(f.read_text())
        if r["strategy"] in STRATS:
            rows.append(dict(k=k, setting=lab, strategy=r["strategy"], seed=r["seed"], attacks=r["attacks_total"],
                             cost=r["final_cost"], f1=r["f1_test_final"], auc=r["auc_raw"]))
df = pd.DataFrame(rows)
if df.empty:
    sys.exit("no run files found; check the folder names")
df["per100"] = 100 * df.attacks / df.cost
m = df.groupby(["strategy", "k", "setting"]).agg(runs=("seed", "count"), attacks=("attacks", "mean"),
        cost=("cost", "mean"), per100=("per100", "mean"), auc=("auc", "mean"), f1=("f1", "mean")).round(3)
print(m.droplevel("k").to_string())

def tci(x):
    x = np.asarray(x, float)
    return float("nan") if len(x) < 3 else stats.t.ppf(0.975, len(x) - 1) * x.std(ddof=1) / np.sqrt(len(x))

print("\nPaired difference versus the reference setting (same seeds): mean +/- 95% t half-width")
out = []
base = df[df.k == 0].set_index(["strategy", "seed"])
for (s, k, lab), grp in df[df.k > 0].groupby(["strategy", "k", "setting"]):
    grp = grp.set_index("seed")
    seeds = [x for x in grp.index if (s, x) in base.index]
    if not seeds:
        continue
    b = base.loc[[(s, x) for x in seeds]]
    row = dict(strategy=s, setting=lab, n=len(seeds))
    for c in ("attacks", "cost", "per100", "auc", "f1"):
        d = grp.loc[seeds, c].to_numpy() - b[c].to_numpy()
        row[f"d_{c}"] = f"{d.mean():+.3f} +/- {tci(d):.3f}"
    out.append(row)
print(pd.DataFrame(out).to_string(index=False))
