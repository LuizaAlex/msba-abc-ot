#!/usr/bin/env python3
"""Paper-style tables from V56 result folders, restricted to the five original strategies
(random, greedy, abc, bams_abc = MSBA-ABC, ga).

usage:  python3 paper_tables.py RESULT_DIR [--dataset modbuswin] [--inspections 395] [--label "IEC 61850, natural"]
RESULT_DIR holds <dataset>/run_<strategy>_<seed>.json  (e.g. results/iec_nat).

Prints
  Table A  mean discovery AUC +/- 95% t-CI, CV, min..max, attacks found, benign inspected, final macro-F1, runtime
  Table B  paired differences of MSBA-ABC minus each other strategy (mean +/- 95% t half-width,
           exact sign-flip permutation p, Holm-adjusted over the four comparisons)
Seeds are repeated samples of the same recordings, not independent incidents.
"""
import argparse, json, itertools
from pathlib import Path
import numpy as np
import pandas as pd
from scipy import stats

ap = argparse.ArgumentParser()
ap.add_argument("result_dir")
ap.add_argument("--dataset", default="modbuswin")
ap.add_argument("--inspections", type=int, default=395, help="items inspected per run (S + rounds*B)")
ap.add_argument("--label", default="")
a = ap.parse_args()

ORDER = ["random", "greedy", "abc", "bams_abc", "ga"]
NAME = {"bams_abc": "msba_abc"}
d = Path(a.result_dir) / a.dataset
rows = []
for f in d.glob("run_*.json"):
    r = json.loads(f.read_text())
    if r["strategy"] in ORDER:
        rows.append({k: r[k] for k in ("strategy", "seed", "attacks_total", "auc_raw", "f1_test_final", "sec_total")})
df = pd.DataFrame(rows)
if df.empty:
    raise SystemExit(f"no run files for the five strategies under {d}")
piv = df.pivot(index="seed", columns="strategy", values="auc_raw")[[s for s in ORDER if s in df.strategy.unique()]].dropna()
n = len(piv)

def ci(x):
    x = np.asarray(x, float)
    return stats.sem(x) * stats.t.ppf(0.975, len(x) - 1) if len(x) > 1 else float("nan")

print(f"\n{a.label or a.result_dir}: {n} complete paired seeds, {a.inspections} inspections per run\n")
print("Table A")
out = []
for s in piv.columns:
    g = df[(df.strategy == s) & df.seed.isin(piv.index)]
    auc = g.auc_raw.values
    out.append(dict(strategy=NAME.get(s, s),
                    AUC=f"{auc.mean():,.0f} +/- {ci(auc):,.0f}", CV=f"{100 * auc.std(ddof=1) / auc.mean():.1f}%",
                    min_max=f"{auc.min():,.0f}..{auc.max():,.0f}",
                    attacks=f"{g.attacks_total.mean():.1f}",
                    benign_inspected=f"{a.inspections - g.attacks_total.mean():.1f}",
                    final_F1=f"{g.f1_test_final.mean():.3f}",
                    time_s=f"{g.sec_total.mean():.2f} +/- {ci(g.sec_total.values):.2f}"))
print(pd.DataFrame(out).to_string(index=False))

def signflip_p(diff):
    diff = np.asarray(diff, float)
    m = len(diff)
    if m <= 16:
        signs = np.array(list(itertools.product([-1, 1], repeat=m)))
        null = np.abs((signs * diff).mean(axis=1))
    else:
        rng = np.random.default_rng(0)
        null = np.abs((rng.choice([-1, 1], size=(200000, m)) * diff).mean(axis=1))
    return float((null >= abs(diff.mean()) - 1e-12).mean())

print("\nTable B   MSBA-ABC minus other strategy, discovery AUC (paired)")
if "bams_abc" in piv:
    res = []
    for s in [x for x in piv.columns if x != "bams_abc"]:
        diff = (piv["bams_abc"] - piv[s]).values
        res.append((s, diff.mean(), ci(diff), signflip_p(diff)))
    ps = np.array([r[3] for r in res])
    order = np.argsort(ps)
    holm = np.empty(len(ps))
    run = 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (len(ps) - rank) * ps[i]))
        holm[i] = run
    tab = [dict(versus=NAME.get(s, s), mean_diff=f"{m:+,.0f}", ci95=f"+/- {c:,.0f}", p_raw=f"{p:.4f}", p_holm=f"{h:.4f}",
                wins=f"{int(((piv['bams_abc'] - piv[s]) > 0).sum())}/{n}")
           for (s, m, c, p), h in zip(res, holm)]
    print(pd.DataFrame(tab).to_string(index=False))
