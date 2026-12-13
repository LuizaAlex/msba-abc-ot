#!/usr/bin/env python3
"""Within-folder strategy table with paired differences against a reference strategy.

usage: python3 analysis/ablation_table.py RESULT_DIR [--dataset modbuswin] [--ref bams_abc] [--order a b c ...]
Reads run_<strategy>_<seed>.json files. Reports means of attacks found, discovery AUC (auc_raw, constant cost),
final and curve-mean held-out F1, plus paired differences (strategy minus reference) with t-based 95% CI and wins.
"""
import argparse, glob, json, os, re
import numpy as np
from scipy import stats

ap = argparse.ArgumentParser()
ap.add_argument('dir'); ap.add_argument('--dataset', default='modbuswin'); ap.add_argument('--ref', default='bams_abc')
ap.add_argument('--order', nargs='*', default=None)
a = ap.parse_args()
R = {}
for f in glob.glob(os.path.join(a.dir, a.dataset, 'run_*.json')):
    m = re.match(r'run_(.+)_(\d+)\.json', os.path.basename(f))
    if not m: continue
    d = json.load(open(f)); R.setdefault(m.group(1), {})[int(m.group(2))] = d
ref = R[a.ref]; seeds = sorted(ref)
names = a.order or sorted(R, key=lambda s: -np.mean([R[s][k]['attacks_total'] for k in R[s]]))
print(f"{a.dir}: reference {a.ref}, {len(seeds)} seeds\n")
print(f"{'strategy':14s}{'seeds':>6s}{'attacks':>9s}{'AUC':>10s}{'F1 final':>10s}{'F1 mean':>9s}   {'attacks diff vs ref':>26s}  {'AUC diff vs ref':>24s}  wins(AUC)  {'F1 final diff vs ref':>24s}  {'F1 curve-mean diff vs ref':>26s}")
for s in names:
    if s not in R: continue
    ks = [k for k in seeds if k in R[s]]
    if not ks: continue
    g = lambda key: np.array([R[s][k][key] for k in ks], float)
    r = lambda key: np.array([ref[k][key] for k in ks], float)
    line = f"{s:14s}{len(ks):6d}{g('attacks_total').mean():9.1f}{g('auc_raw').mean():10.0f}{g('f1_test_final').mean():10.3f}{g('f1_test_mean').mean():9.3f}   "
    if s == a.ref or len(ks) < 3:
        print(line + 'reference'); continue
    out = []
    for key in ('attacks_total', 'auc_raw'):
        d = g(key) - r(key); h = stats.t.ppf(0.975, len(d) - 1) * d.std(ddof=1) / np.sqrt(len(d))
        out.append(f"{d.mean():+10.1f} +/- {h:7.1f}" if key == 'attacks_total' else f"{d.mean():+10.0f} +/- {h:7.0f}")
    w = int(((g('auc_raw') - r('auc_raw')) > 0).sum())
    d = g('f1_test_final') - r('f1_test_final'); h = stats.t.ppf(0.975, len(d) - 1) * d.std(ddof=1) / np.sqrt(len(d))
    print(line + f"{out[0]:>26s}  {out[1]:>24s}  {w}/{len(ks)}   {d.mean():+8.3f} +/- {h:6.3f}", end='')
    d2 = g('f1_test_mean') - r('f1_test_mean'); h2 = stats.t.ppf(0.975, len(d2) - 1) * d2.std(ddof=1) / np.sqrt(len(d2))
    print(f"   {d2.mean():+8.3f} +/- {h2:6.3f}")
