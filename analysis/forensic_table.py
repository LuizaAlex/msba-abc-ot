#!/usr/bin/env python3
"""Forensic metrics for multiclass runs (CICIoV2024 families). Read-only.
usage: python3 analysis/forensic_table.py RESULT_DIR [--dataset modbuswin] [--ref bams_abc] [--order s1 s2 ...]
Per strategy (mean over paired seeds): attacks found, families found (first hit), confirmed coverage CCC (final and
cost-normalised AUC / number of families), evidence balance EBC (final and cost-normalised AUC), final macro-F1.
Then paired differences versus --ref (mean +/- 95% t half-width, exact sign-flip p, Holm over the comparisons)."""
import argparse, json, itertools
from pathlib import Path
import numpy as np, pandas as pd
from scipy import stats
ap = argparse.ArgumentParser(); ap.add_argument('result_dir'); ap.add_argument('--dataset', default='modbuswin')
ap.add_argument('--ref', default='bams_abc'); ap.add_argument('--order', nargs='*', default=None)
a = ap.parse_args()
rows = []
for f in Path(a.result_dir, a.dataset).glob('run_*.json'):
    r = json.loads(f.read_text()); c = r['curves']; x = np.asarray(c['cost'], float); w = x[-1] - x[0]
    nauc = lambda v: float(np.trapezoid(np.asarray(v, float), x) / w)
    K1 = max(c['coverage'][-1], 1)
    rows.append(dict(strategy=r['strategy'], seed=r['seed'], attacks=r['attacks_total'], families=r['families_found'],
                     ccc=r['ccc_final'], ccc_auc=nauc(c['ccc']), ebc=r['ebc_final'], ebc_auc=nauc(c['ebc']),
                     cov_auc=nauc(c['coverage']), f1=r['f1_test_final'], auc=r['auc_raw']))
df = pd.DataFrame(rows)
if df.empty: raise SystemExit('no runs found')
order = [s for s in (a.order or sorted(df.strategy.unique())) if s in set(df.strategy)]
n = df.groupby('strategy').seed.nunique().min()
print(f'\n{a.result_dir}: {n} seeds per strategy\n')
m = df.groupby('strategy')[['attacks', 'families', 'ccc', 'ccc_auc', 'ebc', 'ebc_auc', 'f1', 'auc']].mean().loc[order]
print(m.round(3).to_string())
def ci(x): x = np.asarray(x, float); return stats.sem(x) * stats.t.ppf(.975, len(x) - 1) if len(x) > 2 else float('nan')
def pflip(d):
    d = np.asarray(d, float)
    if np.all(d == 0): return 1.0
    s = np.array(list(itertools.product((-1., 1.), repeat=len(d))))
    return float(np.mean(np.abs(s @ d) / len(d) >= abs(d.mean()) - 1e-12))
def holm(ps):
    o = np.argsort(ps); adj = np.empty(len(ps)); run = 0
    for k, i in enumerate(o): run = max(run, (len(ps) - k) * ps[i]); adj[i] = min(1, run)
    return adj
print(f'\nPaired difference: {a.ref} minus other (mean +/- 95% half-width; Holm p over {len(order) - 1} comparisons)')
for met in ('attacks', 'ccc_auc', 'ebc_auc', 'ebc', 'f1'):
    P = df.pivot(index='seed', columns='strategy', values=met).dropna()
    others = [s for s in order if s != a.ref and s in P]
    d = {s: (P[a.ref] - P[s]).to_numpy() for s in others}
    ps = holm(np.array([pflip(d[s]) for s in others])) if len(P) <= 20 else np.full(len(others), np.nan)
    print(f'\n{met}:  ' + ';  '.join(f'vs {s} {d[s].mean():+.3f} +/- {ci(d[s]):.3f} (Holm {p:.3g}, {int((d[s] > 0).sum())}/{len(P)})' for s, p in zip(others, ps)))
