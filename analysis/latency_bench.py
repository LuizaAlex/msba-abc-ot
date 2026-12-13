#!/usr/bin/env python3
"""Single-decision latency micro-benchmark (replaces paper Section 6.7). One inspection round on a candidate window.
Stages timed separately, per round, median and 95th percentile over --reps repetitions (fresh RNG state each):
  score   : model.predict_proba on the window + entropy                     (shared by every model-based strategy)
  select  : choosing the batch of B items (random, greedy, abc, msba-abc, ga)
  fit     : PCA+RF refit on the labelled set (once per round in the full pipeline; reported for context)
The labelled set is 395 random rows (the size reached at the end of a run), the window is `--window` unlabelled rows.
usage: python3 analysis/latency_bench.py results/ciciov_bench/windows.csv --window 6000 --batch 25 --reps 30
"""
import argparse, platform, time, sys
import numpy as np, pandas as pd
ap = argparse.ArgumentParser(); ap.add_argument('csv'); ap.add_argument('--window', type=int, nargs='+', default=[6000])
ap.add_argument('--batch', type=int, nargs='+', default=[25, 1]); ap.add_argument('--reps', type=int, default=30)
ap.add_argument('--labelled', type=int, default=395); ap.add_argument('--seed', type=int, default=2026)
a = ap.parse_args()
import os; sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import sklearn
from v56 import selectors as sel
from v56.run_v56 import ABC, GA, BAMS, PCA
from models.pca_rf import make_pca_rf_model, uncertainty_entropy
from strategies.baselines import select_random, select_greedy_topk
d = pd.read_csv(a.csv, low_memory=False)
feats = [c for c in d.columns if c not in {'pcap', 'dst', 'w', 'label', 'cat'} and c != 'n_req']
rng0 = np.random.default_rng(a.seed)
need = a.labelled + max(a.window)
idx = rng0.choice(len(d), size=min(need, len(d)), replace=False)
# make sure the labelled set has attacks (5% pool prevalence as in the main experiments)
att, ben = np.flatnonzero(d.label.to_numpy() == 1), np.flatnonzero(d.label.to_numpy() == 0)
n_att = int(0.05 * need)
idx = np.concatenate([rng0.choice(att, n_att, replace=False), rng0.choice(ben, need - n_att, replace=False)])
rng0.shuffle(idx)
X = d[feats].to_numpy(np.float32)[idx]; y = d['label'].to_numpy(int)[idx]
lab, pool = np.arange(a.labelled), np.arange(a.labelled, need)
print(f'python {platform.python_version()}  sklearn {sklearn.__version__}  numpy {np.__version__}  {platform.platform()}  {platform.processor()}')
print(f'labelled {a.labelled}, features {X.shape[1]}, reps {a.reps}, ABC {ABC}, GA {GA}, MSBA rho_g {BAMS["rho_g"]}\n')
model = make_pca_rf_model(PCA, a.seed)
t = []
for _ in range(max(3, a.reps // 5)):
    t0 = time.perf_counter(); model.fit(X[lab], y[lab]); t.append(time.perf_counter() - t0)
fit_ms = 1000 * np.median(t)
w = dict(alpha=1.0, beta=0.15, gamma=0.0, lamb=0.0)
def q(v): return f'{np.median(v):8.2f} / {np.percentile(v, 95):8.2f}'
print(f'refit (PCA+RF on {a.labelled} rows), median ms: {fit_ms:.1f}\n')
print('window  batch  stage/strategy        median / p95  (ms)')
for W in a.window:
    Xw = X[pool[:W]]
    avail = np.arange(W)
    sc = []
    for _ in range(a.reps):
        t0 = time.perf_counter(); pr = model.predict_proba(Xw); u = uncertainty_entropy(pr); sc.append(1000 * (time.perf_counter() - t0))
    proba = np.zeros((W, 2)); proba[:, model.classes_.astype(int)] = pr; p = proba[:, 1]; cost = np.ones(W, np.float32)
    print(f'{W:6d}      -  score (predict_proba + entropy)   {q(sc)}')
    for B in a.batch:
        res = {k: [] for k in ('random', 'greedy', 'abc', 'bams_abc', 'ga')}
        for r in range(a.reps):
            rng = np.random.default_rng(a.seed + r)
            for k in res:
                t0 = time.perf_counter()
                if k == 'random': select_random(avail, B, rng)
                elif k == 'greedy': select_greedy_topk(avail, p, B)
                elif k == 'abc': sel.abc_select_batch(avail=avail, X_norm=None, p=p, u=u, cost=cost, B=B, rng=rng, proba=proba, **ABC, **w)
                elif k == 'bams_abc': sel.bams_abc_select_batch(avail=avail, X_norm=None, p=p, u=u, cost=cost, proba=proba, observed_y=y[lab], benign_class_id=0, B=B, rng=rng, **BAMS, **ABC, **w)
                else: sel.ga_select_batch(avail=avail, X_norm=None, p=p, u=u, cost=cost, B=B, rng=rng, **GA, **w)
                res[k].append(1000 * (time.perf_counter() - t0))
        for k, v in res.items():
            print(f'{W:6d} {B:6d}  select {k:<18s}        {q(v)}')
