#!/usr/bin/env python3
"""Capture-identification probe on a window benchmark (windows.csv with the group column 'pcap' = file|block).

A. Can a classifier tell WHICH capture file a benign window came from? (random 5-fold CV, benign windows only;
   chance = 1/number of files). High accuracy means the features carry capture-specific information.
B. Is the label confounded with the file? (attack share per file; every file must hold both classes.)
C. Does the label signal survive when the capture is unseen? Leave-one-file-out random forest: AUC per held-out file.
D. How much does file identity alone predict the label? A predictor that only knows the attack share of the
   other files gets AUC 0.5 on an unseen file by construction; we report the spread of attack share per file.
usage: python3 analysis/capture_probe.py windows.csv [--seed 0]
"""
import argparse, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import roc_auc_score

ap = argparse.ArgumentParser(); ap.add_argument('csv'); ap.add_argument('--seed', type=int, default=0)
a = ap.parse_args()
d = pd.read_csv(a.csv); d['file'] = d.pcap.str.split('|').str[0]
feats = [c for c in d.columns if c not in ('pcap', 'w', 'label', 'cat', 'n_req', 'file')]
files = sorted(d.file.unique()); nf = len(files); rng = np.random.default_rng(a.seed)
print(f"{len(d)} windows, {int(d.label.sum())} attacks, {nf} files, {len(feats)} features\n")

# B
g = d.groupby('file').label.agg(['size', 'sum']); g['attack_share_%'] = 100 * g['sum'] / g['size']
print("B. attack share per file: min %.2f%%  median %.2f%%  max %.2f%%;  files with both classes: %d/%d;  fewest attacks in a file: %d"
      % (g['attack_share_%'].min(), g['attack_share_%'].median(), g['attack_share_%'].max(), int(((g['sum'] > 0) & (g['sum'] < g['size'])).sum()), nf, int(g['sum'].min())))

# A
b = d[d.label == 0]; n = min(len(b), 30000); b = b.iloc[rng.choice(len(b), n, replace=False)]
X, y = b[feats].values, pd.Categorical(b.file).codes
acc, top3 = [], []
for tr, te in StratifiedKFold(5, shuffle=True, random_state=a.seed).split(X, y):
    m = RandomForestClassifier(60, n_jobs=4, random_state=a.seed, min_samples_leaf=2).fit(X[tr], y[tr])
    p = m.predict_proba(X[te]); acc.append((m.classes_[p.argmax(1)] == y[te]).mean())
    top3.append(np.mean([y[te][i] in m.classes_[np.argsort(-p[i])[:3]] for i in range(len(te))]))
print(f"A. benign-only file identification (random 5-fold CV, {n} windows): accuracy {np.mean(acc):.3f} (chance {1/nf:.3f}), top-3 {np.mean(top3):.3f}")
# same, with neighbouring blocks held out (grouped by file+block)
from sklearn.model_selection import GroupKFold
grp = b.pcap.values; acc2 = []
for tr, te in GroupKFold(5).split(X, y, grp):
    m = RandomForestClassifier(60, n_jobs=4, random_state=a.seed, min_samples_leaf=2).fit(X[tr], y[tr])
    acc2.append((m.predict(X[te]) == y[te]).mean())
print(f"   same with whole 10-minute blocks held out: accuracy {np.mean(acc2):.3f}")

# C
aucs = []
for f in files:
    te = d[d.file == f]; tr = d[d.file != f]
    if te.label.nunique() < 2: continue
    tr0 = tr[tr.label == 0]; tr0 = tr0.iloc[rng.choice(len(tr0), min(len(tr0), 30000), replace=False)]
    t = pd.concat([tr0, tr[tr.label == 1]])
    m = RandomForestClassifier(60, n_jobs=4, random_state=a.seed, class_weight='balanced', min_samples_leaf=2).fit(t[feats].values, t.label.values)
    aucs.append((f, roc_auc_score(te.label.values, m.predict_proba(te[feats].values)[:, 1]), int(te.label.sum())))
v = np.array([x[1] for x in aucs])
print(f"C. leave-one-file-out label AUC over {len(v)} files: mean {v.mean():.4f}, min {v.min():.4f} ({aucs[v.argmin()][0]}, {aucs[v.argmin()][2]} attacks), max {v.max():.4f}")
