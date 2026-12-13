#!/usr/bin/env python3
"""Audit of CICIoV2024 (decimal files): counts, duplicates, class overlap, separability probes, row-order (block) generalisation.
usage: python3 ciciov/ciciov_audit.py datasets/CIC-IoV2024"""
import sys, glob, os
import numpy as np, pandas as pd
from sklearn.metrics import roc_auc_score
from sklearn.ensemble import RandomForestClassifier
root = sys.argv[1]
files = sorted(glob.glob(os.path.join(root, 'decimal', 'decimal_*.csv')))
dfs = []
for f in files:
    d = pd.read_csv(f); d['file'] = os.path.basename(f)[8:-4]; d['row'] = np.arange(len(d)); dfs.append(d)
D = pd.concat(dfs, ignore_index=True)
feat = ['ID'] + [f'DATA_{i}' for i in range(8)]
print("rows per file/class:"); print(D.groupby(['file', 'label', 'category', 'specific_class']).size().to_string())
print("\nattack share: %.4f" % (D.label.eq('ATTACK').mean()), " total rows", len(D))
D['y'] = D.label.eq('ATTACK').astype(int)
key = D[feat].astype(str).agg(','.join, axis=1)
D['key'] = pd.factorize(key)[0]
print("\nunique feature vectors per class:"); 
for c, g in D.groupby('specific_class'): print(f"  {c:18s} rows {len(g):8d} unique {g.key.nunique():7d} ({g.key.nunique()/len(g):.3f})")
kb = set(D.key[D.y == 0]); ka = set(D.key[D.y == 1])
print("feature vectors in both benign and attack: %d  (of %d benign-unique, %d attack-unique)" % (len(kb & ka), len(kb), len(ka)))
print("rows (attack) whose vector also occurs in benign: %.4f" % D[D.y == 1].key.isin(kb).mean())
print("rows (benign) whose vector also occurs in attack: %.4f" % D[D.y == 0].key.isin(ka).mean())
print("\nunique IDs per class:")
for c, g in D.groupby('specific_class'): print(f"  {c:18s} {g.ID.nunique():4d}  top IDs {g.ID.value_counts().head(4).to_dict()}")
ib, ia = set(D.ID[D.y == 0]), set(D.ID[D.y == 1]); print("IDs in both: %d; attack-only IDs: %d" % (len(ib & ia), len(ia - ib)))
print("\nsingle-feature AUC (attack vs benign):")
for c in feat: print(f"  {c:7s} {roc_auc_score(D.y, D[c]):.3f}")
# row-order position per file (time proxy)
# block splits: contiguous blocks within each file (first 60% train, last 40% test) vs random split
rng = np.random.RandomState(0)
sub = D.groupby('specific_class', group_keys=False).apply(lambda g: g.sample(min(len(g), 40000), random_state=0))
sub = sub.sort_values(['file', 'row'])
X = sub[feat].values; y = sub.y.values
def fit_auc(tr, te):
    m = RandomForestClassifier(200, n_jobs=-1, random_state=0).fit(X[tr], y[tr]); return roc_auc_score(y[te], m.predict_proba(X[te])[:, 1])
idx = np.arange(len(sub)); rp = rng.permutation(idx); k = int(.6 * len(idx))
print("\nRF AUC, random row split: %.4f" % fit_auc(rp[:k], rp[k:]))
pos = sub.groupby('file').row.rank(pct=True).values
print("RF AUC, within-file contiguous split (first 60%% -> last 40%% of each file): %.4f" % fit_auc(np.flatnonzero(pos <= .6), np.flatnonzero(pos > .6)))
print("\nleave-one-attack-class-out RF AUC (train on other attack classes + benign, test on held-out class vs benign test half):")
ben = np.flatnonzero(y == 0); bp = rng.permutation(ben); btr, bte = bp[:len(bp)//2], bp[len(bp)//2:]
for c in sorted(sub.specific_class.unique()):
    if c == 'BENIGN': continue
    te_a = np.flatnonzero((sub.specific_class == c).values); tr_a = np.flatnonzero(((sub.specific_class != c) & (y == 1)).values)
    tr = np.r_[btr, tr_a]; te = np.r_[bte, te_a]; print(f"  hold out {c:18s} AUC {fit_auc(tr, te):.4f}")
