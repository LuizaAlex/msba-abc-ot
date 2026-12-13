#!/usr/bin/env python3
"""Separability and capture probes on the DoHBrw-2020 layer-2 benchmark. usage: python3 doh/doh_probe.py results/doh_bench_byepoch/windows.csv"""
import sys, numpy as np, pandas as pd
from scipy.stats import rankdata
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import StratifiedKFold
from sklearn.metrics import roc_auc_score
d = pd.read_csv(sys.argv[1]); feats = [c for c in d.columns if c not in ('pcap', 'w', 'label', 'cat', 'n_req')]
cap = d.pcap.str.split('|').str[0]; y = d.label.values
def auc(x, y):
    r = rankdata(x); n1 = y.sum(); n0 = len(y) - n1; return (r[y == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0)
res = sorted(((max(auc(d[f].values, y), 1 - auc(d[f].values, y)), f) for f in feats), reverse=True)
print("single-feature AUC, top:", [(f, round(a, 3)) for a, f in res[:6]], "| median over all features: %.3f" % np.median([a for a, _ in res]))
rng = np.random.default_rng(0)
def rf(): return RandomForestClassifier(60, n_jobs=4, random_state=0, min_samples_leaf=2)
# A: capture identification inside a class (random 5-fold)
for lab, name in ((0, 'benign'), (1, 'malicious')):
    s = d[y == lab]; s = s.iloc[rng.choice(len(s), min(len(s), 30000), replace=False)]
    c = pd.Categorical(cap[s.index]).codes; acc = []
    for tr, te in StratifiedKFold(5, shuffle=True, random_state=0).split(s[feats].values, c):
        m = rf().fit(s[feats].values[tr], c[tr]); acc.append((m.predict(s[feats].values[te]) == c[te]).mean())
    print(f"A. {name}: capture identification {np.mean(acc):.3f} (captures: {sorted(set(cap[s.index]))}, chance {1/len(set(cap[s.index])):.2f})")
# B: random 5-fold label AUC and F1 (what the original row-split design measures)
idx = rng.choice(len(d), 60000, replace=False); s = d.iloc[idx]
aucs = []
for tr, te in StratifiedKFold(5, shuffle=True, random_state=0).split(s[feats].values, s.label.values):
    m = rf().fit(s[feats].values[tr], s.label.values[tr]); aucs.append(roc_auc_score(s.label.values[te], m.predict_proba(s[feats].values[te])[:, 1]))
print(f"B. random row split, label AUC {np.mean(aucs):.4f}")
# C: leave-(benign capture, malicious tool)-out
rows = []
for b in ('firefox', 'chrome'):
    for t in ('iodine', 'dnscat2', 'dns2tcp'):
        te = cap.isin([b, t]); tr = ~te
        trs = d[tr]; trs0 = trs[trs.label == 0]; trs1 = trs[trs.label == 1]
        trs1 = trs1.iloc[rng.choice(len(trs1), min(len(trs1), 30000), replace=False)]
        t_ = pd.concat([trs0, trs1]); m = rf().set_params(class_weight='balanced').fit(t_[feats].values, t_.label.values)
        p = m.predict_proba(d[te][feats].values)[:, 1]; yt = d[te].label.values
        rows.append((b, t, roc_auc_score(yt, p), ((p > .5) == yt).mean(), int(te.sum())))
for r in rows: print(f"C. held out {r[0]:8s}+{r[1]:8s}: AUC {r[2]:.4f}  accuracy {r[3]:.3f}  ({r[4]} rows)")
print("C. mean AUC %.4f, min %.4f" % (np.mean([r[2] for r in rows]), min(r[2] for r in rows)))
