#!/usr/bin/env python3
"""Stage 2: label provenance and leakage probes on the cached samples (run cicmal_sample.py first).
usage: python3 cicmal/cicmal_probe.py [--part 1|2] [--per-file 60]"""
import sys, os, glob, pickle, argparse, time
import numpy as np, pandas as pd
from sklearn.metrics import roc_auc_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
ap = argparse.ArgumentParser(); ap.add_argument('--part', type=int, default=1); ap.add_argument('--per-file', type=int, default=60); ap.add_argument('--dir', default='results/cicmal_audit/samples'); a = ap.parse_args()
rng = np.random.RandomState(0); st = []; parts = []
for p in sorted(glob.glob(os.path.join(a.dir, '*.pkl'))):
    s_, s = pickle.load(open(p, 'rb')); st.append(s_); parts.append(s.sample(min(a.per_file, len(s)), random_state=0))
S = pd.DataFrame(st); D = pd.concat(parts, ignore_index=True)
DROP = {'Flow ID', 'Source IP', 'Source Port', 'Destination IP', 'Destination Port', 'Protocol', 'Timestamp', 'Label', 'file', 'cat', 'fam', 'date', 'y'}
feats = [c for c in D.columns if c not in DROP]
X = D[feats].apply(pd.to_numeric, errors='coerce').replace([np.inf, -np.inf], np.nan).fillna(0).astype('float32')
X = X.loc[:, ~X.T.duplicated()]; feats = list(X.columns); y = D.y.values; Xv = X.values
RF = lambda: RandomForestClassifier(60, n_jobs=2, random_state=0, min_samples_leaf=3, max_features=0.3)
def rf(tr, te, yy=y): return roc_auc_score(yy[te], RF().fit(Xv[tr], yy[tr]).predict_proba(Xv[te])[:, 1])
if a.part == 1:
    print("files %d, rows (all files) %d" % (len(S), S.n.sum()))
    print("label vs folder: benign-folder rows not BENIGN: %d; malware-folder rows labelled BENIGN: %d" % (S[S.cat == 'Benign'].mism.sum(), S[S.cat != 'Benign'].mism.sum()))
    print("malware-folder rows labelled as another category: %d rows in %d files" % (S.other.sum(), (S.other > 0).sum()), S[S.other > 0][['file', 'other', 'n']].head(5).to_dict('records'))
    print("within-file duplicate feature rows: %d of %d (%.1f%%)" % (S.dup.sum(), S.n.sum(), 100 * S.dup.sum() / S.n.sum()))
    print("\nsampled rows %d, features %d (after dropping IDs, ports, protocol, time and duplicate columns), malware share %.3f" % (len(D), len(feats), y.mean()))
    auc = sorted(((roc_auc_score(y, X[c]) if X[c].nunique() > 1 else .5, c) for c in feats), key=lambda t: -abs(t[0] - .5))
    print("top single-feature AUC:", [(c, round(v, 3)) for v, c in auc[:6]], " median %.3f" % (np.median([abs(v - .5) for v, _ in auc]) + .5))
    idx = rng.permutation(len(D)); k = int(.7 * len(D)); print("\nRF AUC, random row split: %.4f" % rf(idx[:k], idx[k:]))
    au = [rf(tr, te) for tr, te in GroupKFold(5).split(Xv, y, pd.factorize(D.file)[0])]
    print("RF AUC, 5-fold split by file (leave-app-capture-out): mean %.4f min %.4f" % (np.mean(au), np.min(au)))
    g = np.where(D.cat == 'Benign', 'B' + D.date, D.fam)
    au = [rf(tr, te) for tr, te in GroupKFold(5).split(Xv, y, pd.factorize(g)[0])]
    print("RF AUC, 5-fold split by family / benign day (leave-family-out): mean %.4f min %.4f" % (np.mean(au), np.min(au)))
else:
    bf = D[D.cat == 'Benign'].file.unique(); bte = set(rng.choice(bf, int(.3 * len(bf)), replace=False))
    print("leave-one-category-out (train: other malware categories + 70% of benign files; test: held-out category + 30% benign files):")
    for c in ['Adware', 'Ransomware', 'SMSmalware', 'Scareware']:
        tr = np.flatnonzero(((D.cat != c) & ((D.cat != 'Benign') | ~D.file.isin(bte))).values); te = np.flatnonzero(((D.cat == c) | D.file.isin(bte)).values)
        print("  hold out %-11s AUC %.4f" % (c, rf(tr, te)))
    print("\ncapture identification from features (within class, random row split, 100 trees):")
    b = D[D.cat == 'Benign']; Xb = X.loc[b.index].values; ug = pd.factorize(b.date.values)[0]; ii = rng.permutation(len(b)); kk = int(.7 * len(b))
    m = RandomForestClassifier(100, n_jobs=2, random_state=0).fit(Xb[ii[:kk]], ug[ii[:kk]]); print("  benign capture day: accuracy %.3f (majority share %.3f, %d days)" % ((m.predict(Xb[ii[kk:]]) == ug[ii[kk:]]).mean(), np.bincount(ug).max() / len(ug), ug.max() + 1))
    mal = D[D.cat != 'Benign']; Xm = X.loc[mal.index].values; ug = pd.factorize(mal.fam.values)[0]; ii = rng.permutation(len(mal)); kk = int(.7 * len(mal))
    m = RandomForestClassifier(100, n_jobs=2, random_state=0).fit(Xm[ii[:kk]], ug[ii[:kk]]); print("  malware family: accuracy %.3f (majority share %.3f, %d families)" % ((m.predict(Xm[ii[kk:]]) == ug[ii[kk:]]).mean(), np.bincount(ug).max() / len(ug), ug.max() + 1))
