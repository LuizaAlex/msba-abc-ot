#!/usr/bin/env python3
"""Build the runner-compatible CICMalAnal2017 benchmark (resumable, time-budgeted; call repeatedly until it prints DONE).
usage: python3 cicmal/cicmal_build.py datasets/CIC-MalAnal2017/extracted --out results/cicmal_bench [--keep 3] [--budget 140]
Label: authors' row label (BENIGN -> 0, any malware label -> 1); cat = malware category from the row label (ADWARE, RANSOMWARE, SCAREWARE, SMSMALWARE).
Group 'pcap': malware family (benign rows from a malware capture keep that family) or 'Benign|<capture date>'.
Features: all columns except Flow ID, IPs, ports, protocol, timestamp and label, with constant and duplicate columns removed (decided on the cached sample).
Every `--keep`-th row (random, seeded per file) is kept to bound the size (default 1 in 3)."""
import sys, os, glob, re, time, pickle, argparse
import numpy as np, pandas as pd
ap = argparse.ArgumentParser(); ap.add_argument('root'); ap.add_argument('--out', default='results/cicmal_bench'); ap.add_argument('--keep', type=int, default=3)
ap.add_argument('--budget', type=float, default=140); ap.add_argument('--samples', default='results/cicmal_audit/samples'); a = ap.parse_args()
parts_dir = os.path.join(a.out, 'parts'); os.makedirs(parts_dir, exist_ok=True)
DROP = {'Flow ID', 'Source IP', 'Source Port', 'Destination IP', 'Destination Port', 'Protocol', 'Timestamp', 'Label'}
fl = os.path.join(a.out, 'features.pkl')
if not os.path.exists(fl):
    S = pd.concat([pickle.load(open(p, 'rb'))[1].sample(min(20, 300), random_state=0) for p in sorted(glob.glob(os.path.join(a.samples, '*.pkl')))], ignore_index=True)
    X = S[[c for c in S.columns if c not in DROP | {'file', 'cat', 'fam', 'date', 'y'}]].apply(pd.to_numeric, errors='coerce').replace([np.inf, -np.inf], np.nan).fillna(0)
    X = X.loc[:, X.nunique() > 1]; X = X.loc[:, ~X.T.duplicated()]; pickle.dump(list(X.columns), open(fl, 'wb')); print('features:', len(X.columns))
feats = pickle.load(open(fl, 'rb'))
files = sorted(glob.glob(os.path.join(a.root, '**', '*.csv'), recursive=True)); t0 = time.time(); done = 0
for i, f in enumerate(files):
    p = os.path.join(parts_dir, f'{i:05d}.pkl')
    if os.path.exists(p): done += 1; continue
    if time.time() - t0 > a.budget: break
    rel = os.path.relpath(f, a.root).split(os.sep); cat = rel[0]; fam = rel[1] if cat != 'Benign' else 'Benign'
    d = pd.read_csv(f, low_memory=False); d.columns = [c.strip() for c in d.columns]; d = d.loc[:, ~d.columns.duplicated()]
    lab = d['Label'].astype(str).str.strip(); keep = np.random.RandomState(i).rand(len(d)) < 1.0 / a.keep
    d = d[keep]; lab = lab[keep]; m = re.match(r'(\d\d_\d\d_\d{4})', rel[-1]); day = m.group(1) if m else ''
    grp = 'Benign|' + day if cat == 'Benign' else cat + '/' + fam
    X = d[feats].apply(pd.to_numeric, errors='coerce').replace([np.inf, -np.inf], np.nan).fillna(0).astype('float32')
    y = (lab != 'BENIGN').astype(int)
    typ = np.where(y == 1, lab.str.split('_').str[0].str.upper(), '')
    o = pd.DataFrame({'pcap': grp, 'w': np.arange(len(d)), 'label': y.values, 'cat': typ, 'n_req': 1}); o = pd.concat([o.reset_index(drop=True), X.reset_index(drop=True)], axis=1)
    o['_file'] = i; pickle.dump(o, open(p, 'wb')); done += 1
print(f'parts {done}/{len(files)} in {time.time()-t0:.0f}s')
if done == len(files):
    out = os.path.join(a.out, 'windows.csv'); first = True; n = 0; meta = []
    for i in range(len(files)):
        o = pickle.load(open(os.path.join(parts_dir, f'{i:05d}.pkl'), 'rb')); o = o[o['cat'] != 'NAN']; o['w'] = np.arange(n, n + len(o)); n += len(o)
        o.drop(columns=['_file']).to_csv(out, mode='w' if first else 'a', header=first, index=False); first = False
    print('DONE', n, 'rows ->', out)
