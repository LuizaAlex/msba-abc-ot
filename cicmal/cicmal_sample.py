#!/usr/bin/env python3
"""Stage 1 of the CICMalAnal2017 probes: per-file statistics + a 300-row sample per file, cached in results/cicmal_audit/samples (resumable, time-budgeted).
usage: python3 cicmal/cicmal_sample.py datasets/CIC-MalAnal2017/extracted [--budget 140]"""
import sys, os, glob, re, time, pickle, argparse
import numpy as np, pandas as pd
ap = argparse.ArgumentParser(); ap.add_argument('root'); ap.add_argument('--budget', type=float, default=140); ap.add_argument('--out', default='results/cicmal_audit/samples'); a = ap.parse_args()
os.makedirs(a.out, exist_ok=True)
DROP = {'Flow ID', 'Source IP', 'Source Port', 'Destination IP', 'Destination Port', 'Protocol', 'Timestamp', 'Label'}
t0 = time.time(); files = sorted(glob.glob(os.path.join(a.root, '**', '*.csv'), recursive=True)); done = 0
for i, f in enumerate(files):
    p = os.path.join(a.out, f'{i:05d}.pkl')
    if os.path.exists(p): done += 1; continue
    if time.time() - t0 > a.budget: break
    rel = os.path.relpath(f, a.root).split(os.sep); cat = rel[0]; fam = rel[1] if cat != 'Benign' else 'Benign'
    d = pd.read_csv(f, low_memory=False); d.columns = [c.strip() for c in d.columns]
    lab = d['Label'].astype(str).str.strip()
    feat = d[[c for c in d.columns if c not in DROP]]
    st = dict(file=rel[-1], cat=cat, fam=fam, n=len(d), dup=int(feat.duplicated().sum()),
              mism=int((lab != 'BENIGN').sum()) if cat == 'Benign' else int((lab == 'BENIGN').sum()),
              other=int((~lab.str.startswith(cat.upper()[:4]) & (lab != 'BENIGN')).sum()) if cat != 'Benign' else 0)
    s = d.sample(min(300, len(d)), random_state=0).copy(); m = re.match(r'(\d\d_\d\d_\d{4})', rel[-1])
    s['file'] = rel[-1]; s['cat'] = cat; s['fam'] = fam; s['date'] = m.group(1) if m else ''; s['y'] = int(cat != 'Benign')
    pickle.dump((st, s), open(p, 'wb')); done += 1
print(f"done {done}/{len(files)} files in {time.time()-t0:.0f}s")
