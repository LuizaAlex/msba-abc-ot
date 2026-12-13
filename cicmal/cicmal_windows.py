#!/usr/bin/env python3
"""Window-level CICMalAnal2017 benchmark: aggregate the flows of each app capture into fixed time windows (resumable; call until DONE).
usage: python3 cicmal/cicmal_windows.py datasets/CIC-MalAnal2017/extracted --out results/cicmal_win --win 60 [--min-flows 3]
Window = capture file x `win` seconds (flow Timestamp). Label = 1 if at least half of the window's flows carry a malware label (authors' row labels).
Features (123): mean and std of the 59 flow features, number of flows, distinct destination IPs, distinct destination ports, TCP share, UDP share.
Columns: pcap (family or 'Benign|capture date'), w, label, cat, n_req (= flows in the window; constant cost is used), features, plus file (in windows_meta.csv)."""
import sys, os, glob, re, time, pickle, argparse
import numpy as np, pandas as pd
ap = argparse.ArgumentParser(); ap.add_argument('root'); ap.add_argument('--out', default='results/cicmal_win'); ap.add_argument('--win', type=int, default=60)
ap.add_argument('--min-flows', type=int, default=3); ap.add_argument('--budget', type=float, default=140); ap.add_argument('--features', default='results/cicmal_bench/features.pkl'); a = ap.parse_args()
parts_dir = os.path.join(a.out, 'parts'); os.makedirs(parts_dir, exist_ok=True)
feats = pickle.load(open(a.features, 'rb')); files = sorted(glob.glob(os.path.join(a.root, '**', '*.csv'), recursive=True)); t0 = time.time(); done = 0
for i, f in enumerate(files):
    p = os.path.join(parts_dir, f'{i:05d}.pkl')
    if os.path.exists(p): done += 1; continue
    if time.time() - t0 > a.budget: break
    rel = os.path.relpath(f, a.root).split(os.sep); cat = rel[0]; fam = rel[1] if cat != 'Benign' else 'Benign'
    d = pd.read_csv(f, low_memory=False); d.columns = [c.strip() for c in d.columns]; d = d.loc[:, ~d.columns.duplicated()]
    lab = d['Label'].astype(str).str.strip(); ok = lab != 'nan'; d = d[ok]; lab = lab[ok]
    t = pd.to_datetime(d['Timestamp'], dayfirst=True, errors='coerce'); ok = t.notna(); d = d[ok]; lab = lab[ok]; t = t[ok]
    m = re.match(r'(\d\d_\d\d_\d{4})', rel[-1]); day = m.group(1) if m else ''
    grp = 'Benign|' + day if cat == 'Benign' else cat + '/' + fam
    X = d[feats].apply(pd.to_numeric, errors='coerce').replace([np.inf, -np.inf], np.nan).fillna(0).astype('float32')
    X['__y'] = (lab != 'BENIGN').astype(int).values; X['__dip'] = d['Destination IP'].values; X['__dp'] = d['Destination Port'].values; X['__pr'] = pd.to_numeric(d['Protocol'], errors='coerce').values
    X['__b'] = ((t - t.min()).dt.total_seconds() // a.win).astype(int).values
    g = X.groupby('__b'); mean = g[feats].mean(); std = g[feats].std(ddof=0).fillna(0)
    out = pd.DataFrame(index=mean.index)
    out['label'] = (g['__y'].mean() >= 0.5).astype(int); out['n_flows'] = g.size(); out['n_dip'] = g['__dip'].nunique(); out['n_dp'] = g['__dp'].nunique()
    out['tcp'] = g['__pr'].apply(lambda s: float((s == 6).mean())); out['udp'] = g['__pr'].apply(lambda s: float((s == 17).mean()))
    mal = d[X['__y'].values == 1]; typ = lab[X['__y'].values == 1]
    out = out[out.n_flows >= a.min_flows]; mean = mean.loc[out.index].add_suffix('|mean'); std = std.loc[out.index].add_suffix('|std')
    res = pd.concat([pd.DataFrame({'pcap': grp, 'w': 0, 'label': out.label.values, 'cat': np.where(out.label.values == 1, cat.upper(), ''), 'n_req': out.n_flows.values}, index=out.index), out[['n_flows', 'n_dip', 'n_dp', 'tcp', 'udp']], mean, std], axis=1)
    res['_file'] = rel[-1]; pickle.dump(res, open(p, 'wb')); done += 1
print(f'parts {done}/{len(files)} in {time.time()-t0:.0f}s')
if done == len(files):
    out = os.path.join(a.out, 'windows.csv'); first = True; n = 0
    for i in range(len(files)):
        o = pickle.load(open(os.path.join(parts_dir, f'{i:05d}.pkl'), 'rb')); o['w'] = np.arange(n, n + len(o)); n += len(o)
        o.drop(columns=['_file']).to_csv(out, mode='w' if first else 'a', header=first, index=False); first = False
        o[['pcap', '_file']].to_csv(os.path.join(a.out, 'windows_meta.csv'), mode='w' if i == 0 else 'a', header=(i == 0), index=False)
    print('DONE', n, 'windows ->', out)
