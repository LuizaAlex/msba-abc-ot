#!/usr/bin/env python3
"""Build the DoHBrw-2020 layer-2 benchmark (benign DoH vs malicious DoH) from the official CSVs.

usage: python3 doh/doh_build.py DATASET_ROOT [--out results/doh_bench]
Sources: Total/l2-benign.csv, Total/l2-malicious.csv (the authors' layer-2 files). Each row is traced to its capture
through the per-browser / per-tool all.csv files (merge on SourceIP, DestinationIP, SourcePort, DestinationPort, TimeStamp):
  benign    -> Firefox (Dec 2019) or Chrome (Jan 2020)
  malicious -> iodine, dnscat2 or dns2tcp (each recorded in its own date range, Mar-Apr 2020)
Features: the 28 statistical flow features (Duration .. ResponseTimeTimeCoefficientofVariation). NOT used as features:
SourceIP, DestinationIP, SourcePort, DestinationPort, TimeStamp. Exact duplicate feature vectors within a capture are dropped.
Writes <out>/windows.csv (runner-compatible: pcap, w, label, cat, n_req, features), group 'pcap' = capture + day;
        <out>_byepoch/windows.csv, group = capture only (leave-capture-out);  <out>/rows_meta.csv.
label 1 = malicious. n_req = 1 for every row (constant cost).
"""
import argparse, os
import numpy as np, pandas as pd
ap = argparse.ArgumentParser(); ap.add_argument('root'); ap.add_argument('--out', default='results/doh_bench'); a = ap.parse_args()
key = ['SourceIP', 'DestinationIP', 'SourcePort', 'DestinationPort', 'TimeStamp']
def ld(f):
    d = pd.read_csv(os.path.join(a.root, f)); d.columns = [c.strip() for c in d.columns]; return d
mal = ld('Total/l2-malicious.csv'); ben = ld('Total/l2-benign.csv')
tools = pd.concat([ld(f'MaliciousDoH/CSVs/{t}/all.csv')[key].assign(cap=t) for t in ('iodine', 'dnscat2', 'dns2tcp')]).drop_duplicates(key)
brows = pd.concat([ld(f'BenignDoH-NonDoH/CSVs/{b}/all.csv')[key].assign(cap=b.lower()) for b in ('Firefox', 'Chrome')]).drop_duplicates(key)
mal = mal.merge(tools, on=key, how='left'); ben = ben.merge(brows, on=key, how='left')
assert mal.cap.notna().all() and ben.cap.notna().all()
mal['label'] = 1; ben['label'] = 0
d = pd.concat([ben, mal], ignore_index=True)
feats = [c for c in d.columns if c not in key + ['Label', 'label', 'cap']]
print(len(feats), 'features;', len(d), 'rows;', int(d.label.sum()), 'malicious (%.2f%%)' % (100 * d.label.mean()))
# cross-class identical feature vectors, within-class duplicates
fv = d[feats].round(6).astype(str).agg('|'.join, axis=1)
d['fv'] = fv
cross = d.groupby('fv').label.nunique(); print('feature vectors that occur in BOTH classes:', int((cross > 1).sum()))
n0 = len(d); d = d.drop_duplicates(['fv', 'cap']).reset_index(drop=True)
print('exact duplicate feature vectors dropped within capture:', n0 - len(d), '->', len(d), 'rows')
d['day'] = d.TimeStamp.str[:10]
print(d.groupby('cap').agg(rows=('label', 'size'), first=('TimeStamp', 'min'), last=('TimeStamp', 'max'), days=('day', 'nunique')).to_string())
d = d.sort_values(['cap', 'TimeStamp']).reset_index(drop=True)
def write(path, group):
    os.makedirs(path, exist_ok=True)
    o = pd.DataFrame({'pcap': group, 'w': np.arange(len(d)), 'label': d.label, 'cat': np.where(d.label == 1, d.cap, ''), 'n_req': 1})
    o = pd.concat([o, d[feats].astype('float32')], axis=1).fillna(0); o.to_csv(os.path.join(path, 'windows.csv'), index=False)
write(a.out, d.cap + '|' + d.day)
write(a.out + '_byepoch', d.cap)
d[['cap', 'day', 'label', 'TimeStamp']].to_csv(os.path.join(a.out, 'rows_meta.csv'), index=False)
print('groups (capture|day):', (d.cap + '|' + d.day).nunique(), '; captures:', d.cap.nunique())
