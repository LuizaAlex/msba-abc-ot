#!/usr/bin/env python3
"""Build runner-compatible benchmark files from the CICIoV2024 decimal CSVs.
usage: python3 ciciov/ciciov_build.py datasets/CIC-IoV2024 --out results
Writes <out>/ciciov_bench/windows.csv  (features: ID + DATA_0..7)
       <out>/ciciov_bench_noid/windows.csv (features: DATA_0..7 only, tests detectability without the CAN ID)
Columns: pcap (source file; there are no capture or time identifiers), w (row order within file), label (1 = attack),
cat (attack family), n_req = 1 (constant cost). All 1,408,219 frames are kept (no de-duplication)."""
import sys, os, glob, argparse
import numpy as np, pandas as pd
ap = argparse.ArgumentParser(); ap.add_argument('root'); ap.add_argument('--out', default='results'); a = ap.parse_args()
dfs = []
for f in sorted(glob.glob(os.path.join(a.root, 'decimal', 'decimal_*.csv'))):
    d = pd.read_csv(f); d['pcap'] = os.path.basename(f)[8:-4]; d['w'] = np.arange(len(d)); dfs.append(d)
D = pd.concat(dfs, ignore_index=True)
feat = ['ID'] + [f'DATA_{i}' for i in range(8)]
for name, cols in (('ciciov_bench', feat), ('ciciov_bench_noid', feat[1:])):
    o = pd.DataFrame({'pcap': D.pcap, 'w': D.w, 'label': D.label.eq('ATTACK').astype(int),
                      'cat': np.where(D.label.eq('ATTACK'), D.specific_class, ''), 'n_req': 1})
    o = pd.concat([o, D[cols].astype('float32')], axis=1)
    p = os.path.join(a.out, name); os.makedirs(p, exist_ok=True); o.to_csv(os.path.join(p, 'windows.csv'), index=False)
    print(name, o.shape, 'attack share %.4f' % o.label.mean(), 'features', len(cols))
