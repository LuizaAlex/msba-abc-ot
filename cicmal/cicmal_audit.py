#!/usr/bin/env python3
"""Structure audit of CICMalAnal2017 CSVs: files, rows, labels, columns, dates, duplicates, per-file stats.
usage: python3 cicmal/cicmal_audit.py datasets/CIC-MalAnal2017/extracted --out results/cicmal_audit"""
import sys, os, glob, re, argparse
import numpy as np, pandas as pd
ap = argparse.ArgumentParser(); ap.add_argument('root'); ap.add_argument('--out', default='results/cicmal_audit'); a = ap.parse_args()
os.makedirs(a.out, exist_ok=True)
rows = []; cols = {}
for f in sorted(glob.glob(os.path.join(a.root, '**', '*.csv'), recursive=True)):
    rel = os.path.relpath(f, a.root).split(os.sep)
    cat = rel[0]; fam = rel[1] if len(rel) > 2 else ''
    try: d = pd.read_csv(f, low_memory=False)
    except Exception as e: rows.append(dict(file=f, cat=cat, fam=fam, n=-1, err=str(e)[:60])); continue
    d.columns = [c.strip() for c in d.columns]
    cols.setdefault(tuple(d.columns), []).append(rel[-1])
    lab = d['Label'].astype(str).str.strip().value_counts().to_dict() if 'Label' in d else {}
    ts = pd.to_datetime(d['Timestamp'], errors='coerce', dayfirst=False) if 'Timestamp' in d else None
    rows.append(dict(file=rel[-1], cat=cat, fam=fam, n=len(d), labels=str(lab)[:80],
                     tmin=str(ts.min()) if ts is not None else '', tmax=str(ts.max()) if ts is not None else '',
                     src=d['Source IP'].nunique() if 'Source IP' in d else -1, dst=d['Destination IP'].nunique() if 'Destination IP' in d else -1,
                     date=re.match(r'(\d\d_\d\d_\d{4})', rel[-1]).group(1) if re.match(r'(\d\d_\d\d_\d{4})', rel[-1]) else ''))
R = pd.DataFrame(rows); R.to_csv(os.path.join(a.out, 'files.csv'), index=False)
print("files:", len(R), " unreadable:", int((R.n < 0).sum()))
print("\nrows per category:"); print(R.groupby('cat').agg(files=('n', 'size'), rows=('n', 'sum')).to_string())
print("\nfamilies per category / rows:"); print(R[R.cat != 'Benign'].groupby(['cat', 'fam']).agg(files=('n', 'size'), rows=('n', 'sum')).to_string())
print("\nBenign subfolders:"); b = R[R.cat == 'Benign'].copy(); print(b.assign(sub=b.file.str.extract(r'^(\d\d_\d\d_\d{4})')[0].str[-4:]).groupby('sub').agg(files=('n', 'size'), rows=('n', 'sum')).to_string())
print("\ncolumn schemas:", len(cols)); 
for k, v in cols.items(): print(f"  {len(v)} files, {len(k)} columns, first={k[:3]}, last={k[-3:]}")
print("\nLabel values by category:")
for c, g in R.groupby('cat'): print(" ", c, g.labels.str.slice(0, 70).value_counts().head(3).to_dict())
print("\ncapture dates by category (file-name date):")
for c, g in R.groupby('cat'): print(" ", c, sorted(g.date.unique())[:3], '...', sorted(g.date.unique())[-3:], 'n dates', g.date.nunique())
print("\nrows per file: median %d, max %d, files with <5 rows: %d" % (R.n.median(), R.n.max(), (R.n < 5).sum()))
