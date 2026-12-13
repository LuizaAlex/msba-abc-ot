"""Read-only DoHBrw2020 feature-overlap audit. Run from project root.
Checks exact feature-vector overlap across V56's row-stratified holdout,
conflicting labels and available RAW CSV file provenance. Does not verify session independence.
"""
from __future__ import annotations
import argparse, csv, json
from collections import Counter
from pathlib import Path
import numpy as np
import pandas as pd


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--csv',default='data/processed/dohbrw2020/dohbrw2020_benign_malicious.csv')
    p.add_argument('--raw-benign',default='data/raw/dohbrw2020/benign')
    p.add_argument('--raw-malicious',default='data/raw/dohbrw2020/malicious')
    p.add_argument('--out',default='results/v59_doh_audit')
    p.add_argument('--seed',type=int,default=2026)
    p.add_argument('--test-frac',type=float,default=.2)
    p.add_argument('--test-max',type=int,default=20000)
    p.add_argument('--chunksize',type=int,default=100000)
    a=p.parse_args()
    if not (0<a.test_frac<1) or a.test_max<2: p.error('invalid test fractions or test max')
    path=Path(a.csv)
    if not path.is_file(): p.error(f'missing processed CSV: {path}')
    out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    hashes=[]; labels=[]; cols=None; total=0
    for chunk in pd.read_csv(path,chunksize=a.chunksize):
        chunk.columns=[str(x).strip() for x in chunk.columns]
        if 'label' not in chunk: raise ValueError('Missing label column')
        if cols is None: cols=[x for x in chunk if x!='label']
        if cols!=[x for x in chunk if x!='label']: raise ValueError('Inconsistent feature columns')
        yy=chunk.label.astype(int).to_numpy(); xx=chunk[cols].to_numpy(dtype=np.float32)
        # Same float32 representation V56 loader uses, including NaNs if present.
        h=pd.util.hash_pandas_object(pd.DataFrame(xx,columns=cols), index=False).to_numpy(np.uint64)
        hashes.append(h);labels.append(yy);total+=len(chunk)
    h=np.concatenate(hashes); y=np.concatenate(labels)
    if len(set(np.unique(y)))!=2: raise ValueError('Expected binary class labels')
    rng=np.random.default_rng(a.seed+12345)
    test=np.concatenate([rng.permutation(np.flatnonzero(y==k))[:max(1,int(round(a.test_frac*(y==k).sum())))] for k in np.unique(y)])
    if len(test)>a.test_max: test=rng.choice(test,a.test_max,replace=False)
    mask=np.ones(len(y),bool);mask[test]=False; train=np.flatnonzero(mask)
    df=pd.DataFrame({'hash':h,'label':y})
    nclasses=df.groupby('hash').label.nunique()
    conflicting=nclasses[nclasses>1].index.to_numpy(np.uint64)
    has_overlapping=np.isin(h[test],np.unique(h[train]))
    # Labels of repeated *features* can be the same or conflicting.
    raw={}
    for key,folder in [('benign',a.raw_benign),('malicious',a.raw_malicious)]:
        root=Path(folder)
        files=sorted(root.rglob('*.csv')) if root.is_dir() else []
        raw[key]={'directory':str(root),'exists':root.is_dir(),'csv_file_count':len(files),
                  'file_names':[str(f.relative_to(root)) for f in files[:30]],
                  'filenames_truncated':len(files)>30}
    result={'dataset':str(path),'processed_rows':len(y),'feature_count':len(cols),
            'feature_columns':cols,'class_counts':{str(k):int(v) for k,v in zip(*np.unique(y,return_counts=True))},
            'distinct_feature_hashes':int(len(nclasses)),
            'duplicate_row_fraction':round(float(1-len(nclasses)/len(y)),6),
            'conflicting_feature_patterns':int(len(conflicting)),
            'rows_with_conflicting_feature_patterns':int(np.isin(h,conflicting).sum()),
            'v56_seed':a.seed,'v56_train_rows':len(train),'v56_test_rows':len(test),
            'v56_test_exact_feature_overlap_rows':int(has_overlapping.sum()),
            'v56_test_exact_feature_overlap_fraction':round(float(has_overlapping.mean()),6),
            'v56_test_overlap_by_class':{str(k):{'test_rows':int((y[test]==k).sum()),
                                           'overlap_rows':int((has_overlapping & (y[test]==k)).sum())}
                                         for k in np.unique(y)},
            'raw_csv_inventory':raw,
            'limitations':['Feature hashes are NOT capture identifiers; zero overlap does not establish capture independence.',
                           'Source file provenance was dropped by the preprocessing script.',
                           'The V56 test_max step downsamples stratified test indices without further stratification.',
                           'Hash collisions are theoretically possible; repeat suspicious findings with explicit equality checks.']}
    (out/'audit.json').write_text(json.dumps(result,indent=2))
    print(json.dumps({k:v for k,v in result.items() if k not in ('feature_columns','limitations')},indent=2))
    print(f'\nWrote {out / "audit.json"}')
    print('CAUTION: This is an exact-feature overlap audit, not a capture/session leakage audit.')

if __name__=='__main__':main()
