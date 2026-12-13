"""V58: binary CICIoV2024 exploratory, group-aware attack prioritization.

Install as v56/binary_ciciov_v58.py, run from project root.
Uses existing V56 run_one and selectors; does NOT modify V56 or raw CSVs.
A group is the exact (CAN ID, DATA_0..DATA_7) pattern.
"""
from __future__ import annotations
import argparse, json, time
from pathlib import Path
import numpy as np
import pandas as pd

DATA = [f'DATA_{i}' for i in range(8)]
COLS = ['ID'] + DATA
STRATEGIES = ('random', 'greedy', 'abc', 'bams_abc', 'ga')


def parse_can_id(series):
    """Interpret decimal or hexadecimal CAN IDs consistently; reject ambiguous bad values."""
    def one(s):
        s = str(s).strip()
        if s.lower().startswith('0x'):
            return int(s, 16)
        # Decimal CSV IDs are decimal; do not assume hexadecimal for digit-only strings.
        try:
            return int(s, 10)
        except ValueError:
            return int(s, 16)
    return series.map(one).to_numpy(np.int64)


def sampled_csv(path, count, seed, chunksize=100_000):
    """Uniform random sample without reading full CSV into memory.
    Count 0 means all rows (can be memory intensive; avoid on 8GB)."""
    rng = np.random.default_rng(seed)
    kept = None
    n_total = 0
    for part in pd.read_csv(path, usecols=lambda c: c in COLS, chunksize=chunksize, dtype=str):
        if not set(COLS).issubset(part.columns):
            raise ValueError(f'{path} missing columns {set(COLS)-set(part.columns)}')
        part = part[COLS].copy()
        n_total += len(part)
        if count == 0:
            kept = part if kept is None else pd.concat([kept, part], ignore_index=True)
            continue
        part['_rnd'] = rng.random(len(part))
        if kept is None:
            kept = part.nsmallest(count, '_rnd')
        else:
            kept = pd.concat([kept, part], ignore_index=True).nsmallest(count, '_rnd')
    if kept is None:
        raise ValueError(f'No rows in {path}')
    return kept.drop(columns=['_rnd'], errors='ignore').reset_index(drop=True), n_total


def load(args):
    import config
    paths = [Path(p) for p in config.CICIOV_DECIMAL_FILES]
    if len(paths) != 6:
        raise ValueError(f'Expected 6 ordered CICIoV CSV files, got {len(paths)}')
    frames, labels = [], []
    for i, path in enumerate(paths):
        chunk, total = sampled_csv(path, args.sample_per_class, 2026 + i)
        chunk['ID'] = parse_can_id(chunk['ID'])
        for c in DATA:
            chunk[c] = pd.to_numeric(chunk[c], errors='coerce')
        invalid = int(chunk[COLS].isna().any(axis=1).sum())
        if invalid:
            print(f'WARNING {path.name}: dropping {invalid} rows with nonnumeric/missing data bytes')
            chunk = chunk.dropna(subset=COLS)
        print(f'{path.name}: sampled {len(chunk):,} of {total:,}; unique CAN IDs {chunk.ID.nunique()}')
        frames.append(chunk)
        labels.extend([0 if i == 0 else 1] * len(chunk))
    data = pd.concat(frames, ignore_index=True)
    y = np.array(labels, dtype=int)
    full = data[COLS].to_numpy(np.float64)
    # hash the canonical numeric representation; same group across class files
    group = pd.util.hash_pandas_object(data[COLS], index=False).to_numpy(np.uint64)
    distinct_bytes = len(pd.util.hash_pandas_object(data[DATA], index=False).unique())
    distinct_full = len(np.unique(group))
    gclass = pd.DataFrame({'g': group, 'y': y}).groupby('g')['y'].nunique()
    conflicting = set(gclass[gclass > 1].index.tolist())
    print(f'Pattern audit: rows={len(y):,}; 8-byte patterns={distinct_bytes:,}; '
          f'ID+8 patterns={distinct_full:,}; conflicting groups={len(conflicting)}; '
          f'rows in conflicts={np.isin(group, list(conflicting)).sum():,}')
    return full, y, group


def split_indices(y, group, seed, kind, test_fraction):
    rng = np.random.default_rng(seed + 12_345)
    if kind == 'row':
        test = np.concatenate([rng.choice(np.flatnonzero(y == k), max(1, int(round(test_fraction * (y == k).sum()))), replace=False)
                               for k in (0, 1)])
        test = np.sort(test)
    else:
        # Assign whole exact message-pattern groups to test. Sample groups per label,
        # not rows; do not silently promise 20% of rows when groups have unequal sizes.
        items = pd.DataFrame({'group': group, 'label': y}).drop_duplicates()
        conflicts = items.groupby('group').label.nunique()
        if (conflicts > 1).any():
            raise ValueError('Conflicting binary labels for same CAN pattern; cannot stratify groups')
        chosen = []
        for k in (0, 1):
            g = items.loc[items.label == k, 'group'].to_numpy()
            if len(g) < 2:
                raise ValueError(f'Not enough distinct class-{k} groups for a group split')
            n = max(1, min(len(g)-1, int(round(test_fraction * len(g)))))
            chosen.extend(rng.choice(g, n, replace=False).tolist())
        test = np.flatnonzero(np.isin(group, chosen))
    training_mask = np.ones(len(y), dtype=bool)
    training_mask[test] = False
    train = np.flatnonzero(training_mask)
    overlap = len(np.intersect1d(np.unique(group[train]), np.unique(group[test])))
    return train, test, overlap


def balanced_pool(y, available, seed, n, fraction):
    """Controlled inspection pool with 10% malicious, sampled AFTER train/test separation.
    Reduce n if a giant pattern group creates an insufficient class count; disclose size."""
    rng = np.random.default_rng(seed + 991)
    benign = available[y[available] == 0]
    attacks = available[y[available] == 1]
    achievable = min(n, int(len(benign) // (1-fraction)), int(len(attacks) // fraction))
    n = int(achievable)
    if n < 400:
        raise ValueError(f'Insufficient rows for the 395-inspection protocol: benign={len(benign)}, '
                         f'malicious={len(attacks)}, feasible pool={n}')
    n_attack = max(1, int(round(n * fraction)))
    n_benign = n - n_attack
    idx = np.concatenate([rng.choice(benign, n_benign, replace=False),
                          rng.choice(attacks, n_attack, replace=False)])
    rng.shuffle(idx)
    return idx


def self_test():
    y = np.repeat([0, 1], 1_000)
    groups = np.repeat(np.arange(100, dtype=np.uint64), 20)
    for kind in ('row', 'group'):
        a, b, overlap = split_indices(y, groups, 7, kind, 0.2)
        assert len(a) + len(b) == len(y)
        assert (y[b] == 0).any() and (y[b] == 1).any()
        if kind == 'group':
            assert overlap == 0
    idx = balanced_pool(y, np.arange(len(y)), 42, 800, 0.1)
    assert len(idx) == 800 and (y[idx] == 1).sum() == 80
    print('V58 SELF-TEST PASSED — group isolation, row split, controlled pool')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--sample-per-class', type=int, default=20_000,
                    help='Uniform sampled rows per source CSV (0 = all; expensive on 8GB)')
    ap.add_argument('--mode', choices=['audit', 'pilot'], default='audit')
    ap.add_argument('--splits', nargs='+', choices=['row', 'group'], default=['row', 'group'])
    ap.add_argument('--features', nargs='+', choices=['bytes', 'id_bytes'], default=['bytes', 'id_bytes'])
    ap.add_argument('--runs', type=int, default=2)
    ap.add_argument('--pool-size', type=int, default=10_000)
    ap.add_argument('--attack-fraction', type=float, default=0.10)
    ap.add_argument('--test-fraction', type=float, default=0.20)
    ap.add_argument('--strategies', nargs='+', choices=STRATEGIES, default=list(STRATEGIES))
    ap.add_argument('--out', default='results/v58_binary_pilot')
    args = ap.parse_args()
    if args.self_test:
        self_test(); return
    if not (0 < args.attack_fraction < 1 and 0 < args.test_fraction < 1):
        ap.error('attack-fraction and test-fraction must be between 0 and 1')
    if args.mode == 'pilot' and args.runs < 1:
        ap.error('--runs must be positive')
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    X, y, groups = load(args)
    import v56.run_v56 as base
    import v56.selectors as selectors
    allresults = []
    for kind in args.splits:
        for seed in range(2026, 2026 + (args.runs if args.mode == 'pilot' else 1)):
            train, test, overlap = split_indices(y, groups, seed, kind, args.test_fraction)
            print(f'[{kind} seed={seed}] train={len(train):,} test={len(test):,} '
                  f'test benign={int((y[test]==0).sum()):,} test attack={int((y[test]==1).sum()):,} '
                  f'overlapping exact CAN+byte patterns={overlap}')
            if min(np.bincount(y[test], minlength=2)) < 1:
                print(f'WARNING: {kind} seed {seed} held-out test missing a class; skip')
                continue
            if args.mode == 'audit':
                continue
            try:
                pool = balanced_pool(y, train, seed, args.pool_size, args.attack_fraction)
            except ValueError as ex:
                print(f'WARNING: {kind} seed={seed}: {ex}. Skipping.')
                continue
            print(f'  inspection pool={len(pool):,} benign={(y[pool]==0).sum():,} malicious={(y[pool]==1).sum():,}')
            for feat in args.features:
                xf = X[:, 1:] if feat == 'bytes' else X
                D = {'Xp': xf[pool], 'yp': y[pool], 'cp': np.ones(len(pool)),
                     'Xt': xf[test], 'yt': y[test], 'K': 2}
                from types import SimpleNamespace
                opts = SimpleNamespace(gamma=0., lamb=0., confirm_m=3)
                for strat in args.strategies:
                    start = time.perf_counter()
                    result = base.run_one(strat, D, seed, opts, selectors)
                    line = {'split': kind, 'features': feat, 'seed': seed,
                            'strategy': strat, 'pool_size': len(pool),
                            'train_size': len(train), 'test_size': len(test),
                            'test_benign': int((y[test]==0).sum()),
                            'test_attacks': int((y[test]==1).sum()),
                            'group_overlap': overlap,
                            'attacks_discovered': int(result['attacks_total']),
                            'binary_f1_test': result['attack_f1_test_final'],
                            'macro_f1_test': result['f1_test_final'],
                            'selection_seconds': result['sec_selector'],
                            'pipeline_seconds_excl_eval': result['sec_total'],
                            'elapsed_seconds': time.perf_counter() - start}
                    allresults.append(line)
                    print(f'  {feat:8s} {strat:9s} found={line["attacks_discovered"]:3d} '
                          f'binaryF1={line["binary_f1_test"]:.3f} '
                          f'macroF1={line["macro_f1_test"]:.3f} '
                          f'selector={line["selection_seconds"]:.3f}s', flush=True)
                    pd.DataFrame(allresults).to_csv(out/'pilot_results.csv', index=False)
    (out/'settings.json').write_text(json.dumps(vars(args), indent=2))
    if allresults:
        print('\n=== PILOT SUMMARY (exploratory; not final significance testing) ===')
        print(pd.DataFrame(allresults).groupby(['split', 'features', 'strategy'])[
              ['attacks_discovered', 'binary_f1_test', 'macro_f1_test']].mean().round(3).to_string())
    print(f'Output: {out}')
    print('NOTE: binary BAMS forensic quota is INACTIVE; this test cannot validate multiclass forensic anchoring.')
    print('NOTE: CAN-pattern group split tests unseen exact patterns, not unseen time periods or CAN devices.')


if __name__ == '__main__':
    main()
