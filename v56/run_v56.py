"""V56: paired, resumable, held-out-evaluated replay of the five strategies on cached datasets.

Per dataset, per seed (15 by default), per strategy:
  * identical candidate pool, held-out test set and initial seed scans for every strategy;
  * labels are revealed only after a batch is selected;
  * results are written per (strategy, seed) so an interrupted run resumes where it stopped;
  * time is split into model fit / scoring / selection / evaluation.
Differences from the submitted pipeline (all deliberate, document them in the paper):
  * Macro-F1 and binary F1 are measured on a HELD-OUT test set (never inspected, never trained on).
  * The initial seed batch comes from a deterministic seed, not a stale cache file.
  * Selectors come from v56/selectors.py (speed fix, last-iteration fix, X_norm indexing fix).
  * Curves start at the seed point, so AUC covers the whole inspected range.

Note: `--datasets` names ciciov2024 / cicmalanal2017 / dohbrw2020 use the legacy loaders in data/ (paths in config.py); `modbus2023` (flows) was
not carried over to this repository. All reported results use `--datasets modbuswin --modbus-csv <windows.csv>` (see PROTOCOL.md and README.md).

Usage (from the project root):
  python -m v56.run_v56 --self-test
  python -m v56.run_v56 --datasets ciciov2024 --runs 2        # check
  python -m v56.run_v56 --datasets ciciov2024 dohbrw2020 cicmalanal2017 --runs 15
  python -m v56.run_v56 --summarize-only --datasets ciciov2024
  python -m v56.run_v56 --datasets cicmalanal2017 --pool-size 20000 --attack-fraction 0.10 --out results/v56_f10
"""
from __future__ import annotations
import argparse, itertools, json, re, sys, time
from pathlib import Path
import numpy as np

STRATS = ('random', 'greedy', 'abc', 'bams_abc', 'ga')
ABC = dict(colony_size=10, iters=8, limit=6)
GA = dict(pop_size=30, generations=25, elite_frac=0.2, tournament_k=3, mutation_rate=0.3, mutation_swaps=2)
BAMS = dict(rho_g=0.40, rho_f=0.40)
ROUNDS, BATCH, SEED_SCANS, PCA = 15, 25, 20, 8


def parse_strategy(name):
    """Strategy names. Base: random greedy abc bams_abc ga.  Ablation / sensitivity variants:
       topb          exact top-B of p + 0.15*u - gamma*cost (the additive optimum)
       bams_rg20     BAMS-ABC with greedy-anchor share rho_g = 0.20 (also rg40 = default, rg60, rg80)
       uncertainty   top-B by predictive entropy (uncertainty sampling)
       mix_rand80    top 80% of the batch by p, the rest chosen at random (epsilon-greedy style)
       mix_unc80     top 80% by p, the rest the most uncertain remaining samples
       abc_i50       plain ABC with 50 iterations;  bams_i50: BAMS-ABC with 50 ABC iterations"""
    if name in STRATS or name in ('topb', 'uncertainty'):
        return name, {}
    m = re.fullmatch(r'mix_(rand|unc)(\d+)', name)
    if m:
        return 'mix', {'second': m.group(1), 'share': int(m.group(2)) / 100}
    m = re.fullmatch(r'bams_rg(\d+)', name)
    if m:
        return 'bams_abc', {'rho_g': int(m.group(1)) / 100}
    m = re.fullmatch(r'bams_rf(\d+)', name)          # forensic-anchor share (multiclass only); bams_rf0 = anchors off
    if m:
        return 'bams_abc', {'rho_f': int(m.group(1)) / 100}
    m = re.fullmatch(r'(abc|bams)_i(\d+)', name)
    if m:
        return ('abc' if m.group(1) == 'abc' else 'bams_abc'), {'iters': int(m.group(2))}
    raise ValueError(f'unknown strategy {name}')


METRICS = ('attacks_total', 'families_found', 'auc_norm', 'auc_raw', 'final_cost', 'ccc_final',
           'ebc_final', 'f1_test_final', 'f1_test_mean', 'attack_f1_test_final',
           'sec_selector', 'sec_total')


# ----------------------------------------------------------------------------- data
def dedupe_rows(X, y, c):
    """Keep one row per distinct feature vector; drop vectors that appear with conflicting labels."""
    import pandas as pd
    h = pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()
    d = pd.DataFrame({'h': h, 'y': y})
    conflict = set(d.groupby('h').y.nunique().loc[lambda s: s > 1].index)
    keep = (~d.duplicated('h')) & (~d.h.isin(conflict))
    keep = keep.to_numpy()
    info = dict(rows_before=len(y), unique_vectors=int(d.h.nunique()), conflicting_vectors=len(conflict),
                rows_after=int(keep.sum()))
    return X[keep], y[keep], c[keep], info


def load_dataset(name, args):
    dd = bool(getattr(args, 'dedupe', False))
    if name == 'modbuswin':                      # small, and windows.csv changes: never cache
        if dd or args.cap_per_class:
            raise ValueError('modbuswin does not support --dedupe or --cap-per-class (rows must match capture ids)')
        X, y, c = load_modbus_windows(args)
        return X, np.asarray(y, dtype=int), c
    cache = Path(args.out) / 'data_cache' / f'{name}_cap{args.cap_per_class}_spc{args.sample_per_class}_dd{int(dd)}.npz'
    if cache.exists():
        z = np.load(cache)
        return z['X'], z['y'], z['c']
    import config
    if name == 'synthetic':
        r = np.random.default_rng(0)
        y = r.choice(6, 4000, p=[.6, .2, .1, .04, .03, .03])
        X = r.normal(size=(4000, 8)) + y[:, None] * 0.7
        c = 1 + r.random(4000)
    elif name == 'ciciov2024':
        from data.ciciov2024_loader import load_decimal_csvs
        X, y, c = load_decimal_csvs([Path(p) for p in config.CICIOV_DECIMAL_FILES], label_mode='multiclass',
                                    sample_per_class=args.sample_per_class, random_state=2026)
    elif name == 'cicmalanal2017':
        from data.cicmalanal2017_loader import load_cicmalanal2017
        X, y, c = load_cicmalanal2017(config.CICMALANAL2017_CSV)
    elif name == 'dohbrw2020':
        from data.dohbrw2020_loader import load_dohbrw2020
        X, y, c = load_dohbrw2020(config.DOHBRW2020_CSV)
    elif name == 'modbuswin':
        X, y, c = load_modbus_windows(args)
    elif name == 'modbus2023':
        from data.cicmodbus2023_loader import load_modbus2023_flows
        X, y, c = load_modbus2023_flows(Path(config.MODBUS2023_FLOWS_CSV),
                                        sample_per_class=config.MODBUS2023_SAMPLE_PER_CLASS, random_state=0)
    else:
        raise ValueError(name)
    y = np.asarray(y, dtype=int)
    dedupe_info = None
    if dd:
        X, y, c, dedupe_info = dedupe_rows(X, y, c)
    counts_before = {int(k): int(v) for k, v in zip(*np.unique(y, return_counts=True))}
    if args.cap_per_class:
        rng = np.random.default_rng(0)
        keep = np.concatenate([rng.choice(np.flatnonzero(y == k), min(args.cap_per_class, int((y == k).sum())),
                                          replace=False) for k in np.unique(y)])
        keep.sort()
        X, y, c = X[keep], y[keep], c[keep]
    cache.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(cache, X=X, y=y, c=c)
    counts_after = {int(k): int(v) for k, v in zip(*np.unique(y, return_counts=True))}
    (cache.parent / f'{name}_class_counts.json').write_text(
        json.dumps(dict(before_cap=counts_before, after_cap=counts_after, cap_per_class=args.cap_per_class,
                        dedupe=dedupe_info), indent=2))
    return X, y, c


MODBUS_WIN_CSV = 'results/modbus_windows/windows.csv'
MODBUS_DROP = {'pcap', 'dst', 'w', 'label', 'cat'}      # identifiers / time index / labels: never features


def load_modbus_windows(args):
    """Log-labelled 10 s Modbus windows (see modbus_window_features.py). Cost = request count (a PROXY)."""
    import pandas as pd
    d = pd.read_csv(getattr(args, 'modbus_csv', None) or MODBUS_WIN_CSV)
    feats = [col for col in d.columns if col not in MODBUS_DROP]
    X = d[feats].to_numpy(dtype=np.float32)
    y = d['label'].to_numpy(dtype=int)
    if getattr(args, 'multiclass', False):        # class 0 = benign, 1..K-1 = attack families (column cat, sorted by name)
        fam = d['cat'].fillna('').astype(str)
        names = sorted(set(fam[y == 1]))
        y = np.where(y == 1, 1 + fam.map({k: i for i, k in enumerate(names)}).fillna(0).to_numpy(dtype=int), 0)
        print('multiclass families:', dict(enumerate(['benign'] + names)), flush=True)
    n = d['n_req'].to_numpy(dtype=float)
    mode = 'constant' if getattr(args, 'constant_cost', False) else getattr(args, 'cost_mode', 'proxy')
    if mode == 'constant':                       # c_i = 1 for every window (standard protocol)
        c = np.ones(len(y), dtype=np.float32)
    elif mode == 'synthetic':                    # label- and feature-independent costs 1, 2, 4 (fixed seed), for the gamma sweep
        c = np.random.default_rng(20260101).choice([1.0, 2.0, 4.0], size=len(y)).astype(np.float32)
    else:                                        # legacy proxy: packet count (correlated with the label in IEC windows)
        c = (1.0 + np.minimum(n, np.quantile(n, 0.99)) / np.quantile(n, 0.99)).astype(np.float32)   # 1..2
    return X, y, c


def load_groups(name, args):
    """Capture id per row, for leave-capture-out splitting (modbuswin only)."""
    import pandas as pd
    d = pd.read_csv(getattr(args, 'modbus_csv', None) or MODBUS_WIN_CSV, usecols=['pcap'])
    return pd.factorize(d['pcap'])[0]


def split_groups(y, groups, seed, frac, test_max, min_pos=20, group_time=None, fixed=None):
    """Hold out whole captures: test rows come from captures that never appear in the pool.
    group_time=None: random captures per seed. group_time={group: time}: the LATEST captures are the test
    set (same for every seed), so training data always precede test data in time."""
    rng = np.random.default_rng(seed + 12345)
    ug = np.unique(groups)
    if len(ug) < 2:
        raise ValueError(f'--group-split needs at least 2 captures in the data, found {len(ug)}. '
                         f'Rebuild windows.csv with modbus_window_features.py for all captures.')
    if fixed is not None:                      # explicit held-out groups (e.g. one benign capture + one attack tool)
        test_g = list(fixed)
        test = np.flatnonzero(np.isin(groups, test_g))
    elif group_time is not None:
        order = sorted(ug, key=lambda g: -group_time[g])
        test_g, n_test = [], 0
        for g in order:
            test_g.append(g); n_test += int((groups == g).sum())
            if n_test >= frac * len(y) and int(y[np.isin(groups, test_g)].sum()) >= min_pos:
                break
        test = np.flatnonzero(np.isin(groups, test_g))
    else:
        for _ in range(200):
            order = rng.permutation(ug)
            test_g, n_test = [], 0
            for g in order:
                test_g.append(g); n_test += int((groups == g).sum())
                if n_test >= frac * len(y):
                    break
            test = np.flatnonzero(np.isin(groups, test_g))
            # the test set needs both classes (binary data): at least min_pos attack rows and min_pos class-0 rows
            if int(y[test].sum()) >= min_pos and int((y[test] == 0).sum()) >= min_pos and len(test_g) < len(ug):
                break
        else:
            raise ValueError('could not find a held-out capture set with enough attack windows')
    if len(test) > test_max:
        test = rng.choice(test, test_max, replace=False)
    mask = np.ones(len(y), bool)
    mask[np.isin(groups, test_g)] = False
    return np.flatnonzero(mask), np.sort(test)


def load_group_times(args):
    """Mean window time per capture, for the chronological group split."""
    import pandas as pd
    d = pd.read_csv(getattr(args, 'modbus_csv', None) or MODBUS_WIN_CSV, usecols=['pcap', 'w'])
    codes = pd.factorize(d['pcap'])[0]
    return {int(g): float(t) for g, t in pd.Series(d['w'].to_numpy()).groupby(codes).mean().items()}


def split(y, seed, frac, test_max):
    """Stratified held-out test set; the rest is the candidate pool."""
    rng = np.random.default_rng(seed + 12345)
    test = np.concatenate([rng.permutation(np.flatnonzero(y == k))[:max(1, int(round(frac * (y == k).sum())))]
                           for k in np.unique(y)])
    if len(test) > test_max:
        test = rng.choice(test, test_max, replace=False)
    mask = np.ones(len(y), bool)
    mask[test] = False
    return np.flatnonzero(mask), np.sort(test)


def make_pool(y, idx, n, frac, rng, benign=0, balanced=False):
    """Candidate pool for one seed. n=0: use every non-test row (natural, possibly attack-heavy).
    frac=None: random n rows (natural prevalence). frac=F: n rows with a fraction F of attacks,
    split across attack classes in proportion to their availability."""
    def comp(ix):
        return {int(k): int(v) for k, v in zip(*np.unique(y[ix], return_counts=True))}
    if not n:
        return idx, comp(idx)
    if frac is None and not balanced:
        take = np.sort(rng.choice(idx, size=min(n, len(idx)), replace=False))
        return take, comp(take)
    if balanced:                              # equal number of rows from every class (benign and each family)
        ks = [int(k) for k in np.unique(y[idx])]
        per = n // len(ks)
        parts = []
        for k in ks:
            rows = idx[y[idx] == k]
            if per > len(rows):
                raise ValueError(f'class {k}: pool needs {per} rows but only {len(rows)} are available')
            parts.append(rng.choice(rows, per, replace=False))
        take = np.sort(np.concatenate(parts))
        return take, comp(take)
    att = {int(k): int((y[idx] == k).sum()) for k in np.unique(y[idx]) if int(k) != benign}
    n_att = int(round(frac * n))
    want = {k: int(round(n_att * c / sum(att.values()))) for k, c in att.items()}
    want[max(want, key=want.get)] += n_att - sum(want.values())
    want[benign] = n - n_att
    parts = []
    for k, w in want.items():
        rows = idx[y[idx] == k]
        if w > len(rows):
            raise ValueError(f'class {k}: pool needs {w} rows but only {len(rows)} are available. '
                             f'Lower --pool-size, or raise --sample-per-class (CICIoV2024) / the cap.')
        parts.append(rng.choice(rows, w, replace=False))
    take = np.sort(np.concatenate(parts))
    return take, comp(take)


# ----------------------------------------------------------------------------- one run
def b3_hybrid_score(proba, benign, seen, alpha, delta):
    attack = 1.0 - proba[:, benign]
    unseen = [k for k in range(proba.shape[1]) if k != benign and k not in seen]
    nov = proba[:, unseen].sum(axis=1) if unseen else np.zeros(len(proba))
    return alpha * attack + delta * nov


def choose_init(y, benign, n_scans, k_attacks, seed):
    """Initial inspected set. k_attacks = 0: uniformly random (original behaviour). k_attacks > 0: exactly that many
    attack windows plus random others, the same for every strategy (the analyst starts with a few labelled attacks)."""
    rng = np.random.default_rng(seed + 777)
    n = len(y)
    if k_attacks <= 0:
        return rng.choice(n, size=n_scans, replace=False)
    att = np.flatnonzero(np.asarray(y) != benign)
    k = min(int(k_attacks), len(att), n_scans)
    a = rng.choice(att, size=k, replace=False)
    rest = np.setdiff1d(np.arange(n), a)
    return np.concatenate([a, rng.choice(rest, size=n_scans - k, replace=False)])


def run_one(strategy, D, seed, args, sel):
    import config
    from sklearn.metrics import f1_score
    from data.world_factory import make_world_from_arrays
    from models.pca_rf import make_pca_rf_model, uncertainty_entropy
    from strategies.baselines import select_random, select_greedy_topk
    from evaluation.metrics import area_under_curve
    from evaluation.forensics_metrics import confirmed_coverage, evidence_balance

    kind, ov = parse_strategy(strategy)
    abc_p = {**ABC, **({'iters': ov['iters']} if 'iters' in ov else {})}
    bams_p = {**BAMS, **({'rho_g': ov['rho_g']} if 'rho_g' in ov else {}), **({'rho_f': ov['rho_f']} if 'rho_f' in ov else {})}
    benign = int(getattr(config, 'BENIGN_CLASS_ID', 0))
    mode = getattr(config, 'FORENSICS_MODE', 'off')
    fa, fd = float(getattr(config, 'FORENSICS_ALPHA', 1.0)), float(getattr(config, 'FORENSICS_DELTA', 0.5))
    K_full, n_attack = D['K'], D['K'] - 1
    world = make_world_from_arrays(D['Xp'], D['yp'], D['cp'])
    n = len(world.y)
    rng = np.random.default_rng(seed + 1)
    init = choose_init(world.y, benign, min(SEED_SCANS, n), int(getattr(args, 'seed_attacks', 0)), seed)
    y_new, c_new = world.scan(init)
    insp = [np.asarray(init, dtype=int)]                 # world indices inspected, in order
    X_obs, y_obs = world.X[init], y_new.copy()
    seen = set(int(k) for k in np.unique(y_obs) if int(k) != benign)
    X_norm = None
    if args.lamb > 0 and kind in ('abc', 'ga', 'bams_abc'):
        X_norm = (world.X / (np.linalg.norm(world.X, axis=1, keepdims=True) + 1e-9)).astype(np.float32)
    model = make_pca_rf_model(min(PCA, world.X.shape[1]), seed)
    labels = np.arange(K_full)
    t = dict(fit=0.0, score=0.0, select=0.0, evaluate=0.0)
    cur = dict(vulns=[], cost=[], coverage=[], ccc=[], ebc=[], labeled=[], f1=[], attack_f1=[])
    total_v, total_c = int((y_new != benign).sum()), float(c_new.sum())

    def point():
        cur['vulns'].append(total_v); cur['cost'].append(total_c)
        cur['coverage'].append(len(seen)); cur['labeled'].append(len(y_obs))
        cur['ccc'].append(float(confirmed_coverage(y_obs, benign, args.confirm_m)))
        cur['ebc'].append(float(evidence_balance(y_obs, benign, n_attack)))

    def evaluate():
        t0 = time.perf_counter()
        pred = np.asarray(model.predict(D['Xt'])).astype(int)
        cur['f1'].append(float(f1_score(D['yt'], pred, labels=labels, average='macro', zero_division=0)))
        cur['attack_f1'].append(float(f1_score(D['yt'] != benign, pred != benign, zero_division=0)))
        t['evaluate'] += time.perf_counter() - t0

    point()
    for r in range(ROUNDS):
        avail = world.available_indices()
        if len(avail) == 0:
            break
        t0 = time.perf_counter(); model.fit(X_obs, y_obs); t['fit'] += time.perf_counter() - t0
        evaluate()                                   # test score of the model trained on everything seen so far
        t0 = time.perf_counter()
        raw = model.predict_proba(world.X[avail])
        proba = np.zeros((len(avail), K_full))
        for j, k in enumerate(np.asarray(model.classes_, dtype=int)):
            if 0 <= k < K_full:
                proba[:, k] = raw[:, j]
        if K_full == 2:
            p = proba[:, 1]
        elif mode == 'b3':
            p = b3_hybrid_score(proba, benign, seen, fa, fd)
        else:
            p = 1.0 - proba[:, benign]
        u = uncertainty_entropy(proba)
        cost_a = world.cost[avail]
        t['score'] += time.perf_counter() - t0
        B = min(BATCH, len(avail))
        w = dict(alpha=1.0, beta=args.beta, gamma=args.gamma, lamb=args.lamb)
        t0 = time.perf_counter()
        if kind == 'random':
            batch = select_random(avail, B, rng)
        elif kind == 'greedy':
            batch = select_greedy_topk(avail, p, B)
        elif kind == 'uncertainty':
            batch = avail[np.argsort(-u, kind='stable')[:B]]
        elif kind == 'mix':
            k = int(np.ceil(ov['share'] * B))            # same split as BAMS: Bg = ceil(rho_g * B)
            order = np.argsort(-p, kind='stable')
            rest = order[k:]
            extra = (rng.choice(rest, size=B - k, replace=False) if ov['second'] == 'rand'
                     else rest[np.argsort(-u[rest], kind='stable')[:B - k]])
            batch = avail[np.concatenate([order[:k], extra])]
        elif kind == 'topb':
            batch = avail[np.argsort(-(p + args.beta * u - args.gamma * cost_a), kind='stable')[:B]]
        elif kind == 'abc':
            batch = sel.abc_select_batch(avail=avail, X_norm=X_norm, p=p, u=u, cost=cost_a, B=B, rng=rng,
                                         proba=proba, **abc_p, **w)
        elif kind == 'bams_abc':
            batch = sel.bams_abc_select_batch(avail=avail, X_norm=X_norm, p=p, u=u, cost=cost_a, proba=proba,
                                              observed_y=y_obs, benign_class_id=benign, B=B, rng=rng,
                                              **bams_p, **abc_p, **w)
        elif kind == 'ga':
            batch = sel.ga_select_batch(avail=avail, X_norm=X_norm, p=p, u=u, cost=cost_a, B=B, rng=rng, **GA, **w)
        else:
            raise ValueError(kind)
        t['select'] += time.perf_counter() - t0
        batch = np.asarray(batch, dtype=int)
        if len(batch) != B or len(np.unique(batch)) != B or not np.isin(batch, avail).all():
            raise AssertionError(f'{strategy}: invalid batch')
        insp.append(np.asarray(batch, dtype=int))
        y_new, c_new = world.scan(batch)
        X_obs = np.vstack([X_obs, world.X[batch]]); y_obs = np.concatenate([y_obs, y_new])
        seen.update(int(k) for k in np.unique(y_new) if int(k) != benign)
        total_v += int((y_new != benign).sum()); total_c += float(c_new.sum())
        point()
    t0 = time.perf_counter(); model.fit(X_obs, y_obs); t['fit'] += time.perf_counter() - t0
    evaluate()                                       # final state

    auc = float(area_under_curve(cur['cost'], cur['vulns']))
    return dict(strategy=strategy, seed=seed, attacks_total=total_v, families_found=len(seen),
                auc_raw=auc, auc_norm=auc / max(cur['cost'][-1], 1e-12), final_cost=total_c,
                ccc_final=cur['ccc'][-1], ebc_final=cur['ebc'][-1],
                f1_test_final=cur['f1'][-1], f1_test_mean=float(np.mean(cur['f1'])),
                attack_f1_test_final=cur['attack_f1'][-1],
                sec_selector=t['select'], sec_total=t['fit'] + t['score'] + t['select'],
                seconds=t, curves=cur,
                inspected_rows=D['pool_idx'][np.concatenate(insp)].tolist() if 'pool_idx' in D else None)


# ----------------------------------------------------------------------------- statistics
def tci(x, level=0.95):
    from scipy import stats
    x = np.asarray(x, float); n = len(x)
    if n < 2:
        return float('nan')
    return float(stats.t.ppf(0.5 + level / 2, n - 1) * x.std(ddof=1) / np.sqrt(n))


def perm_p(d, n_mc=200_000, seed=0):
    """Two-sided paired sign-flip test; exact for n <= 20."""
    d = np.asarray(d, float); n = len(d); obs = abs(d.mean())
    if np.all(d == 0):
        return 1.0
    if n <= 20:
        signs = np.array(list(itertools.product((-1.0, 1.0), repeat=n)))
        return float(np.mean(np.abs(signs @ d) / n >= obs - 1e-12))
    s = np.random.default_rng(seed).choice((-1.0, 1.0), size=(n_mc, n))
    return float((np.sum(np.abs(s @ d) / n >= obs - 1e-12) + 1) / (n_mc + 1))


def holm(ps):
    order = np.argsort(ps); m = len(ps); adj = np.empty(m); run = 0.0
    for rank, i in enumerate(order):
        run = max(run, (m - rank) * ps[i]); adj[i] = min(1.0, run)
    return adj


def summarize(ddir, strategies, refs=None, tag=''):
    import pandas as pd
    rows = [json.loads(f.read_text()) for f in sorted(ddir.glob('run_*.json'))]
    if not rows:
        print('no runs in', ddir); return
    df = pd.DataFrame([{k: v for k, v in r.items() if k not in ('curves', 'seconds')} for r in rows])
    seeds = set(df.seed)
    for s in strategies:
        seeds &= set(df[df.strategy == s].seed)
    df = df[df.seed.isin(seeds) & df.strategy.isin(strategies)]
    n = len(seeds)
    print(f'\n== {ddir.name}: {n} complete paired seeds ==')
    if n < 2:
        return
    summ = []
    for s in strategies:
        d = df[df.strategy == s].sort_values('seed')
        for m in METRICS:
            x = d[m].to_numpy(float)
            summ.append(dict(strategy=s, metric=m, n=n, mean=x.mean(), sd=x.std(ddof=1), ci95_t=tci(x),
                             cv_pct=100 * x.std(ddof=1) / x.mean() if x.mean() else float('nan'),
                             min=x.min(), max=x.max()))
    summ = pd.DataFrame(summ); summ.to_csv(ddir / f'summary{tag}.csv', index=False)
    pair = []
    for m in METRICS:
        block = []
        pairs = ([(a, b) for a in strategies for b in refs if a != b] if refs
                 else list(itertools.combinations(strategies, 2)))
        for a, b in pairs:
            x = df[df.strategy == a].sort_values('seed')[m].to_numpy(float)
            y = df[df.strategy == b].sort_values('seed')[m].to_numpy(float)
            d = x - y
            block.append(dict(metric=m, a=a, b=b, mean_diff=d.mean(), ci95_t=tci(d),
                              dz=d.mean() / d.std(ddof=1) if d.std(ddof=1) > 0 else float('nan'),
                              wins=int((d > 0).sum()), ties=int((d == 0).sum()), losses=int((d < 0).sum()),
                              p_perm=perm_p(d)))
        adj = holm(np.array([r['p_perm'] for r in block]))
        for r, q in zip(block, adj):
            r['p_holm'] = float(q)
        pair += block
    pair = pd.DataFrame(pair); pair.to_csv(ddir / f'paired{tag}.csv', index=False)
    show = summ[summ.metric.isin(['attacks_total', 'families_found', 'auc_norm', 'f1_test_final', 'ebc_final',
                                  'sec_selector', 'sec_total'])]
    print(show.pivot(index='strategy', columns='metric', values='mean').round(3).to_string())
    print('\nPaired comparisons with Holm-adjusted p < 0.05 (a - b):')
    sig = pair[pair.p_holm < 0.05][['metric', 'a', 'b', 'mean_diff', 'ci95_t', 'p_holm']]
    print(sig.round(4).to_string(index=False) if len(sig) else 'none')


# ----------------------------------------------------------------------------- driver
def run_dataset(name, args, sel):
    X, y, c = load_dataset(name, args)
    out = Path(args.out) / name
    out.mkdir(parents=True, exist_ok=True)
    K = int(y.max()) + 1
    groups = load_groups(name, args) if args.group_split else None
    gtime = load_group_times(args) if (args.group_split and args.group_split_mode == 'chrono') else None
    plan = None
    if args.holdout_file:
        import pandas as pd
        names = list(pd.factorize(pd.read_csv(getattr(args, 'modbus_csv', None) or MODBUS_WIN_CSV, usecols=['pcap'])['pcap'])[1])
        plan = [[names.index(g.strip()) for g in ln.split(',')] for ln in Path(args.holdout_file).read_text().split() if ln.strip()]
    if groups is not None and len(groups) != len(y):
        raise ValueError('group ids do not match rows (dedupe/cap change the rows; not supported with --group-split)')
    print(f'[{name}] rows={len(y)} features={X.shape[1]} classes={K} '
          f'counts={dict(zip(*[a.tolist() for a in np.unique(y, return_counts=True)]))}', flush=True)
    (out / 'settings.json').write_text(json.dumps(dict(
        dataset=name, runs=args.runs, seed0=args.seed, rounds=ROUNDS, batch=BATCH, seed_scans=SEED_SCANS,
        pca=PCA, abc=ABC, ga=GA, bams=BAMS, gamma=args.gamma, cost_mode=('constant' if args.constant_cost else args.cost_mode), beta=args.beta, lamb=args.lamb, test_frac=args.test_frac,
        test_max=args.test_max, confirm_m=args.confirm_m, cap_per_class=args.cap_per_class, dedupe=args.dedupe,
        pool_size=args.pool_size, attack_fraction=args.attack_fraction, seed_attacks=args.seed_attacks, group_split=args.group_split, group_split_mode=args.group_split_mode,
        strategies=list(args.strategies), note='strategies listed for the LAST invocation; see run_*.json files'), indent=2))
    t_start = time.time()
    for i in range(args.runs):
        seed = args.seed + i
        todo = [s for s in args.strategies if not (out / f'run_{s}_{seed}.json').exists()]
        if not todo:
            continue
        if groups is not None:
            pool, test = split_groups(y, groups, seed, args.test_frac, args.test_max, group_time=gtime,
                                      fixed=(plan[i % len(plan)] if plan else None))
        else:
            pool, test = split(y, seed, args.test_frac, args.test_max)
        pool, comp = make_pool(y, pool, args.pool_size, args.attack_fraction, np.random.default_rng(seed + 999),
                              balanced=getattr(args, 'pool_balanced', False))
        D = dict(Xp=X[pool], yp=y[pool], cp=c[pool], Xt=X[test], yt=y[test], K=K, comp=comp, pool_idx=np.asarray(pool))
        order = list(args.strategies)
        order = order[i % len(order):] + order[:i % len(order)]       # vary order to spread timing drift
        for s in [s for s in order if s in todo]:
            res = run_one(s, D, seed, args, sel)
            res['pool_composition'] = D['comp']
            (out / f'run_{s}_{seed}.json').write_text(json.dumps(res))
            print(f'[{name}] seed {seed} ({i + 1}/{args.runs}) {s:9s} attacks={res["attacks_total"]:4d} '
                  f'f1={res["f1_test_final"]:.3f} select={res["sec_selector"]:.2f}s '
                  f'elapsed={(time.time() - t_start) / 60:.1f} min', flush=True)
    summarize(out, list(args.strategies), args.refs, args.tag)


def self_test(args):
    import tempfile
    import v56.selectors as sel
    args.out = tempfile.mkdtemp(); args.runs = 2; args.seed = 7
    global ROUNDS, SEED_SCANS
    ROUNDS, SEED_SCANS = 3, 10
    run_dataset('synthetic', args, sel)
    files = sorted(Path(args.out, 'synthetic').glob('run_*.json'))
    assert len(files) == 2 * len(STRATS), len(files)
    a = [json.loads(f.read_text()) for f in files]
    assert all(r['curves']['labeled'][-1] == SEED_SCANS + ROUNDS * BATCH for r in a)
    again = args.runs
    run_dataset('synthetic', args, sel)                          # resume: nothing recomputed
    print('V56 SELF-TEST PASSED')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--datasets', nargs='+', default=['ciciov2024'])
    ap.add_argument('--strategies', nargs='+', default=list(STRATS))
    ap.add_argument('--refs', nargs='+', default=None,
                    help='compare every strategy only against these (default: all pairs)')
    ap.add_argument('--tag', default='', help='suffix for summary/paired csv names, e.g. _ablation')
    ap.add_argument('--runs', type=int, default=15)
    ap.add_argument('--seed', type=int, default=2026)
    ap.add_argument('--gamma', type=float, default=0.0)
    ap.add_argument('--constant-cost', action='store_true', help='window datasets: c_i = 1 (standard protocol)')
    ap.add_argument('--cost-mode', choices=['proxy', 'constant', 'synthetic'], default='proxy',
                    help='window datasets: proxy = packet count (legacy), constant = 1, synthetic = random 1/2/4 independent of label')
    ap.add_argument('--beta', type=float, default=0.15, help='uncertainty weight in the selection score')
    ap.add_argument('--lamb', type=float, default=0.0)
    ap.add_argument('--confirm-m', type=int, default=3)
    ap.add_argument('--test-frac', type=float, default=0.2)
    ap.add_argument('--test-max', type=int, default=20000)
    ap.add_argument('--cap-per-class', type=int, default=0, help='0 = no cap')
    ap.add_argument('--sample-per-class', type=int, default=5000, help='CICIoV2024 loader sampling')
    ap.add_argument('--dedupe', action='store_true',
                    help='one row per distinct feature vector; drop vectors with conflicting labels')
    ap.add_argument('--rounds', type=int, default=None)
    ap.add_argument('--batch', type=int, default=None)
    ap.add_argument('--seed-scans', type=int, default=None)
    ap.add_argument('--pool-size', type=int, default=0, help='candidate pool per seed; 0 = all non-test rows')
    ap.add_argument('--attack-fraction', type=float, default=None,
                    help='fraction of attacks in each seed pool (needs --pool-size); default = natural')
    ap.add_argument('--seed-attacks', type=int, default=0,
                    help='guarantee this many attack windows in the initial scan (0 = purely random, original behaviour)')
    ap.add_argument('--group-split', action='store_true',
                    help='leave-capture-out test set (modbuswin): whole captures are held out per seed')
    ap.add_argument('--group-split-mode', choices=['random', 'chrono'], default='random',
                    help="random: random captures held out per seed; chrono: the latest captures (by time) are the test set")
    ap.add_argument('--holdout-file', default=None, help='with --group-split: text file, one line per seed (cycled) of comma-separated group names to hold out')
    ap.add_argument('--multiclass', action='store_true', help='modbuswin: classes = benign + attack families (column cat)')
    ap.add_argument('--pool-balanced', action='store_true', help='pool with the same number of rows per class (needs --pool-size)')
    ap.add_argument('--modbus-csv', default=None, help='windows.csv path for the modbuswin dataset')
    ap.add_argument('--out', default='results/v56')
    ap.add_argument('--summarize-only', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args()
    for s_ in args.strategies + (args.refs or []):
        parse_strategy(s_)
    if args.self_test:
        return self_test(args)
    import v56.selectors as sel
    global ROUNDS, BATCH, SEED_SCANS
    ROUNDS, BATCH, SEED_SCANS = (args.rounds or ROUNDS, args.batch or BATCH, args.seed_scans or SEED_SCANS)
    for name in args.datasets:
        if args.summarize_only:
            summarize(Path(args.out) / name, list(args.strategies), args.refs, args.tag)
        else:
            run_dataset(name, args, sel)


if __name__ == '__main__':
    main()
