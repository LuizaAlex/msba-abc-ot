"""V56 selectors: ABC, GA and BAMS-ABC with the SAME search logic as the originals, plus fixes.

What changed (and only this):
  1. SPEED. Neighbour/mutation steps no longer build a Python list of every unused candidate
     (O(N) per step). They draw a random unused position instead. Same distribution, different
     random stream, so results differ slightly from older runs. BAMS no longer rebuilds
     O(N) lists/dicts per call either.
  2. ABC returned the best solution seen at the START of each iteration, losing the last
     iteration's improvements. The final food sources are now re-evaluated.
  3. X_norm indexing. When lamb > 0 the redundancy penalty indexed the full N x D matrix with
     positions inside the candidate pool (wrong rows). X_norm is now sliced to the pool first.
Nothing else is altered: the BAMS stages, quotas and fitness function are unchanged.
fitness() is imported from the original optimizers.abc_selector.
"""
from __future__ import annotations
import numpy as np
from optimizers.abc_selector import fitness


def _draw_unused(rng, n, used):
    if len(used) >= n:
        raise ValueError("no unused candidate")
    while True:
        g = int(rng.integers(n))
        if g not in used:
            return g


def abc_select_batch(avail, X_norm, p, u, cost, B, rng, colony_size, iters, limit,
                     alpha, beta, gamma, lamb, proba=None, unseen_class_ids=None,
                     kappa=0.0, eta=0.0, init_foods=None):
    if init_foods:
        raise NotImplementedError("warm start is not used in V56")
    if len(avail) <= B:
        return np.asarray(avail)
    avail = np.asarray(avail)
    n = len(avail)
    if X_norm is not None and lamb != 0.0:
        X_norm = X_norm[avail]            # fix 3: align rows with pool positions
    else:
        X_norm = None
    pool = np.arange(n, dtype=int)

    def fit(b):
        return fitness(b, p, u, cost, X_norm, alpha, beta, gamma, lamb, proba=proba,
                       unseen_class_ids=unseen_class_ids, kappa=kappa, eta=eta)

    def random_batch():
        return rng.choice(pool, size=B, replace=False)

    def neighbor(b):
        c = b.copy()
        pos = int(rng.integers(0, B))
        c[pos] = _draw_unused(rng, n, set(c.tolist()))   # fix 1: O(1) instead of O(N)
        return c

    foods = [random_batch() for _ in range(colony_size)]
    trials = np.zeros(colony_size, dtype=int)
    best, best_fit = foods[0].copy(), -np.inf

    for _ in range(iters):
        fits = np.array([fit(f) for f in foods])
        j = int(np.argmax(fits))
        if fits[j] > best_fit:
            best_fit, best = float(fits[j]), foods[j].copy()
        for i in range(colony_size):                      # employed bees
            cand = neighbor(foods[i]); cf = fit(cand)
            if cf > fits[i]:
                foods[i], fits[i], trials[i] = cand, cf, 0
            else:
                trials[i] += 1
        probs = fits - fits.min() + 1e-9                  # onlooker bees
        probs = probs / probs.sum()
        for _ in range(colony_size):
            i = int(rng.choice(colony_size, p=probs))
            cand = neighbor(foods[i]); cf = fit(cand)
            if cf > fits[i]:
                foods[i], fits[i], trials[i] = cand, cf, 0
            else:
                trials[i] += 1
        for i in range(colony_size):                      # scouts
            if trials[i] >= limit:
                foods[i], trials[i] = random_batch(), 0

    for f in foods:                                       # fix 2: last iteration
        v = fit(f)
        if v > best_fit:
            best_fit, best = float(v), f.copy()
    return avail[best]


def ga_select_batch(avail, X_norm, p, u, cost, B, rng, pop_size=40, generations=40,
                    elite_frac=0.2, tournament_k=3, mutation_rate=0.2, mutation_swaps=2,
                    alpha=1.0, beta=0.35, gamma=0.2, lamb=0.5):
    avail = np.asarray(avail, dtype=int)
    n = len(avail)
    if n == 0:
        return np.array([], dtype=int)
    if n <= B:
        return avail[:B].astype(int)
    B = min(int(B), n)
    if X_norm is not None and lamb != 0.0:
        X_norm = X_norm[avail]
    else:
        X_norm = None
    pool = np.arange(n, dtype=int)

    def fit(ind):
        return fitness(ind, p, u, cost, X_norm, alpha, beta, gamma, lamb)

    def tournament(pop, fits):
        idx = rng.choice(len(pop), size=min(tournament_k, len(pop)), replace=False)
        return pop[idx[np.argmax(fits[idx])]]

    def crossover(p1, p2):
        child = list(rng.choice(p1, size=B // 2, replace=False))
        for g in rng.permutation(p2):
            if int(g) not in child:
                child.append(int(g))
            if len(child) == B:
                break
        used = set(int(c) for c in child)
        while len(child) < B:
            g = _draw_unused(rng, n, used)
            child.append(g); used.add(g)
        return np.array(child, dtype=int)

    def mutate(ind):
        if rng.random() > mutation_rate:
            return ind
        ind = ind.copy(); used = set(ind.tolist())
        for _ in range(mutation_swaps):
            pos = int(rng.integers(0, B))
            g = _draw_unused(rng, n, used)
            used.remove(int(ind[pos])); ind[pos] = g; used.add(g)
        return ind

    population = [rng.choice(pool, size=B, replace=False) for _ in range(pop_size)]
    elite_n = max(1, int(pop_size * elite_frac))
    best, best_fit = population[0], -np.inf
    for _ in range(generations):
        fits = np.array([fit(i) for i in population], dtype=float)
        ib = int(np.argmax(fits))
        if fits[ib] > best_fit:
            best_fit, best = float(fits[ib]), population[ib].copy()
        new_pop = [population[i].copy() for i in np.argsort(-fits)[:elite_n]]
        while len(new_pop) < pop_size:
            new_pop.append(mutate(crossover(tournament(population, fits), tournament(population, fits))))
        population = new_pop
    return avail[best]


def bams_abc_select_batch(avail, X_norm, p, u, cost, proba, observed_y, benign_class_id, B, rng,
                          rho_g=0.30, rho_f=0.30, colony_size=25, iters=15, limit=10,
                          alpha=1.0, beta=0.15, gamma=0.0, lamb=0.1):
    """Same stages as optimizers.bams_abc_selector (greedy anchors, forensic anchors, ABC fill)."""
    avail = np.asarray(avail, dtype=int)
    n = len(avail)
    if n == 0:
        return np.array([], dtype=int)
    if n <= B:
        return avail[:B].astype(int)
    if len(p) != n or len(u) != n or len(cost) != n:
        raise ValueError("p/u/cost must be aligned to avail")
    B = int(B)
    rho_g = float(max(0.0, min(1.0, rho_g)))
    rho_f = float(max(0.0, min(1.0 - rho_g, rho_f)))
    Bg = min(int(np.ceil(rho_g * B)), B)
    Bf = min(int(np.ceil(rho_f * B)), B - Bg)
    if proba is None or proba.ndim != 2 or proba.shape[1] <= 2:
        Bf = 0                                    # binary: forensic budget goes to ABC

    chosen, free = [], np.ones(n, dtype=bool)

    if Bg > 0:                                    # 1) greedy anchors
        scores = np.asarray(p, dtype=float)
        top = np.argsort(-scores) if Bg >= n else np.argpartition(-scores, Bg - 1)[:Bg]
        top = top[np.argsort(-scores[top])]
        for pos in top:
            chosen.append(int(pos)); free[int(pos)] = False
    remaining = np.flatnonzero(free)

    if Bf > 0 and proba is not None and proba.shape[1] > 2 and len(remaining) > 0:   # 2) forensic
        K = int(proba.shape[1])
        y = np.asarray(observed_y, dtype=int)
        attack_classes = [k for k in range(K) if k != int(benign_class_id)]
        observed = {k: int(np.sum(y == k)) for k in attack_classes}
        allocated = {k: 0 for k in attack_classes}
        picked = 0
        while picked < Bf and len(remaining) > 0:
            eligible = [k for k in attack_classes if float(np.max(proba[remaining, k])) > 1e-12]
            if not eligible:
                break
            target = min(eligible, key=lambda k: (observed[k] + allocated[k],
                                                  -float(np.max(proba[remaining, k])), k))
            sel = int(remaining[int(np.argmax(proba[remaining, target]))])
            chosen.append(sel); free[sel] = False
            allocated[target] += 1; picked += 1
            remaining = np.flatnonzero(free)

    Ba = B - len(chosen)                          # unfilled forensic slots go to ABC
    if Ba > 0 and len(remaining) > 0:             # 3) ABC fill
        rem_global = avail[remaining]
        got = abc_select_batch(rem_global, X_norm, p[remaining], u[remaining], cost[remaining],
                               min(Ba, len(rem_global)), rng, colony_size, iters, limit,
                               alpha, beta, gamma, lamb,
                               proba=proba[remaining] if proba is not None else None)
        order = np.argsort(rem_global)
        idx = np.searchsorted(rem_global[order], np.asarray(got, dtype=int).ravel())
        for pos in remaining[order[idx]]:
            if free[int(pos)]:
                chosen.append(int(pos)); free[int(pos)] = False

    if len(chosen) < B:                           # safety fill (should not happen)
        left = np.flatnonzero(free)
        if len(left) > 0:
            for pos in rng.choice(left, size=min(B - len(chosen), len(left)), replace=False):
                chosen.append(int(pos))
    return avail[np.array(chosen[:B], dtype=int)]
