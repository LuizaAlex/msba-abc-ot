# optimizers/abc_selector.py
# Scope: the batch fitness F(S) = sum_i (alpha*s_i + beta*u_i - gamma*c_i) - lambda*R(S) used by ABC, GA and MSBA-ABC, with its helpers
# (mean pairwise cosine redundancy R(S); optional forensic terms kappa and eta, switched off in all reported runs).
# The ABC, GA and MSBA-ABC selectors themselves are in v56/selectors.py.
import numpy as np


def redundancy_penalty(indices: np.ndarray, X_norm_or_gram) -> float:
    """
    Average pairwise similarity inside the batch (off-diagonal of cosine-sim matrix).
    Accepts:
      - X_norm_or_gram = None -> returns 0.0
      - X_norm_or_gram = X_norm with shape (N, D)
      - X_norm_or_gram = Gram matrix with shape (N, N) (NOT recommended for large N)
    """
    if X_norm_or_gram is None:
        return 0.0

    if indices is None or len(indices) <= 1:
        return 0.0

    # If it's an NxN square matrix, treat it as a precomputed Gram matrix
    if getattr(X_norm_or_gram, "ndim", 0) == 2 and X_norm_or_gram.shape[0] == X_norm_or_gram.shape[1]:
        sim = X_norm_or_gram[np.ix_(indices, indices)]
    else:
        M = X_norm_or_gram[indices]
        sim = M @ M.T

    off_diag = sim.sum() - np.trace(sim)
    denom = (len(indices) * (len(indices) - 1))
    return float(off_diag / denom) if denom > 0 else 0.0

def expected_new_class_gain(
    indices: np.ndarray,
    proba: np.ndarray,
    unseen_class_ids: list[int],
) -> float:
    """
    Batch-level reward for discovering *new* attack classes.

    For each unseen class k, reward the probability that the batch contains
    at least one sample of class k:

        gain_k = 1 - Π_{i in batch} (1 - P(y=k | x_i))

    Summing over unseen classes encourages *coverage* of multiple families.
    """
    if proba is None or unseen_class_ids is None or len(unseen_class_ids) == 0:
        return 0.0

    P = proba[indices][:, unseen_class_ids]   # (B, |unseen|)
    P = np.clip(P, 0.0, 1.0)                  # numeric safety

    prod = np.prod(1.0 - P, axis=0)           # Π(1-p)
    gain = 1.0 - prod                         # 1 - Π(1-p)
    return float(np.sum(gain))


def class_redundancy_penalty(indices: np.ndarray, proba: np.ndarray) -> float:
    """
    Optional redundancy penalty in *class-probability* space.

    If selected samples have very similar probability vectors, batches can
    collapse onto one likely class. We penalize average cosine similarity.
    """
    if proba is None or len(indices) <= 1:
        return 0.0

    M = proba[indices]
    M = M / (np.linalg.norm(M, axis=1, keepdims=True) + 1e-9)
    sim = M @ M.T
    off_diag = sim.sum() - np.trace(sim)
    return float(off_diag / (len(indices) * (len(indices) - 1)))

def fitness(
    indices: np.ndarray,
    p: np.ndarray,
    u: np.ndarray,
    cost: np.ndarray,
    X_norm: np.ndarray,
    alpha: float,
    beta: float,
    gamma: float,
    lamb: float,
    proba: np.ndarray | None = None,
    unseen_class_ids: list[int] | None = None,
    kappa: float = 0.0,
    eta: float = 0.0
) -> float:

    red = 0.0
    if lamb != 0.0 and X_norm is not None:
        red = redundancy_penalty(indices, X_norm)

    base = (
        alpha * p[indices].sum()
        + beta * u[indices].sum()
        - gamma * cost[indices].sum()
        - lamb * red
    )

    if kappa != 0.0:
        base += kappa * expected_new_class_gain(indices, proba, unseen_class_ids or [])

    if eta != 0.0:
        base -= eta * class_redundancy_penalty(indices, proba)

    return float(base)
