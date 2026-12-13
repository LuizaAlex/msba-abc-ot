# data/world_factory.py
# Scope: wraps the arrays (X, y, cost) of a benchmark into a World object for v56/run_v56.py (labels stay hidden until a batch is selected).
import numpy as np
from data.simulator import World

def make_world_from_arrays(X: np.ndarray, y: np.ndarray, cost: np.ndarray) -> World:
    scanned = np.zeros(len(y), dtype=bool)
    return World(X=X, y=y, cost=cost, scanned=scanned)
