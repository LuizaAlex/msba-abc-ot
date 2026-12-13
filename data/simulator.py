# data/simulator.py
# Scope: the World container used by v56/run_v56.py: features X, hidden labels y, inspection costs, and the scanned mask.
# scan(indices) marks items as inspected and is the only way labels are revealed.
from dataclasses import dataclass
import numpy as np

@dataclass
class World:
    """
    A simulated network environment.

    - X: per-node feature vectors (what your model sees)
    - y: ground truth vulnerability labels (unknown in real life; known here for evaluation)
    - cost: scan cost per node (time/packets proxy)
    - scanned: tracks which nodes you already scanned
    """
    X: np.ndarray
    y: np.ndarray
    cost: np.ndarray
    scanned: np.ndarray

    def available_indices(self) -> np.ndarray:
        """Return indices of nodes that haven't been scanned yet."""
        return np.where(~self.scanned)[0]

    def scan(self, indices: np.ndarray):
        """
        Simulate scanning:
        - marks nodes as scanned
        - reveals the label (vulnerable or not)
        - returns labels and cost
        """
        self.scanned[indices] = True
        return self.y[indices], self.cost[indices]
