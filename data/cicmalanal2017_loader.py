# data/cicmalanal2017_loader.py
# Scope: LEGACY loader for a pre-processed CICMalAnal2017 CSV (data/cicmalanal2017_preprocess.py), used only by
# `run_v56 --datasets cicmalanal2017`. The reported results use cicmal/cicmal_windows.py + `--datasets modbuswin --modbus-csv`.
from pathlib import Path
import numpy as np
import pandas as pd

def load_cicmalanal2017(processed_csv: str):
    path = Path(processed_csv).expanduser().resolve()
    if not path.exists():
        raise FileNotFoundError(f"Processed CSV not found: {path}")

    df = pd.read_csv(path)
    y = df["label"].astype(int).to_numpy()
    X = df.drop(columns=["label"]).to_numpy(dtype=np.float32)

    # cost constant
    cost = np.ones(len(y), dtype=np.float32)
    return X, y, cost