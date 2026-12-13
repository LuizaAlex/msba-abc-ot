# data/dohbrw2020_loader.py
# Scope: LEGACY loader for a pre-processed DoHBrw-2020 CSV (data/dohbrw2020_preprocess.py), used only by `run_v56 --datasets dohbrw2020`.
# The reported results use doh/doh_build.py + `--datasets modbuswin --modbus-csv`.
from pathlib import Path
import numpy as np
import pandas as pd

def load_dohbrw2020(processed_csv: str):
    path = Path(processed_csv).expanduser().resolve()
    if not path.exists():
        raise FileNotFoundError(f"Processed CSV not found: {path}")

    df = pd.read_csv(path)
    if "label" not in df.columns:
        raise ValueError("Expected column 'label' in processed dataset.")

    y = df["label"].astype(int).to_numpy()
    X = df.drop(columns=["label"]).to_numpy(dtype=np.float32)


    cost = np.ones(len(y), dtype=np.float32)
    return X, y, cost