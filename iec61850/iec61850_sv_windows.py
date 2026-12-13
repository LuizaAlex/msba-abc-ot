#!/usr/bin/env python3
"""Build a window benchmark from the CIC-IEC61850 SV CSV files.

usage:
  python3 iec61850_sv_windows.py /path/to/datasets/CIC-IEC61850 [--window 0.1] [--block 10]
         [--min-attack-pkts 1] [--drop-synch] [--no-probe] [--out results/iec61850_windows]

Window = one stream (stream_id) x `window` seconds. Features are computed from sequence behaviour
(inter-arrival times, smpCnt steps, value discontinuities); NO addresses, stream ids, confRev,
frame length or absolute timestamps are used as features.
Label = 1 if the window holds >= min-attack-pkts attack packets. 'event' and 'benign' windows are 0.
Group ('pcap' column) = capture file + `block`-second block, for block-wise held-out splitting.

Writes   <out>/windows.csv       columns: pcap, w, label, cat, n_req, <features>   (runner-compatible)
         <out>/windows_meta.csv  file, stream, widx, attack_frac, n_att, n_evt     (not used by the runner)
"""
import argparse
from pathlib import Path
import numpy as np
import pandas as pd

ap = argparse.ArgumentParser()
ap.add_argument("root")
ap.add_argument("--window", type=float, default=0.1)
ap.add_argument("--block", type=float, default=10.0)
ap.add_argument("--min-attack-pkts", type=int, default=1)
ap.add_argument("--drop-synch", action="store_true", help="drop the smpSynch feature (trivial for FDI-smpSynch)")
ap.add_argument("--no-probe", action="store_true")
ap.add_argument("--out", default="results/iec61850_windows")
a = ap.parse_args()

root = Path(a.root)
files = sorted(p for p in root.rglob("*.csv") if "SV" in p.relative_to(root).parts or p.name.startswith("SV_"))
if not files:
    raise SystemExit("no SV csv files found under " + str(root))
CH = ["I_a", "I_b", "I_c", "V_a", "V_b", "V_c"]
USE = ["timestamp", "stream_id", "smpCnt", "smpSynch", "label"] + CH

def secs(s):
    num = pd.to_numeric(s, errors="coerce")
    if num.notna().mean() > 0.99:
        return num.astype(float)
    return (pd.to_datetime(s, errors="coerce", utc=True) - pd.Timestamp("1970-01-01", tz="UTC")).dt.total_seconds()

rows, metas = [], []
for f in files:
    d = pd.read_csv(f, usecols=lambda c: c in USE, low_memory=False)
    d["t"] = secs(d["timestamp"])
    d = d.dropna(subset=["t"]).sort_values("t", kind="stable").reset_index(drop=True)
    t0 = d.t.min()
    d["widx"] = ((d.t - t0) // a.window).astype(np.int64)
    M = int(d.smpCnt.max()) + 1
    g = d.groupby("stream_id", sort=False)
    d["dt"] = g.t.diff()
    st = g.smpCnt.diff()
    d["dup"] = (st == 0).astype(np.int8)
    d["back"] = ((st < 0) & (st > -M / 2)).astype(np.int8)
    d["jump"] = (st > 1).astype(np.int8)
    for c in CH:
        d["d_" + c] = g[c].diff().abs()
    d["synch_off"] = (d.smpSynch != 2).astype(np.int8)
    d["is_att"] = d.label.astype(str).str.startswith("Attack").astype(np.int8)
    d["is_evt"] = (d.label == "event").astype(np.int8)
    d["abs_Ia"] = d.I_a.abs()
    d["abs_Va"] = d.V_a.abs()
    agg = {"t": "size", "dt": ["mean", "std", "min", "max"], "dup": "mean", "back": "mean", "jump": "mean",
           "synch_off": "mean", "abs_Ia": "max", "abs_Va": "max", "is_att": "sum", "is_evt": "sum"}
    for c in CH:
        agg[c] = "std"
        agg["d_" + c] = "mean"
    w = d.groupby(["stream_id", "widx"], sort=True).agg(agg)
    w.columns = ["_".join(col) if col[1] not in ("size",) else "n_req" for col in w.columns.to_flat_index()]
    w = w.reset_index()
    # rename
    ren = {"dt_mean": "dt_mean", "dt_std": "dt_std", "dt_min": "dt_min", "dt_max": "dt_max",
           "dup_mean": "dup_frac", "back_mean": "back_frac", "jump_mean": "jump_frac",
           "synch_off_mean": "synch_off_frac", "abs_Ia_max": "Ia_maxabs", "abs_Va_max": "Va_maxabs",
           "is_att_sum": "n_att", "is_evt_sum": "n_evt"}
    for c in CH:
        ren[c + "_std"] = c + "_std"
        ren["d_" + c + "_mean"] = c + "_mad"
    w = w.rename(columns=ren)
    w = w[w.n_req >= 5]                              # drop nearly-empty edge windows
    w["dt_cv"] = w.dt_std / w.dt_mean.replace(0, np.nan)
    w = w.fillna(0.0)
    keep = (w.n_att == 0) | (w.n_att >= a.min_attack_pkts)
    w = w[keep].copy()
    w["label"] = (w.n_att >= a.min_attack_pkts).astype(int)
    lab_att = d.loc[d.is_att == 1, "label"]
    att_name = lab_att.iloc[0] if len(lab_att) else None
    w["cat"] = np.where(w.label == 1, att_name, np.where(w.n_evt > 0, "event", "benign"))
    w["attack_frac"] = w.n_att / w.n_req
    tw = t0 + w.widx * a.window
    w["w"] = tw
    stem = f.stem
    w["pcap"] = [f"{stem}|b{int(x)}" for x in ((tw - t0) // a.block)]
    w["file"] = stem
    metas.append(w[["file", "stream_id", "widx", "attack_frac", "n_att", "n_evt"]].rename(columns={"stream_id": "stream"}))
    rows.append(w)
    print(f"{f.name}: {len(w)} windows, positives {int(w.label.sum())}", flush=True)

W = pd.concat(rows, ignore_index=True)
meta = pd.concat(metas, ignore_index=True)
feat_cols = ["n_req", "dt_mean", "dt_std", "dt_min", "dt_max", "dt_cv", "dup_frac", "back_frac", "jump_frac",
             "Ia_maxabs", "Va_maxabs"] + [c + s for c in CH for s in ("_std", "_mad")]
if not a.drop_synch:
    feat_cols.append("synch_off_frac")
out = Path(a.out)
out.mkdir(parents=True, exist_ok=True)
W[["pcap", "w", "label", "cat"] + feat_cols].to_csv(out / "windows.csv", index=False)
meta.to_csv(out / "windows_meta.csv", index=False)

print("\n==== SUMMARY ====")
print("windows:", len(W), "| positives:", int(W.label.sum()), f"({100 * W.label.mean():.1f}%)", "| features:", len(feat_cols) - 1, "(+n_req)")
print(W.groupby("cat").agg(windows=("label", "size")).to_string())
blk = W.groupby("pcap").label.max()
print("blocks:", len(blk), "| blocks with an attack window:", int(blk.sum()))
print(W[W.label == 1].groupby("cat").pcap.nunique().rename("attack blocks").to_string())

# episodes: consecutive positive windows per (file, stream) with gaps <= 5 windows merged
ep = {}
for (fl, sid), g in W.assign(stream=meta.stream.values).groupby(["file", "stream"]):
    idx = np.sort(((g.w.values[g.label.values == 1] - g.w.min()) // a.window).astype(int))
    if len(idx):
        n_ep = 1 + int((np.diff(idx) > 5).sum())
        ep[fl] = max(ep.get(fl, 0), n_ep)
print("attack episodes per file (gap > 5 windows starts a new one):", ep)

from sklearn.metrics import roc_auc_score
print("\n==== single-feature separability, attack (1) vs everything else (0) ====")
y = W.label.values
res = []
for c in feat_cols:
    v = W[c].values
    if np.nanstd(v) > 0:
        res.append((max(roc_auc_score(y, v), 1 - roc_auc_score(y, v)), c))
for auc, c in sorted(res, reverse=True)[:10]:
    print(f"  {c:16s} AUC {auc:.3f}")

if not a.no_probe:
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import GroupKFold
    print("\n==== capture-identity probe on BENIGN windows (can a model name the file?) ====")
    B = W[W.cat == "benign"]
    if len(B) > 8000:
        B = B.sample(8000, random_state=0)
    Xb = B[feat_cols].values
    yb = pd.factorize(B.file)[0]
    pred = np.zeros(len(B), int)
    for tr, te in GroupKFold(n_splits=4).split(Xb, yb, groups=B.pcap.values):
        m = RandomForestClassifier(150, n_jobs=-1, random_state=0).fit(Xb[tr], yb[tr])
        pred[te] = m.predict(Xb[te])
    print(f"  files: {B.file.nunique()} | accuracy {np.mean(pred == yb):.3f} | chance ~{1 / B.file.nunique():.3f}")
    print("  (held-out blocks; high accuracy means benign traffic differs between captures)")
