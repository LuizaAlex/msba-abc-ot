#!/usr/bin/env python3
"""Second audit of CIC-IEC61850 SV CSVs: time format, stream rate, attack episodes,
and per-label differences in simple header fields.

usage: python3 iec61850_sv_structure.py /path/to/datasets/CIC-IEC61850
Terminal output only.
"""
import sys
from pathlib import Path
import numpy as np
import pandas as pd

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
files = sorted(p for p in root.rglob("*.csv")
               if "SV" in p.relative_to(root).parts or p.name.startswith("SV_"))
if not files:
    sys.exit("no SV csv files found under " + str(root))

USE = ["packet_index", "timestamp", "stream_id", "frame_length", "smpCnt", "confRev",
       "smpSynch", "I_a", "V_a", "label"]

def to_seconds(s):
    num = pd.to_numeric(s, errors="coerce")
    if num.notna().mean() > 0.99:
        return num.astype(float), "numeric"
    dt = pd.to_datetime(s, errors="coerce", utc=True)
    return (dt.astype("int64") / 1e9).where(dt.notna()), "datetime-string"

for f in files:
    rel = str(f.relative_to(root))
    hdr = pd.read_csv(f, nrows=0).columns
    d = pd.read_csv(f, usecols=[c for c in USE if c in hdr], low_memory=False)
    print("=" * 78)
    print(rel, "rows:", len(d))
    t, kind = to_seconds(d["timestamp"])
    print("timestamp type:", kind, "| first:", d["timestamp"].iloc[0], "| last:", d["timestamp"].iloc[-1])
    d["t"] = t
    print("time span (s):", round(float(d.t.max() - d.t.min()), 2),
          "| sorted by time:", bool(d.t.is_monotonic_increasing))
    if "stream_id" in d:
        print("stream_id values:", d.stream_id.value_counts().to_dict())
    attack = d.label != "benign"
    cls = [c for c in d.label.unique() if c != "benign"][0]

    # packet rate per stream
    if "stream_id" in d:
        for sid, g in list(d.groupby("stream_id"))[:2]:
            dt = np.diff(g.t.values)
            dt = dt[dt > 0]
            if len(dt):
                print(f"  stream {sid}: median gap {np.median(dt)*1e6:.0f} us (~{1/np.median(dt):.0f} pkt/s)")

    # episodes: contiguous runs of non-benign in file order
    a = attack.values.astype(np.int8)
    edges = np.flatnonzero(np.diff(np.r_[0, a, 0]))
    starts, ends = edges[::2], edges[1::2] - 1
    if len(starts):
        dur = d.t.values[ends] - d.t.values[starts]
        print(f"  {cls}: {len(starts)} contiguous runs in file order | duration s: "
              f"median {np.median(dur):.2f}, min {dur.min():.2f}, max {dur.max():.2f} | "
              f"packets per run median {int(np.median(ends - starts + 1))}")
        # attack share per 10 s of capture
        bins = ((d.t - d.t.min()) // 10).astype(int)
        share = attack.groupby(bins).mean()
        print("  attack share per 10 s bin: min %.2f max %.2f | bins with any attack: %d of %d" %
              (share.min(), share.max(), int((share > 0).sum()), len(share)))
    # header-level differences by label
    for c in ("frame_length", "confRev", "smpSynch"):
        if c in d:
            tab = pd.crosstab(d[c], d.label)
            if len(tab) <= 12:
                print(f"  {c} by label:\n" + tab.to_string().replace("\n", "\n    "))
            else:
                print(f"  {c}: {d[c].nunique()} distinct values")
    for c in ("I_a", "V_a"):
        if c in d:
            g = d.groupby("label")[c].agg(["mean", "std", "min", "max"]).round(3)
            print(f"  {c} by label:\n    " + g.to_string().replace("\n", "\n    "))
    if "smpCnt" in d and "stream_id" in d:
        dup = d.duplicated(subset=["stream_id", "smpCnt", "t"], keep=False)
        print("  rows sharing (stream, smpCnt, time):", int(dup.sum()))
