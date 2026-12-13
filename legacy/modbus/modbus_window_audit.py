"""Read-only audit v2 of CICModbus2023: how many labelled 10 s windows could we build?

Logs are treated as POINT EVENTS (each row is a logged attack action). The first audit
showed most start/complete pairs are 0 s apart, so they are not long episodes.
Run from the repository root after modbus_episode_audit.py (needs pcap_inventory.csv):
    python3 modbus_window_audit.py [raw_dir] [window_s] [guard_s]
"""
import csv, sys
from pathlib import Path
import numpy as np
import pandas as pd

RAW = Path(sys.argv[1] if len(sys.argv) > 1 else "datasets/CICModbus2023/raw")
W = float(sys.argv[2]) if len(sys.argv) > 2 else 10.0
GUARD = float(sys.argv[3]) if len(sys.argv) > 3 else 30.0
OUT = Path("results/modbus_provenance_manifest")
CATS = [("brute", "brute_force"), ("recon", "recon"), ("replay", "replay"), ("stack", "stacked_frames"),
        ("query", "query_flooding"), ("payload", "payload_injection"), ("length", "length_manipulation"),
        ("false data", "false_data_injection"), ("delay", "delay_response"), ("baseline", "baseline_marker")]

def cat_of(t):
    t = t.lower()
    return next((v for k, v in CATS if k in t), "other")

rows = []
for f in sorted(RAW.rglob("*.csv"), key=str):
    if "log" not in str(f.relative_to(RAW)).lower():
        continue
    with open(f, newline="", encoding="utf-8", errors="ignore") as fh:
        for r in csv.reader(fh):
            if not r or r[0].strip().lower() == "timestamp":
                continue
            ts = pd.to_datetime(r[0].strip(), errors="coerce")
            if pd.isna(ts) or not (2022 <= ts.year <= 2023):
                continue
            name = r[2] if len(r) >= 4 else (r[1] if len(r) > 1 else "")
            rows.append((ts, cat_of(name), "external" if "external" in str(f) else
                         "ied" if "compromised-ied" in str(f) else "scada"))
ev = pd.DataFrame(rows, columns=["ts", "cat", "src"])
ev = ev[~ev.cat.isin(["other", "baseline_marker"])].sort_values("ts").reset_index(drop=True)
ev["t"] = (ev.ts - pd.Timestamp("2022-01-01")).dt.total_seconds()
print(f"point events: {len(ev)}")

print("\nBursts (events closer than 60 s) per attack type:")
b = []
for c, g in ev.groupby("cat"):
    t = g.t.to_numpy()
    new = np.r_[True, np.diff(t) > 60]
    bid = np.cumsum(new)
    d = pd.DataFrame({"b": bid, "t": t}).groupby("b").t.agg(["min", "max", "count"])
    b.append(dict(cat=c, events=len(t), bursts=len(d), events_per_burst_median=float(d["count"].median()),
                  burst_len_s_median=float((d["max"] - d["min"]).median()),
                  burst_len_s_p90=float((d["max"] - d["min"]).quantile(.9))))
print(pd.DataFrame(b).round(1).to_string(index=False))

inv = pd.read_csv(OUT / "pcap_inventory.csv")
inv = inv[inv.iloc[:, 0] != "File name"].drop_duplicates()
inv.columns = ["file", "packets", "dur_s", "start", "end"]
inv["group"] = inv.file.str.extract(r"raw/(attack/[^/]+|benign)")[0]
T0 = pd.Timestamp("2022-01-01")
allt = ev.t.to_numpy()
tot = []
for r in inv.itertuples():
    s = (pd.Timestamp(r.start) - T0).total_seconds(); e = (pd.Timestamp(r.end) - T0).total_seconds()
    starts = np.arange(s, e - W, W)
    if len(starts) == 0:
        continue
    lo = np.searchsorted(allt, starts); hi = np.searchsorted(allt, starts + W)
    pos = (hi - lo) > 0
    glo = np.searchsorted(allt, starts - GUARD); ghi = np.searchsorted(allt, starts + W + GUARD)
    clean = (ghi - glo) == 0
    tot.append(dict(group=r.group, file=r.file, windows=len(starts), positive=int(pos.sum()), clean_negative=int(clean.sum())))
t = pd.DataFrame(tot)
t.to_csv(OUT / "window_counts_per_pcap.csv", index=False)
print(f"\nWindows of {W:.0f} s, clean negative = no logged event within +/-{GUARD:.0f} s "
      "(time overlap with ANY device's logs; clocks assumed equal):")
g = t.groupby("group")[["windows", "positive", "clean_negative"]].sum()
g["pcaps_with_positive"] = t[t.positive > 0].groupby("group").file.count()
g["pcaps_with_clean_neg"] = t[t.clean_negative > 0].groupby("group").file.count()
print(g.fillna(0).astype(int).to_string())
both = t[(t.positive > 0) & (t.clean_negative > 0) & t.group.str.startswith("attack")]
print(f"\nattack captures holding BOTH positive and clean-negative windows: {len(both)} of "
      f"{(t.group.str.startswith('attack')).sum()}")
print("positive windows in those captures:", int(both.positive.sum()), "| clean negatives:", int(both.clean_negative.sum()))

print("\nPositive windows by attack type (any capture):")
ct = {}
for c, gg in ev.groupby("cat"):
    ct[c] = len(np.unique((gg.t.to_numpy() // W).astype(np.int64)))
print(pd.Series(ct).sort_values(ascending=False).to_string())
