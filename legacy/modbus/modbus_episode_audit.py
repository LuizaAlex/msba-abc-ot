"""Read-only audit of CICModbus2023 attack logs: can they give labelled time intervals?

Run from the repository root:
    python3 modbus_episode_audit.py
Writes results/modbus_provenance_manifest/episodes.csv and episode_summary.csv, and prints
tables. It never modifies the dataset.
"""
import csv, re, sys
from pathlib import Path
import pandas as pd

RAW = Path(sys.argv[1] if len(sys.argv) > 1 else "datasets/CICModbus2023/raw")
OUT = Path("results/modbus_provenance_manifest")
INV = OUT / "pcap_inventory.csv"
GAP = 120.0   # seconds: brute-force request events closer than this belong to one span
OUT.mkdir(parents=True, exist_ok=True)

CATS = [("brute", "brute_force"), ("recon", "recon"), ("replay", "replay"), ("stack", "stacked_frames"),
        ("query", "query_flooding"), ("payload", "payload_injection"), ("length", "length_manipulation"),
        ("false data", "false_data_injection"), ("delay", "delay_response")]

def cat_of(text):
    t = text.lower()
    for k, v in CATS:
        if k in t:
            return v
    return "other"

def phase_of(text):
    t = text.lower()
    if "complete" in t:
        return "end"
    if t.startswith("starting"):
        return "start"
    return "event"

rows, bad = [], []
for f in sorted(RAW.rglob("*.csv"), key=str):
    if "log" not in str(f.relative_to(RAW)).lower():
        continue
    with open(f, newline="", encoding="utf-8", errors="ignore") as fh:
        for i, r in enumerate(csv.reader(fh)):
            if not r or r[0].strip().lower() == "timestamp":
                continue
            ts = pd.to_datetime(r[0].strip(), errors="coerce")
            if pd.isna(ts) or not (2022 <= ts.year <= 2023):
                bad.append((str(f), i, r[0]))
                continue
            if len(r) >= 4:
                ip, name, tid = r[1].strip(), r[2].strip(), r[3].strip()
            else:
                ip, name, tid = "", (r[1].strip() if len(r) > 1 else ""), ""
            rows.append(dict(file=str(f.relative_to(RAW)), ts=ts, ip=ip, name=name, tid=tid,
                             cat=cat_of(name), phase=phase_of(name)))
ev = pd.DataFrame(rows)
print(f"log rows parsed: {len(ev)} | unparsable timestamps: {len(bad)} (files: {sorted(set(b[0] for b in bad))[:5]})")

episodes, unmatched = [], []
for (file, ip, cat), g in ev.sort_values("ts").groupby(["file", "ip", "cat"]):
    if cat == "brute_force":
        t = g.ts.reset_index(drop=True)
        start = t[0]; last = t[0]; n = 1
        for x in t[1:]:
            if (x - last).total_seconds() > GAP:
                episodes.append(dict(file=file, ip=ip, cat=cat, start=start, end=last, n_events=n, kind="cluster"))
                start, n = x, 0
            last = x; n += 1
        episodes.append(dict(file=file, ip=ip, cat=cat, start=start, end=last, n_events=n, kind="cluster"))
        continue
    open_t = None
    for _, r in g.iterrows():
        if r.phase in ("start", "event"):
            if open_t is None:
                open_t = r.ts
        elif r.phase == "end":
            if open_t is None:
                unmatched.append((file, cat, "end_without_start"))
            else:
                episodes.append(dict(file=file, ip=ip, cat=cat, start=open_t, end=r.ts, n_events=1, kind="paired"))
                open_t = None
    if open_t is not None:
        unmatched.append((file, cat, "start_without_end"))

ep = pd.DataFrame(episodes)
ep["dur_s"] = (ep.end - ep.start).dt.total_seconds()
ep.to_csv(OUT / "episodes.csv", index=False)
print(f"episodes: {len(ep)} | unmatched markers: {len(unmatched)}")
summ = ep.groupby("cat").dur_s.agg(n="count", min="min", median="median", p90=lambda s: s.quantile(.9), max="max").round(1)
summ["captured_logfiles"] = ep.groupby("cat").file.nunique()
summ.to_csv(OUT / "episode_summary.csv")
print(summ.to_string())
print("unmatched by type:", pd.Series([f"{c}:{k}" for _, c, k in unmatched]).value_counts().to_dict())
print("log time range per top folder:")
print(ev.assign(top=ev.file.str.split("/").str[:2].str.join("/")).groupby("top").ts.agg(["min", "max", "count"]).to_string())

if INV.exists():
    inv = pd.read_csv(INV)
    inv = inv[inv.iloc[:, 0] != "File name"].drop_duplicates()
    inv.columns = ["file", "packets", "dur_s", "start", "end"]
    inv["start"] = pd.to_datetime(inv.start); inv["end"] = pd.to_datetime(inv.end)
    inv["dur_s"] = inv.dur_s.astype(float)
    inv["group"] = inv.file.str.extract(r"raw/(attack/[^/]+|benign)")[0]
    merged = []
    for a, b in ep[["start", "end"]].sort_values("start").itertuples(index=False):
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    def overlap(s, e):
        s, e = pd.Timestamp(s), pd.Timestamp(e)
        return sum(max(0.0, (min(b, e) - max(a, s)).total_seconds()) for a, b in merged)
    inv["episode_s_any_device"] = [overlap(s, e) for s, e in zip(inv.start, inv.end)]
    g = inv.groupby("group").agg(pcaps=("file", "count"), hours=("dur_s", lambda s: s.sum() / 3600),
                                 episode_hours=("episode_s_any_device", lambda s: s.sum() / 3600))
    g["share_in_episode"] = (g.episode_hours / g.hours).round(3)
    print("\nPCAP time versus logged episodes (any device; coarse upper bound, assumes equal clocks):")
    print(g.round(1).to_string())
    inv.to_csv(OUT / "pcap_vs_episodes.csv", index=False)
else:
    print("pcap_inventory.csv not found; skipping PCAP overlap")
