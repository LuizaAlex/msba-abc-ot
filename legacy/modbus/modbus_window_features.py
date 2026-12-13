"""Build a window-level, log-labelled Modbus benchmark from CICModbus2023 PCAPs. Read-only on raw data.

For each selected PCAP: tshark extracts Modbus request fields (cached), requests are binned into W-second
windows per target IP, protocol features are computed, and labels come from the attack logs (clock offset 0,
verified by modbus_clock_scan.py):
  label 1 = a logged attack action for that target IP falls inside the window
  label 0 = no logged action for that IP within +/- GUARD s (clean negative)
  windows in between, or outside the log coverage of that IP, are dropped.
Features contain no IPs, timestamps, transaction ids or capture ids. cost = requests in the window (a PROXY).

Run from the repo root:
  python3 modbus_window_features.py [--group compromised-scada/scada-hmi] [--max-pcaps 0] [--window 10] [--guard 30]
Output: results/modbus_windows/windows.csv (+ printed summary). Needs tshark and pcap_inventory_utc.csv.
"""
import argparse, csv, hashlib, subprocess
from pathlib import Path
import numpy as np
import pandas as pd

RAW = Path("datasets/CICModbus2023/raw")
INV = Path("results/modbus_provenance_manifest/pcap_inventory_utc.csv")
CACHE = Path("results/modbus_cache")
OUT = Path("results/modbus_windows")
E0 = pd.Timestamp("1970-01-01")
FIELDS = ["frame.time_epoch", "ip.dst", "mbtcp.trans_id", "mbtcp.len", "tcp.len",
          "modbus.func_code", "modbus.reference_num", "modbus.word_cnt"]
NAMES = ["t", "dst", "tid", "mlen", "tcplen", "func", "ref", "wc"]
CATS = [("brute", "brute_force"), ("recon", "recon"), ("replay", "replay"), ("stack", "stacked_frames"),
        ("query", "query_flooding"), ("payload", "payload_injection"), ("length", "length_manipulation"),
        ("false data", "false_data_injection"), ("delay", "delay_response")]
FUNCS = [1, 2, 3, 4, 5, 6, 15, 16]


def cat_of(text):
    t = text.lower()
    return next((v for k, v in CATS if k in t), None)


def load_events(group_hint):
    ev, cover = [], {}
    for f in sorted(RAW.rglob("*.csv"), key=str):
        if group_hint.split("/")[0] not in str(f) or "log" not in str(f).lower():
            continue
        times = []
        with open(f, newline="", encoding="utf-8", errors="ignore") as fh:
            for r in csv.reader(fh):
                if len(r) < 4 or r[0].strip().lower() == "timestamp":
                    continue
                ts = pd.to_datetime(r[0].strip(), errors="coerce")
                if pd.isna(ts) or ts.year != 2023:
                    continue
                t = (ts - E0).total_seconds(); ip = r[1].strip(); c = cat_of(r[2])
                times.append((ip, t))
                if c and "complete" not in r[2].lower():
                    ev.append((ip, t, c))
        for ip, g in pd.DataFrame(times, columns=["ip", "t"]).groupby("ip"):
            cover.setdefault(ip, []).append((g.t.min(), g.t.max()))
    e = pd.DataFrame(ev, columns=["ip", "t", "cat"]).sort_values("t")
    return {ip: g for ip, g in e.groupby("ip")}, cover


def extract(pcap):
    cf = CACHE / (Path(pcap).stem + "_" + hashlib.md5(pcap.encode()).hexdigest()[:8] + "_full.tsv")
    CACHE.mkdir(parents=True, exist_ok=True)
    if not cf.exists():
        cmd = ["tshark", "-r", pcap, "-Y", "mbtcp && tcp.dstport==502", "-T", "fields"]
        for f in FIELDS:
            cmd += ["-e", f]
        with open(cf, "w") as fh:
            subprocess.run(cmd, stdout=fh, check=False)
    return pd.read_csv(cf, sep="\t", header=None, names=NAMES, dtype=str)


def first_num(s):
    return pd.to_numeric(s.fillna("").str.split(",").str[0], errors="coerce")


def window_features(raw, W):
    d = pd.DataFrame({"t": pd.to_numeric(raw.t, errors="coerce"), "dst": raw.dst,
                      "func": first_num(raw.func), "ref": first_num(raw.ref), "wc": first_num(raw.wc),
                      "mlen": first_num(raw.mlen), "tcplen": first_num(raw.tcplen),
                      "tid": first_num(raw.tid),
                      "nadu": raw.func.fillna("").str.count(",") + 1}).dropna(subset=["t", "dst"])
    d = d.sort_values(["dst", "t"]).reset_index(drop=True)
    d["w"] = np.floor(d.t / W).astype(np.int64)
    d["dt"] = d.groupby("dst").t.diff()
    d["write"] = d.func.isin([5, 6, 15, 16]).astype(float)
    d["mismatch"] = ((d.mlen + 6) != d.tcplen).astype(float)
    d["multi"] = (d.nadu > 1).astype(float)
    d["fr"] = d.func.fillna(-1).astype(int).astype(str) + ":" + d.ref.fillna(-1).astype(int).astype(str)
    g = d.groupby(["dst", "w"])
    f = pd.DataFrame({
        "n_req": g.size(),
        "dt_mean": g.dt.mean(), "dt_std": g.dt.std(), "dt_min": g.dt.min(),
        "n_func": g.func.nunique(), "n_ref": g.ref.nunique(), "n_tid": g.tid.nunique(),
        "write_frac": g.write.mean(), "mismatch_frac": g.mismatch.mean(), "multi_frac": g.multi.mean(),
        "mlen_mean": g.mlen.mean(), "mlen_std": g.mlen.std(), "tcplen_mean": g.tcplen.mean(),
        "wc_mean": g.wc.mean(), "wc_max": g.wc.max()})
    top = d.groupby(["dst", "w", "fr"]).size().groupby(level=[0, 1]).max()
    f["top_pair_share"] = top / f.n_req
    for c in FUNCS:
        f[f"func_{c}_frac"] = (d.func == c).groupby([d.dst, d.w]).mean()
    f["dt_log_mean"] = np.log1p(f.dt_mean.fillna(0) * 1000)
    return f.fillna(0).reset_index()


def label(f, events, cover, W, guard):
    lab = np.full(len(f), -1, dtype=int); cat = np.full(len(f), "", dtype=object)
    for ip, idx in f.groupby("dst").groups.items():
        sub = f.loc[idx]; t0 = sub.w.to_numpy() * float(W)
        inside = np.zeros(len(sub), bool)
        for a, b in cover.get(ip, []):
            inside |= (t0 >= a) & (t0 + W <= b)
        e = events.get(ip)
        if e is None:
            continue
        et = e.t.to_numpy()
        pos = np.searchsorted(et, t0 + W) - np.searchsorted(et, t0) > 0
        clean = np.searchsorted(et, t0 + W + guard) - np.searchsorted(et, t0 - guard) == 0
        l = np.where(pos, 1, np.where(clean, 0, -1)); l[~inside] = -1
        lab[sub.index] = l
        ci = np.searchsorted(et, t0)
        cs = e.cat.to_numpy()
        for k in np.flatnonzero(l == 1):
            cat[sub.index[k]] = cs[min(ci[k], len(cs) - 1)]
    out = f.copy(); out["label"] = lab; out["cat"] = cat
    return out[out.label >= 0]


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--group", default="compromised-scada/scada-hmi")
    ap.add_argument("--max-pcaps", type=int, default=0)
    ap.add_argument("--window", type=float, default=10.0)
    ap.add_argument("--guard", type=float, default=30.0)
    a = ap.parse_args()
    inv = pd.read_csv(INV); inv = inv[inv.iloc[:, 0] != "File name"].drop_duplicates()
    inv.columns = ["file", "packets", "dur_s", "start", "end"]
    inv = inv[inv.file.str.contains(a.group)].sort_values("file")
    if a.max_pcaps:
        inv = inv.head(a.max_pcaps)
    events, cover = load_events(a.group)
    print(f"pcaps: {len(inv)} | target IPs with logs: {sorted(events)}")
    parts = []
    for r in inv.itertuples():
        print("processing", r.file, flush=True)
        feats = window_features(extract(r.file), a.window)
        lab = label(feats, events, cover, a.window, a.guard)
        lab.insert(0, "pcap", r.file)
        parts.append(lab)
        print(f"   windows kept {len(lab)} | positive {(lab.label == 1).sum()}", flush=True)
    W = pd.concat(parts, ignore_index=True)
    OUT.mkdir(parents=True, exist_ok=True)
    W.to_csv(OUT / "windows.csv", index=False)
    print(f"\nwindows: {len(W)} | positive {(W.label == 1).sum()} ({100 * (W.label == 1).mean():.2f}%)")
    print(W[W.label == 1].cat.value_counts().to_string())
    print(W.groupby("pcap").label.agg(["count", "sum"]).rename(columns={"sum": "positive"}).to_string())
