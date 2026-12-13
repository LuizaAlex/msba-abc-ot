"""Estimate the clock offset between CICModbus2023 attack logs and PCAP time. Read-only.

Needs: results/modbus_provenance_manifest/pcap_inventory_utc.csv (made with TZ=UTC capinfos) and tshark.
Run from the repository root:  python3 modbus_clock_check.py [n_samples]
Assumes log times are UTC; if matches appear at a constant offset, that offset is the log time zone shift.
"""
import csv, re, subprocess, sys, random
from pathlib import Path
import pandas as pd

RAW = Path("datasets/CICModbus2023/raw")
INV = Path("results/modbus_provenance_manifest/pcap_inventory_utc.csv")
N = int(sys.argv[1]) if len(sys.argv) > 1 else 6
SPAN = 12 * 3600

inv = pd.read_csv(INV)
inv = inv[inv.iloc[:, 0] != "File name"].drop_duplicates()
inv.columns = ["file", "packets", "dur_s", "start", "end"]
E0 = pd.Timestamp("1970-01-01")
inv["s"] = (pd.to_datetime(inv.start) - E0).dt.total_seconds()
inv["e"] = (pd.to_datetime(inv.end) - E0).dt.total_seconds()
inv = inv[inv.file.str.contains("compromised-scada")]

samples = []
for f in sorted(RAW.rglob("*.csv"), key=str):
    p = str(f)
    if "compromised-scada" not in p or "log" not in p.lower():
        continue
    with open(f, newline="", encoding="utf-8", errors="ignore") as fh:
        for r in csv.reader(fh):
            if len(r) >= 4 and "coil. Address" in r[2]:
                ts = pd.to_datetime(r[0], errors="coerce")
                m = re.search(r"Address:\s*(\d+)", r[2])
                if pd.notna(ts) and 2023 <= ts.year <= 2023 and m and r[3].strip().isdigit() and int(r[3]) > 0:
                    samples.append(((ts - E0).total_seconds(), r[1].strip(), int(m.group(1)), int(r[3])))
random.seed(1)
random.shuffle(samples)
print(f"{len(samples)} candidate brute-force events; testing up to {N}")
print("inventory range (UTC):", inv.start.min(), "->", inv.end.max(), "| files:", len(inv))
done = 0
skipped = 0
for t, ip, addr, tid in samples:
    cover = inv[(inv.s - SPAN <= t) & (inv.e + SPAN >= t)].head(3)
    if cover.empty:
        skipped += 1
        continue
    hits = []
    for pc in cover.file:
        path = pc if Path(pc).exists() else str(Path(pc))
        flt = f"mbtcp.trans_id=={tid} && modbus.reference_num=={addr} && ip.dst=={ip}"
        try:
            out = subprocess.run(["tshark", "-r", path, "-Y", flt, "-T", "fields", "-e", "frame.time_epoch"],
                                 capture_output=True, text=True, timeout=400).stdout.split()
        except subprocess.TimeoutExpired:
            out = []
        hits += [(float(x) - t) / 3600 for x in out if abs(float(x) - t) <= SPAN]
    near = sorted(hits, key=abs)[:3]
    print(f"log {E0 + pd.Timedelta(seconds=t)} ip={ip} addr={addr} tid={tid} -> offsets (h): "
          f"{[round(x, 3) for x in near] if near else 'no match'}")
    done += 1
    if done >= N:
        break

print(f"events with no capture within 12 h: {skipped}")
print("\nDevice map: source IPs seen in the first 3 SCADA capture files")
for pc in inv.file.head(3):
    out = subprocess.run(["tshark", "-r", pc, "-q", "-z", "endpoints,ip"], capture_output=True, text=True).stdout
    print(pc); print("\n".join(out.splitlines()[:12]))
