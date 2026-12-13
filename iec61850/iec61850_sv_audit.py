#!/usr/bin/env python3
"""Audit of CIC-IEC61850 SV CSV files.

usage:  python3 iec61850_sv_audit.py /path/to/datasets/CIC-IEC61850

Reads every CSV under the folder whose path contains 'SV' (chunked), and prints per file:
rows, columns (first file only), label-like column value counts, time range, distinct
MAC / APPID / svID, smpCnt behaviour, and which of those identity values are shared
between files. Output goes to the terminal only.
"""
import sys
from pathlib import Path
from collections import defaultdict
import pandas as pd

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(".")
files = sorted(p for p in root.rglob("*.csv") if "SV" in str(p.relative_to(root)).replace("\\", "/").split("/") or p.name.startswith("SV_"))
if not files:
    sys.exit("no SV csv files found under " + str(root))

LABEL_HINTS = ("label", "class", "attack", "category", "type")
ID_HINTS = {"src": ("src", "source"), "dst": ("dst", "dest"), "appid": ("appid",), "svid": ("svid",)}
TIME_HINTS = ("time", "ts")

def find(cols, hints):
    out = []
    for c in cols:
        lc = c.lower()
        if any(h in lc for h in hints):
            out.append(c)
    return out

ident = defaultdict(lambda: defaultdict(set))  # kind -> value -> set(files)
summary = []
first = True
for f in files:
    rel = str(f.relative_to(root))
    n = 0
    lab = {}
    tmin = tmax = None
    vals = defaultdict(set)
    smp_back = 0
    smp_prev = None
    smp_n = 0
    cols = None
    try:
        for ch in pd.read_csv(f, chunksize=200000, low_memory=False):
            if cols is None:
                cols = list(ch.columns)
                labc = [c for c in cols if any(h in c.lower() for h in LABEL_HINTS) and ch[c].nunique() < 50]
                timec = find(cols, TIME_HINTS)
                tcol = timec[0] if timec else None
                idcols = {k: find(cols, h) for k, h in ID_HINTS.items()}
                smpc = [c for c in cols if c.lower() == "smpcnt"]
                if first:
                    print("COLUMNS (first file):", cols)
                    print("label-like columns:", labc, "| time column:", tcol, "\n")
                    first = False
            n += len(ch)
            for c in labc:
                for k, v in ch[c].value_counts().items():
                    lab[(c, k)] = lab.get((c, k), 0) + int(v)
            if tcol:
                t = pd.to_numeric(ch[tcol], errors="coerce")
                if t.notna().any():
                    a, b = t.min(), t.max()
                    tmin = a if tmin is None else min(tmin, a)
                    tmax = b if tmax is None else max(tmax, b)
            for k, cl in idcols.items():
                for c in cl:
                    u = ch[c].dropna().astype(str).unique()
                    for x in u[:200]:
                        vals[(k, c)].add(x)
            if smpc:
                s = pd.to_numeric(ch[smpc[0]], errors="coerce").dropna().values
                if len(s):
                    d = s[1:] - s[:-1]
                    smp_back += int(((d < 0) & (d > -3000)).sum())  # backwards steps that are not a normal wrap
                    smp_n += len(s)
    except Exception as e:
        print("ERROR reading", rel, e)
        continue
    print("=" * 78)
    print(rel, "| rows:", n)
    for (c, k), v in sorted(lab.items(), key=lambda x: (x[0][0], -x[1])):
        print(f"   {c} = {k}: {v}")
    if tmin is not None:
        print("   time range:", tmin, "->", tmax, "(span", round(tmax - tmin, 1), ")")
    for (k, c), s in vals.items():
        print(f"   distinct {c}: {len(s)}", sorted(s)[:6])
        for x in s:
            ident[(k, c)][x].add(rel)
    if smp_n:
        print("   smpCnt non-wrap backward steps:", smp_back, "of", smp_n)
    summary.append((rel, n))

print("\n" + "=" * 78)
print("IDENTITY VALUES BY FILE (values seen in only one file would let a model name the file)")
for key, m in ident.items():
    only_one = sum(1 for x, fs in m.items() if len(fs) == 1)
    print(f"  {key[1]}: {len(m)} distinct, {only_one} appear in exactly one file")
    for x, fs in list(m.items())[:8]:
        print("     ", x, "->", len(fs), "files")
print("\nFILES:", len(summary), "| total rows:", sum(n for _, n in summary))
