#!/usr/bin/env python3
"""Build a window benchmark from CIC Modbus 2023 pcaps + attack logs (pure Python, no tshark).

usage:
  python3 modbus/modbus_windows.py DATASET_ROOT --pcap-dir attack/compromised-scada/substation-wide-capture \
         --log-dir "attack/compromised-scada/attack logs" [--window 10] [--guard 30] [--block 600] [--out results/modbus_cs_windows]

Window  = one target IP (destination of the requests) x `window` seconds.
Label   = 1 if a logged attack action (non-'Complete' row) for that IP falls inside the window;
          0 if no logged action for that IP within +/- guard seconds AND the window lies inside the log's
          coverage for that IP; everything else is dropped.
Clock   = raw pcap clock, no shift (verified against the logs, correlation 0.999 at zero shift).
Features use no IP, timestamp or transaction-id values. cost proxy column n_req = requests in the window.
Group ('pcap' column) = capture file + `block`-second block.
Writes <out>/windows.csv (runner-compatible: pcap,w,label,cat,n_req,<features>) and windows_meta.csv.
"""
import argparse, glob, os, struct, sys, csv
from multiprocessing import Pool
import numpy as np
import pandas as pd

CATS = [("brute", "brute_force"), ("recon", "recon"), ("replay", "replay"), ("stack", "stacked_frames"),
        ("query", "query_flooding"), ("payload", "payload_injection"), ("length", "length_manipulation"),
        ("false data", "false_data_injection"), ("delay", "delay_response")]
FUNCS = [1, 2, 3, 4, 5, 6, 15, 16]

def cat_of(t):
    t = t.lower()
    return next((v for k, v in CATS if k in t), None)

def parse(path):
    """-> requests (t, dst, func, ref, wc, mlen, plen, nadu, src) and responses (t, src, func)"""
    with open(path, 'rb') as f:
        gh = f.read(24)
        if len(gh) < 24: return path, None, None
        e = '<' if gh[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        link = struct.unpack(e + 'I', gh[20:24])[0]
        data = f.read()
    off = {1: 14, 113: 16}.get(link, 14)
    hdr = struct.Struct(e + 'IIII'); rq = []; rs = []
    pos = 0; L = len(data)
    while pos + 16 <= L:
        ts, us, cap, orig = hdr.unpack_from(data, pos); pos += 16
        if cap > 262144 or pos + cap > L: break
        pkt = pos; pos += cap
        if cap < off + 40: continue
        et = data[pkt + off - 2] << 8 | data[pkt + off - 1]; o = off
        if et == 0x8100: o += 4; et = data[pkt + o - 2] << 8 | data[pkt + o - 1]
        if et != 0x0800: continue
        ip = pkt + o
        if data[ip] >> 4 != 4 or data[ip + 9] != 6: continue
        tcp = ip + (data[ip] & 15) * 4
        if tcp + 20 > pkt + cap: continue
        sp = data[tcp] << 8 | data[tcp + 1]; dp = data[tcp + 2] << 8 | data[tcp + 3]
        if sp != 502 and dp != 502: continue
        pl = tcp + (data[tcp + 12] >> 4) * 4
        plen = (data[ip + 2] << 8 | data[ip + 3]) - (pl - ip)
        if plen < 8 or pl + 8 > pkt + cap: continue
        t = ts + us * 1e-6
        func = data[pl + 7]
        src = int.from_bytes(data[ip + 12:ip + 16], 'big'); dst = int.from_bytes(data[ip + 16:ip + 20], 'big')
        if dp == 502:
            mlen = data[pl + 4] << 8 | data[pl + 5]
            ref = (data[pl + 8] << 8 | data[pl + 9]) if plen >= 10 and pl + 10 <= pkt + cap else -1
            wc = (data[pl + 10] << 8 | data[pl + 11]) if plen >= 12 and pl + 12 <= pkt + cap else -1
            # count ADUs stacked in this segment by walking MBAP lengths
            n = 0; p = 0
            while p + 7 <= plen and pl + p + 6 <= pkt + cap:
                l = data[pl + p + 4] << 8 | data[pl + p + 5]
                n += 1; p += 6 + l
                if l == 0: break
            rq.append((t, dst, func, ref, wc, mlen, plen, n, src))
        else:
            rs.append((t, src, func))
    return path, np.array(rq, dtype=np.float64).reshape(-1, 9), np.array(rs, dtype=np.float64).reshape(-1, 3)

def window_features(rq, rs, W):
    d = pd.DataFrame(rq, columns=['t', 'dst', 'func', 'ref', 'wc', 'mlen', 'plen', 'nadu', 'src'])
    d['w'] = (d.t // W).astype(np.int64)
    d = d.sort_values(['dst', 'w', 't'])
    d['dt'] = d.groupby(['dst', 'w']).t.diff()
    d['exc'] = (d.func >= 128).astype(float)
    d['mismatch'] = (d.plen != d.mlen + 6).astype(float)
    d['stack'] = (d.nadu > 1).astype(float)
    d['wcv'] = d.wc.where(d.wc >= 0)
    for fc in FUNCS: d['f%d' % fc] = (d.func == fc).astype(float)
    d['fo'] = (~d.func.isin(FUNCS)).astype(float)
    g = d.groupby(['dst', 'w'])
    F = g.agg(n_req=('t', 'size'), t0=('t', 'min'), t1=('t', 'max'),
              mlen_mean=('mlen', 'mean'), mlen_max=('mlen', 'max'), mlen_std=('mlen', 'std'),
              plen_mean=('plen', 'mean'), plen_max=('plen', 'max'),
              dt_mean=('dt', 'mean'), dt_min=('dt', 'min'), dt_std=('dt', 'std'),
              n_ref=('ref', 'nunique'), wc_mean=('wcv', 'mean'), wc_max=('wcv', 'max'),
              stack_frac=('stack', 'mean'), nadu_max=('nadu', 'max'), mismatch_frac=('mismatch', 'mean'),
              n_src=('src', 'nunique'), fo=('fo', 'mean'),
              **{'f%d' % fc: ('f%d' % fc, 'mean') for fc in FUNCS})
    F['ref_ratio'] = F.n_ref / F.n_req
    F['span'] = F.t1 - F.t0
    F['rate'] = F.n_req / W
    # burstiness: max requests within any 0.1 s slot of the window
    d['slot'] = ((d.t - d.w * W) // 0.1).astype(np.int64)
    F['burst'] = d.groupby(['dst', 'w', 'slot']).size().groupby(['dst', 'w']).max()
    # responses served by this IP in the window
    r = pd.DataFrame(rs, columns=['t', 'src', 'func']); r['w'] = (r.t // W).astype(np.int64)
    r['exc'] = (r.func >= 128).astype(float)
    R = r.groupby(['src', 'w']).agg(n_resp=('t', 'size'), exc_frac=('exc', 'mean'))
    R.index.names = ['dst', 'w']
    F = F.join(R, how='left'); F['n_resp'] = F.n_resp.fillna(0); F['exc_frac'] = F.exc_frac.fillna(0)
    F['resp_ratio'] = F.n_resp / F.n_req
    return F.reset_index()

def load_logs(logdir):
    ev, cover = [], {}
    for f in sorted(glob.glob(os.path.join(logdir, '**', '*.csv'), recursive=True)):
        d = pd.read_csv(f, dtype=str, keep_default_na=False)
        if not {'Timestamp', 'TargetIP', 'Attack'} <= set(d.columns): continue
        ts = pd.to_datetime(d.Timestamp.str.strip(), errors='coerce')
        ok = ts.notna() & (ts.dt.year == 2023)
        d = d[ok].copy(); d['t'] = (ts[ok] - pd.Timestamp('1970-01-01')).dt.total_seconds(); d['ip'] = d.TargetIP.str.strip()
        for ip, g in d.groupby('ip'): cover.setdefault(ip, []).append((g.t.min(), g.t.max()))
        low = d.Attack.str.lower()
        d['cat'] = None
        for k, v in CATS[::-1]: d.loc[low.str.contains(k, regex=False), 'cat'] = v
        keep = d.cat.notna() & ~low.str.contains('complete', regex=False)
        ev.append(d.loc[keep, ['ip', 't', 'cat']])
    return pd.concat(ev).sort_values('t'), cover

def ip2int(s): a = [int(x) for x in s.split('.')]; return a[0] << 24 | a[1] << 16 | a[2] << 8 | a[3]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('root'); ap.add_argument('--pcap-dir', required=True); ap.add_argument('--log-dir', required=True)
    ap.add_argument('--window', type=float, default=10.0); ap.add_argument('--guard', type=float, default=30.0)
    ap.add_argument('--block', type=float, default=600.0); ap.add_argument('--jobs', type=int, default=4)
    ap.add_argument('--out', default='results/modbus_cs_windows')
    a = ap.parse_args()
    files = sorted(f for f in glob.glob(os.path.join(a.root, a.pcap_dir, '*.pcap')) if os.path.getsize(f) > 0)
    ev, cover = load_logs(os.path.join(a.root, a.log_dir))
    print(len(files), 'pcaps;', len(ev), 'logged actions; covered IPs', {k: len(v) for k, v in cover.items()}, flush=True)
    evt = {ip2int(ip): g for ip, g in ev.groupby('ip')}
    cov = {ip2int(ip): v for ip, v in cover.items()}
    parts = []
    with Pool(a.jobs) as p:
        for path, rq, rs in p.imap_unordered(parse, files):
            if rq is None or len(rq) == 0: continue
            F = window_features(rq, rs, a.window); F['file'] = os.path.basename(path); parts.append(F)
            print(os.path.basename(path), len(F), 'windows', flush=True)
    W = pd.concat(parts, ignore_index=True)
    lab = np.full(len(W), -1, dtype=np.int8); cat = np.array([''] * len(W), dtype=object)
    for ip, idx in W.groupby('dst').groups.items():
        idx = np.asarray(list(idx)); ws = W.loc[idx, 'w'].values * a.window
        ts = evt.get(ip); times = ts.t.values if ts is not None else np.array([])
        cats = ts.cat.values if ts is not None else np.array([])
        lo = np.searchsorted(times, ws, 'left'); hi = np.searchsorted(times, ws + a.window, 'left')
        has = hi > lo
        lo_g = np.searchsorted(times, ws - a.guard, 'left'); hi_g = np.searchsorted(times, ws + a.window + a.guard, 'left')
        near = hi_g > lo_g
        inside = np.zeros(len(ws), bool)
        for c0, c1 in cov.get(ip, []): inside |= (ws >= c0) & (ws + a.window <= c1)
        l = np.full(len(ws), -1, np.int8); l[has] = 1; l[(~near) & inside] = 0
        lab[idx] = l
        for j in np.where(has)[0]:
            u, c = np.unique(cats[lo[j]:hi[j]], return_counts=True); cat[idx[j]] = u[c.argmax()]
    W['label'] = lab; W['cat'] = cat
    n0 = len(W); W = W[W.label >= 0].reset_index(drop=True)
    print('windows', n0, '-> kept', len(W), '(dropped = ambiguous or outside log coverage); attacks', int(W.label.sum()),
          'prevalence %.4f' % W.label.mean())
    W['pcap'] = W.file + '|b' + (W.t0 // a.block).astype(int).astype(str)
    feats = [c for c in W.columns if c not in ('dst', 'w', 't0', 't1', 'file', 'label', 'cat', 'pcap', 'n_req')]
    os.makedirs(a.out, exist_ok=True)
    out = W[['pcap', 'w', 'label', 'cat', 'n_req'] + feats].copy()
    out['w'] = np.arange(len(out))
    out[feats] = out[feats].fillna(0)
    out.to_csv(os.path.join(a.out, 'windows.csv'), index=False)
    W[['file', 'dst', 'w', 't0', 't1', 'label', 'cat']].to_csv(os.path.join(a.out, 'windows_meta.csv'), index=False)
    print('features', len(feats), feats)
    print(W.groupby('cat').label.agg(['size']).T.to_string())
    print('groups', W.pcap.nunique(), '; groups with attacks', W[W.label == 1].pcap.nunique())

if __name__ == '__main__':
    main()
