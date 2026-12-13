#!/usr/bin/env python3
"""Pass 1 audit of CIC Modbus 2023 pcaps (pure Python, no extra packages).

For every pcap it records, per UTC minute (using the raw pcap clock, no shift):
  total packets, TCP port-502 packets, Modbus requests (dst port 502, payload), responses,
  and per-minute counts of function codes in requests. It also records the pcap link type,
  first/last timestamp, packet count, and the source IPs that send requests.
Output: one CSV per pcap set in OUT/, plus audit_files.csv with one row per file.

usage: python3 modbus_pcap_audit.py DATASET_ROOT OUT_DIR [--jobs 4]
"""
import sys, os, glob, struct, csv, collections, argparse
from multiprocessing import Pool

def scan(path):
    pm = collections.defaultdict(lambda: [0, 0, 0, 0])   # minute -> total, tcp502, req, resp
    fc = collections.defaultdict(collections.Counter)    # minute -> function code counts (requests)
    srcs = collections.Counter()
    n = 0; t0 = None; t1 = None; bad = 0
    with open(path, 'rb') as f:
        gh = f.read(24)
        if len(gh) < 24:
            return path, dict(empty=True), {}, {}, collections.Counter()
        magic = gh[:4]
        if magic == b'\xd4\xc3\xb2\xa1': e = '<'; nano = False
        elif magic == b'\xa1\xb2\xc3\xd4': e = '>'; nano = False
        elif magic == b'\x4d\x3c\xb2\xa1': e = '<'; nano = True
        else:
            return path, dict(error='magic ' + magic.hex()), {}, {}, collections.Counter()
        link = struct.unpack(e + 'I', gh[20:24])[0]
        off = {1: 14, 113: 16, 0: 4, 101: 0}.get(link, 14)
        hdr = struct.Struct(e + 'IIII')
        data = f.read()
    pos = 0; L = len(data)
    while pos + 16 <= L:
        ts, us, cap, orig = hdr.unpack_from(data, pos)
        pos += 16
        if cap > 262144 or pos + cap > L:
            bad += 1; break
        pkt = pos; pos += cap
        n += 1
        t = ts
        if t0 is None: t0 = t
        t1 = t
        m = t // 60
        rec = pm[m]; rec[0] += 1
        if cap < off + 20: continue
        if link in (1, 113):
            et = data[pkt + off - 2] << 8 | data[pkt + off - 1]
            if et == 0x8100:  # VLAN
                off2 = off + 4; et = data[pkt + off2 - 2] << 8 | data[pkt + off2 - 1]
            else: off2 = off
            if et != 0x0800: continue
        else: off2 = off
        ip = pkt + off2
        if data[ip] >> 4 != 4 or data[ip + 9] != 6: continue
        ihl = (data[ip] & 15) * 4
        tcp = ip + ihl
        if tcp + 20 > pkt + cap: continue
        sp = data[tcp] << 8 | data[tcp + 1]; dp = data[tcp + 2] << 8 | data[tcp + 3]
        if sp != 502 and dp != 502: continue
        rec[1] += 1
        doff = (data[tcp + 12] >> 4) * 4
        pl = tcp + doff
        iplen = data[ip + 2] << 8 | data[ip + 3]
        plen = ip + iplen - pl
        if plen < 8 or pl + 8 > pkt + cap: continue
        if dp == 502:
            rec[2] += 1
            fc[m][data[pl + 7]] += 1
            srcs['%d.%d.%d.%d' % tuple(data[ip + 12:ip + 16])] += 1
        else:
            rec[3] += 1
    info = dict(link=link, packets=n, first=t0, last=t1, truncated=bad)
    return path, info, dict(pm), {k: dict(v) for k, v in fc.items()}, srcs

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('root'); ap.add_argument('out'); ap.add_argument('--jobs', type=int, default=4)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    files = sorted(glob.glob(os.path.join(a.root, '**', '*.pcap'), recursive=True))
    files = [f for f in files if os.path.getsize(f) > 0]
    print(len(files), 'pcaps', flush=True)
    rows = []; minute_rows = []
    with Pool(a.jobs) as p:
        for path, info, pm, fc, srcs in p.imap_unordered(scan, files):
            rel = os.path.relpath(path, a.root)
            print(rel, info.get('packets'), flush=True)
            rows.append(dict(file=rel, **info, req_sources=';'.join('%s:%d' % kv for kv in srcs.most_common(6))))
            for m, (tot, t502, rq, rs) in pm.items():
                minute_rows.append(dict(file=rel, minute_utc=m * 60, total=tot, tcp502=t502, requests=rq, responses=rs,
                                        fc=';'.join('%d:%d' % kv for kv in sorted(fc.get(m, {}).items()))))
    rows.sort(key=lambda r: r['file']); minute_rows.sort(key=lambda r: (r['file'], r['minute_utc']))
    keys = sorted({k for r in rows for k in r}, key=lambda k: (k != 'file', k))
    with open(os.path.join(a.out, 'audit_files.csv'), 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=keys); w.writeheader(); w.writerows(rows)
    with open(os.path.join(a.out, 'audit_minutes.csv'), 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=['file', 'minute_utc', 'total', 'tcp502', 'requests', 'responses', 'fc'])
        w.writeheader(); w.writerows(minute_rows)
    print('done', len(rows), 'files,', len(minute_rows), 'minute rows')

if __name__ == '__main__':
    main()
