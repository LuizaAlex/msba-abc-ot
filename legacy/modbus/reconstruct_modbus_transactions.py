#!/usr/bin/env python3
"""Pilot Modbus/TCP request-response pairing from TShark field CSV.

Uses stream + transaction ID + unit ID + reversed endpoints/ports.
This produces transaction records, NOT validated per-transaction attack labels.
"""
import argparse
import csv
import json
from collections import defaultdict, deque, Counter
from pathlib import Path

FIELDS = ['request_frame', 'response_frame', 'tcp_stream', 'transaction_id', 'unit_id',
          'client_ip', 'server_ip', 'client_port', 'server_port', 'function_code',
          'response_function_code', 'request_epoch', 'response_epoch', 'response_time_ms',
          'request_tcp_bytes', 'response_tcp_bytes', 'status']


def to_int(value):
    try:
        return int(value)
    except (ValueError, TypeError):
        return None


def to_float(value):
    try:
        return float(value)
    except (ValueError, TypeError):
        return None


def reconstruct(input_path, output_path, summary_path):
    pending = defaultdict(deque)
    counts = Counter()
    elapsed = []
    with open(input_path, newline='', encoding='utf-8-sig') as source, open(output_path, 'w', newline='',
                                                                            encoding='utf-8') as target:
        reader = csv.DictReader(source)
        needed = ['frame.number', 'frame.time_epoch', 'ip.src', 'ip.dst', 'tcp.srcport', 'tcp.dstport', 'tcp.stream',
                  'mbtcp.trans_id', 'mbtcp.unit_id', 'modbus.func_code', 'tcp.len']
        absent = [x for x in needed if x not in (reader.fieldnames or [])]
        if absent:
            raise ValueError(f'Missing columns: {absent}')
        writer = csv.DictWriter(target, fieldnames=FIELDS)
        writer.writeheader()
        for row in reader:
            counts['messages'] += 1
            src, dst = row['ip.src'], row['ip.dst']
            sport, dport = row['tcp.srcport'], row['tcp.dstport']
            tid, uid, stream = row['mbtcp.trans_id'], row['mbtcp.unit_id'], row['tcp.stream']
            if not all([src, dst, sport, dport, tid, uid, stream]):
                counts['invalid_metadata'] += 1
                continue
            request = dport == '502' and sport != '502'
            response = sport == '502' and dport != '502'
            if not (request or response):
                counts['ambiguous_direction'] += 1
                continue
            if request:
                key = (stream, tid, uid, src, dst, sport, dport)
                pending[key].append(row)
                counts['requests'] += 1
            else:
                key = (stream, tid, uid, dst, src, dport, sport)
                candidates = pending.get(key)
                if not candidates:
                    counts['unmatched_responses'] += 1
                    writer.writerow({'response_frame': row['frame.number'], 'tcp_stream': stream,
                                     'transaction_id': tid, 'unit_id': uid,
                                     'client_ip': dst, 'server_ip': src,
                                     'client_port': dport, 'server_port': sport,
                                     'response_function_code': row['modbus.func_code'],
                                     'response_epoch': row['frame.time_epoch'],
                                     'response_tcp_bytes': row['tcp.len'], 'status': 'unmatched_response'})
                    continue
                req = candidates.popleft()
                t0, t1 = to_float(req['frame.time_epoch']), to_float(row['frame.time_epoch'])
                dt_ms = (t1 - t0) * 1000 if t0 is not None and t1 is not None else None
                if dt_ms is not None and dt_ms < 0:
                    counts['negative_response_time'] += 1
                if dt_ms is not None and dt_ms >= 0:
                    elapsed.append(dt_ms)
                counts['paired'] += 1
                writer.writerow({
                    'request_frame': req['frame.number'], 'response_frame': row['frame.number'],
                    'tcp_stream': stream, 'transaction_id': tid, 'unit_id': uid,
                    'client_ip': req['ip.src'], 'server_ip': req['ip.dst'],
                    'client_port': req['tcp.srcport'], 'server_port': req['tcp.dstport'],
                    'function_code': req['modbus.func_code'], 'response_function_code': row['modbus.func_code'],
                    'request_epoch': req['frame.time_epoch'], 'response_epoch': row['frame.time_epoch'],
                    'response_time_ms': f'{dt_ms:.6f}' if dt_ms is not None else '',
                    'request_tcp_bytes': req['tcp.len'], 'response_tcp_bytes': row['tcp.len'],
                    'status': 'paired'
                })
        for queue in pending.values():
            for req in queue:
                counts['unmatched_requests'] += 1
                writer.writerow({
                    'request_frame': req['frame.number'], 'tcp_stream': req['tcp.stream'],
                    'transaction_id': req['mbtcp.trans_id'], 'unit_id': req['mbtcp.unit_id'],
                    'client_ip': req['ip.src'], 'server_ip': req['ip.dst'],
                    'client_port': req['tcp.srcport'], 'server_port': req['tcp.dstport'],
                    'function_code': req['modbus.func_code'], 'request_epoch': req['frame.time_epoch'],
                    'request_tcp_bytes': req['tcp.len'], 'status': 'unmatched_request'
                })
    summary = dict(counts)
    summary['output_records'] = counts['paired'] + counts['unmatched_requests'] + counts['unmatched_responses']
    summary['paired_percent_of_requests'] = round(100 * counts['paired'] / counts['requests'], 3) if counts[
        'requests'] else None
    summary['response_time_min_ms'] = min(elapsed) if elapsed else None
    summary['response_time_max_ms'] = max(elapsed) if elapsed else None
    Path(summary_path).write_text(json.dumps(summary, indent=2), encoding='utf-8')
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Reconstruct Modbus/TCP request-response pairs from TShark CSV')
    parser.add_argument('--input', required=True)
    parser.add_argument('--out', required=True)
    parser.add_argument('--summary', required=True)
    args = parser.parse_args()
    print(json.dumps(reconstruct(args.input, args.out, args.summary), indent=2))
