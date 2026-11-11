#!/usr/bin/env python3
"""Summarize each outer TCP flow in a passive upload capture (no payload decoding)."""
import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import re
import statistics

PACKET = re.compile(r'^(\d+\.\d+) IP ([\d.]+) > ([\d.]+): Flags \[([^]]*)\], (.*), length (\d+)')


def unwrap(value, reference):
    if reference is None:
        return value
    return reference + ((value - reference + 2**31) % 2**32 - 2**31)


def add_range(ranges, start, end):
    """Maintain a disjoint union and return already observed byte count."""
    overlap = sum(max(0, min(end, b) - max(start, a)) for a, b in ranges)
    merged = []
    for a, b in sorted(ranges + [(start, end)]):
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
        else:
            merged.append((a, b))
    ranges[:] = merged
    return overlap


def summarize_nettop(path):
    """Read repeated CSV headers; counters are cumulative, not per-sample deltas."""
    if not path.exists():
        return {}
    header, rows = None, defaultdict(list)
    for cells in csv.reader(path.read_text().splitlines()):
        if cells and cells[0] == 'time':
            header = cells
            continue
        if header is None or len(cells) < 2 or not cells[1].startswith('tcp'):
            continue
        row = dict(zip(header, cells))
        rows[cells[1]].append(row)
    result = {}
    for endpoint, samples in rows.items():
        item = dict(samples=len(samples), first_time=samples[0]['time'], last_time=samples[-1]['time'])
        for name in ('bytes_in', 'bytes_out', 're-tx', 'rx_dupe', 'rx_ooo'):
            values = [int(x[name]) for x in samples if x.get(name, '').isdigit()]
            if values:
                item[name] = dict(first=values[0], last=values[-1], delta=values[-1]-values[0],
                                  counter_decreased=any(b < a for a, b in zip(values, values[1:])))
        rtts = []
        for sample in samples:
            match = re.fullmatch(r'([\d.]+) ms', sample.get('rtt_avg', ''))
            if match:
                rtts.append(float(match[1]))
        if rtts:
            item['sampled_smoothed_rtt_ms'] = dict(min=min(rtts), median=statistics.median(rtts), max=max(rtts))
        windows = [int(x['tx_win']) for x in samples if x.get('tx_win', '').isdigit()]
        if windows:
            item['sampled_tx_window_bytes'] = dict(min=min(windows), max=max(windows))
        result[endpoint] = item
    return result


def analyze(directory):
    meta = json.loads((directory / 'metadata.json').read_text())
    flows = {}
    seconds = defaultdict(lambda: defaultdict(int))
    parsed, ignored = 0, 0
    for line in (directory / 'outer.txt').read_text().splitlines():
        m = PACKET.match(line)
        if not m:
            ignored += 1
            continue
        parsed += 1
        t, src, dst, flags, rest, length = m.groups()
        t, length = float(t), int(length)
        remote = meta['gateway'] + '.' + str(meta.get('port', 4434))
        if remote not in (src, dst):
            continue
        direction = 'up' if dst == remote else 'down'
        local = src if direction == 'up' else dst
        key = local + '>' + remote
        # A new SYN separates generations if a local port is reused.
        new = key not in flows or ('S' in flags and '.' not in flags and flows[key]['saw_non_syn'])
        if new:
            previous = flows.get(key)
            generation = previous['generation'] + 1 if previous else 0
            if previous:
                flows[key + '#' + str(previous['generation'])] = previous
            flows[key] = dict(local=local, remote=remote, generation=generation,
                              start=t, end=t, saw_non_syn=False,
                              dirs={d: dict(ranges=[], high=None, ack=None, packets=0,
                                            data_bytes=0, repeated_bytes=0, repeated_segments=0,
                                            zero_window_packets=0, max_unacked_sequence_span_bytes=0,
                                            lengths=Counter(), fin_packets=0, rst_packets=0)
                                    for d in ('up', 'down')})
        flow = flows[key]
        flow['end'] = t
        flow['saw_non_syn'] |= 'S' not in flags
        state = flow['dirs'][direction]
        peer = flow['dirs']['down' if direction == 'up' else 'up']
        state['packets'] += 1
        state['fin_packets'] += 'F' in flags
        state['rst_packets'] += 'R' in flags
        bucket = seconds[int(t)]
        bucket[direction + '_wire_payload_bytes'] += length
        ack = re.search(r'\back (\d+)', rest)
        if ack:
            a = unwrap(int(ack[1]), peer['high'] if peer['high'] is not None else peer['ack'])
            peer['ack'] = a if peer['ack'] is None else max(a, peer['ack'])
        win = re.search(r'\bwin (\d+)', rest)
        if win and int(win[1]) == 0:
            state['zero_window_packets'] += 1
            bucket[direction + '_zero_window_advertisements'] += 1
        seq = re.search(r'\bseq (\d+)(?::(\d+))?', rest)
        if seq and length:
            s = unwrap(int(seq[1]), state['high'] if state['high'] is not None else state['ack'])
            end = s + length
            overlap = add_range(state['ranges'], s, end)
            state['repeated_bytes'] += overlap
            state['repeated_segments'] += overlap > 0
            bucket[direction + '_repeated_bytes'] += overlap
            state['data_bytes'] += length
            state['lengths'][length] += 1
            state['high'] = end if state['high'] is None else max(end, state['high'])
        if state['high'] is not None and state['ack'] is not None:
            span = max(0, state['high'] - state['ack'])
            state['max_unacked_sequence_span_bytes'] = max(state['max_unacked_sequence_span_bytes'], span)
            field = direction + '_max_unacked_sequence_span_bytes'
            bucket[field] = max(bucket[field], span)
    result = dict(client=meta['client'], label=meta.get('label'), packets_parsed=parsed,
                  lines_ignored=ignored, flows=[], seconds=[])
    for flow in flows.values():
        flow.pop('saw_non_syn')
        for state in flow['dirs'].values():
            state.pop('ranges')
            state.pop('high')
            state.pop('ack')
            state['common_payload_lengths'] = state.pop('lengths').most_common(12)
        result['flows'].append(flow)
    queue_path = directory / 'queues.jsonl'
    queues = defaultdict(lambda: dict(samples=0, max_send_buffer_bytes=0, max_receive_buffer_bytes=0,
                                    send_hiwat_bytes=set(), receive_hiwat_bytes=set()))
    if queue_path.exists():
        for line in queue_path.read_text().splitlines():
            row = json.loads(line)
            key = f"{row['pid']}:{row['fd']}:{row['generation']}:{row['local']}:{row['local_port']}"
            q = queues[key]
            q['samples'] += 1
            for side in ('send', 'receive'):
                field = side + '_buffer_bytes'
                q['max_' + field] = max(q['max_' + field], row[field])
                q[side + '_hiwat_bytes'].add(row[side + '_hiwat_bytes'])
            bucket = seconds[int(row['time'])]
            bucket['max_kernel_send_buffer_bytes'] = max(bucket['max_kernel_send_buffer_bytes'], row['send_buffer_bytes'])
        for q in queues.values():
            for field in ('send_hiwat_bytes', 'receive_hiwat_bytes'):
                q[field] = sorted(q[field])
    result['kernel_queues'] = dict(queues)
    result['nettop'] = summarize_nettop(directory / 'nettop.csv')
    result['seconds'] = [dict(epoch=t, **v) for t, v in sorted(seconds.items())]
    result['limitations'] = [
        'send_buffer_bytes is kernel buffered data (unsent plus unacknowledged), not an unacked-only counter.',
        'Unacked sequence span is capture-derived, can include gaps; not kernel bytes-in-flight. Midstream capture misses earlier data.',
        'Repeated sequence bytes are retransmission candidates; capture duplicates/offload/loss and reordering require ACK/SACK and nettop corroboration.',
        'Zero window advertisements by down constrain upload; those by up constrain download. Nonzero windows require negotiated scaling.',
        'RTT and OS retransmission observations remain in nettop.csv; verify capture-status packet drops before interpreting.',
        'Packet lengths do not identify keepalive, write boundaries, compression or encryption. Match engine logs/protocol evidence separately.',
        'Capture is IPv4 and bound to the starting interface/PIDs; rerun after full reconnect, interface switch or PID replacement.',
    ]
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('directory', type=Path)
    args = ap.parse_args()
    result = analyze(args.directory)
    output = args.directory / 'upload-analysis.json'
    output.write_text(json.dumps(result, indent=2) + '\n')
    output.chmod(0o600)
    print(json.dumps(dict(client=result['client'], flows=len(result['flows']),
                          packets=result['packets_parsed'], output=str(output)), indent=2))


if __name__ == '__main__':
    main()
