#!/usr/bin/env python3
"""Offline regressions for upload metadata interpretation."""
import json
from pathlib import Path
import tempfile
import unittest

from analyze_upload import add_range, analyze, summarize_nettop, unwrap


class UploadAnalysisTests(unittest.TestCase):
    def capture(self, rows, queues=()):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / 'metadata.json').write_text(json.dumps(dict(client='ecnative', gateway='10.0.0.1', port=4434)))
            (p / 'outer.txt').write_text('\n'.join(rows))
            (p / 'queues.jsonl').write_text('\n'.join(map(json.dumps, queues)))
            return analyze(p)

    def test_empty_capture_is_reportable(self):
        self.assertEqual(self.capture([])['flows'], [])

    def test_ack_and_direction_of_zero_window(self):
        result = self.capture([
            '1.000 IP 10.0.0.1.4434 > 10.0.0.2.50000: Flags [.], ack 100, win 20, length 0',
            '1.100 IP 10.0.0.2.50000 > 10.0.0.1.4434: Flags [P.], seq 100:200, ack 500, win 20, length 100',
            '1.200 IP 10.0.0.1.4434 > 10.0.0.2.50000: Flags [.], ack 150, win 0, length 0',
            '1.300 IP 10.0.0.2.50000 > 10.0.0.1.4434: Flags [P.], seq 150:250, ack 500, win 20, length 100',
        ])
        d = result['flows'][0]['dirs']
        self.assertEqual(d['up']['repeated_bytes'], 50)
        self.assertEqual(d['up']['max_unacked_sequence_span_bytes'], 100)
        self.assertEqual(d['down']['zero_window_packets'], 1)
        self.assertEqual(d['up']['zero_window_packets'], 0)

    def test_wrap_and_overlapping_union(self):
        self.assertEqual(unwrap(10, 2**32 - 10), 2**32 + 10)
        ranges = []
        self.assertEqual(add_range(ranges, 100, 200), 0)
        self.assertEqual(add_range(ranges, 150, 250), 50)
        self.assertEqual(add_range(ranges, 100, 250), 150)
        self.assertEqual(ranges, [(100, 250)])

    def test_port_reuse_separates_generations(self):
        result = self.capture([
            '1.000 IP 10.0.0.2.50000 > 10.0.0.1.4434: Flags [P.], seq 100:200, ack 1, win 20, length 100',
            '2.000 IP 10.0.0.2.50000 > 10.0.0.1.4434: Flags [S], seq 100, win 20, length 0',
            '2.100 IP 10.0.0.2.50000 > 10.0.0.1.4434: Flags [P.], seq 100:200, ack 1, win 20, length 100',
        ])
        self.assertEqual(len(result['flows']), 2)
        self.assertEqual(sum(f['dirs']['up']['repeated_bytes'] for f in result['flows']), 0)

    def test_kernel_queue_generation_and_effective_buffer(self):
        base = dict(time=1.1, pid=2, fd=3, generation=1, local='10.0.0.2', local_port=50000,
                    send_buffer_bytes=1000, receive_buffer_bytes=0,
                    send_hiwat_bytes=1048576, receive_hiwat_bytes=524288)
        result = self.capture([], [base, dict(base, generation=2, send_buffer_bytes=5)])
        self.assertEqual(len(result['kernel_queues']), 2)
        self.assertEqual(result['seconds'][0]['max_kernel_send_buffer_bytes'], 1000)

    def test_nettop_repeated_headers_and_cumulative_counters(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'nettop.csv'
            path.write_text('time,,bytes_out,re-tx,rtt_avg,tx_win,\n'
                            '01:00:00,tcp4 example,1000,100,15.00 ms,4000,\n'
                            'time,,bytes_out,re-tx,rtt_avg,tx_win,\n'
                            '01:00:01,tcp4 example,2000,150,120.00 ms,8000,\n')
            result = summarize_nettop(path)['tcp4 example']
            self.assertEqual(result['re-tx']['delta'], 50)
            self.assertEqual(result['sampled_smoothed_rtt_ms']['max'], 120)


if __name__ == '__main__':
    unittest.main()
