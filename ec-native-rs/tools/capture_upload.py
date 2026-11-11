#!/usr/bin/env python3
"""Passively record the user's upload: outer TCP headers, kernel queues and nettop.
Does not generate traffic, switch clients or modify network configuration.
Build sample_socket_queues as your normal user before invoking with sudo.
"""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent


def client_pids(client):
    name = 'ecnative' if client == 'ecnative' else 'svpnservice'
    rows = subprocess.check_output(['ps', '-axo', 'pid=,comm='], text=True)
    found = []
    for row in rows.splitlines():
        parts = row.strip().split(None, 1)
        if len(parts) == 2 and Path(parts[1]).name == name:
            found.append(int(parts[0]))
    return found


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--client', choices=['ecnative', 'easyconnect'], required=True)
    ap.add_argument('--gateway', default='vpn.tsintergy.com')
    ap.add_argument('--port', type=int, default=4434)
    ap.add_argument('--seconds', type=int, default=180)
    ap.add_argument('--interval', type=float, default=0.5)
    ap.add_argument('--label', default='', help='Running version and workload description; no secrets')
    ap.add_argument('--print-plan', action='store_true')
    args = ap.parse_args()
    if not 1 <= args.seconds <= 3600 or not 0.1 <= args.interval <= 10:
        ap.error('seconds must be 1..3600; interval must be 0.1..10')
    pids = client_pids(args.client)
    other = client_pids('easyconnect' if args.client == 'ecnative' else 'ecnative')
    if not pids or other:
        ap.error('Exactly the selected VPN engine must be running')
    gateway = socket.gethostbyname(args.gateway)
    route = subprocess.check_output(['/sbin/route', '-n', 'get', gateway], text=True)
    match = re.search(r'interface:\s+(\S+)', route)
    if not match:
        ap.error('Cannot identify gateway interface')
    capture = ['/usr/sbin/tcpdump', '-i', match[1], '-nn', '-tt', '-S', '-l',
               '-s', '128', '-K', f'host {gateway} and tcp port {args.port}']
    nettop = ['/usr/bin/nettop', '-n', '-m', 'tcp', '-L', '0', '-s', '1', '-x']
    for pid in pids:
        nettop.extend(['-p', str(pid)])
    if args.print_plan:
        print(json.dumps(dict(client=args.client, pids=pids, capture=capture,
                              nettop=nettop, seconds=args.seconds), indent=2))
        return
    sampler = ROOT / 'target' / 'sample_socket_queues'
    if not sampler.is_file():
        ap.error('Build first: xcrun clang -Wall -Wextra -Werror tools/sample_socket_queues.c -o target/sample_socket_queues')
    if os.geteuid() != 0:
        ap.error('Run in Terminal with sudo to read the VPN process sockets and TCP headers')
    directory = ROOT / 'reports' / ('upload-' + args.client + '-' + datetime.now().strftime('%Y%m%d-%H%M%S'))
    directory.mkdir(parents=True, mode=0o700)
    metadata = dict(client=args.client, label=args.label, gateway=gateway, port=args.port,
                    pids=pids, route=route, capture_command=capture, nettop_command=nettop,
                    start=datetime.now(timezone.utc).isoformat(), start_epoch=time.time(),
                    interval=args.interval, requested_seconds=args.seconds,
                    scope='Passive outer IPv4 TCP metadata; no upload generated; no payload output',
                    queue_semantics='send_buffer_bytes includes unsent and unacknowledged data; not an exact unacked-only counter')
    processes, handles = [], []
    failed = False
    try:
        for name, command in [('outer', capture), ('nettop', nettop)]:
            out = open(directory / (name + ('.txt' if name == 'outer' else '.csv')), 'w')
            err = open(directory / (name + '-status.txt'), 'w')
            handles.extend([out, err])
            processes.append(subprocess.Popen(command, stdout=out, stderr=err))
        with open(directory / 'queues.jsonl', 'w') as queues, open(directory / 'queue-status.txt', 'w') as errors:
            # Verify access and connections before telling the user to start.
            def sample():
                matched = 0
                for pid in pids:
                    result = subprocess.run([str(sampler), str(pid)], capture_output=True, text=True, timeout=5)
                    if result.returncode:
                        raise RuntimeError(f'socket snapshot failed for PID {pid}: {result.stderr.strip()}')
                    for line in result.stdout.splitlines():
                        row = json.loads(line)
                        if row['remote'] == gateway and row['remote_port'] == args.port:
                            queues.write(line + '\n')
                            matched += 1
                queues.flush()
                return matched
            if not sample():
                raise RuntimeError('No socket to the selected gateway/port; verify the connected VPN and gateway address')
            time.sleep(1)
            if any(proc.poll() is not None for proc in processes):
                raise RuntimeError('Capture process exited; inspect status files')
            print(f'READY: 现在执行上传；采集 {args.seconds}s。结果：{directory}', flush=True)
            deadline = time.monotonic() + args.seconds
            while time.monotonic() < deadline:
                if any(proc.poll() is not None for proc in processes):
                    raise RuntimeError('Capture process stopped before the deadline')
                sample()
                time.sleep(min(args.interval, max(0, deadline - time.monotonic())))
    except KeyboardInterrupt:
        metadata['interrupted'] = True
    except Exception as error:
        metadata['error'] = str(error)
        failed = True
    finally:
        for proc in processes:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        for handle in handles:
            handle.close()
        metadata['end_epoch'] = time.time()
        metadata['capture_exit_codes'] = [proc.returncode for proc in processes]
        (directory / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')
        uid, gid = int(os.environ.get('SUDO_UID', os.getuid())), int(os.environ.get('SUDO_GID', os.getgid()))
        for path in [directory, *directory.iterdir()]:
            os.chmod(path, 0o700 if path.is_dir() else 0o600)
            os.chown(path, uid, gid)
    print(f'采集结束：{directory}', flush=True)
    if failed:
        raise SystemExit(metadata['error'])


if __name__ == '__main__':
    main()
