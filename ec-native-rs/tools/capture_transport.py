#!/usr/bin/env python3
"""Capture TCP header/timing text on both sides of the VPN while benchmarking.
Run manually in Terminal with sudo; diagnostic requests run as the invoking user.
No packet payload dump, no pcap, no network or app configuration changes.
"""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent.parent


def route_to(ip):
    text = subprocess.check_output(['/sbin/route', '-n', 'get', ip], text=True)
    found = re.search(r'interface:\s+(\S+)', text)
    if not found:
        raise RuntimeError('Cannot identify route interface')
    return found.group(1), text


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--client', choices=['ecnative', 'easyconnect'], required=True)
    ap.add_argument('--print-plan', action='store_true')
    args = ap.parse_args()
    destination = socket.gethostbyname('xhxt.chng.com.cn')
    gateway = socket.gethostbyname('vpn.tsintergy.com')
    inner, inner_route = route_to(destination)
    outer, outer_route = route_to(gateway)
    processes = subprocess.check_output(['ps', '-axo', 'comm=']).decode(errors='replace').splitlines()
    official = any(p.strip().endswith('/svpnservice') for p in processes)
    native = any(p.strip().endswith('/ecnative') for p in processes)
    if not inner.startswith('utun') or official == native or official != (args.client == 'easyconnect'):
        ap.error('Exactly the selected VPN must be connected, with an active utun route')
    commands = {
        'inner': ['/usr/sbin/tcpdump', '-i', inner, '-nn', '-tt', '-S', '-l', '-s', '96', '-K', 'host ' + destination + ' and tcp port 443'],
        'outer': ['/usr/sbin/tcpdump', '-i', outer, '-nn', '-tt', '-S', '-l', '-s', '96', '-K', 'host ' + gateway + ' and tcp port 4434'],
    }
    if args.print_plan:
        print(json.dumps({'client': args.client, 'commands': commands, 'test': '3 fresh TLS connections, two 64KB requests per connection'}, indent=2))
        return
    if os.geteuid() != 0:
        ap.error('Run this script manually in Terminal with sudo to read packet headers')
    uid = int(os.environ.get('SUDO_UID', os.getuid()))
    gid = int(os.environ.get('SUDO_GID', os.getgid()))
    (ROOT / 'reports').mkdir(exist_ok=True)
    directory = ROOT / 'reports' / ('transport-capture-' + args.client + '-' + time.strftime('%Y%m%d-%H%M%S'))
    directory.mkdir(mode=0o700)
    os.chown(directory, uid, gid)
    metadata = {'client': args.client, 'gateway': gateway, 'destination': destination, 'inner_route': inner_route, 'outer_route': outer_route, 'commands': commands}
    captures = []
    handles = []
    benchmark = None
    print('Saving TCP header/timing diagnostics to: ' + str(directory), flush=True)
    try:
        for name, command in commands.items():
            output = open(directory / (name + '.txt'), 'w')
            error = open(directory / (name + '-capture-status.txt'), 'w')
            os.chmod(output.name, 0o600)
            os.chmod(error.name, 0o600)
            handles.extend([output, error])
            captures.append(subprocess.Popen(command, stdout=output, stderr=error))
        time.sleep(1)
        if any(p.poll() is not None for p in captures):
            raise RuntimeError('Packet capture could not start; inspect capture-status files')
        def as_invoking_user():
            if uid != 0:
                os.setgroups([])
                os.setgid(gid)
                os.setuid(uid)
        benchmark = subprocess.Popen([sys.executable, str(ROOT / 'tools' / 'diagnose_transport.py'), '--client', args.client, '--output', str(directory / 'diagnostic.json')], preexec_fn=as_invoking_user)
        metadata['benchmark_exit'] = benchmark.wait(timeout=120)
    except KeyboardInterrupt:
        metadata['interrupted'] = True
    except subprocess.TimeoutExpired:
        metadata['error'] = 'Diagnostic exceeded 120 seconds'
    except Exception as error:
        metadata['error'] = str(error)
    finally:
        if benchmark is not None and benchmark.poll() is None:
            benchmark.terminate()
            try:
                benchmark.wait(timeout=5)
            except subprocess.TimeoutExpired:
                benchmark.kill()
                benchmark.wait()
        for process in captures:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for handle in handles:
            handle.close()
        (directory / 'metadata.json').write_text(json.dumps(metadata, indent=2) + '\n')
        for file in directory.iterdir():
            os.chmod(file, 0o600)
            os.chown(file, uid, gid)
    print('Diagnostic complete. Tell Codex to inspect: ' + str(directory), flush=True)
    if metadata.get('error') or metadata.get('benchmark_exit', 0) != 0:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
