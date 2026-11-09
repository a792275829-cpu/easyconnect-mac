#!/usr/bin/env python3
"""Measure a protocol-only VPN connection using ECNative's saved credentials.
Explicit live diagnostic: do not run while another VPN session is in use.
Writes only selected, token-redacted stages; never writes credentials or portal XML.
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', default='./target/release/ecnative')
    parser.add_argument('--server', default='https://vpn.tsintergy.com:4434')
    parser.add_argument('--seconds', type=int, default=65)
    parser.add_argument('--probe-tcp', help='Authorized internal IPv4:port to probe')
    parser.add_argument('--output', required=True)
    args = parser.parse_args()
    from urllib.parse import urlparse
    server = urlparse(args.server)
    if server.scheme != 'https' or not server.hostname:
        parser.error('--server must be an HTTPS gateway')
    credentials = json.loads(Path.home().joinpath('Library/Application Support/ECNative/credentials.json').read_text())
    entries = [v for k, v in credentials.items() if k.startswith(args.server + '|')]
    if len(entries) != 1:
        parser.error('Expected exactly one saved account for this gateway')
    account = entries[0]
    command = [args.binary, 'up', server.hostname, str(server.port or 443), '--login', '--user', account['username'], '--dry-run', '--seconds', str(args.seconds)]
    if args.probe_tcp:
        command += ['--probe-tcp', args.probe_tcp]
    env = dict(os.environ, ECNATIVE_PASSWORD=account['password'])
    started = time.monotonic()
    stages = []
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    try:
        for line in process.stdout:
            if not any(marker in line for marker in ('[timing]', '[health]', '[health-error]', '[login]', '已发', '已确认', '第4通道应答', 'VIP=', 'ServerHello', '进入转发循环', '[stats]', '[ka]', '[logout]', '❌')):
                continue
            line = re.sub(r'TwfID=\S+', 'TwfID=<redacted>', line.strip())
            line = re.sub(r'第4通道应答: .*', '第4通道应答: <redacted>', line)
            item = dict(elapsed=round(time.monotonic() - started, 3), message=line)
            stages.append(item)
            print(json.dumps(item, ensure_ascii=False), flush=True)
    except KeyboardInterrupt:
        import signal
        process.send_signal(signal.SIGINT)
    finally:
        try:
            code = process.wait(timeout=120)
        except subprocess.TimeoutExpired:
            process.kill()
            code = process.wait()
        Path(args.output).write_text(json.dumps(dict(exit=code, stages=stages), ensure_ascii=False, indent=2) + '\n')
    raise SystemExit(code)


if __name__ == '__main__':
    main()
