#!/usr/bin/env python3
"""Read-only macOS route/DNS/proxy snapshot, with optional alternating HTTP probes."""
import argparse
import datetime
import ipaddress
import json
import subprocess
from urllib.parse import urlsplit


def run(args, timeout=8):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return {'exit': p.returncode, 'output': p.stdout.strip()}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {'error': type(exc).__name__}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('url', help='HTTP(S) target; query strings and credentials are rejected')
    parser.add_argument('--proxy', default='http://127.0.0.1:7897')
    parser.add_argument('--probe', action='store_true', help='Download target six times, alternating proxy/direct')
    args = parser.parse_args()
    target, proxy = urlsplit(args.url), urlsplit(args.proxy)
    if target.scheme not in ('http', 'https') or not target.hostname or target.username or target.password or target.query or target.fragment:
        parser.error('Use an HTTP(S) URL without credentials, query or fragment')
    if proxy.scheme != 'http' or proxy.hostname not in ('127.0.0.1', 'localhost', '::1') or proxy.username or proxy.password:
        parser.error('Proxy must be a local HTTP endpoint without credentials')
    addresses = []
    # Resolve in a child so stalled system DNS cannot hang the diagnostic.
    result = run(['/usr/bin/dscacheutil', '-q', 'host', '-a', 'name', target.hostname])
    for line in result.get('output', '').splitlines():
        if line.strip().startswith(('ip_address:', 'ipv6_address:')):
            try:
                addresses.append(str(ipaddress.ip_address(line.split(':', 1)[1].strip())))
            except ValueError:
                pass
    snapshot = {'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'target': args.url, 'proxy': args.proxy, 'system_dns': sorted(set(addresses)),
                'dns_query': result,
                'routes': {ip: run(['/sbin/route', '-n', 'get', ip]) for ip in sorted(set(addresses))}}
    raw = run(['/usr/sbin/scutil', '--proxy'])
    # Omit PAC URLs, which may contain tokens.
    allowed = ('HTTPEnable', 'HTTPProxy', 'HTTPPort', 'HTTPSEnable', 'HTTPSProxy', 'HTTPSPort',
               'SOCKSEnable', 'SOCKSProxy', 'SOCKSPort', 'ProxyAutoConfigEnable')
    snapshot['system_proxy'] = [line.strip() for line in raw.get('output', '').splitlines()
                                if line.strip().split(' : ', 1)[0] in allowed]
    processes = run(['/bin/ps', '-axo', 'pid=,comm='])
    snapshot['network_processes'] = [line.strip() for line in processes.get('output', '').splitlines()
                                     if any(name in line.lower() for name in ('ecnative', 'mihomo', 'clash', 'svpnservice', 'easyconnect'))]
    snapshot['interfaces'] = run(['/sbin/ifconfig', '-l'])
    if args.probe:
        snapshot['probes'] = []
        for index in range(6):
            proxied = index % 2 == 0
            command = ['/usr/bin/curl', '--disable', '--silent', '--output', '/dev/null', '--connect-timeout', '8',
                       '--max-time', '45', '--write-out', '%{json}', '--noproxy', '' if proxied else '*']
            if proxied:
                command += ['--proxy', args.proxy]
            sample = run(command + ['--url', args.url], timeout=48)
            try:
                metrics = json.loads(sample.get('output', '{}'))
                sample['output'] = {k: metrics.get(k) for k in ('http_code', 'remote_ip', 'local_ip',
                    'size_download', 'time_namelookup', 'time_connect', 'time_starttransfer', 'time_total', 'speed_download')}
            except json.JSONDecodeError:
                pass
            snapshot['probes'].append({'path': 'proxy' if proxied else 'system-route', **sample})
    snapshot['limits'] = ['System DNS may differ from Clash DNS.',
                          'A proxy probe remote_ip identifies the local proxy, not its destination.',
                          'utun presence alone does not establish ownership or Clash TUN status.',
                          'DIRECT rules and proxy bypass both still follow system VPN routes.']
    print(json.dumps(snapshot, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
