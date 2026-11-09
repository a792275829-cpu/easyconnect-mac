#!/usr/bin/env python3
"""Read-only CHNG TCP/TLS diagnostic. User switches VPN clients manually.
Uses direct, certificate-verified HTTPS; stores timings and TCP counters, no payload.
"""
import argparse
import hashlib
import http.client
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import time

HOST = 'xhxt.chng.com.cn'
RESOURCE = '/usercenter/umi.9f4e7c9e.js'

def tcp_info(sock):
    try:
        raw = sock.getsockopt(socket.IPPROTO_TCP, 0x106, 256)
        if len(raw) < 112:
            return {'error': 'short TCP_CONNECTION_INFO', 'length': len(raw)}
        names = ['options', 'flags', 'rto_ms', 'mss', 'ssthresh_bytes', 'cwnd_bytes', 'send_window_bytes', 'send_buffer_bytes', 'receive_window_bytes', 'last_rtt_ms', 'smoothed_rtt_ms', 'rtt_variance_ms', 'tfo_flags']
        result = dict(zip(names, struct.unpack_from('=13I', raw, 4)))
        names64 = ['tx_packets', 'tx_bytes', 'tx_retransmit_bytes', 'rx_packets', 'rx_bytes', 'rx_out_of_order_bytes', 'tx_retransmit_packets']
        result.update(zip(names64, struct.unpack_from('=7Q', raw, 56)))
        return result
    except OSError as error:
        return {'error': str(error)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--client', choices=['easyconnect', 'ecnative'], required=True)
    ap.add_argument('--output', required=True)
    ap.add_argument('--connections', type=int, default=3)
    args = ap.parse_args()
    ip = socket.gethostbyname(HOST)
    route = subprocess.check_output(['/sbin/route', '-n', 'get', ip], text=True)
    processes = subprocess.check_output(['ps', '-axo', 'comm=']).decode(errors='replace').splitlines()
    official = any(p.strip().endswith('/svpnservice') for p in processes)
    native = any(p.strip().endswith('/ecnative') for p in processes)
    if 'interface: utun' not in route or official == native or official != (args.client == 'easyconnect'):
        ap.error('Need exactly the selected VPN client and an active utun route; test not started')
    result = {'client': args.client, 'host': HOST, 'ip': ip, 'route': route, 'range': '0-65535', 'connections': [], 'tcp_info_layout': 'Darwin SDK tcp_connection_info: 112 bytes, counters at 56', 'proxy': 'bypassed', 'tls_verification': True}
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    context = ssl.create_default_context(cafile='/etc/ssl/cert.pem')
    for index in range(args.connections):
        item = {'index': index, 'requests': []}
        raw = None
        tls = None
        connection = None
        stage = 'tcp_connect'
        try:
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw.settimeout(12)
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            start = time.monotonic()
            raw.connect((ip, 443))
            item['tcp_ms'] = round((time.monotonic() - start) * 1000, 3)
            item['tcp_after_connect'] = tcp_info(raw)
            stage = 'tls_handshake'
            start = time.monotonic()
            tls = context.wrap_socket(raw, server_hostname=HOST)
            item['tls_ms'] = round((time.monotonic() - start) * 1000, 3)
            item['tls_version'] = tls.version()
            item['tcp_after_tls'] = tcp_info(tls)
            connection = http.client.HTTPConnection(HOST, 443, timeout=12)
            connection.sock = tls
            for request_index in range(2):
                stage = 'http_request_' + str(request_index)
                request = {'index': request_index, 'tcp_before': tcp_info(tls)}
                start = time.monotonic()
                connection.request('GET', RESOURCE, headers={'Host': HOST, 'Range': 'bytes=0-65535', 'Accept-Encoding': 'identity', 'Connection': 'keep-alive'})
                response = connection.getresponse()
                request['headers_ms'] = round((time.monotonic() - start) * 1000, 3)
                request['http'] = response.status
                request['content_range'] = response.getheader('Content-Range')
                request['server_will_close'] = response.will_close
                request['tcp_after_headers'] = tcp_info(tls)
                body_start = time.monotonic()
                data = response.read(65537)
                request['body_ms'] = round((time.monotonic() - body_start) * 1000, 3)
                request['request_total_ms'] = round((time.monotonic() - start) * 1000, 3)
                request['bytes'] = len(data)
                request['sha256'] = hashlib.sha256(data).hexdigest()
                request['tcp_after_body'] = tcp_info(tls)
                item['requests'].append(request)
                if response.will_close or response.status != 206 or len(data) != 65536:
                    item['reuse_stopped'] = 'Server closed or range response differed'
                    break
        except (OSError, http.client.HTTPException, ssl.SSLError) as error:
            item['error'] = {'stage': stage, 'message': str(error)}
            if tls is not None:
                item['tcp_on_error'] = tcp_info(tls)
            elif raw is not None:
                item['tcp_on_error'] = tcp_info(raw)
        finally:
            if connection is not None:
                connection.close()
            elif tls is not None:
                tls.close()
            elif raw is not None:
                raw.close()
        result['connections'].append(item)
        output.write_text(json.dumps(result, indent=2) + '\n')
        compact = {'client': args.client, 'connection': index, 'tcp_ms': item.get('tcp_ms'), 'tls_ms': item.get('tls_ms'), 'requests': [{'headers_ms': r['headers_ms'], 'body_ms': r['body_ms'], 'bytes': r['bytes'], 'rtt_ms': r['tcp_after_body'].get('smoothed_rtt_ms'), 'retransmitted_bytes': r['tcp_after_body'].get('tx_retransmit_bytes'), 'out_of_order_bytes': r['tcp_after_body'].get('rx_out_of_order_bytes')} for r in item['requests']], 'error': item.get('error')}
        print(json.dumps(compact), flush=True)


if __name__ == '__main__':
    main()
