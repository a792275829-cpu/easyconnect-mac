#!/usr/bin/env python3
"""Offline real-engine fault injection; no credentials, VPN, root, or route changes."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import threading
import time

ROOT = Path(__file__).resolve().parent.parent


def exact(conn, size):
    output = b''
    while len(output) < size:
        chunk = conn.recv(size - len(output))
        if not chunk:
            raise EOFError()
        output += chunk
    return output


class Gateway:
    def __init__(self, mode):
        self.mode = mode
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen()
        self.listener.settimeout(.2)
        self.port = self.listener.getsockname()[1]
        self.peers = {}
        self.lock = threading.Lock()
        self.closed = threading.Event()
        self.ready = threading.Event()
        self.echo_count = 0
        self.probes = []
        self.thread = threading.Thread(target=self.accept, daemon=True)
        self.thread.start()

    def accept(self):
        while not self.closed.is_set():
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def half_close(self, kind):
        with self.lock:
            peer = self.peers.get(kind)
        if peer:
            try:
                peer.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def handle(self, conn):
        try:
            conn.settimeout(3)
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            hello = exact(conn, 82)
            exact(conn, 43)
            kind = 4 if hello[42] == 0x33 else struct.unpack_from('<I', exact(conn, 76), 12)[0]
            with self.lock:
                self.peers[kind] = conn
            conn.settimeout(None)
            if kind == 4:
                conn.sendall(bytes(122))
                while True:
                    exact(conn, 28)
                    conn.sendall(b'ACKQ' + bytes(56))
            elif kind == 0:
                frame = bytearray(40)
                frame[:4] = b'AABB'
                frame[8:12] = socket.inet_aton('2.0.0.6')
                frame[12:16] = struct.pack('<I', 1)
                frame[16:20] = socket.inet_aton('172.30.1.252')
                conn.sendall(bytes(122) + frame)
                while conn.recv(4096):
                    pass
            elif kind in (5, 6):
                frame = b'AABB' + struct.pack('<I', 2 if kind == 5 else 1) + bytes(32)
                conn.sendall(bytes(122) + frame)
                if kind == 6:
                    while conn.recv(4096):
                        pass
                else:
                    while True:
                        header = exact(conn, 12)
                        size = struct.unpack_from('<I', header, 4)[0]
                        if header[:4] != b'IPCP' or not 12 <= size <= 65547:
                            raise ValueError('invalid IPCPX frame')
                        inner = bytearray(x ^ 0x40 for x in exact(conn, size - 12))
                        if len(inner) != 76:
                            continue
                        self.probes.append(time.monotonic())
                        if self.mode == 'initial_blackhole' or (self.mode == 'blackhole' and self.echo_count):
                            continue
                        inner[12:16], inner[16:20] = inner[16:20], inner[12:16]
                        inner[20] = 0
                        payload = bytes(x ^ 0x40 for x in inner)
                        with self.lock:
                            down = self.peers[6]
                        down.sendall(b'IPCP' + struct.pack('<II', len(payload) + 12, 0) + payload)
                        self.echo_count += 1
                        self.ready.set()
                        if self.mode in ('close_t4', 'close_t5') and self.echo_count == 1:
                            timer = threading.Timer(.3, self.half_close, args=(4 if self.mode == 'close_t4' else 5,))
                            timer.daemon = True
                            timer.start()
        except (EOFError, OSError, ValueError):
            pass
        finally:
            conn.close()

    def close(self):
        self.closed.set()
        self.listener.close()
        with self.lock:
            peers = list(self.peers.values())
        for conn in peers:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.thread.join(timeout=1)


def run_case(binary, mode):
    gateway = Gateway(mode)
    start = time.monotonic()
    process = subprocess.Popen([str(binary), 'up', '127.0.0.1', str(gateway.port), '--session-hex', b'0123456789abcdef'.hex(), '--dry-run', '--seconds', '30' if mode == 'pause' else ('12' if mode == 'healthy' else '25')], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    output_lines = []
    entered_run = threading.Event()
    def read_output():
        for line in process.stdout:
            output_lines.append(line)
            if '进入转发循环' in line:
                entered_run.set()
    reader = threading.Thread(target=read_output, daemon=True)
    reader.start()
    pause_started = []
    def pause():
        if entered_run.wait(timeout=5) and process.poll() is None:
            pause_started.append(time.monotonic())
            process.send_signal(signal.SIGSTOP)
            time.sleep(16)
            if process.poll() is None:
                process.send_signal(signal.SIGCONT)
    if mode == 'pause':
        threading.Thread(target=pause, daemon=True).start()
    try:
        process.wait(timeout=35)
        reader.join(timeout=2)
        output = ''.join(output_lines)
        elapsed = time.monotonic() - start
        ready = '进入转发循环' in output
        if mode == 'healthy':
            assert process.returncode == 0 and ready and gateway.echo_count >= 3, output
            assert output.index('往返验证通过') < output.index('进入转发循环'), output
        elif mode == 'initial_blackhole':
            assert process.returncode != 0 and not ready and '8 秒未收到应答' in output, output
            assert elapsed < 10, elapsed
        elif mode == 'blackhole':
            assert process.returncode != 0 and ready and '8 秒未收到应答' in output, output
            assert len(gateway.probes) == 2, gateway.probes
            assert 7.8 <= time.monotonic() - gateway.probes[-1] < 10, elapsed
        elif mode in ('close_t4', 'close_t5'):
            label = 'sess(t4)' if mode == 'close_t4' else 'up(t5)'
            assert process.returncode != 0 and ready and label + ' 对端关闭' in output, output
            assert elapsed < 2, elapsed
        elif mode == 'pause':
            assert process.returncode != 0 and ready and '系统休眠或执行暂停后' in output, output
        return {'mode': mode, 'passed': True, 'exit': process.returncode, 'elapsed_seconds': round(elapsed, 3), 'health_echoes': gateway.echo_count, 'output': output.splitlines()}
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGCONT)
            process.kill()
            process.wait()
        gateway.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=ROOT / 'target/release/ecnative')
    args = parser.parse_args()
    modes = ['healthy', 'initial_blackhole', 'blackhole', 'close_t4', 'close_t5', 'pause']
    results = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {pool.submit(run_case, args.binary, mode): mode for mode in modes}
        for future in as_completed(futures):
            result = future.result()
            results.append(result)
            print(json.dumps({k: v for k, v in result.items() if k != 'output'}), flush=True)
    (ROOT / 'reports').mkdir(exist_ok=True)
    (ROOT / 'reports/stability-mock-validation.json').write_text(json.dumps(results, ensure_ascii=False, indent=2) + '\n')


if __name__ == '__main__':
    main()
