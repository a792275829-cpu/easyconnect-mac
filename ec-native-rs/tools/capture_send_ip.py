#!/usr/bin/env python3
"""Capture and decode official EasyConnect SEND_IP / clientMsg frames.

Purpose: settle the SEND_IP frame-variant question (PARAM_AUDIT.md 待证项 2) —
does the official server send exactly one 40B AABB frame, and does a
"VIRTUAL_IP"-style key=value payload follow it? Run manually with sudo while
the official client (re)connects; decode is offline and read-only.

Usage:
    sudo python3 tools/capture_send_ip.py --host vpn.tsintergy.com --seconds 90

Output: reports/sendip-capture-<ts>/{capture.pcap, frames.txt, metadata.json}
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AABB = b"AABB"
JJYY = b"JJYY"


def outer_interface(gateway_ip):
    text = subprocess.check_output(["/sbin/route", "-n", "get", gateway_ip], text=True)
    match = re.search(r"interface:\s+(\S+)", text)
    if not match:
        raise RuntimeError(f"no route interface for {gateway_ip}")
    return match.group(1)


def capture(interface, gateway_ip, seconds, out_pcap):
    command = [
        "/usr/sbin/tcpdump", "-i", interface, "-s0", "-nn",
        "-w", str(out_pcap),
        f"host {gateway_ip} and tcp port 4434",
    ]
    process = subprocess.Popen(command)
    print(f"[capture] tcpdump pid={process.pid} on {interface} for {seconds}s ...")
    print("[capture] 让官方客户端在此窗口内重连一次（退出 EasyConnect 再打开）")
    try:
        process.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        process.terminate()
        process.wait(timeout=10)
    return process.returncode


def read_pcap(path):
    """Yield (ts, src, sport, dst, dport, seq, payload) per TCP packet."""
    data = path.read_bytes()
    if len(data) < 24:
        return
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        raise RuntimeError(f"unsupported pcap magic {magic!r}")
    _, _, _, thiszone, _, _, linktype = struct.unpack(endian + "IHHiIII", data[:24])
    offset = 24
    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl, orig = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        packet = data[offset:offset + incl]
        offset += incl
        ts = ts_sec + ts_frac / (1e9 if nano else 1e6)
        frame = strip_link(layer=linktype, packet=packet)
        if frame is None:
            continue
        parsed = parse_ipv4_tcp(frame)
        if parsed:
            yield (ts, *parsed)


def strip_link(layer, packet):
    if layer == 1:  # ethernet
        if len(packet) < 14:
            return None
        etype = struct.unpack(">H", packet[12:14])[0]
        if etype == 0x8100 and len(packet) >= 18:  # vlan
            return packet[18:]
        return packet[14:]
    if layer in (101, 228):  # raw IP / IPNET
        return packet
    if layer in (12, 14):  # LOOP / NULL
        return packet[4:]
    if layer == 113:  # linux SLL
        return packet[16:]
    return None


def parse_ipv4_tcp(frame):
    if len(frame) < 40 or frame[0] >> 4 != 4:
        return None
    ihl = (frame[0] & 15) * 4
    proto = frame[9]
    if proto != 6 or len(frame) < ihl + 20:
        return None
    src = ".".join(str(b) for b in frame[12:16])
    dst = ".".join(str(b) for b in frame[16:20])
    tcp = frame[ihl:]
    sport, dport = struct.unpack(">HH", tcp[:4])
    seq = struct.unpack(">I", tcp[4:8])[0]
    data_offset = (tcp[12] >> 4) * 4
    payload = tcp[data_offset:]
    return (src, sport, dst, dport, seq, payload)


def reassemble(segments):
    """Order TCP payloads by seq, trim overlaps, drop retransmits."""
    if not segments:
        return b""
    segments = sorted(segments, key=lambda item: item[0])
    stream, expect = bytearray(), segments[0][0]
    for seq, payload in segments:
        if seq + len(payload) <= expect:
            continue
        skip = max(0, expect - seq)
        stream.extend(payload[skip:])
        expect = seq + len(payload)
    return bytes(stream)


def describe_client_msg(flow, stream, lines):
    for base in range(0, max(0, len(stream) - 75)):
        window = stream[base:base + 76]
        if window[:8] != b"\x17\x03\x01\x00\x3c\x00\x00\x00" or window[8:12] != JJYY:
            continue
        tunnel_type = struct.unpack("<I", window[12:16])[0]
        tail = struct.unpack(">I", window[0x48:0x4c])[0]
        lines.append(f"clientMsg @seq-flow {flow} off={base}: type={tunnel_type} "
                     f"tail=0x{tail:08x} session=<masked {window[0x30:0x40].hex()}>")


def describe_server_frames(flow, stream, lines):
    base = 0
    while True:
        index = stream.find(AABB, base)
        if index < 0:
            return
        frame = stream[index:index + 40]
        if len(frame) < 40:
            return
        type_ = struct.unpack("<I", frame[4:8])[0]
        tap = frame[8:12]
        enc, lan, udp, zip = struct.unpack("<IIII", frame[12:28])
        lines.append(
            f"cmdFrame {flow} off={index}: type={type_} "
            f"tapip({'+8'})={tap.hex()}({tap[0]}.{tap[1]}.{tap[2]}.{tap[3]}) "
            f"enc={enc} lanip={lan >> 24 & 255}.{lan >> 16 & 255}.{lan >> 8 & 255}.{lan & 255} "
            f"udpport={udp} zip={zip}")
        # everything after the 40B frame up to the next magic may be extra payload
        following = stream[index + 40:stream.find(AABB, index + 40) if stream.find(AABB, index + 40) > 0 else min(len(stream), index + 40 + 512)]
        if following:
            printable = "".join(chr(b) if 32 <= b < 127 else "." for b in following)
            lines.append(f"    extra {len(following)}B hex={following[:256].hex()}")
            lines.append(f"    extra text={printable[:256]}")
        base = index + 40


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="vpn.tsintergy.com")
    ap.add_argument("--seconds", type=int, default=90)
    ap.add_argument("--pcap", help="decode an existing pcap instead of capturing")
    args = ap.parse_args()

    directory = ROOT / "reports" / ("sendip-capture-" + time.strftime("%Y%m%d-%H%M%S"))
    pcap_path = Path(args.pcap) if args.pcap else directory / "capture.pcap"
    if not args.pcap:
        import socket
        gateway_ip = socket.gethostbyname(args.host)
        interface = outer_interface(gateway_ip)
        if os.geteuid() != 0:
            ap.error("run with sudo to capture on the outer interface")
        directory.mkdir(mode=0o700, exist_ok=True)
        uid, gid = int(os.environ.get("SUDO_UID", os.getuid())), int(os.environ.get("SUDO_GID", os.getgid()))
        os.chown(directory, uid, gid)
        metadata = {"host": args.host, "gateway": gateway_ip, "interface": interface,
                    "seconds": args.seconds, "started": time.strftime("%F %T")}
        (directory / "metadata.json").write_text(json.dumps(metadata, indent=2))
        code = capture(interface, gateway_ip, args.seconds, pcap_path)
        os.chown(pcap_path, uid, gid)
        if code not in (0, 2):
            print(f"[capture] tcpdump exit {code}", file=sys.stderr)
        pcap_path = Path(args.pcap) if args.pcap else directory / "capture.pcap"
    else:
        directory.mkdir(mode=0o700, exist_ok=True)

    flows = {}
    for ts, src, sport, dst, dport, seq, payload in read_pcap(Path(pcap_path)):
        if not payload:
            continue
        key = (src, sport, dst, dport)
        flows.setdefault(key, []).append((seq, payload))

    lines = [f"pcap={pcap_path} flows={len(flows)}"]
    for flow, segments in flows.items():
        stream = reassemble(segments)
        lines.append(f"flow {flow[0]}:{flow[1]} -> {flow[2]}:{flow[3]} bytes={len(stream)}")
        if flow[3] == 4434 and flow[1] != 4434:  # client -> server
            describe_client_msg(flow, stream, lines)
        else:
            describe_server_frames(flow, stream, lines)
    report = directory / "frames.txt"
    report.write_text("\n".join(lines) + "\n")
    if not args.pcap:
        os.chown(report, uid, gid)
    print("\n".join(lines))
    print(f"[done] {report}")


if __name__ == "__main__":
    main()
