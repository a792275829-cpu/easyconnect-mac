#!/usr/bin/env python3
"""Test supplied DOCX credentials without writing them into logs or app bundles."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
import zipfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('manual', type=Path)
parser.add_argument('--output', type=Path, default=Path(__file__).resolve().parents[1] / 'reports/connection-test.json')
parser.add_argument('--seconds', type=int, default=8)
parser.add_argument('--probe-tcp', help='Optional authorized IPv4:port for a TCP SYN probe')
args = parser.parse_args()
with zipfile.ZipFile(args.manual) as archive:
    root = ET.fromstring(archive.read('word/document.xml'))
namespace = {'w': 'http://schemas.openxmlformats.org/wordprocessingml/2006/main'}
paragraphs = [''.join(text.text or '' for text in paragraph.findall('.//w:t', namespace))
              for paragraph in root.findall('.//w:p', namespace)]
def value(prefix):
    return next(line for line in paragraphs if line.startswith(prefix)).split('：', 1)[1].strip().rstrip('。')
address, username, password = value('网址：'), value('账号：'), value('密码：')
gateway = urlsplit(address)
environment = os.environ.copy()
environment['ECNATIVE_PASSWORD'] = password
binary = Path(__file__).resolve().parents[1] / 'target/release/ecnative'
command = [str(binary), 'up', gateway.hostname, str(gateway.port or 443), '--login', '--user', username,
           '--seconds', str(args.seconds), '--dry-run']
if args.probe_tcp:
    command += ['--probe-tcp', args.probe_tcp]
print('开始真实网关协议测试；账号密码不会写入报告。', flush=True)
try:
    process = subprocess.run(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, timeout=150)
    output, code = process.stdout, process.returncode
except subprocess.TimeoutExpired as error:
    output = error.stdout or b''
    output = output.decode(errors='replace') if isinstance(output, bytes) else output
    code = 124
for secret in [username, password]:
    output = output.replace(secret, '[已隐藏]')
for secret in re.findall(r'TwfID=([^\s]+)', output):
    output = output.replace(secret, '[已隐藏]').replace(secret.encode().hex(), '[已隐藏]')
report = dict(gateway=address, mode='dry-run', authenticated='[login] ✅' in output,
              tunnel_ready='进入转发循环' in output, exit_code=code, output=output)
args.output.parent.mkdir(parents=True, exist_ok=True)
args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2))
print(output)
print('认证成功:', report['authenticated'], '隧道就绪:', report['tunnel_ready'], '退出码:', code)
