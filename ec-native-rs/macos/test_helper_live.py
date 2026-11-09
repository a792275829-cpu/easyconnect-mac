#!/usr/bin/env python3
"""Verify an already installed helper, without authorization prompts or VPN login."""
import json
import os
import re
from pathlib import Path
import shutil
import socket
import uuid
import unittest

REVISION = re.search(r'static let revision = "([^"]+)"',
                     (Path(__file__).parent / 'BuildRevision.swift').read_text()).group(1)

ENDPOINT = '/var/run/local.ecnative.network-helper.%d.sock' % os.getuid()


def ask(payload):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(4)
        client.connect(ENDPOINT)
        client.sendall(json.dumps(payload).encode() + b'\n')
        with client.makefile('rb') as stream:
            return json.loads(stream.readline())


@unittest.skipUnless(Path(ENDPOINT).exists(), 'Install the helper once before running live IPC checks')
class InstalledHelperTests(unittest.TestCase):
    def test_arbitrary_command_and_path_are_rejected(self):
        for path in ('/bin/sh', '/tmp/ecnative-invalid/control.sock', '/etc/passwd'):
            self.assertFalse(ask(dict(path=path, revision=REVISION))['accepted'])

    def test_repeated_workers_use_helper_without_vpn_or_authorization(self):
        for _ in range(3):
            directory = Path('/tmp/ecnative-' + str(uuid.uuid4()))
            directory.mkdir(mode=0o700)
            path = directory / 'control.sock'
            listener = socket.socket(socket.AF_UNIX)
            try:
                listener.bind(str(path)); path.chmod(0o600)
                listener.listen(); listener.settimeout(4)
                self.assertFalse(ask(dict(path=str(path), revision='wrong'))['accepted'])
                path.chmod(0o666)
                self.assertFalse(ask(dict(path=str(path), revision=REVISION))['accepted'])
                path.chmod(0o600)
                self.assertTrue(ask(dict(path=str(path), revision=REVISION))['accepted'])
                with listener.accept()[0] as peer:
                    peer.settimeout(4)
                    # Fails validation before launching the Rust engine or contacting any gateway.
                    request = dict(server='http://offline.invalid', username='offline-user',
                                   password='offline-value', mode='dry', routes=[], seconds=30)
                    peer.sendall(json.dumps(request).encode() + b'\n')
                    with peer.makefile('rb') as stream:
                        event = json.loads(stream.readline())
                    self.assertEqual(event['event'], 'exit')
                    self.assertEqual(event['code'], 2)
                    self.assertIn('HTTPS', event['message'])
            finally:
                listener.close(); shutil.rmtree(directory)


if __name__ == '__main__':
    unittest.main(verbosity=2)
