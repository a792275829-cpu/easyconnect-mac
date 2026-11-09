#!/usr/bin/env python3
"""Offline IPC checks for the packaged native app; never authenticates to a VPN."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import sys
import unittest
import uuid

APP = Path(os.environ.get('ECNATIVE_TEST_APP', '/Applications/ECNative.app'))
BINARY = APP / 'Contents/MacOS/ECNative'


class NativeBridgeTests(unittest.TestCase):
    def session(self, changes=None, extra=b'', parent_private=True, binary=BINARY, stop_when_running=False):
        directory = Path('/tmp') / ('ecnative-' + str(uuid.uuid4()))
        directory.mkdir(mode=0o700 if parent_private else 0o755)
        listener = socket.socket(socket.AF_UNIX)
        endpoint = str(directory / 'control.sock')
        listener.bind(endpoint)
        os.chmod(endpoint, 0o600)
        listener.listen()
        listener.settimeout(4)
        process = subprocess.Popen([str(binary), '--worker', endpoint],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            if not parent_private:
                self.assertEqual(process.wait(timeout=3), 2)
                return []
            with listener.accept()[0] as peer:
                peer.settimeout(4)
                request = dict(server='http://untrusted.invalid', username='offline-test-user',
                               password='offline-test-password', mode='dry', routes=[], seconds=30)
                request.update(changes or {})
                peer.sendall(json.dumps(request).encode() + b'\n' + extra)
                with peer.makefile('rb') as stream:
                    events = []
                    for line in stream:
                        event = json.loads(line)
                        events.append(event)
                        if stop_when_running and '进入转发循环' in event.get('text', ''):
                            peer.sendall(b'{"command":"stop"}\n')
            process.wait(timeout=3)
            self.assertTrue(any(event.get('event') == 'exit' for event in events))
            self.assertNotIn('offline-test-password', json.dumps(events))
            return events
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            listener.close()
            shutil.rmtree(directory)

    def test_non_https_target_is_rejected_without_network(self):
        events = self.session()
        self.assertEqual(events[-1]['code'], 2)
        self.assertIn('HTTPS', events[-1]['message'])

    def test_root_is_required_for_real_tunnel(self):
        if os.geteuid() == 0:
            self.skipTest('This boundary test must run as a regular user')
        self.assertEqual(self.session(dict(mode='tun'))[-1]['code'], 2)

    def test_invalid_routes_are_rejected_before_engine_launch(self):
        events = self.session(dict(server='https://example.invalid', routes=['127.0.0.1; whoami']))
        self.assertEqual(events[-1]['code'], 2)
        self.assertIn('CIDR', events[-1]['message'])

    def test_private_parent_directory_is_required(self):
        self.session(parent_private=False)

    def test_portal_redaction_and_stop_with_offline_engine(self):
        with tempfile.TemporaryDirectory(prefix='ecnative-test-app-') as temporary:
            clone = Path(temporary) / 'ECNative.app'
            shutil.copytree(APP, clone)
            stub = clone / 'Contents/Resources/ecnative'
            stub.write_text("#!" + sys.executable + "\n" + r'''import json, os, signal, time
signal.signal(signal.SIGINT, lambda *_: (print("[exit] 路由已清理", flush=True), exit(0)))
print('[portal] ' + json.dumps({'resources': [], 'groups': []}), flush=True)
print('[login] TwfID=mock-issued-token', flush=True)
print('[debug] ' + os.environ['ECNATIVE_PASSWORD'], flush=True)
print('[app] 进入转发循环', flush=True)
while True: time.sleep(.1)
''')
            stub.chmod(0o755)
            worker = clone / 'Contents/MacOS/ECNative'
            events = self.session(dict(server='https://offline.invalid'), binary=worker, stop_when_running=True)
            self.assertTrue(any(event.get('event') == 'portal' for event in events))
            self.assertNotIn('mock-issued-token', json.dumps(events))
            self.assertEqual(events[-1]['code'], 0)
            self.assertFalse(any(event.get('event') == 'proxy-error' or
                                 event.get('text', '').startswith('[proxy]') for event in events))
            self.assertTrue(any('路由已清理' in event.get('text', '') for event in events))
            # Coalesced cancellation must not disappear behind the initial JSON request.
            events = self.session(dict(server='https://offline.invalid'), binary=worker,
                                  extra=b'{"command":"stop"}\n')
            self.assertEqual(events[-1]['event'], 'exit')

    def test_helper_security_and_cancellation_without_authorization(self):
        result = subprocess.run([str(BINARY), '--helper-self-test'],
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('PASS', result.stdout)

    def test_regular_user_cannot_install_or_serve_privileged_helper(self):
        if os.geteuid() == 0:
            self.skipTest('Requires an unprivileged user')
        for mode in ('--install-helper', '--privileged-helper'):
            result = subprocess.run([str(BINARY), mode, str(os.getuid())],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2)

    def test_packaged_engine_and_signature(self):
        result = subprocess.run([str(BINARY), '--smoke-test'], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertIn('RC4', result.stdout)
        result = subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(APP)],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)

    def test_no_python_or_browser_runtime_is_bundled(self):
        resources = {path.name for path in (APP / 'Contents/Resources').iterdir()}
        self.assertEqual(resources, {'ecnative', 'AppIcon.icns'})


if __name__ == '__main__':
    unittest.main(verbosity=2)
