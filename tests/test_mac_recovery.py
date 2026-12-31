"""Synthetic tests for macOS recovery, request queuing and a closed askpass pipe."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from mac_recovery import Backend, ProxyQueue, Recovery, probe_ssh, queue_eligible


@unittest.skipUnless(sys.platform == 'darwin', 'private macOS tests')
class MacRecoveryTests(unittest.TestCase):
    def test_mux_peer_reply_and_silent_timeout_are_distinguished(self):
        local = subprocess.CompletedProcess([], 0)
        remote_refusal = subprocess.CompletedProcess([], 255, stderr=(
            b'mux_client_request_stdio_fwd: stdio forward request failed: Session open refused by peer'))
        silent = subprocess.TimeoutExpired(['ssh', '-W', '/dev/null'], 3)
        for result, expected in [(remote_refusal, True), (silent, False)]:
            with self.subTest(expected=expected), patch('mac_recovery.subprocess.run',
                                                       side_effect=[local, result]) as run:
                self.assertIs(probe_ssh('/tmp/fixture-socket', 3), expected)
                check, request = (call.args[0] for call in run.call_args_list)
                self.assertIn('ProxyCommand=/usr/bin/false', request)
                self.assertIn('-O', check)
                self.assertEqual(request[-3:-1], ['-W', '/dev/null'])
        with patch('mac_recovery.subprocess.run',
                   return_value=subprocess.CompletedProcess([], 255)) as unavailable:
            self.assertIsNone(probe_ssh('/tmp/fixture-socket', 3))
            unavailable.assert_called_once()

    def test_route_backoff_stagger_and_coalescing(self):
        now = [100.]
        route = [True]
        recovery = Recovery(route=lambda host: route[0], clock=lambda: now[0], displays=lambda: True)
        self.addCleanup(recovery.probes.shutdown)
        root = '192.0.2.15'
        child = SimpleNamespace(last_start=99, next_start=130, failures=3)
        self.assertFalse(recovery.admit(child, root))
        recovery.wake()
        self.assertTrue(recovery.promote_wake())
        now[0] += .5
        recovery.wake()
        self.assertFalse(recovery.promote_wake())
        self.assertTrue(recovery.admit(child, root))

        sibling = SimpleNamespace(last_start=0, next_start=0, failures=0)
        self.assertFalse(recovery.admit(sibling, root))
        now[0] += .2
        self.assertTrue(recovery.admit(sibling, root))
        route[0] = False
        now[0] += .5
        self.assertFalse(recovery.admit(child, root))
        now[0] += 60
        self.assertFalse(recovery.admit(child, root))
        route[0] = True
        now[0] += .5
        self.assertFalse(recovery.admit(child, root))
        now[0] += .5
        self.assertTrue(recovery.admit(child, root))

    def test_dark_wakes_coalesce_until_display_activity_demand_or_bounded_check(self):
        now, display = [100.], [False]
        recovery = Recovery(route=lambda _: True, clock=lambda: now[0], displays=lambda: display[0])
        self.addCleanup(recovery.probes.shutdown)
        recovery.wake()
        self.assertFalse(recovery.promote_wake())
        now[0] += 33
        recovery.wake()
        self.assertFalse(recovery.promote_wake())
        self.assertEqual(recovery.pending_wake, 100)
        display[0] = True
        self.assertTrue(recovery.promote_wake())
        now[0] += 33
        display[0] = False
        recovery.wake()
        self.assertTrue(recovery.promote_wake(network_demand=True))
        now[0] += 33
        recovery.wake()
        now[0] += 75
        self.assertTrue(recovery.promote_wake())
        now[0] += 3
        display[0] = None
        recovery.wake()
        self.assertTrue(recovery.promote_wake())

    def test_queue_discards_empty_disconnect_but_preserves_half_close(self):
        with socket.socket() as backend:
            backend.bind(('127.0.0.1', 0))
            backend.listen()
            backend.settimeout(.4)
            proxy = ProxyQueue(0, pending=4, wait=1)
            process = SimpleNamespace(poll=lambda: None)
            member = Backend(backend.getsockname()[1], SimpleNamespace(proc=process), process)
            try:
                socket.create_connection(('127.0.0.1', proxy.port)).close()
                time.sleep(.05)
                proxy.set_backends([member])
                with self.assertRaises(socket.timeout):
                    backend.accept()
                proxy.set_backends(())
                with socket.create_connection(('127.0.0.1', proxy.port), timeout=2) as client:
                    client.sendall(b'fixture')
                    client.shutdown(socket.SHUT_WR)
                    proxy.set_backends([member])
                    upstream, _ = backend.accept()
                    with upstream, upstream.makefile('rb') as reader:
                        upstream.settimeout(1)
                        self.assertEqual(reader.read(), b'fixture')
                        upstream.sendall(b'done')
                        upstream.shutdown(socket.SHUT_WR)
                        self.assertEqual(client.recv(4), b'done')
            finally:
                proxy.close()
        self.assertFalse(queue_eligible({'kind': 'socks'}))
        self.assertFalse(queue_eligible({'kind': 'local', 'probe_type': 'tcp'}))
        self.assertTrue(queue_eligible({'kind': 'local', 'probe_type': 'http'}))
        self.assertFalse(queue_eligible({'kind': 'socks', 'probe_type': None}))
        self.assertFalse(queue_eligible({'kind': 'local', 'probe_type': 'tcp'}))

    def test_reachable_to_reachable_interface_change_revalidates_the_existing_ssh(self):
        now = [100.]
        network = ['fixture-a']
        recovery = Recovery(route=lambda _: True, clock=lambda: now[0], network_stamp=lambda: network[0])
        self.addCleanup(recovery.probes.shutdown)
        process = SimpleNamespace(pid=999)
        child = SimpleNamespace(proc=process, last_start=90, mac_socket=SimpleNamespace(is_socket=lambda: True))
        self.assertFalse(recovery.check_network())
        self.assertFalse(recovery.path('fixture')[0])  # Initial settle.
        now[0] += 1
        self.assertTrue(recovery.transport_ready(child, 'fixture', require_proof=True))
        now[0] += 1
        network[0] = 'fixture-b'
        self.assertTrue(recovery.check_network())
        self.assertFalse(recovery.transport_ready(child, 'fixture', require_proof=True))
        now[0] += 1
        with patch('mac_recovery.probe_ssh', return_value=True):
            self.assertFalse(recovery.transport_ready(child, 'fixture', require_proof=True))
            child.wake_proof[2].result(timeout=1)
            self.assertTrue(recovery.transport_ready(child, 'fixture', require_proof=True))
        self.assertIs(child.proc, process)

    def test_old_generation_is_never_dialed_even_if_its_port_still_listens(self):
        with socket.socket() as backend:
            backend.bind(('127.0.0.1', 0))
            backend.listen()
            backend.settimeout(.3)
            proxy = ProxyQueue(0, pending=4, wait=1)
            process = SimpleNamespace(poll=lambda: None)
            child = SimpleNamespace(proc=process)
            try:
                proxy.set_backends([Backend(backend.getsockname()[1], child, process)])
                child.proc = SimpleNamespace(poll=lambda: None)
                with socket.create_connection(('127.0.0.1', proxy.port), timeout=2) as client:
                    client.sendall(b'must-wait')
                    with self.assertRaises(socket.timeout):
                        backend.accept()
                    proxy.set_backends([Backend(backend.getsockname()[1], child, child.proc)])
                    upstream, _ = backend.accept()
                    with upstream, upstream.makefile('rb') as reader:
                        self.assertEqual(reader.read(len(b'must-wait')), b'must-wait')
            finally:
                proxy.close()

    def test_closed_askpass_pipe_has_clean_failure_without_stderr(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as folder:
            helper = Path(folder) / 'helper'
            helper.write_text('#!/usr/bin/python3\nimport os\nos.write(1, bytes([120]) * 8192 + bytes([10]))\n')
            helper.chmod(0o700)
            code = 'from mac_askpass import relay; import sys; sys.exit(relay(sys.argv[1], []))'
            read_fd, write_fd = os.pipe()
            os.close(read_fd)
            try:
                done = subprocess.run([sys.executable, '-B', '-c', code, str(helper)], cwd=root,
                                      stdout=write_fd, stderr=subprocess.PIPE, timeout=12)
            finally:
                os.close(write_fd)
            self.assertEqual(done.returncode, 1)
            self.assertEqual(done.stderr, b'')
