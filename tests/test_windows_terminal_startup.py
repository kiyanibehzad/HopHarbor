"""Worker startup must tolerate path aliases and early UI layout messages."""
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

import windows_terminal as terminal


class TerminalStartupTests(unittest.TestCase):
    def test_identity_requires_the_same_validated_file(self):
        with tempfile.TemporaryDirectory() as directory:
            expected = Path(directory) / 'fixture identity'
            alias = Path(directory) / 'FIXTUR~1'
            other = Path(directory) / 'different'
            expected.write_bytes(b'fixture')
            other.write_bytes(b'fixture')
            def private_open(name, flags):
                return os.open(expected if name == alias else name, flags)
            with mock.patch.object(terminal.native, 'open_private_file', side_effect=private_open) as opened:
                self.assertTrue(terminal.same_fixture_identity(alias, expected))
                self.assertFalse(terminal.same_fixture_identity(other, expected))
                self.assertEqual(opened.call_count, 4)
            with mock.patch.object(terminal.native, 'open_private_file', side_effect=PermissionError):
                with self.assertRaises(PermissionError):
                    terminal.same_fixture_identity(alias, expected)

    def test_early_sizes_are_coalesced_and_resize_failure_preserves_input(self):
        read_fd, write_fd = os.pipe()
        received_early = threading.Event()
        resize_attempted = threading.Event()
        input_delivered = threading.Event()
        console = mock.Mock()
        console.process.poll.return_value = None
        console.output = io.BytesIO()
        proof = mock.Mock()
        proof.ready.side_effect = lambda child: received_early.is_set()
        def resize(cols, rows):
            resize_attempted.set()
            raise OSError('fixture resize failure')
        def write(data):
            if bytes(data) == b'OK':
                input_delivered.set()
            return len(data)
        console.resize.side_effect = resize
        console.input.write.side_effect = write
        decode = json.loads
        def decode_line(line):
            event = decode(line)
            if event['action'] == 'barrier':
                received_early.set()
            return event
        with os.fdopen(read_fd, 'rb') as reader, ThreadPoolExecutor(1) as pool, \
             mock.patch.object(terminal.sys, 'stdin', reader), mock.patch.object(terminal.json, 'loads', decode_line), \
             mock.patch.object(terminal, 'emit') as emit:
            with os.fdopen(write_fd, 'wb', buffering=0) as writer:
                run = pool.submit(terminal.relay, console, proof, object())
                writer.write(b'{"action":"resize","cols":80,"rows":24}\r\n'
                             b'{"action":"resize","cols":101,"rows":33}\r\n'
                             b'{"action":"input","data":"U1RBTEU="}\r\n{"action":"barrier"}\r\n')
                self.assertTrue(resize_attempted.wait(3))
                writer.write(b'{"action":"input","data":"T0s="}\r\n')
                self.assertTrue(input_delivered.wait(3))
            self.assertIsNone(run.result(timeout=3))
        console.resize.assert_called_once_with(101, 33)
        console.input.write.assert_called_once()
        emit.assert_called_once_with('authenticated')
