"""Private worker data must never be printed by native qualification diagnostics."""
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from windows_terminal_native import check_conpty, worker_event


class WorkerProtocolTests(unittest.TestCase):
    def test_accepts_worker_events_and_rejects_raw_terminal_output(self):
        self.assertEqual(worker_event(b'{"type":"authenticated"}\r\n', False), {'type': 'authenticated'})
        for authenticated in (False, True):
            for line in (b'fixture-private\r\n', b'{"type":"fixture-private"}', b'[]\n', b'\xff\n'):
                with self.subTest(authenticated=authenticated, length=len(line)):
                    with self.assertRaises(ValueError) as error:
                        worker_event(line, authenticated)
                    phase = 'after' if authenticated else 'before'
                    self.assertEqual(str(error.exception), f'Invalid worker event {phase} authentication (bytes={len(line)})')

    def test_probe_reports_only_the_affected_handles(self):
        for mask in range(1, 8):
            result = subprocess.CompletedProcess([], 40 + mask, b'private stdout', b'private stderr')
            with patch('windows_terminal_native.subprocess.run', return_value=result), self.assertRaises(ValueError) as error:
                check_conpty(Path('.'))
            names = [name for bit, name in ((1, 'stdin'), (2, 'stdout'), (4, 'stderr')) if mask & bit]
            self.assertEqual(str(error.exception), 'ConPTY client missing console handles: ' + ', '.join(names))
