"""Private worker data must never be printed by native qualification diagnostics."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from windows_terminal_native import check_conpty, worker_event, write_report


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

    def test_failure_report_retains_other_cases_without_qualifying_the_package(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            args = SimpleNamespace(portable=root / 'package.zip', report=root / 'report.json')
            args.portable.write_bytes(b'fixture')
            cases = [dict(case='firewall-route', result='failed'), dict(case='webview2', result='passed')]
            write_report(args, cases, [], ok=False)
            evidence = json.loads(args.report.read_text())
            self.assertFalse(evidence['ok'])
            self.assertTrue(evidence['webview2'])
            self.assertEqual(evidence['cases'], cases)
            self.assertEqual(evidence['package_sha256'], hashlib.sha256(b'fixture').hexdigest())
