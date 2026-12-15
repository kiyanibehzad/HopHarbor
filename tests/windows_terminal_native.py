#!/usr/bin/env python3
"""Qualify a Windows portable ZIP using native ConPTY and two synthetic loopback SSH servers.

Run on Windows with test-only AsyncSSH installed in the driver Python. The payload always
uses its own native Python, helper and system OpenSSH. Nothing is installed or registered.
"""
import argparse
import asyncio
import base64
from contextlib import AsyncExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]

PROXY_MARKERS = ('hop-entered', 'scope-selected', 'proxy-files-validated', 'proxy-stdio-ready',
                 'proxy-stderr-isolated', 'proxy-stderr-redirected', 'proxy-attributes-ready', 'proxy-child-started',
                 'password-request', 'password-jump-id', 'password-supplied', 'passphrase-request',
                 'passphrase-supplied', 'proxy-child-exit-zero', 'proxy-child-exit-error')
UI_STAGES = ('panel', 'saved-session', 'authenticate', 'render-authenticated', 'paste', 'resume', 'duplicate', 'reconnect',
             'disconnect', 'connect', 'close-duplicate', 'hide-reopen', 'close-all', 'complete')

WORKER_STAGES = ('data-validated', 'route-validated', 'identity-validated', 'pins-read', 'scope-ready',
                 'child-started', 'relay-stopped', 'identity-alias-matched')
UI_EVENTS = (*WORKER_STAGES, 'worker-started', 'worker-start-error', 'authenticated', 'output-ack',
             'worker-error', 'ssh-exit', 'input-forwarded', 'invalid-frame', 'ack-timeout', 'pump-error', 'worker-reaped')


def unpack(package, app, native):
    spec = importlib.util.spec_from_file_location('builder', ROOT / 'packaging/build_windows.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    native.ensure_private_directory(app)
    with zipfile.ZipFile(package) as archive:
        manifest = json.loads(archive.read('HopHarbor/PACKAGE-SHA256.json'))
        seen = set()
        for member, name in builder.safe_zip_members(archive):
            if not name.startswith('HopHarbor/'):
                raise ValueError('Invalid package root')
            name = name[len('HopHarbor/'):]
            body = archive.read(member)
            if name != 'PACKAGE-SHA256.json':
                if manifest.get(name) != hashlib.sha256(body).hexdigest():
                    raise ValueError('Package digest mismatch')
                seen.add(name)
            path = app / name
            for folder in reversed(path.parents):
                if folder.is_relative_to(app) and not folder.exists():
                    native.ensure_private_directory(folder)
            with os.fdopen(native.open_private_file(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY), 'wb') as output:
                output.write(body)
        if seen != set(manifest):
            raise ValueError('Missing package file')
    metadata = json.loads((app / 'hopharbor-package.json').read_text())
    import ctypes
    process_machine, machine = ctypes.c_ushort(), ctypes.c_ushort()
    kernel = native._api().k
    kernel.IsWow64Process2.argtypes = [native.HANDLE, ctypes.POINTER(ctypes.c_ushort), ctypes.POINTER(ctypes.c_ushort)]
    native._api().check(kernel.IsWow64Process2(kernel.GetCurrentProcess(), ctypes.byref(process_machine),
                                               ctypes.byref(machine)), 'Windows architecture')
    arch = {0x8664: 'x64', 0xAA64: 'arm64'}.get(machine.value)
    # An emulated driver may prepare a fixture, but the client under test must be native.
    if metadata['architecture'] != arch or (metadata['version'], metadata['build']) != (builder.VERSION, builder.BUILD):
        raise ValueError('Use a matching native Windows package and checkout')


def check_conpty(app):
    # Redirect all three parent streams as the desktop does. Only the bitmask from
    # the known probe is reported. Never print captured worker or terminal bytes.
    try:
        result = subprocess.run([str(app / 'runtime/python.exe'), '-B', str(ROOT / 'tests/windows_conpty_probe.py')],
                                input=b'', capture_output=True, cwd=app, timeout=15)
    except subprocess.TimeoutExpired:
        raise ValueError('ConPTY standard handle probe timed out') from None
    if 41 <= result.returncode <= 47:
        handles = [name for fd, name in enumerate(('stdin', 'stdout', 'stderr'))
                   if (result.returncode - 40) & (1 << fd)]
        raise ValueError('ConPTY client missing console handles: ' + ', '.join(handles))
    if result.returncode or result.stdout:
        raise ValueError(f'ConPTY probe failed (exit={result.returncode}, stdout_bytes={len(result.stdout)})')


def worker_event(line, authenticated):
    try:
        event = json.loads(line)
    except ValueError:
        event = None
    if not isinstance(event, dict) or event.get('type') not in ('stage', 'authenticated', 'output', 'error', 'exit'):
        phase = 'after authentication' if authenticated else 'before authentication'
        raise ValueError(f'Invalid worker event {phase} (bytes={len(line)})')
    return event


async def qualify(args, data, app, native, lifetime, cases):
    import asyncssh
    import manager as pm

    phrase, password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    client_key = asyncssh.generate_private_key('ssh-rsa', key_size=2048)
    edge_key, jump_key = (asyncssh.generate_private_key('ssh-ed25519') for _ in range(2))
    counters = {'accepted_input': 0, 'forbidden_input': 0, 'jump_password': 0, 'resize': 0, 'initial_size': 0}
    for role in ('jump', 'edge'):
        for stage in ('tcp', 'auth', 'key_valid', 'password_attempt', 'forward', 'disconnected'):
            counters[f'{role}_{stage}'] = 0
    ports = {}
    direct_name, jump_name, edge_name = ('term_' + role + '_' + secrets.token_hex(8) for role in ('direct', 'jump', 'edge'))

    class Shell(asyncssh.SSHServerSession):
        def connection_made(self, channel):
            self.channel = channel
            self.received = b''

        def pty_requested(self, term_type, term_size, term_modes):
            if term_size[:2] == (101, 33):
                counters['initial_size'] += 1
            return True

        def terminal_size_changed(self, width, height, *unused):
            if (width, height) == (101, 33):
                counters['resize'] += 1

        def shell_requested(self):
            return True

        def session_started(self):
            self.channel.write(b'FIXTURE-READY\r\n')

        def data_received(self, contents, datatype):
            # This echo protocol never interprets input as a command.
            self.received = (self.received + contents)[-4096:]
            if b'STALE' in self.received or b'first' in self.received:
                counters['forbidden_input'] += 1
                self.received = b''
            if b'probe' in self.received:
                counters['accepted_input'] += 1
                self.channel.write(b'FIXTURE-RECEIVED\r\n')
                self.received = b''

    class Server(asyncssh.SSHServer):
        def __init__(self, jump):
            self.jump = jump
            self.role = "jump" if jump else "edge"

        def connection_made(self, connection):
            self.connection = connection
            counters[self.role + '_tcp'] += 1

        def connection_lost(self, exc):
            counters[self.role + '_disconnected'] += 1

        def begin_auth(self, username):
            counters[self.role + "_auth"] += 1
            self.connection.send_auth_banner('Synthetic authentication banner\r\n')
            return True

        def public_key_auth_supported(self):
            return not self.jump

        async def validate_public_key(self, username, key):
            await asyncio.sleep(.15)
            ok = username == 'fixture' and key.get_fingerprint() == client_key.get_fingerprint()
            if ok:
                counters[self.role + '_key_valid'] += 1
            return ok

        def password_auth_supported(self):
            return self.jump

        def validate_password(self, username, candidate):
            counters[self.role + '_password_attempt'] += 1
            ok = username == 'fixture' and secrets.compare_digest(candidate, password)
            if ok:
                counters['jump_password'] += 1
            return ok

        def session_requested(self):
            return Shell()

        def connection_requested(self, host, port, *_):
            ok = host == '127.0.0.1' and port == ports['edge' if self.jump else 'echo']
            if ok:
                counters[self.role + '_forward'] += 1
            return ok

    async def echo(reader, writer):
        try:
            while chunk := await reader.read(1024):
                writer.write(chunk)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    echo_server = await asyncio.start_server(echo, '127.0.0.1', 0)
    await lifetime.enter_async_context(echo_server)
    ports['echo'] = echo_server.sockets[0].getsockname()[1]
    pins = []
    for role, key in (('edge', edge_key), ('jump', jump_key)):
        listener = await asyncssh.create_server(lambda jump=role == 'jump': Server(jump), '127.0.0.1', 0,
                      server_host_keys=[key], encoding=None, line_editor=False)
        await lifetime.enter_async_context(listener)
        ports[role] = listener.get_port()
        pins.append('[127.0.0.1]:%d %s' % (ports[role], key.export_public_key().decode().strip()))
    identity = data / 'fixture identity'
    native.atomic_write(identity, client_key.export_private_key('pkcs8-pem', passphrase=phrase).decode())
    base = dict(host='127.0.0.1', username='fixture', color='#387aac')
    direct = dict(base, id=direct_name, name='Direct fixture', port=ports['edge'], auth_mode='key', identity_file=str(identity))
    edge = dict(direct, id=edge_name, name='Terminal via Firewall fixture', jump_id=jump_name)
    jump = dict(base, id=jump_name, name='Firewall fixture', port=ports['jump'], auth_mode='password')
    native.atomic_json(data / 'config.json', dict(servers=[direct, jump, edge], tunnels=[]))
    pins_text = '\n'.join(pins) + '\n'
    native.atomic_write(data / 'known_hosts', pins_text)

    def vault(action, ident, **values):
        result = subprocess.run([str(app / 'bin/HopHarborHelper.exe'), action],
            input=json.dumps(dict(server_id=ident, **values)), capture_output=True, text=True, timeout=10, check=True)
        return json.loads(result.stdout)

    for ident, secret in ((edge_name, dict(key_passphrase=phrase)), (direct_name, dict(key_passphrase=phrase)),
                          (jump_name, dict(password=password))):
        status = vault('has', ident)
        if status['has_password'] or status['has_key_passphrase']:
            raise ValueError('Synthetic credential ID collision')
        lifetime.callback(vault, 'delete', ident)
        if not vault('put', ident, **secret)['ok']:
            raise ValueError('Synthetic credential write failed')
        saved = vault('has', ident)
        if saved['has_password'] != ('password' in secret) or saved['has_key_passphrase'] != ('key_passphrase' in secret):
            raise ValueError('Synthetic credential presence mismatch')

    http = pm.http.server.ThreadingHTTPServer(('127.0.0.1', 0), pm.Handler)
    lifetime.callback(http.server_close)
    manager = pm.Manager.__new__(pm.Manager)
    manager.allow_release_network = False
    pm.Manager.__init__(manager, data, app, http.server_port)
    http.manager = manager
    lifetime.callback(manager.shutdown)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    lifetime.callback(http.shutdown)

    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        forward_port = reserve.getsockname()[1]
    independent = native.spawn_owned([native.ssh_executable(), '-F', str(data / 'ssh_config'), '-N', '-n',
                              '-L', '127.0.0.1:%d:127.0.0.1:%d' % (forward_port, ports['echo']), 'pm_' + direct_name],
                              env=dict(manager.child_env, PM_SERVER_ID=direct_name))

    def stop_forward():
        independent.terminate_group()
        independent.wait(5)
        independent.close()
        independent.stdout.close()

    lifetime.callback(stop_forward)
    deadline = time.monotonic() + 20
    while True:
        try:
            reader, writer = await asyncio.open_connection('127.0.0.1', forward_port)
            break
        except OSError:
            if time.monotonic() >= deadline or independent.poll() is not None:
                raise ValueError('Independent forward failed')
            await asyncio.sleep(.1)
    lifetime.callback(writer.close)

    async def forward_alive():
        writer.write(b'owned')
        await writer.drain()
        assert await asyncio.wait_for(reader.readexactly(5), 5) == b'owned' and independent.poll() is None

    probe = data / 'runtime' / 'terminal-probe'
    native.ensure_private_directory(probe, exist_ok=False)
    failures = []

    async def worker(ident, state, negative, desktop_launch=False):
        # Same paths, hidden console, redirected streams and first resize frames as the .NET host.
        data_arg = data.resolve(strict=True) if desktop_launch else data
        proc = await asyncio.create_subprocess_exec(str(app / 'runtime/python.exe'), '-B', str(app / 'windows_terminal.py'),
            str(data_arg), ident, '--loopback-only', stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if desktop_launch else subprocess.DEVNULL, cwd=app if desktop_launch else None,
            creationflags=subprocess.CREATE_NO_WINDOW if desktop_launch else 0)
        async def discard_stderr():
            while await proc.stderr.read(8192):
                pass
        stderr_drain = asyncio.create_task(discard_stderr()) if desktop_launch else None
        async def send(action, **fields):
            eol = '\r\n' if desktop_launch else '\n'
            proc.stdin.write((json.dumps(dict(action=action, **fields)) + eol).encode())
            await proc.stdin.drain()
        def remote_size():
            return counters['resize'] + (counters['initial_size'] if desktop_launch else 0)
        initial_resize = remote_size()
        state.update(worker_started=True, authenticated=False, sent_probe=False)
        try:
            if desktop_launch:
                state['data_spelling_differs'] = data_arg != data
                await send('resize', cols=80, rows=24)
                await send('resize', cols=101, rows=33)
            await send('input', data=base64.b64encode(b'STALE\r').decode())
            auth = False
            received = bytearray()
            sent = False
            async with asyncio.timeout(38):
                while line := await proc.stdout.readline():
                    state['phase'] = 'decode-event'
                    state['event_bytes'] = len(line)
                    event = worker_event(line, auth)
                    state['phase'] = 'process-event'
                    state['event'] = event['type']
                    if event['type'] == 'stage':
                        assert event.get('name') in WORKER_STAGES
                        state['worker_stage'] = event['name']
                        if event['name'] == 'identity-alias-matched':
                            state['identity_alias_matched'] = True
                        continue
                    if event['type'] == 'authenticated':
                        assert not negative and not auth
                        auth = state['authenticated'] = True
                    elif event['type'] == 'output':
                        assert auth
                        received.extend(base64.b64decode(event['data'], validate=True))
                        if b'FIXTURE-READY' in received and not sent:
                            sent = state['sent_probe'] = True
                            if not desktop_launch:
                                await send('resize', cols=101, rows=33)
                            await send('input', data=base64.b64encode(b'probe\r').decode())
                        if b'FIXTURE-RECEIVED' in received:
                            state['phase'] = 'remote-resize'
                            async with asyncio.timeout(5):
                                while remote_size() == initial_resize:
                                    await asyncio.sleep(.05)
                            return
                    elif event['type'] in ('error', 'exit'):
                        if event['type'] == 'exit' and type(event.get('code')) is int:
                            state['ssh_exit'] = event['code']
                        assert negative and not auth and state.get('ssh_exit') != 0
                        return
                raise ValueError('Worker closed without a terminal result')
        finally:
            proc.stdin.close()
            try:
                if stderr_drain is None:
                    await asyncio.wait_for(proc.communicate(), 10)
                else:
                    async with asyncio.timeout(10):
                        while await proc.stdout.read(8192):
                            pass
                        await proc.wait()
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                state['worker_killed'] = True
                raise
            finally:
                state['worker_exit'] = proc.returncode
                if stderr_drain is not None:
                    await stderr_drain

    async def run_case(name, action, *, required=(), absent=(), required_stages=()):
        # Continue independent synthetic cases after failures, without emitting
        # exception messages, terminal data, paths, session IDs or credential values.
        for marker in PROXY_MARKERS:
            (probe / marker).unlink(missing_ok=True)
        before = counters.copy()
        state = {}
        failure = None
        try:
            await action(state)
        except TimeoutError:
            failure = 'timeout'
        except Exception:
            failure = 'failed'
        try:
            await forward_alive()
            forward_ok = True
        except (OSError, TimeoutError, AssertionError, asyncio.IncompleteReadError):
            forward_ok = False
        missing = [k for k in required if counters[k] == before[k]]
        unexpected = [k for k in absent if counters[k] != before[k]]
        inputs = counters['accepted_input'] - before['accepted_input']
        input_ok = ('accepted_input' not in required or inputs == 1) and counters['forbidden_input'] == 0
        pins_ok = (data / 'known_hosts').read_text(encoding='utf-8') == expected_pins
        scopes = len(list((data / 'runtime').glob('hh-proof-*')))
        markers = [k for k in PROXY_MARKERS if (probe / k).is_file()]
        missing_stages = [k for k in required_stages if k not in markers]
        if failure or missing or unexpected or missing_stages or not (input_ok and pins_ok and forward_ok) or scopes:
            failures.append(name)
        evidence = dict(case=name, result=failure or ('failed' if name in failures else 'passed'),
                        state=state, stages=markers, missing_stages=missing_stages, pins_intact=pins_ok, input_ok=input_ok,
                        requests={k: v - before[k] for k, v in counters.items() if v != before[k]},
                        required_missing=missing, unexpected=unexpected, proof_scopes=scopes,
                        independent_forward_ok=forward_ok, independent_forward_exit=independent.poll())
        cases.append(evidence)
        print(json.dumps(evidence), flush=True)

    async def ssh_case(name, ident, *, required, absent=(), required_stages=(), negative=False):
        await run_case(name, lambda state: worker(ident, state, negative), required=required, absent=absent,
                       required_stages=required_stages)

    await forward_alive()
    original_config = (data / 'ssh_config').read_text(encoding='utf-8')
    expected_pins = pins_text
    native.atomic_write(data / 'ssh_config', 'Host *\n  HostName 127.0.0.1\n  Port 1\n')
    try:
        await ssh_case('direct-key', direct_name, required=('edge_key_valid', 'accepted_input', 'resize'))
        await ssh_case('direct-firewall-password', jump_name, required=('jump_password', 'accepted_input', 'resize'))
        await ssh_case('firewall-route', edge_name, required=('jump_password', 'jump_forward', 'edge_key_valid',
                                                              'accepted_input', 'resize'),
                       required_stages=('scope-selected', 'proxy-child-started', 'password-jump-id',
                                        'password-supplied', 'passphrase-supplied'))
        try:
            vault('put', jump_name, password=secrets.token_urlsafe(24))
            await ssh_case('rejected-firewall-password', edge_name, negative=True,
                           required=('jump_password_attempt',), absent=('jump_password', 'jump_forward', 'edge_tcp'))
        finally:
            vault('put', jump_name, password=password)
        expected_pins = pins[0] + '\n'
        native.atomic_write(data / 'known_hosts', expected_pins)
        await ssh_case('unpinned-firewall', edge_name, negative=True, required=('jump_tcp',),
                       absent=('jump_auth', 'jump_password_attempt', 'jump_forward', 'edge_tcp'))
        expected_pins = pins[1] + '\n'
        native.atomic_write(data / 'known_hosts', expected_pins)
        await ssh_case('unpinned-destination', edge_name, negative=True, required=('jump_password', 'jump_forward', 'edge_tcp'),
                       absent=('edge_auth', 'edge_key_valid', 'accepted_input'))
    finally:
        native.atomic_write(data / 'ssh_config', original_config)
        expected_pins = pins_text
        native.atomic_write(data / 'known_hosts', expected_pins)
    async def restored_route(state):
        # An actual password-then-key login proves restoration before the UI starts.
        state['config_restored'] = (data / 'ssh_config').read_text(encoding='utf-8') == original_config
        state['pins_restored'] = (data / 'known_hosts').read_text(encoding='utf-8') == pins_text
        assert state['config_restored'] and state['pins_restored']
        await worker(edge_name, state, False, desktop_launch=True)
    await run_case('restored-desktop-launch', restored_route,
                   required=('jump_password', 'jump_forward', 'edge_key_valid', 'accepted_input'))
    checks = ['Restored Firewall credentials and pins with hidden desktop launch and early resize',
              'ConPTY owns stdin, stdout and stderr with redirected worker pipes',
              'Native ConPTY login with encrypted key', 'Password Firewall and independent route snapshot',
              'Rejected Firewall password and unpinned Firewall and destination', 'Pre-authentication input discarded',
              'Remote PTY resize and I/O', 'Existing forward kept the same open stream across tab teardown']

    async def webview(state):
        ui = await asyncio.create_subprocess_exec(str(app / 'ui/HopHarbor.exe'), '--terminal-smoke-test', '--data-dir', str(data))
        try:
            await asyncio.wait_for(ui.wait(), 240)
        finally:
            if ui.returncode is None:
                ui.kill()
                await ui.wait()
                state['ui_killed'] = True
            state['ui_exit'] = ui.returncode
            file = data / 'terminal-smoke.json'
            state['ui_report'] = file.is_file()
            if state['ui_report']:
                result = json.loads(file.read_bytes())
                # Only copy locally defined enums and counters into CI diagnostics.
                if result.get('stage') in UI_STAGES:
                    state['ui_stage'] = result['stage']
                state['ui_stages'] = [stage for stage in result.get('stages', []) if stage in UI_STAGES]
                events = result.get('terminalEvents', {})
                state['ui_events'] = {k: events[k] for k in UI_EVENTS if type(events.get(k)) is int}
                if type(result.get('lastWorkerExit')) is int:
                    state['worker_exit'] = result['lastWorkerExit']
                for key in ('workers', 'tabs', 'authenticated', 'replacements'):
                    if type(result.get(key)) is int:
                        state[key] = result[key]
                for key in ('panelReady', 'terminalReady', 'terminalVerified'):
                    if type(result.get(key)) is bool:
                        state[key] = result[key]
        if ui.returncode or not file.is_file() or result.get('ok') is not True:
            raise RuntimeError('WebView2 qualification failed')
        events = state['ui_events']
        assert events.get('worker-started', 0) >= 4 and events.get('worker-reaped') == events['worker-started']
        assert events.get('authenticated', 0) >= 4 and events.get('output-ack', 0) > 0
        assert result['workers'] == result['tabs'] == 0
        checks.extend(result['checks'])

    if not args.worker_only:
        await run_case('webview2', webview, required=('jump_password', 'jump_forward', 'edge_key_valid', 'accepted_input'))
    if failures:
        raise RuntimeError('Native qualification failed in ' + ', '.join(failures))
    assert counters['forbidden_input'] == 0
    assert not list((data / 'runtime').glob('hh-proof-*'))
    await forward_alive()
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--portable', type=Path, required=True)
    parser.add_argument('--worker-only', action='store_true', help='Run just the ConPTY tests on a non-interactive runner')
    parser.add_argument('--report', type=Path, help='Write a new JSON report outside the temporary fixture')
    args = parser.parse_args()
    if sys.platform != 'win32' or sys.version_info < (3, 11):
        parser.error('Use Windows and Python 3.11 or newer')
    sys.path.insert(0, str(ROOT))
    import windows_platform as native
    data = Path(tempfile.gettempdir()) / ('HopHarbor-Smoke-terminal-' + secrets.token_hex(16))
    cases = []
    native.ensure_private_directory(data, exist_ok=False)
    try:
        app = data / 'fixture-app'
        unpack(args.portable, app, native)
        check_conpty(app)
        sys.path.insert(0, str(app))
        async def test():
            async with AsyncExitStack() as lifetime:
                return await qualify(args, data, app, native, lifetime, cases)
        checks = asyncio.run(test())
    except Exception:
        if args.report:
            write_report(args, cases, [], ok=False)
        raise
    finally:
        for attempt in range(30):
            try:
                shutil.rmtree(data)
                break
            except PermissionError:
                if attempt == 29:
                    raise
                time.sleep(.25)
    write_report(args, cases, checks, ok=True)


def write_report(args, cases, checks, ok):
    digest = hashlib.sha256()
    with args.portable.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    webview2 = any(case['case'] == 'webview2' and case['result'] == 'passed' for case in cases)
    report = json.dumps({'ok': ok, 'checks': checks, 'cases': cases, 'webview2': webview2,
                         'package_sha256': digest.hexdigest()})
    if args.report:
        with args.report.open('x', encoding='utf-8') as stream:
            stream.write(report + '\n')
    if ok:
        print(report)


if __name__ == '__main__':
    main()
