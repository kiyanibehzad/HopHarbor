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
    if not isinstance(event, dict) or event.get('type') not in ('authenticated', 'output', 'error', 'exit'):
        phase = 'after authentication' if authenticated else 'before authentication'
        raise ValueError(f'Invalid worker event {phase} (bytes={len(line)})')
    return event


async def qualify(args, data, app, native, lifetime):
    import asyncssh
    import manager as pm

    phrase, password = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    client_key = asyncssh.generate_private_key('ssh-rsa', key_size=2048)
    edge_key, jump_key = (asyncssh.generate_private_key('ssh-ed25519') for _ in range(2))
    counters = {'accepted_input': 0, 'forbidden_input': 0, 'jump_password': 0, 'resize': 0}
    ports = {}
    direct_name, jump_name, edge_name = ('term_' + role + '_' + secrets.token_hex(8) for role in ('direct', 'jump', 'edge'))

    class Shell(asyncssh.SSHServerSession):
        def connection_made(self, channel):
            self.channel = channel
            self.received = b''

        def pty_requested(self, *unused):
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

        def connection_made(self, connection):
            self.connection = connection

        def begin_auth(self, username):
            self.connection.send_auth_banner('Synthetic authentication banner\r\n')
            return True

        def public_key_auth_supported(self):
            return not self.jump

        async def validate_public_key(self, username, key):
            await asyncio.sleep(.15)
            return username == 'fixture' and key.get_fingerprint() == client_key.get_fingerprint()

        def password_auth_supported(self):
            return self.jump

        def validate_password(self, username, candidate):
            ok = username == 'fixture' and secrets.compare_digest(candidate, password)
            if ok:
                counters['jump_password'] += 1
            return ok

        def session_requested(self):
            return Shell()

        def connection_requested(self, host, port, *_):
            return host == '127.0.0.1' and port == ports['edge' if self.jump else 'echo']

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
        vault('put', ident, **secret)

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

    async def worker(ident, negative=False):
        proc = await asyncio.create_subprocess_exec(str(app / 'runtime/python.exe'), '-B', str(app / 'windows_terminal.py'),
            str(data), ident, '--loopback-only', stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        async def send(action, **fields):
            proc.stdin.write((json.dumps(dict(action=action, **fields)) + '\n').encode())
            await proc.stdin.drain()
        try:
            await send('input', data=base64.b64encode(b'STALE\r').decode())
            auth = False
            received = bytearray()
            sent = False
            async with asyncio.timeout(38):
                while line := await proc.stdout.readline():
                    event = worker_event(line, auth)
                    if event['type'] == 'authenticated':
                        assert not negative and not auth
                        auth = True
                    elif event['type'] == 'output':
                        assert auth
                        received.extend(base64.b64decode(event['data'], validate=True))
                        if b'FIXTURE-READY' in received and not sent:
                            sent = True
                            await send('resize', cols=101, rows=33)
                            await send('input', data=base64.b64encode(b'probe\r').decode())
                        if b'FIXTURE-RECEIVED' in received:
                            return
                    elif event['type'] in ('error', 'exit'):
                        assert negative and not auth
                        return
                raise ValueError('Worker closed without a terminal result')
        finally:
            proc.stdin.close()
            try:
                await asyncio.wait_for(proc.communicate(), 10)
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                raise

    await forward_alive()
    original_config = (data / 'ssh_config').read_text(encoding='utf-8')
    native.atomic_write(data / 'ssh_config', 'Host *\n  HostName 127.0.0.1\n  Port 1\n')
    try:
        await worker(direct_name)
        await worker(edge_name)
        assert counters['accepted_input'] == 2 and counters['jump_password'] > 0 and counters['resize'] > 0
        native.atomic_write(data / 'known_hosts', pins[0] + '\n')
        await worker(edge_name, negative=True)
        assert (data / 'known_hosts').read_text(encoding='utf-8') == pins[0] + '\n'
    finally:
        native.atomic_write(data / 'ssh_config', original_config)
        native.atomic_write(data / 'known_hosts', pins_text)
    await forward_alive()
    checks = ['ConPTY owns stdin, stdout and stderr with redirected worker pipes',
              'Native ConPTY login with encrypted key', 'Password Firewall and independent route snapshot',
              'Unpinned Firewall rejected', 'Pre-authentication input discarded', 'Remote PTY resize and I/O',
              'Existing forward kept the same open stream across tab teardown']
    if not args.worker_only:
        ui = await asyncio.create_subprocess_exec(str(app / 'ui/HopHarbor.exe'), '--terminal-smoke-test', '--data-dir', str(data))
        try:
            await asyncio.wait_for(ui.wait(), 240)
        finally:
            if ui.returncode is None:
                ui.kill()
                await ui.wait()
        result = json.loads((data / 'terminal-smoke.json').read_text(encoding='utf-8'))
        if not result['ok'] or ui.returncode:
            raise RuntimeError('WebView2 test failed: ' + str(result.get('failure')))
        checks.extend(result['checks'])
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
    native.ensure_private_directory(data, exist_ok=False)
    try:
        app = data / 'fixture-app'
        unpack(args.portable, app, native)
        check_conpty(app)
        sys.path.insert(0, str(app))
        async def test():
            async with AsyncExitStack() as lifetime:
                return await qualify(args, data, app, native, lifetime)
        checks = asyncio.run(test())
    finally:
        for attempt in range(30):
            try:
                shutil.rmtree(data)
                break
            except PermissionError:
                if attempt == 29:
                    raise
                time.sleep(.25)
    with args.portable.open('rb') as stream:
        package_digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    report = json.dumps({'ok': True, 'checks': checks, 'webview2': not args.worker_only,
                         'package_sha256': package_digest})
    if args.report:
        with args.report.open('x', encoding='utf-8') as stream:
            stream.write(report + '\n')
    print(report)


if __name__ == '__main__':
    main()
