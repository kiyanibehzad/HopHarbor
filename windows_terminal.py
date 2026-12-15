"""One private Windows terminal worker. Its only UI transport is inherited pipes."""
import base64
from collections import deque
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import sys
import threading
import time
from types import SimpleNamespace

from manager import Manager
import windows_platform as native
from windows_conpty import Console
from windows_session import AuthenticationDirectory, WindowsAuthenticationProof


def servers(data):
    entries = native.read_private_json(data / 'config.json', 1024 * 1024)['servers']
    if not isinstance(entries, list) or len(entries) > 100:
        raise ValueError('Invalid session list.')
    result = {}
    for row in entries:
        ident = row['id']
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}', ident) or ident in result:
            raise ValueError('Invalid session ID.')
        result[ident] = row
    return result


def route(entries, ident):
    if ident not in entries:
        raise ValueError('Unknown session.')
    selected = {}
    while ident:
        if ident in selected or ident not in entries:
            raise ValueError('Invalid session route.')
        row = entries[ident]
        if row.get('identity_required') and not row.get('identity_file'):
            raise ValueError('Missing identity.')
        selected[ident] = dict(row)
        ident = row.get('jump_id')
    return list(selected.values())


def emit(kind, **fields):
    sys.stdout.buffer.write((json.dumps(dict(type=kind, **fields), separators=(',', ':')) + '\n').encode())
    sys.stdout.buffer.flush()


def relay(console, proof, child):
    incoming = queue.Queue(maxsize=32)
    outgoing = queue.Queue(maxsize=32)
    stopped = threading.Event()
    draining = threading.Event()
    authenticated = threading.Event()
    resize_lock = threading.Lock()
    pending_resize = None

    def read_panel():
        nonlocal pending_resize
        try:
            # No buffered Python stream lock held across interpreter shutdown.
            with os.fdopen(os.dup(sys.stdin.fileno()), 'rb', buffering=8192) as stream:
                while not stopped.is_set():
                    line = stream.readline(16000)
                    if not line.endswith(b'\n'):
                        break
                    msg = json.loads(line)
                    action = msg.get('action')
                    if action == 'resize':
                        size = (msg.get('cols'), msg.get('rows'))
                        with resize_lock:
                            if authenticated.is_set():
                                incoming.put_nowait(('resize', size))
                            else:
                                pending_resize = size
                    elif action == 'input' and authenticated.is_set():
                        value = base64.b64decode(msg['data'], validate=True)
                        if not 0 < len(value) <= 8192:
                            break
                        incoming.put_nowait(('input', value))
        except (ValueError, TypeError, KeyError, AttributeError, OSError, queue.Full):
            pass
        finally:
            stopped.set()

    def write_console():
        try:
            while not stopped.is_set():
                try:
                    action, value = incoming.get(timeout=.2)
                except queue.Empty:
                    continue
                if action == 'resize':
                    try:
                        console.resize(*value)
                    except OSError:
                        # A failed geometry update does not close an authenticated SSH session.
                        pass
                else:
                    view = memoryview(value)
                    while view and not stopped.is_set():
                        view = view[console.input.write(view):]
        except (ValueError, OSError):
            stopped.set()

    def read_console():
        try:
            while chunk := console.output.read(8192):
                while not draining.is_set():
                    try:
                        outgoing.put(chunk, timeout=.1)
                        break
                    except queue.Full:
                        pass
        except OSError:
            pass
        finally:
            console.output.close()

    reader = threading.Thread(target=read_console, daemon=True)
    writer = threading.Thread(target=write_console, daemon=True)
    reader.start()
    writer.start()
    threading.Thread(target=read_panel, daemon=True).start()
    early = deque()
    early_bytes = 0
    deadline = time.monotonic() + 30
    try:
        while not stopped.is_set():
            code = console.process.poll()
            if code is not None:
                # Closing the HPCON allows the reader to drain ConPTY's last frame.
                return code
            if not authenticated.is_set():
                if time.monotonic() > deadline:
                    raise TimeoutError()
                if proof.ready(child):
                    with resize_lock:
                        if pending_resize is not None:
                            incoming.put_nowait(('resize', pending_resize))
                        authenticated.set()
                    emit('authenticated')
                    while early:
                        emit('output', data=base64.b64encode(early.popleft()).decode('ascii'))
            try:
                chunk = outgoing.get(timeout=.08)
            except queue.Empty:
                continue
            if authenticated.is_set():
                emit('output', data=base64.b64encode(chunk).decode('ascii'))
            else:
                early.append(chunk)
                early_bytes += len(chunk)
                if early_bytes > 256 * 1024:
                    raise ValueError('Pre-authentication output limit reached.')
    finally:
        natural = console.process.poll() is not None and authenticated.is_set() and not stopped.is_set()
        stopped.set()
        if natural:
            # Close and drain concurrently, including on pre-24H2 ConPTY.
            closer = threading.Thread(target=console.close)
            closer.start()
            try:
                while reader.is_alive() or not outgoing.empty():
                    try:
                        chunk = outgoing.get(timeout=.1)
                    except queue.Empty:
                        continue
                    emit('output', data=base64.b64encode(chunk).decode('ascii'))
            finally:
                draining.set()
                closer.join()
        else:
            draining.set()
            console.close()
        reader.join()
        writer.join()


def same_fixture_identity(actual, expected):
    # Win32 and .NET may supply different 8.3/long spellings of the very same
    # file. Both handles must pass the private-file, reparse and link checks.
    with os.fdopen(native.open_private_file(actual, os.O_RDONLY), 'rb') as left, \
         os.fdopen(native.open_private_file(expected, os.O_RDONLY), 'rb') as right:
        return os.path.sameopenfile(left.fileno(), right.fileno())


def run(data, ident, loopback_only=False):
    def stage(name):
        if loopback_only:
            emit('stage', name=name)

    stage('data-validated')
    app = Path(__file__).resolve().parent
    entries = servers(data)
    manager = Manager.__new__(Manager)
    manager.data, manager.app = data, app
    manager.config = {'servers': route(entries, ident), 'tunnels': []}
    manager.validate_all(manager.config)
    stage('route-validated')
    if loopback_only:
        for row in manager.config['servers']:
            if (not ipaddress.ip_address(row['host']).is_loopback
                    or not re.fullmatch(r'term_(?:edge|jump|direct)_[a-f0-9]{16}', row['id'])
                    or row.get('identity_file') and not same_fixture_identity(row['identity_file'], data / 'fixture identity')):
                raise ValueError('Fixture sessions must use their own loopback identities.')
            if row.get('identity_file') and Path(row['identity_file']) != data / 'fixture identity':
                stage('identity-alias-matched')
    stage('identity-validated')
    with os.fdopen(native.open_private_file(data / 'known_hosts', os.O_RDONLY), 'rb') as stream:
        pins = stream.read(1024 * 1024 + 1)
    if len(pins) > 1024 * 1024:
        raise ValueError('Invalid trust store.')
    stage('pins-read')
    private = AuthenticationDirectory(data / 'runtime', 'hh-proof-')
    try:
        scope = Path(private.name)
        config, trust = scope / 'ssh_config', scope / 'known_hosts'
        native.atomic_write(trust, pins.decode('utf-8'))
        native.atomic_write(config, manager.ssh_config_text(trust, isolated_auth=loopback_only))
        proof = WindowsAuthenticationProof(scope / 'control')
        child = SimpleNamespace(generation=1, blocked=False, proc=None)
        ssh = native.ssh_executable()
        env = {k: v for k, v in os.environ.items() if k.upper() in {
            'SYSTEMROOT', 'WINDIR', 'USERPROFILE', 'LOCALAPPDATA', 'APPDATA', 'TEMP', 'TMP',
            'HOMEDRIVE', 'HOMEPATH', 'USERNAME', 'USERDOMAIN', 'SSH_AUTH_SOCK', 'PROGRAMDATA'}}
        system = Path(ssh).parent.parent
        env.update(PATH=os.pathsep.join(map(str, (app / 'bin', system, Path(ssh).parent))),
                   COMSPEC=str(system / 'cmd.exe'), TERM='xterm-256color', LC_ALL='C',
                   PM_DATA_DIR=str(data), PM_SERVER_ID=ident, HOPHARBOR_APP=str(app),
                   HOPHARBOR_TERMINAL_SCOPE=scope.name, SSH_ASKPASS=str(app / 'bin' / 'HopHarborHelper.exe'),
                   SSH_ASKPASS_REQUIRE='force', DISPLAY='HopHarbor')
        if loopback_only:
            env['HOPHARBOR_TERMINAL_PROBE'] = '1'
        env.update(proof.begin(child))
        argv = [ssh, '-F', str(config), '-tt', '-e', 'none', '-o', 'ClearAllForwardings=yes',
                '-o', 'ForwardAgent=no', '-o', 'ForwardX11=no', *proof.options(), 'pm_' + ident]
        stage('scope-ready')
        console = Console(argv, env)
        stage('child-started')
        child.proc = console.process
        code = relay(console, proof, child)
        if code is not None:
            emit('exit', code=code)
        else:
            stage('relay-stopped')
    finally:
        private.cleanup()


if __name__ == '__main__':
    try:
        if len(sys.argv) < 3 or sys.argv[3:] not in ([], ['--loopback-only']):
            raise ValueError()
        data_dir = Path(sys.argv[1])
        native.validate_private_directory(data_dir)
        run(data_dir, sys.argv[2], bool(sys.argv[3:]))
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    except Exception:
        emit('error', message='Unable to open the SSH terminal. Check the saved Session, verified host key and Firewall route.')
        sys.exit(1)
