#!/usr/bin/python3
"""Private POSIX terminal worker. Owns exactly one OpenSSH PTY."""

import base64
import errno
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time

MAX_QUEUE = 256 * 1024
MAX_COMMAND = 48 * 1024
ID = re.compile(r'[A-Za-z0-9_-]{1,64}\Z')


def private_bytes(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as file:
        st = os.fstat(file.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise ValueError('Private file required')
        data = file.read(limit + 1)
        if len(data) > limit:
            raise ValueError('Private file too large')
        return data


def saved_route(data, ident):
    config = json.loads(private_bytes(data / 'config.json', 1024 * 1024))
    servers = config['servers']
    if not isinstance(servers, list) or len(servers) > 100:
        raise ValueError('Invalid saved Sessions')
    by_id = {row['id']: row for row in servers}
    if len(by_id) != len(servers) or not isinstance(ident, str) or not ID.fullmatch(ident):
        raise ValueError('Invalid saved Session')
    chain = {}
    while ident:
        if ident in chain or ident not in by_id or not ID.fullmatch(ident):
            raise ValueError('Invalid Firewall chain')
        row = dict(by_id[ident])
        if row.get('identity_required') and not row.get('identity_file'):
            raise ValueError('Missing identity')
        chain[ident] = row
        ident = row.get('jump_id')
    return list(chain.values())


def terminal_arguments(config, ident, control):
    return ['/usr/bin/ssh', '-F', str(config), '-tt', '-e', 'none',
            '-M', '-S', str(control), '-o', 'ControlPersist=no',
            '-o', 'ClearAllForwardings=yes', '-o', 'ForwardAgent=no',
            '-o', 'ForwardX11=no', '-o', 'PermitLocalCommand=no',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
            'pm_' + ident]


def resize(fd, cols, rows):
    if type(cols) is int and type(rows) is int and 2 <= cols <= 512 and 2 <= rows <= 300:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))


def event(kind, **fields):
    return (json.dumps(dict(type=kind, **fields), separators=(',', ':')) + '\n').encode()


def cleanup_child(pid, master):
    # Do not reap the group leader before signaling its group. Holding its PID
    # protects against PID reuse while stopping any ProxyCommand hop processes.
    os.close(master)
    for sig in (signal.SIGHUP, signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pid, sig)
        except (ProcessLookupError, PermissionError):
            # Darwin can return EPERM once the group contains only an exited
            # leader. Before forkpty has made the group, signal our child PID.
            try:
                os.kill(pid, sig)
            except (ProcessLookupError, PermissionError):
                break
        if sig != signal.SIGKILL:
            time.sleep(.06)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def authenticated(pid, control):
    """Verify the private OpenSSH master belongs to this PTY, then retire its socket."""
    if not control.exists():
        return False
    try:
        check = subprocess.run(['/usr/bin/ssh', '-F', '/dev/null', '-S', str(control),
                                '-O', 'check', 'localhost'], stdin=subprocess.DEVNULL,
                               capture_output=True, timeout=1, env={'LC_ALL': 'C', 'PATH': '/usr/bin:/bin'})
        if check.returncode or ('pid=%s)' % pid).encode() not in check.stderr:
            return False
        control.unlink()
        return True
    except (OSError, subprocess.TimeoutExpired):
        return False


def relay(pid, master, control=None):
    for fd in (0, 1, master):
        os.set_blocking(fd, False)
    incoming, to_pty, to_ui = bytearray(), bytearray(), bytearray()
    closed_by_panel = False
    try:
        # The parent owns all resizes. A child-side default can otherwise
        # overwrite an already queued native window size after forkpty.
        resize(master, 80, 24)
        # Keep early banners separate from the authentication event. A server
        # may produce a banner long before it accepts the client's identity.
        ready = control is None
        deadline = time.monotonic() + 30
        next_check = 0
        while True:
            if not ready:
                now = time.monotonic()
                if now >= deadline:
                    raise TimeoutError('SSH authentication timed out')
                if now >= next_check:
                    next_check = now + .08
                    if authenticated(pid, control):
                        ready = True
                        to_ui[:0] = event('authenticated')
            # stdin stays monitored even when output is backpressured. A close
            # delivers EOF, so an idle terminal needs no periodic polling.
            readable, writable, _ = select.select(
                [0] + ([master] if len(to_ui) < MAX_QUEUE else []),
                ([master] if to_pty else []) + ([1] if ready and to_ui else []), [],
                None if ready else .08)
            if 0 in readable:
                chunk = os.read(0, 16384)
                if not chunk:
                    closed_by_panel = True
                    break
                incoming.extend(chunk)
                while (end := incoming.find(b'\n')) >= 0:
                    if end > MAX_COMMAND:
                        raise ValueError('Input too large')
                    msg = json.loads(incoming[:end])
                    del incoming[:end + 1]
                    action = msg.get('action')
                    if action == 'input' and ready:
                        payload = base64.b64decode(msg['data'], validate=True)
                        if len(to_pty) + len(payload) > MAX_QUEUE:
                            raise ValueError('Input queue full')
                        to_pty.extend(payload)
                    elif action == 'resize':
                        resize(master, msg.get('cols'), msg.get('rows'))
                if len(incoming) > MAX_COMMAND:
                    raise ValueError('Input too large')
            if master in writable:
                try:
                    del to_pty[:os.write(master, to_pty)]
                except BlockingIOError:
                    pass
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
            if master in readable:
                try:
                    chunk = os.read(master, 16384)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    chunk = b''
                if not chunk:
                    break
                to_ui.extend(event('output', data=base64.b64encode(chunk).decode('ascii')))
            if 1 in writable and to_ui:
                try:
                    del to_ui[:os.write(1, to_ui)]
                except BlockingIOError:
                    pass
    finally:
        code = cleanup_child(pid, master)
    if not closed_by_panel:
        to_ui.extend(event('exit', code=code))
        deadline = time.monotonic() + 3
        while to_ui and time.monotonic() < deadline:
            if select.select([], [1], [], .2)[1]:
                try:
                    del to_ui[:os.write(1, to_ui)]
                except BlockingIOError:
                    pass


def main():
    data, app, ident = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), sys.argv[3]
    # Configuration rendering is the same implementation used by the controller.
    sys.path.insert(0, str(app))
    from manager import Manager
    data_stat = data.stat()
    if data_stat.st_uid != os.getuid() or data_stat.st_mode & 0o077:
        raise ValueError('Private runtime required')
    manager = Manager.__new__(Manager)
    manager.data, manager.app = data, app
    manager.config = {'servers': saved_route(data, ident), 'tunnels': []}
    manager.validate_all(manager.config)
    loopback_only = sys.argv[4:] == ['--loopback-only']
    if loopback_only:
        for server in manager.config['servers']:
            if not ipaddress.ip_address(server['host']).is_loopback:
                raise ValueError('The preview only supports local SSH fixtures')
    elif sys.argv[4:]:
        raise ValueError('Invalid worker arguments')
    known = data / 'known_hosts'
    pins = private_bytes(known, 1024 * 1024)
    # Keep the UNIX socket path short even with long macOS home paths.
    with tempfile.TemporaryDirectory(prefix='terminal-', dir=data / 'runtime') as name, \
            tempfile.TemporaryDirectory(prefix='hh-pty-', dir='/tmp') as socket_dir:
        path = Path(name)
        control = Path(socket_dir) / 'check'
        config, trust = path / 'ssh_config', path / 'known_hosts'
        trust.write_bytes(pins)
        config.write_text(manager.ssh_config_text(trust, hop_config=config, isolated_auth=loopback_only),
                          encoding='utf-8')
        args = terminal_arguments(config, ident, control)
        env_keys = {'HOME', 'USER', 'LOGNAME', 'SSH_AUTH_SOCK', 'TMPDIR'}
        if sys.platform.startswith('linux'):
            # libsecret needs the desktop session bus even when SSH and its
            # Firewall processes have a private PTY and no real display.
            env_keys.update(('DBUS_SESSION_BUS_ADDRESS', 'XDG_RUNTIME_DIR'))
        env = {key: value for key, value in os.environ.items() if key in env_keys}
        if sys.platform.startswith('linux'):
            from agent_environment import child_environment
            env = child_environment(env, data)
        if loopback_only:
            env.pop('SSH_AUTH_SOCK', None)
        env.update(PATH='/usr/bin:/bin', LANG='C.UTF-8' if sys.platform.startswith('linux') else 'en_US.UTF-8', TERM='xterm-256color',
                   PM_SERVER_ID=ident, PM_DATA_DIR=str(data), SSH_ASKPASS=str(app / 'askpass.py'),
                   SSH_ASKPASS_REQUIRE='force', DISPLAY='HopHarbor')
        pid, master = pty.fork()
        if pid == 0:
            try:
                os.execve(args[0], args, env)
            finally:
                os._exit(126)
        relay(pid, master, control)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main()
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    except Exception:
        # Do not forward exceptions, paths, credentials or crash diagnostics.
        try:
            os.write(1, event('error', message='The SSH terminal could not start or its connection closed unexpectedly. Check the saved Session and Firewall settings.'))
        except OSError:
            pass
        sys.exit(1)
