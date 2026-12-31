#!/usr/bin/python3
"""Local-only controller. OpenSSH carries SSH; GOST handles proxy frontends."""
import argparse
import base64
import datetime
import hashlib
import hmac
import http.cookies
import http.server
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid

if sys.platform == 'win32':
    sys.dont_write_bytecode = True
    fcntl = resource = None
else:
    import fcntl
    import resource

from log_policy import EventLog, LogMaintenance, install_service_streams
from wake_monitor import WakeMonitor
from session_tools import (SessionTools, EndpointFailure, EndpointProofError,
                           classify_endpoint_failure, ENDPOINT_FAILURE_MESSAGES)
from configuration_portability import ConfigurationTools, normalize_color
from release_check import ReleaseChecker

VERSION = '1.5.0'
BUILD = 18
MAC_VERSION = '1.5.1'
MAC_BUILD = 19
ID_RE = re.compile(r'^[a-zA-Z0-9_-]{1,64}$')
USER_RE = re.compile(r'^[a-zA-Z0-9_][a-zA-Z0-9_.@-]{0,63}$')


def windows_support():
    """Load native Windows facilities only on the platform that needs them."""
    import windows_platform
    return windows_platform


def system_executable(name):
    if sys.platform == 'win32':
        return windows_support().system_executable(name)
    return '/usr/bin/' + name


def gost_executable(app):
    return Path(app) / 'bin/gost'


def windows_proxy_descriptor(tunnel, backend_ports):
    return {'schema': 1, 'id': tunnel['id'], 'kind': tunnel['kind'],
            'listen_port': tunnel['local_port'], 'backend_ports': list(backend_ports)}


def is_windows_proxy_descriptor(config, ident):
    if not isinstance(config, dict) or set(config) != {'schema', 'id', 'kind', 'listen_port', 'backend_ports'}:
        return False
    ports = config.get('backend_ports')
    return (type(config['schema']) is int and config['schema'] == 1 and config['id'] == ident
            and config['kind'] in ('socks', 'http', 'local')
            and type(config['listen_port']) is int and 1024 <= config['listen_port'] <= 65535
            and isinstance(ports, list) and 1 <= len(ports) <= 4
            and all(type(port) is int and 1024 <= port <= 65535 for port in ports)
            and len(set(ports)) == len(ports) and config['listen_port'] not in ports)


def read_private_text(path):
    path = Path(path)
    if sys.platform == 'win32':
        with os.fdopen(windows_support().open_private_file(path, os.O_RDONLY, 0o600),
                       'r', encoding='utf-8') as handle:
            return handle.read()
    return path.read_text(encoding='utf-8')


def private_open(path, flags):
    if sys.platform == 'win32':
        return windows_support().open_private_file(path, flags, 0o600)
    return os.open(str(path), flags, 0o600)


def ssh_path(path):
    # Windows OpenSSH accepts forward slashes; literal % must not expand as a
    # host/session token in a user-selected directory or identity filename.
    value = str(path)
    if sys.platform == 'win32':
        value = value.replace('\\', '/').replace('%', '%%')
    return quote(value)


def stop_process_group(proc, force=False):
    if sys.platform == 'win32':
        (proc.kill_group if force else proc.terminate_group)()
    else:
        os.killpg(proc.pid, signal.SIGKILL if force else signal.SIGTERM)


def kernel_file_limit():
    """Read macOS's per-process ceiling without modifying any system setting."""
    if sys.platform != 'darwin':
        return None
    try:
        result = subprocess.run(['/usr/sbin/sysctl', '-n', 'kern.maxfilesperproc'],
                                capture_output=True, text=True, timeout=2, check=True)
        ceiling = int(result.stdout.strip())
        return ceiling if ceiling > 0 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def raise_file_limit(target=8192, kernel_ceiling=None):
    """Raise only this process's soft limit; children inherit it unchanged."""
    if sys.platform == 'win32':
        # Windows socket/handle accounting has no POSIX RLIMIT_NOFILE.
        return {'soft': None, 'hard': None, 'warning': ''}
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError) as error:
        return {'soft': None, 'hard': None, 'warning': str(error)}
    desired = min(target, hard) if hard != resource.RLIM_INFINITY else target
    if kernel_ceiling is not None:
        desired = min(desired, kernel_ceiling)
    if soft != resource.RLIM_INFINITY and soft < desired:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (desired, hard))
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        except (OSError, ValueError) as error:
            return {'soft': soft, 'hard': hard, 'warning': str(error)}
    return {'soft': soft, 'hard': hard, 'warning': ''}


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def atomic_json(path, value):
    path = Path(path)
    if sys.platform == 'win32':
        windows_support().atomic_json(path, value)
        return
    tmp = path.with_name(path.name + '.tmp')
    fd = private_open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY)
    with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(value, f, ensure_ascii=False, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(str(tmp), str(path))
    path.chmod(0o600)


def write_private_text(path, text):
    """Write Windows configuration through a validated private temporary file."""
    path = Path(path)
    if sys.platform != 'win32':
        path.write_text(text, encoding='utf-8')
        path.chmod(0o600)
        return
    windows_support().atomic_write(path, text)


def host_ok(value):
    if not isinstance(value, str) or not value or len(value) > 253:
        return False
    if any(ord(c) < 33 or ord(c) > 126 for c in value) or any(c in value for c in '%\\/\"\''):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?', value))


def integer(value, low, high, title):
    if isinstance(value, bool):
        raise ValueError(title)
    try:
        n = int(value)
    except (ValueError, TypeError):
        raise ValueError(title)
    if str(n) != str(value) or not low <= n <= high:
        raise ValueError(title)
    return n


def quote(value):
    if '\n' in value or '\r' in value or '\0' in value:
        raise ValueError('Invalid value.')
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


def port_open(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=.2):
            return True
    except OSError:
        return False


def reserve_port(exclude):
    for _ in range(100):
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            p = s.getsockname()[1]
        if p not in exclude:
            return p
    raise ValueError('No available local port was found.')


class Child:
    def __init__(self, argv, label, manager, tunnel_id, server_id=None):
        self.argv, self.label, self.manager, self.tunnel_id = argv, label, manager, tunnel_id
        self.proc = None
        self.last_start = 0
        self.next_start = 0
        self.failures = 0
        self.ready = False
        self.error = ''
        self.error_time = 0
        self.blocked = False
        self.generation = 0
        self.server_id = server_id
        self.recovery_until = 0
        self.is_gost = (server_id is None and bool(argv) and getattr(manager, 'app', None) is not None
                        and argv[0] == str(gost_executable(manager.app)))
        self.is_native_proxy = (server_id is None and getattr(manager, 'app', None) is not None
                                and argv[:4] == [sys.executable, '-B', str(manager.app / 'windows_proxy.py'), '--config'])

    def spawn(self):
        with self.manager.lock:
            self._spawn()

    def _spawn(self):
        if getattr(self, 'managed_mac', False) and not self.manager.mac_recovery.admit(
                self, self.manager.mac_root_host(self.server_id)):
            return
        if getattr(self, 'managed_mac', False):
            self.mac_socket.unlink(missing_ok=True)
            self.mac_proof_uncertain = False
        self.generation += 1
        self.last_start = time.monotonic()
        self.ready = False
        try:
            env = dict(self.manager.child_env)
            if sys.platform == 'win32' and getattr(self, 'windows_auth_proof', None) is not None:
                env.update(self.windows_auth_proof.begin(self))
            if sys.platform.startswith('linux') and self.server_id:
                from agent_environment import child_environment
                env = child_environment(env, self.manager.data)
            if self.server_id:
                env['PM_SERVER_ID'] = self.server_id
            if sys.platform == 'win32':
                # Native creation assigns the suspended child to its owned job
                # before any SSH/proxy/helper instruction can spawn descendants.
                self.proc = windows_support().spawn_owned(
                    self.argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, env=env, close_fds=True)
            else:
                self.proc = subprocess.Popen(self.argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                             stderr=subprocess.STDOUT, start_new_session=True,
                                             env=env, close_fds=True)
        except OSError as e:
            self.error = 'Could not start component: ' + str(e)
            self.error_time = time.monotonic()
            self.next_start = time.monotonic() + 60
            self.manager.log('error', self.error, self.tunnel_id)
            return
        # A new process must not inherit errors or late stderr from its predecessor.
        self.error = ''
        self.error_time = 0
        self.blocked = False
        atomic_json(self.manager.data / 'runtime' / ('child-%s.json' % self.proc.pid),
                    {'pid': self.proc.pid, 'argv': self.argv})
        self.manager.log('info', self.label + ' started.', self.tunnel_id)
        threading.Thread(target=self.read_log, args=(self.proc, self.generation), daemon=True).start()

    def read_log(self, proc, generation=None):
        if generation is None:
            generation = self.generation
        for raw in iter(lambda: proc.stdout.readline(4096), b''):
            line = raw.decode('utf-8', 'replace').strip()[:1200]
            if not line:
                continue
            if self.is_gost and self.manager.is_front_probe_eof(line):
                continue
            request_error = False
            if self.is_gost or self.is_native_proxy:
                try:
                    details = json.loads(line)
                    if isinstance(details, dict) and isinstance(details.get('msg'), str):
                        line = details['msg']
                        # A failed client request is history, not a broken SSH component.
                        # Listener/startup/fatal errors still need persistent attention.
                        request_error = ((details.get('kind') in ('handler', 'dialer', 'connector')
                                          or (details.get('kind') == 'service'
                                              and isinstance(details.get('sid'), str) and bool(details['sid'])))
                                         and details.get('level') != 'fatal')
                except (ValueError, TypeError):
                    pass
            line = line[:800]
            # OpenSSH and proxy frontends receive no password through argv/config.
            with self.manager.lock:
                if generation != self.generation:
                    continue
                if hasattr(self, 'endpoint_proof_failure'):
                    failure = classify_endpoint_failure(line, self.endpoint_proof_through_firewall)
                    # Keep the first useful reason; later generic close/timeout
                    # lines must not overwrite the actual firewall/key failure.
                    if failure and self.endpoint_proof_failure is None:
                        self.endpoint_proof_failure = failure
                        self.error = ENDPOINT_FAILURE_MESSAGES[failure]
                        self.error_time = time.monotonic()
                        self.manager.log('error', self.label + ': ' + self.error, self.tunnel_id)
                    if failure in (EndpointFailure.HOST_KEY, EndpointFailure.AUTHENTICATION):
                        self.blocked = True
                    continue
                if not request_error:
                    self.error = line
                    self.error_time = time.monotonic()
                    if any(x in line.lower() for x in ('permission denied', 'host key verification failed',
                                                       'remote host identification has changed',
                                                       'invalid format', 'no such identity')):
                        self.blocked = True
                self.manager.log('error', self.label + ': ' + line, self.tunnel_id)
        proc.stdout.close()
        if getattr(self, 'managed_mac', False):
            self.manager.watch_requested.set()
        if hasattr(self, 'endpoint_proof_log_complete'):
            self.endpoint_proof_log_complete.set()

    def tick(self):
        with self.manager.lock:
            self._tick()

    def _tick(self):
        t = time.monotonic()
        if self.proc and self.proc.poll() is not None:
            code = self.proc.returncode
            if sys.platform == 'win32':
                self.proc.close()  # Retire hop descendants even if their SSH parent exited.
            (self.manager.data / 'runtime' / ('child-%s.json' % self.proc.pid)).unlink(missing_ok=True)
            self.proc = None
            self.ready = False
            self.failures = self.failures + 1 if t - self.last_start < 60 else 1
            delay = min(60, 5 * (2 ** min(self.failures - 1, 4)))
            if getattr(self, 'managed_mac', False):
                # A service which drops before authentication gets progressively
                # longer delays. A previously proven transport can retry quickly.
                delay = min(30, .5 * 2 ** min(self.failures - 1, 6))
            elif self.server_id and t < self.recovery_until:
                # Preserve fast initial wake recovery, then back off on repeated
                # failures so a prolonged outage does not retry every SSH pool
                # and its jump chain once a second for the entire 90s window.
                delay = min(8, 2 ** min(max(self.failures - 2, 0), 3))
            self.next_start = t + delay
            if code and not self.error:
                self.error = 'Process exited with code %s.' % code
                self.error_time = t
                self.manager.log('error', self.label + ': ' + self.error, self.tunnel_id)
        if not self.proc and not self.blocked and (t >= self.next_start or getattr(self, 'managed_mac', False)):
            self.spawn()

    def stop(self, timeout=4):
        with self.manager.lock:
            self._stop(timeout)

    def _stop(self, timeout):
        p = self.proc
        self.ready = False
        if p and p.poll() is None:
            try:
                stop_process_group(p)
            except ProcessLookupError:
                pass
            try:
                p.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                try:
                    stop_process_group(p, force=True)
                except ProcessLookupError:
                    pass
                p.wait(timeout=2)
        self._finish_stop(p)

    def _finish_stop(self, p):
        # Preserve ownership if terminating/waiting raised an error.
        if p and sys.platform == 'win32':
            p.close()
        self.generation += 1
        self.proc = None
        if p:
            (self.manager.data / 'runtime' / ('child-%s.json' % p.pid)).unlink(missing_ok=True)

    @staticmethod
    def stop_many(children, timeout=.5, kill_timeout=2):
        """Stop owned transports with shared deadlines, while the manager is locked."""
        pending, errors = [], []
        for child in children:
            child.ready = False
            proc = child.proc
            try:
                if proc and proc.poll() is None:
                    try:
                        stop_process_group(proc)
                    except ProcessLookupError:
                        pass
                pending.append((child, proc))
            except Exception as error:
                errors.append((child, error))
        deadline = time.monotonic() + timeout
        survivors = []
        for child, proc in pending:
            try:
                if proc and proc.poll() is None:
                    proc.wait(timeout=max(0, deadline - time.monotonic()))
                child._finish_stop(proc)
            except subprocess.TimeoutExpired:
                survivors.append((child, proc))
            except Exception as error:
                errors.append((child, error))
        killed = []
        # Signal every survivor before waiting for any of them a second time.
        for child, proc in survivors:
            try:
                try:
                    stop_process_group(proc, force=True)
                except ProcessLookupError:
                    pass
                killed.append((child, proc))
            except Exception as error:
                errors.append((child, error))
        deadline = time.monotonic() + kill_timeout
        for child, proc in killed:
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
                child._finish_stop(proc)
            except Exception as error:
                errors.append((child, error))
        return errors


class Manager(SessionTools, ConfigurationTools):
    def __init__(self, data_dir, app_dir, port, service_streams=()):
        # Do this before spawning managed children or reader/monitor threads.
        self.fd_limits = raise_file_limit(kernel_ceiling=kernel_file_limit())
        if sys.platform == 'win32':
            windows_support().ensure_private_directory(Path(data_dir))
        self.data = Path(data_dir).resolve()
        self.app = Path(app_dir).resolve()
        self.port = port
        self.started_at = now()
        self.lock = threading.RLock()
        if sys.platform == 'win32':
            self.service_lock = windows_support().ServiceLock(self.data / '.service.lock')
            windows_support().ensure_private_directory(self.data / 'runtime')
        else:
            self.data.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.data.chmod(0o700)
            self.service_lock = os.open(str(self.data / '.service.lock'), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(self.service_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(self.service_lock)
                raise RuntimeError('Another service instance is already using this configuration.')
            (self.data / 'runtime').mkdir(mode=0o700, exist_ok=True)
        self.reap_owned_children()
        self.config_path = self.data / 'config.json'
        self.config = json.loads(read_private_text(self.config_path)) if self.config_path.exists() else {
            'servers': [], 'tunnels': [], 'migration': {'phase': 'testing', 'message': 'Testing on separate local ports.'}}
        control = self.data / 'control.json'
        self.token = json.loads(read_private_text(control))['token'] if control.exists() else secrets.token_urlsafe(48)
        atomic_json(control, {'port': port, 'token': self.token})
        self.cookies = {}
        self.logs = EventLog()
        self.log_maintenance = LogMaintenance(self.logs, service_streams)
        self.next_maintenance = 0
        if self.fd_limits['warning']:
            self.log('error', 'Could not raise the open-file limit: ' + self.fd_limits['warning'])
        self.runtime = {}
        self.session_runtime = {}
        self.front_probe_lock = threading.Lock()
        self.front_probes = {}
        self.halt = threading.Event()
        self.watch_requested = threading.Event()
        self.wake_monitor = WakeMonitor()
        self.wake_recovery = None
        if sys.platform == 'darwin':
            from mac_recovery import Recovery
            self.mac_recovery = Recovery(notify=self.watch_requested.set)
            soft_limit = self.fd_limits['soft'] or 256
            self.mac_proxy_budget = threading.BoundedSemaphore(
                min(1536, max(1, (soft_limit - 128) // 2)) if soft_limit > 0 else 1536)
            self.mac_controls = tempfile.TemporaryDirectory(prefix='hh-wake-', dir='/tmp')
            self.mac_wake_log = float('-inf')
        self.child_env = dict(os.environ)
        self.child_env['LC_ALL'] = 'C'
        if sys.platform == 'win32':
            self.child_env['SSH_ASKPASS'] = str(self.app / 'bin/HopHarborHelper.exe')
            self.child_env['HOPHARBOR_APP'] = str(self.app)
            self.child_env['PATH'] = str(self.app / 'bin') + os.pathsep + self.child_env.get('PATH', '')
        else:
            self.child_env['SSH_ASKPASS'] = str(self.app / 'askpass.py')
        self.child_env['SSH_ASKPASS_REQUIRE'] = 'force'
        self.child_env['DISPLAY'] = 'HopHarbor'
        self.child_env['PM_DATA_DIR'] = str(self.data)
        self.secret_status = {}
        for server in self.config.get('servers', []):
            self.refresh_secret_status(server['id'])
        if 'portable_origin' not in self.config:
            self.config['portable_origin'] = uuid.uuid4().hex
            self.save()
        self.validate_all(self.config)
        self.write_ssh_config()
        for tunnel in self.ordered_tunnels():
            if tunnel.get('autostart'):
                try:
                    self.start(tunnel['id'])
                except Exception as e:
                    self.log('error', str(e), tunnel['id'])
        if sys.platform == 'darwin':
            self.release_checker = ReleaseChecker(self.data / 'release-cache-macos.json', MAC_VERSION,
                                                  atomic_json, macos=True)
        else:
            self.release_checker = ReleaseChecker(self.data / 'release-cache.json', VERSION, atomic_json)
        if getattr(self, 'allow_release_network', True):
            self.release_checker.check()
        threading.Thread(target=self.watch, daemon=True).start()

    def reap_owned_children(self):
        if sys.platform == 'win32':
            # Exclusive ServiceLock plus kill-on-close job ownership replaces
            # PID probing. Never terminate a potentially reused arbitrary PID.
            for path in (self.data / 'runtime').glob('child-*.json'):
                try:
                    windows_support().validate_private_file(path)
                    path.unlink()
                except (OSError, ValueError):
                    pass
            return
        for f in (self.data / 'runtime').glob('child-*.json'):
            try:
                obj = json.loads(read_private_text(f))
                pid = int(obj['pid'])
                cmd = subprocess.run(['/bin/ps', '-p', str(pid), '-o', 'command='],
                                     capture_output=True, text=True, timeout=3).stdout
                # Only children whose exact dedicated configuration path is still present.
                owned = (cmd.startswith('/usr/bin/ssh -F ' + str(self.data / 'ssh_config') + ' ')
                         or (str(self.data / 'runtime') + '/') in cmd and '/bin/gost -C ' in cmd)
                if owned and os.getpgid(pid) == pid:
                    os.killpg(pid, signal.SIGTERM)
                f.unlink(missing_ok=True)
            except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
                f.unlink(missing_ok=True)

    def log(self, level, message, tunnel_id=None):
        with self.lock:
            self.logs.append({'time': now(), 'level': level, 'message': message,
                              'tunnel_id': tunnel_id})

    def maintain_local_files(self):
        """Bound diagnostics and discard only inactive, app-generated proxy configs."""
        self.log_maintenance.maintenance(force=True)
        for path in (self.data / 'runtime').glob('*.json'):
            ident = path.stem
            if (ident in self.runtime or ident.startswith('child-')
                    or not ID_RE.fullmatch(ident) or path.is_symlink()):
                continue
            try:
                if not path.is_file() or path.stat().st_size > 65536:
                    continue
                config = json.loads(read_private_text(path))
                if sys.platform == 'win32' and is_windows_proxy_descriptor(config, ident):
                    path.unlink(missing_ok=True)
                    continue
                services = config.get('services') if isinstance(config, dict) else None
                if (isinstance(services, list) and len(services) == 1
                        and isinstance(services[0], dict) and services[0].get('name') == ident
                        and config.get('log') == {'level': 'error', 'output': 'stderr'}
                        and str(services[0].get('addr', '')).startswith('127.0.0.1:')):
                    path.unlink(missing_ok=True)
            except (OSError, ValueError):
                continue

    def front_probe(self, port):
        """Check a frontend listener and record this exact empty TCP connection."""
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=.2) as probe:
                local = '%s:%s' % probe.getpeername()[:2]
                remote = '%s:%s' % probe.getsockname()[:2]
                timestamp = time.monotonic()
                # Record before close, since close is what makes HTTP handlers log EOF.
                with self.front_probe_lock:
                    self.front_probes = {key: stamp for key, stamp in self.front_probes.items()
                                         if 0 <= timestamp - stamp <= 5}
                    self.front_probes[(local, remote)] = timestamp
            return True
        except OSError:
            return False

    def is_front_probe_eof(self, line):
        """Consume only an exact, recent self-probe EOF; preserve other GOST errors."""
        try:
            record = json.loads(line)
        except (ValueError, TypeError):
            return False
        if not isinstance(record, dict) or record.get('msg') != 'EOF' or record.get('kind') != 'handler':
            return False
        local, remote = record.get('local'), record.get('remote')
        if not isinstance(local, str) or not isinstance(remote, str):
            return False
        if record.get('client', remote) != remote:
            return False
        with self.front_probe_lock:
            timestamp = self.front_probes.pop((local, remote), None)
        return timestamp is not None and 0 <= time.monotonic() - timestamp <= 5

    @staticmethod
    def port_is_open(port):
        return port_open(port)

    @staticmethod
    def ssh_executable():
        return system_executable('ssh')

    @staticmethod
    def ssh_config_path(path):
        return ssh_path(path)

    @staticmethod
    def read_private(path):
        return read_private_text(path)

    @staticmethod
    def write_private(path, text):
        write_private_text(path, text)

    def make_child(self, args, label, ident, server):
        return Child(args, label, self, ident, server)

    def stop_owned_batch(self, children):
        return Child.stop_many(children)

    def write_config_backup(self, config):
        atomic_json(self.data / 'config-before-import.json', config)

    def save(self):
        atomic_json(self.config_path, self.config)

    def keychain(self, action, payload):
        if sys.platform == 'win32':
            helper = self.app / 'bin/HopHarborHelper.exe'
            if not helper.is_file():
                if action == 'has':
                    return {'has_password': False, 'has_key_passphrase': False}
                raise ValueError('The Windows Credential Manager component is unavailable. Install or update the app.')
            q = subprocess.run([str(helper), action], input=json.dumps(payload), text=True,
                               encoding='utf-8', capture_output=True, timeout=15,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000))
            if q.returncode:
                raise ValueError('Could not access Windows Credential Manager for this signed-in user.')
            result = json.loads(q.stdout)
            if not isinstance(result, dict) or result.get('ok') is False:
                raise ValueError('Could not access Windows Credential Manager for this signed-in user.')
            return result
        if sys.platform.startswith('linux'):
            helper = self.app / 'credentials.py'
            if not helper.is_file():
                raise ValueError('The GNOME Keyring component is unavailable. Install or update the app.')
            q = subprocess.run([sys.executable, str(helper), action], input=json.dumps(payload),
                               text=True, capture_output=True, timeout=15)
            if q.returncode:
                raise ValueError('Could not access GNOME Keyring. Sign in to the desktop and unlock the login keyring.')
            return json.loads(q.stdout)
        helper = self.app / 'bin/keychain-helper'
        if not helper.exists():
            if action == 'has':
                return {'has_password': False, 'has_key_passphrase': False}
            raise ValueError('The Keychain component is unavailable. Install or update the app.')
        q = subprocess.run([str(helper), action], input=json.dumps(payload), text=True,
                           capture_output=True, timeout=15)
        if q.returncode:
            raise ValueError('Could not read or save Keychain credentials. Check the app access permissions.')
        return json.loads(q.stdout)

    def refresh_secret_status(self, server_id):
        try:
            self.secret_status[server_id] = self.keychain('has', {'server_id': server_id})
        except (ValueError, subprocess.TimeoutExpired):
            self.secret_status[server_id] = {'has_password': False, 'has_key_passphrase': False}

    def validate_all(self, config):
        servers = config.get('servers', [])
        tunnels = config.get('tunnels', [])
        if len(servers) > 100 or len(tunnels) > 100:
            raise ValueError('Up to 100 sessions and 100 port forwarding entries are supported.')
        ids = set()
        for s in servers:
            if not ID_RE.fullmatch(s.get('id', '')) or s['id'] in ids:
                raise ValueError('Invalid session ID.')
            ids.add(s['id'])
            if 'color' in s:
                s['color'] = normalize_color(s['color'])
            if not host_ok(s.get('host')) or not USER_RE.fullmatch(s.get('username', '')):
                raise ValueError('Invalid session hostname or username.')
            s['port'] = integer(s.get('port', 22), 1, 65535, 'Invalid SSH port.')
            s['keepalive_interval'] = integer(s.get('keepalive_interval', 30), 0, 600,
                                              'The keepalive interval must be between 0 and 600 seconds.')
            s['keepalive_count'] = integer(s.get('keepalive_count', 3), 1, 10,
                                           'The keepalive retry count must be between 1 and 10.')
            s['name'] = str(s.get('name') or s['id'])[:100]
            s['auth_mode'] = s.get('auth_mode') or ('key' if s.get('identity_file') else 'agent')
            if s['auth_mode'] not in ('agent', 'key', 'password', 'key_password'):
                raise ValueError('Invalid authentication method.')
            identity = s.get('identity_file') or ''
            if identity:
                p = Path(os.path.expanduser(identity))
                if not p.is_absolute() or not p.is_file():
                    raise ValueError('The identity file must exist and belong to the current user.')
                if sys.platform == 'win32':
                    windows_support().validate_identity_file(p)
                elif p.stat().st_uid != os.getuid():
                    raise ValueError('The identity file must exist and belong to the current user.')
                quote(str(p))
                s['identity_file'] = str(p)
            jump = s.get('jump_id')
            if jump == '':
                s['jump_id'] = None
        by_id = {s['id']: s for s in servers}
        for s in servers:
            seen = {s['id']}
            j = s.get('jump_id')
            while j:
                if j not in by_id or j in seen:
                    raise ValueError('The firewall chain is invalid or contains a loop.')
                seen.add(j)
                j = by_id[j].get('jump_id')
        ports, ids = set(), set()
        for t in tunnels:
            if not ID_RE.fullmatch(t.get('id', '')) or t['id'] in ids:
                raise ValueError('Invalid port forwarding ID.')
            ids.add(t['id'])
            if t.get('server_id') not in by_id or t.get('kind') not in ('socks', 'local', 'http'):
                raise ValueError('Invalid port forwarding type or session.')
            t['local_port'] = integer(t.get('local_port'), 1024, 65535, 'Invalid local port.')
            if t['local_port'] == self.port or t['local_port'] in ports:
                raise ValueError('The local port is already assigned.')
            ports.add(t['local_port'])
            t['pool_size'] = integer(t.get('pool_size', 1), 1, 4, 'The SSH session count must be between 1 and 4.')
            t['autostart'] = bool(t.get('autostart', False))
            t['name'] = str(t.get('name') or t['id'])[:100]
            if t['kind'] == 'local':
                if not host_ok(t.get('remote_host')):
                    raise ValueError('Invalid port forwarding destination.')
                t['remote_port'] = integer(t.get('remote_port'), 1, 65535, 'Invalid destination port.')

    def write_ssh_config(self):
        known = self.data / 'known_hosts'
        if not known.exists():
            if sys.platform == 'win32':
                os.close(private_open(known, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            else:
                known.touch(mode=0o600)
        elif sys.platform == 'win32':
            windows_support().validate_private_file(known)
        p = self.data / 'ssh_config'
        write_private_text(p, self.ssh_config_text(known))
    def mac_root_host(self, server_id):
        server = self.server(server_id)
        while server.get('jump_id'):
            server = self.server(server['jump_id'])
        return server['host']

    def ssh_config_text(self, known, hop_config=None, isolated_auth=False):
        """Render the same trust and authentication settings for forwarding and terminal SSH."""
        config_path = ssh_path if hop_config is None else lambda path: quote(str(path).replace('%', '%%'))
        lines = ['Host *', '  BatchMode no', '  NumberOfPasswordPrompts 1', '  StrictHostKeyChecking yes',
                 '  UpdateHostKeys no', '  UserKnownHostsFile ' + config_path(known),
                 '  GlobalKnownHostsFile ' + ('NUL' if sys.platform == 'win32' else '/dev/null'),
                 '  ControlMaster no', '  ControlPath none',
                 '  ConnectTimeout 12', '  ConnectionAttempts 1',
                 '  TCPKeepAlive yes', '  ExitOnForwardFailure yes',
                 '  RequestTTY no', '  Compression no', '  ForwardAgent no',
                 '  GSSAPIAuthentication no', '  AddKeysToAgent ' + ('no' if isolated_auth else 'yes'),
                 '  LogLevel ERROR', '']
        if sys.platform == 'darwin':
            # Apple's option is rejected by stock OpenSSH on Linux.
            lines.insert(-2, '  UseKeychain ' + ('no' if isolated_auth else 'yes'))
        if isolated_auth:
            lines.insert(-2, '  IdentityAgent none')
        for s in self.config['servers']:
            lines += ['Host pm_' + s['id'], '  HostName ' + s['host'],
                      '  User ' + s['username'], '  Port ' + str(s['port']),
                      '  ServerAliveInterval ' + str(s.get('keepalive_interval', 30)),
                      '  ServerAliveCountMax ' + str(s.get('keepalive_count', 3))]
            if s.get('identity_file'):
                lines += ['  IdentityFile ' + config_path(s['identity_file']), '  IdentitiesOnly yes']
            mode = s.get('auth_mode', 'agent')
            lines += ['  PubkeyAuthentication ' + ('no' if mode == 'password' else 'yes'),
                      '  PasswordAuthentication ' + ('yes' if mode in ('password', 'key_password') else 'no'),
                      '  KbdInteractiveAuthentication ' + ('yes' if mode in ('password', 'key_password') else 'no')]
            if s.get('jump_id'):
                if sys.platform == 'win32':
                    # Win32 OpenSSH launches ProxyCommand directly. Select the packaged
                    # executable even when the current directory or PATH contains another.
                    command = ssh_path(self.app / 'bin' / 'HopHarborHelper.exe') + ' hop'
                elif hop_config is not None:
                    args = ['/usr/bin/python3', str(self.app / 'ssh_hop.py'), '--data-dir',
                            str(self.data), '--app-dir', str(self.app), '--ssh-config', str(hop_config)]
                    # OpenSSH substitutes percent tokens before invoking the shell.
                    command = shlex.join(value.replace('%', '%%') for value in args)
                else:
                    command = '/usr/bin/python3 ' + quote(str(self.app / 'ssh_hop.py'))
                    command += ' --data-dir ' + quote(str(self.data)) + ' --app-dir ' + quote(str(self.app))
                command += ' --server ' + s['jump_id'] + ' --host %h --port %p'
                lines += ['  ProxyCommand ' + command]
            lines.append('')
        return '\n'.join(lines)

    def tunnel(self, tunnel_id):
        for t in self.config['tunnels']:
            if t['id'] == tunnel_id:
                return t
        raise KeyError('Port forwarding entry not found.')

    def gost_config(self, tunnel, backend_ports):
        # A failed loopback SSH backend can return as soon as Wi-Fi is ready.
        selector = {'strategy': 'round', 'maxFails': 1, 'failTimeout': '1s'}
        service = {'name': tunnel['id'], 'addr': '127.0.0.1:' + str(tunnel['local_port']),
                   'listener': {'type': 'tcp'}, 'handler': {'type': 'tcp'}}
        cfg = {'services': [service], 'log': {'level': 'error', 'output': 'stderr'}}
        if tunnel['kind'] == 'http':
            service['handler'] = {'type': 'http', 'chain': 'ssh-pool'}
            cfg['chains'] = [{'name': 'ssh-pool', 'hops': [{'name': 'pool', 'selector': selector,
                'nodes': [{'name': 'ssh-' + str(i), 'addr': '127.0.0.1:' + str(p),
                           'connector': {'type': 'socks5'}, 'dialer': {'type': 'tcp'}}
                          for i, p in enumerate(backend_ports)]}]}]
        else:
            service['forwarder'] = {'selector': selector, 'nodes': [
                {'name': 'ssh-' + str(i), 'addr': '127.0.0.1:' + str(p)}
                for i, p in enumerate(backend_ports)]}
        return cfg

    def used_forward_ports(self):
        used = {t['local_port'] for t in self.config['tunnels']} | {self.port}
        for record in self.runtime.values():
            used.update(record['ports'])
            if record.get('queue'):
                used.add(record['queue'].port)
            if record.get('proof_replacement'):
                used.add(record['proof_replacement'][0])
            used.update(port for port, _, _ in record.get('draining_ssh', ()))
        return used

    def forward_child(self, tunnel, port, slot):
        args = [system_executable('ssh'), '-F', str(self.data / 'ssh_config'), '-N', '-n']
        mac = getattr(self, 'mac_recovery', None)
        if mac:
            control = Path(self.mac_controls.name) / uuid.uuid4().hex
            args += ['-M', '-S', str(control), '-o', 'ControlPersist=no']
        if tunnel['kind'] == 'local':
            target = tunnel['remote_host']
            if ':' in target:
                target = '[' + target + ']'
            args += ['-L', '127.0.0.1:%s:%s:%s' % (port, target, tunnel['remote_port'])]
        else:
            args += ['-D', '127.0.0.1:' + str(port)]
        args += ['pm_' + tunnel['server_id']]
        child = Child(args, tunnel['name'] + ' / SSH ' + str(slot + 1), self,
                      tunnel['id'], tunnel['server_id'])
        if mac:
            child.managed_mac = True
            child.mac_socket = control
        return child

    def start(self, tunnel_id):
        with self.lock:
            t = self.tunnel(tunnel_id)
            if tunnel_id in self.runtime:
                return
            self.check_identity_setup(self.server(t['server_id']))
            if port_open(t['local_port']):
                raise ValueError('Another application is using this port. Choose a different local port.')
            used = self.used_forward_ports()
            ports = []
            for _ in range(t['pool_size']):
                p = reserve_port(used)
                used.add(p)
                ports.append(p)
            mac = getattr(self, 'mac_recovery', None)
            children = [self.forward_child(t, port, slot) for slot, port in enumerate(ports)]
            queue = None
            if mac:
                from mac_recovery import ProxyQueue, queue_eligible
                if queue_eligible(t):
                    def backend_dial_failed(port):
                        # EventLog owns its lock. This callback must not take
                        # the manager lock while stop() joins the relay.
                        self.logs.append({'level': 'warning', 'tunnel_id': tunnel_id,
                                          'message': 'Verified SSH backend refused or timed out opening a local connection (port %s).' % port})
                        self.watch_requested.set()
                    queue = ProxyQueue(reserve_port(used), on_failure=backend_dial_failed, budget=self.mac_proxy_budget)
            cfgpath = self.data / 'runtime' / (tunnel_id + '.json')
            try:
                if sys.platform == 'win32':
                    atomic_json(cfgpath, windows_proxy_descriptor(t, ports))
                    frontend_argv = [sys.executable, '-B', str(self.app / 'windows_proxy.py'), '--config', str(cfgpath)]
                else:
                    # GOST never selects a raw pool member for managed queues.
                    atomic_json(cfgpath, self.gost_config(t, [queue.port] if queue else ports))
                    frontend_argv = [str(gost_executable(self.app)), '-C', str(cfgpath)]
                self.stop_session_transport(t['server_id'])
            except BaseException:
                if queue:
                    queue.close()
                raise
            gost = Child(frontend_argv, t['name'] + ' / Proxy', self, tunnel_id)
            record = {'ports': ports, 'ssh': children, 'gost': gost,
                      'status': 'starting', 'healthy': 0, 'last_test': None}
            if queue:
                record['queue'] = queue
            self.runtime[tunnel_id] = record
            for c in children:
                c.spawn()
            # Managed GOST listeners can accept traffic while the selector waits.
            self.request_watch(self.runtime[tunnel_id])
            self.log('info', 'Connection requested: ' + t['name'], tunnel_id)

    def stop(self, tunnel_id):
        with self.lock:
            self.action_generation('tunnel', tunnel_id, advance=True)
            r = self.runtime.get(tunnel_id)
            if r:
                r['stopping'] = True
                errors = []
                if r.get('queue'):
                    try:
                        r['queue'].close()
                    except Exception as error:
                        errors.append(str(error))
                children = [r['gost']] + r['ssh'] + [child for _, child, _ in r.get('draining_ssh', ())]
                if r.get('proof_replacement'):
                    children.append(r['proof_replacement'][1])
                for child in children:
                    try:
                        child.stop()
                    except Exception as error:
                        errors.append(str(error))
                if errors:
                    r.update(status='error', healthy=0)
                    raise RuntimeError('Could not stop all components: ' + '; '.join(errors))
                self.runtime.pop(tunnel_id, None)
                self.log('info', 'Port forwarding stopped.', tunnel_id)

    def session_action(self, server_id, action):
        """Control a Session's own forwarding entries, preserving dependent Sessions."""
        with self.lock:
            if not any(s['id'] == server_id for s in self.config['servers']):
                raise KeyError('Session not found.')
            if action not in ('connect', 'disconnect', 'reconnect'):
                raise KeyError('Action not found.')
            own = [t for t in self.config['tunnels'] if t['server_id'] == server_id]
            transport = getattr(self, 'session_runtime', {}).get(server_id)
            # A user can create a stopped forward while a standalone SSH
            # connection is live. Reconnect must preserve that exact intent.
            standalone = transport is not None and not any(t['id'] in self.runtime for t in own)
            if not own or (standalone and action != 'connect'):
                active = transport is not None and not transport.get('stopping') and not transport.get('bulk_pending')
                if action == 'reconnect' and not active:
                    return {'ok': True, 'server_id': server_id, 'action': action, 'results': [],
                            'summary': {'requested': 0, 'succeeded': 0, 'failed': 0}}
                if action in ('disconnect', 'reconnect'):
                    self.stop_session_transport(server_id)
                if action in ('connect', 'reconnect'):
                    self.start_session_transport(server_id)
                return {'ok': True, 'server_id': server_id, 'action': action,
                        'results': [{'server_id': server_id, 'ok': True}],
                        'summary': {'requested': 1, 'succeeded': 1, 'failed': 0}}
            self.stop_session_transport(server_id)
            results = []
            for tunnel in own:
                if action == 'reconnect':
                    active = self.runtime.get(tunnel['id'])
                    if active is None or active.get('stopping') or active.get('bulk_pending'):
                        continue
                result = {'tunnel_id': tunnel['id'], 'name': tunnel['name'], 'ok': True}
                try:
                    if action in ('disconnect', 'reconnect'):
                        self.stop(tunnel['id'])
                    if action in ('connect', 'reconnect'):
                        self.start(tunnel['id'])
                except Exception as error:
                    # One occupied port or failed process must not roll back other forwards.
                    result.update(ok=False, error=str(error))
                    self.log('error', 'Session action failed: ' + str(error), tunnel['id'])
                results.append(result)
            succeeded = sum(result['ok'] for result in results)
            return {'ok': succeeded == len(results), 'server_id': server_id, 'action': action,
                    'results': results, 'summary': {'requested': len(results), 'succeeded': succeeded,
                                                  'failed': len(results) - succeeded}}

    def _session_runtime_state(self, server_id, tunnels, paths=None):
        """Summarize forwarding and standalone SSH transports."""
        own = [t for t in tunnels if t['server_id'] == server_id]
        active = [t for t in own if t['desired_running']]
        paths = paths if paths is not None else self.firewall_paths()
        dependents = {ident for ident, path in paths.items() if server_id in path}
        dependent_count = sum(t['server_id'] in dependents and t['desired_running'] for t in tunnels)
        dependent_sessions = sum(ident in dependents for ident in getattr(self, 'session_runtime', {}))
        statuses = set()
        healthy_forward_count = 0
        for tunnel in active:
            status = tunnel['status']
            healthy_ssh = min(tunnel['healthy_sessions'], tunnel['active_sessions'])
            if status in ('connected', 'degraded'):
                if not healthy_ssh:
                    status = 'starting'
                else:
                    healthy_forward_count += 1
                    if healthy_ssh < tunnel['pool_size']:
                        status = 'degraded'
            statuses.add(status)
        transport = getattr(self, 'session_runtime', {}).get(server_id)
        if not active:
            status = transport['status'] if transport else 'in_use_as_firewall' if dependent_count or dependent_sessions else 'disconnected'
        elif statuses == {'connected'}:
            status = 'connected'
        elif statuses == {'starting'}:
            status = 'connecting'
        elif statuses == {'error'}:
            status = 'error'
        else:
            status = 'degraded'
        return {'connection_status': status, 'own_forward_count': len(own),
                'active_forward_count': len(active),
                'healthy_forward_count': healthy_forward_count,
                'desired_running': bool(active or transport),
                'last_error': transport['child'].error if transport else '',
                'active_ssh_count': sum(t['active_sessions'] for t in active) + int(bool(transport and transport['child'].proc and transport['child'].proc.poll() is None)),
                'healthy_ssh_count': sum(min(t['healthy_sessions'], t['active_sessions']) for t in active) + int(bool(transport and transport['child'].ready)),
                'firewall_in_use': bool(dependent_count or dependent_sessions), 'dependent_forward_count': dependent_count,
                'dependent_session_transport_count': dependent_sessions}

    def recover_after_wake(self):
        """Observe macOS resume without interrupting running transports."""
        with self.lock:
            mac = getattr(self, 'mac_recovery', None)
            if mac:
                mac.wake()
                for record in self.runtime.values():
                    if record.get('queue'):
                        record['queue'].set_backends(())
                self.promote_mac_wake()
                return
            active = [r for r in self.runtime.values() if not r.get('stopping') and not r.get('bulk_pending')]
            sessions = [r for r in getattr(self, 'session_runtime', {}).values() if not r.get('stopping') and not r.get('bulk_pending')]
            proofs = list(getattr(self, 'proof_runtime', {}).values())
            if not active and not sessions and not proofs:
                return
            self.log('info', ('Mac woke from sleep' if sys.platform == 'darwin' else 'Computer resumed from sleep')
                     + '; refreshing active SSH connections.')
            started = time.monotonic()
            children = [c for r in active for c in r['ssh'] if not c.blocked]
            children += [r['child'] for r in sessions if not r['child'].blocked]
            for record in proofs:
                record['cancelled'] = True
                children.append(record['child'])
            self.wake_recovery = {'started': started, 'until': started + 90,
                                  'pending': set(), 'restored': set()}
            for tid, r in self.runtime.items():
                if not r.get('stopping') and not r.get('bulk_pending'):
                    r.update(status='starting', healthy=0, last_test=None)
                    if r.get('gost'):
                        r['gost'].ready = False  # The retained frontend must prove readiness again.
                    if any(not c.blocked for c in r['ssh']):
                        self.wake_recovery['pending'].add(tid)
            for sid, record in getattr(self, 'session_runtime', {}).items():
                if not record.get('stopping') and not record.get('bulk_pending') and not record['child'].blocked:
                    record['status'] = 'connecting'
                    self.wake_recovery['pending'].add('session-' + sid)
            errors = Child.stop_many(children)
            failed = {id(c) for c, _error in errors}
            for c in children:
                if id(c) not in failed:
                    c.failures = 0
                    c.next_start = 0
                    c.recovery_until = started + 90
            for c, error in errors:
                self.log('error', 'Could not refresh SSH connection: ' + str(error), c.tunnel_id)

    def promote_mac_wake(self):
        mac = getattr(self, 'mac_recovery', None)
        if not mac or mac.pending_wake is None:
            return
        queues = [record['queue'] for record in self.runtime.values() if record.get('queue')]
        if mac.promote_wake(any(q.last_demand >= mac.pending_wake for q in queues)):
            if mac.last_wake - self.mac_wake_log >= 12:
                self.mac_wake_log = mac.last_wake
                self.log('info', 'Mac resumed; checking the health of active SSH connections.')
            for queue in queues:
                queue.set_backends(())
            self.watch_requested.set()

    def request_watch(self, record):
        # Starts publish their runtime under self.lock. Coalesce concurrent requests
        # into a single pass and bound fast polling if authentication stalls.
        record['startup_until'] = time.monotonic() + 15
        self.watch_requested.set()

    def watch_interval(self):
        with self.lock:
            now = time.monotonic()
            mac = getattr(self, 'mac_recovery', None)
            if mac:
                if now - max(mac.last_wake, mac.network_changed_at) < 24:
                    return .5
                forwards = (r['ssh'] for r in self.runtime.values()
                            if not r.get('stopping') and not r.get('bulk_pending'))
                sessions = ([r['child']] for r in self.session_runtime.values()
                            if not r.get('stopping') and not r.get('bulk_pending'))
                if any(not c.blocked and (
                           (not c.proc and now + 1 >= c.next_start)
                           or (c.proc and not c.ready and now - c.last_start < 15))
                       and mac.path(self.mac_root_host(c.server_id))[0]
                       for records in (forwards, sessions) for children in records for c in children):
                    return .5
            recovery = getattr(self, 'wake_recovery', None)
            if recovery and recovery['pending'] and now < recovery['until']:
                return .5
            for records in (self.runtime, getattr(self, 'session_runtime', {})):
                for record in records.values():
                    if (now < record.get('startup_until', 0)
                            and record.get('status') in ('starting', 'connecting', 'degraded')
                            and not record.get('stopping') and not record.get('bulk_pending')):
                        return .5
            return 3

    def wait_for_watch(self, timeout):
        self.watch_requested.wait(timeout)
        # Clear before taking the runtime lock. A start racing this clear is
        # either visible in this pass or leaves the event set for the next.
        self.watch_requested.clear()
        return self.halt.is_set()

    @staticmethod
    def listener_ready(child, probe, port, local_forward):
        # Never cache process liveness. Child clears ready on every spawn/exit.
        if not child.proc or child.proc.poll() is not None:
            child.ready = False
            return False
        now = time.monotonic()
        if getattr(child, 'ready', False) and now < getattr(child, 'probe_after', 0):
            return True
        child.ready = probe(port)
        if child.ready:
            # A probe on either side of -L can reach the remote target. Keep
            # checks infrequent but bounded even if a live child loses its socket.
            child.probe_after = now + (60 if local_forward else 15)
        return child.ready

    def record_wake_progress(self, tid, r):
        recovery = getattr(self, 'wake_recovery', None)
        if not recovery or tid not in recovery['pending']:
            return
        if r['status'] == 'connected':
            recovery['pending'].discard(tid)
            recovery['restored'].add(tid)
            self.log('info', 'SSH connections restored after wake in %.1f seconds.' %
                     (time.monotonic() - recovery['started']), tid)

    def repair_unverified_pool(self, tunnel, record, healthy, host, local_forward):
        """Prove one replacement independently before retiring a working stream."""
        from mac_recovery import Backend
        mac, queue = self.mac_recovery, record['queue']
        now = time.monotonic()
        draining = record.setdefault('draining_ssh', [])
        for entry in draining[:]:
            port, child, after = entry
            if now >= after and not queue.using(port):
                child.stop()
                draining.remove(entry)
        replacement = record.get('proof_replacement')
        if mac.pending_wake is not None or not mac.path(host)[0]:
            return None
        if replacement is None:
            if healthy or len(draining) >= len(record['ssh']):
                return None
            target = next((i for i, child in enumerate(record['ssh'])
                           if child.proc and not child.blocked and getattr(child, 'mac_proof_uncertain', False)), None)
            if target is None:
                return None
            port = reserve_port(self.used_forward_ports())
            child = self.forward_child(tunnel, port, target)
            record['proof_replacement'] = replacement = (port, child, target)
            self.log('warning', 'SSH pool health proof was inconclusive; verifying one independent replacement.', tunnel['id'])
        port, child, slot = replacement
        old = record['ssh'][slot]
        if not getattr(old, 'mac_proof_uncertain', False):
            child.stop()
            del record['proof_replacement']
            return None
        child.tick()
        if (not self.listener_ready(child, port_open, port, local_forward)
                or not mac.transport_ready(child, host, require_proof=True)):
            return None
        draining.append((record['ports'][slot], old, now + 1))
        record['ports'][slot], record['ssh'][slot] = port, child
        del record['proof_replacement']
        self.log('info', 'Verified replacement SSH transport is serving new connections.', tunnel['id'])
        return Backend(port, child, child.proc)

    def watch(self):
        while not self.wait_for_watch(self.watch_interval()):
            if hasattr(self, 'release_checker') and getattr(self, 'allow_release_network', True):
                self.release_checker.check()
            with self.lock:
                if self.halt.is_set():
                    return
                self.stop_endpoint_proofs(only_closing=True)
                if self.wake_monitor.resumed():
                    self.recover_after_wake()
                else:
                    self.promote_mac_wake()
                mac = getattr(self, 'mac_recovery', None)
                if mac and mac.check_network():
                    for record in self.runtime.values():
                        if record.get('queue'):
                            record['queue'].set_backends(())
                if time.monotonic() >= self.next_maintenance:
                    self.next_maintenance = time.monotonic() + 60
                    try:
                        self.maintain_local_files()
                    except Exception:
                        self.log('warning', 'Local diagnostic cleanup could not finish; it will retry.')
                rank = {s['id']: i for i, s in enumerate(self.ordered_servers())}
                tunnels = {t['id']: t for t in self.config['tunnels']}
                tasks = [(False, tid, r) for tid, r in list(self.runtime.items())]
                tasks += [(True, sid, r) for sid, r in list(getattr(self, 'session_runtime', {}).items())]
                def priority(task):
                    standalone, ident, _record = task
                    owner = ident if standalone else tunnels.get(ident, {}).get('server_id')
                    return rank.get(owner, 0)

                for standalone, tid, r in sorted(tasks, key=priority):
                    if standalone:
                        try:
                            self.tick_session_transports(tid)
                            self.record_wake_progress('session-' + tid, r)
                        except Exception as error:
                            r['status'] = 'error'
                            self.log('error', 'Session transport monitor error: ' + str(error), 'session-' + tid)
                        continue
                    if r.get('bulk_pending'):
                        continue
                    if r.get('stopping'):
                        try:
                            self.stop(tid)
                        except Exception as error:
                            self.log('error', 'Could not finish stopping port forwarding: ' + str(error), tid)
                        continue
                    queue = r.get('queue')
                    if queue and time.monotonic() >= r.get('queue_report_at', 0):
                        rejected, expired = r.get('queue_reported', (0, 0))
                        counts = queue.rejected, queue.expired
                        if counts != (rejected, expired):
                            self.log('warning', 'Proxy queue could not serve %s connections at its limits and %s before their deadline.'
                                     % (counts[0] - rejected, counts[1] - expired), tid)
                            r.update(queue_reported=counts, queue_report_at=time.monotonic() + 10)
                    try:
                        for c in r['ssh']:
                            c.tick()
                    except Exception as e:
                        self.log('error', 'Port forwarding monitor error: ' + str(e), tid)
                        r['status'] = 'error'
                        if queue:
                            queue.set_backends(())
                        continue
                    healthy = 0
                    ready_members = []
                    tunnel = tunnels.get(tid, {})
                    local_forward = tunnel.get('kind') == 'local'
                    try:
                        root_host = self.mac_root_host(tunnel['server_id']) if mac else None
                        for c, p in zip(r['ssh'], r['ports']):
                            if self.listener_ready(c, port_open, p, local_forward):
                                if (getattr(c, 'managed_mac', False)
                                        and not self.mac_recovery.transport_ready(
                                            c, root_host, require_proof=bool(queue))):
                                    continue
                                if queue:
                                    from mac_recovery import Backend
                                    if not c.mac_socket.is_socket():
                                        continue
                                    ready_members.append(Backend(p, c, c.proc))
                                c.recovery_until = 0
                                c.failures = 0
                                healthy += 1
                        if queue:
                            replacement = self.repair_unverified_pool(tunnel, r, healthy, root_host, local_forward)
                            if replacement:
                                ready_members.append(replacement)
                                healthy += 1
                    except Exception as error:
                        r['status'] = 'error'
                        if queue:
                            queue.set_backends(())
                        self.log('error', 'SSH health check could not finish: ' + str(error), tid)
                        continue
                    r['healthy'] = healthy
                    if healthy < len(r['ssh']):
                        r['last_test'] = None
                    blocked = any(c.blocked for c in r['ssh'])
                    if queue:
                        queue.set_backends(ready_members if self.mac_recovery.pending_wake is None else ())
                    front = False
                    if healthy or queue:
                        try:
                            r['gost'].tick()
                        except Exception as e:
                            self.log('error', 'Proxy process error: ' + str(e), tid)
                            r['status'] = 'error'
                            if queue:
                                queue.set_backends(())
                            continue
                        front = self.listener_ready(r['gost'], self.front_probe, tunnel['local_port'], local_forward)
                    if healthy:
                        r['status'] = ('connected' if healthy == len(r['ssh']) else 'degraded') if front else 'starting'
                    else:
                        r['status'] = 'error' if blocked else 'starting'
                    self.record_wake_progress(tid, r)
                recovery = getattr(self, 'wake_recovery', None)
                if recovery:
                    recovery['pending'].intersection_update(set(self.runtime) | {'session-' + sid for sid in getattr(self, 'session_runtime', {})})
                    if not recovery['pending'] or time.monotonic() >= recovery['until']:
                        remaining = len(recovery['pending'])
                        if remaining or recovery['restored']:
                            self.log('warning' if remaining else 'info',
                                     ('Wake recovery window ended; %s port forwarding entries are still reconnecting.' % remaining)
                                     if remaining else 'All active SSH connections restored after wake in %.1f seconds.' %
                                     (time.monotonic() - recovery['started']))
                        self.wake_recovery = None

    def test(self, tid):
        with self.lock:
            t = dict(self.tunnel(tid))
            r = self.runtime.get(tid)
            if not r or not r['healthy']:
                raise ValueError('Connect the port forwarding entry first.')
        kind = 'http' if t['kind'] == 'http' else t.get('probe_type', 'socks' if t['kind'] == 'socks' else 'tcp')
        if kind not in ('http', 'socks'):
            result = {'ok': self.front_probe(t['local_port']), 'message': 'TCP listener test only; internet access was not checked.', 'time': now()}
        else:
            proxy = ('socks5h' if kind == 'socks' else 'http') + '://127.0.0.1:' + str(t['local_port'])
            args = [system_executable('curl'), '--proxy', proxy, '--noproxy', '', '--connect-timeout', '6', '--max-time', '12',
                    '--silent', '--show-error', '--output', os.devnull, '--write-out', '%{http_code} %{time_total}',
                    'https://example.com/']
            q = subprocess.run(args, capture_output=True, text=True, timeout=15)
            ok = q.returncode == 0 and q.stdout.startswith('200 ')
            details = q.stdout.strip()[-100:]
            if not ok and q.stderr.strip():
                details += ('; ' if details else '') + q.stderr.strip()[-500:]
            result = {'ok': ok, 'message': ('Internet access verified: ' if ok else 'Test failed: ') + details, 'time': now()}
        with self.lock:
            if tid in self.runtime:
                self.runtime[tid]['last_test'] = result
            self.log('info' if result['ok'] else 'error', result['message'], tid)
        return result

    def state(self):
        with self.lock:
            tunnels = []
            for t in self.config['tunnels']:
                row = dict(t)
                r = self.runtime.get(t['id'])
                errors = [c for c in r['ssh'] + [r['gost']] if c.error] if r else []
                if r and r.get('proof_replacement') and r['proof_replacement'][1].error:
                    errors.append(r['proof_replacement'][1])
                latest_error = max(errors, key=lambda c: getattr(c, 'error_time', 0)).error if errors else ''
                row.update(status=r['status'] if r else 'stopped', desired_running=bool(r),
                           healthy_sessions=r['healthy'] if r else 0,
                           active_sessions=sum(bool(c.proc and c.proc.poll() is None) for c in r['ssh']) if r else 0,
                           connections=None, pid=r['gost'].proc.pid if r and r['gost'].proc else None,
                           last_error=latest_error, last_test=r['last_test'] if r else None)
                tunnels.append(row)
            known = read_private_text(self.data / 'known_hosts').splitlines()
            servers = []
            paths = self.firewall_paths()
            dependent_counts = {s['id']: 0 for s in self.config['servers']}
            for path in paths.values():
                for ident in path:
                    dependent_counts[ident] += 1
            for server in self.config['servers']:
                row = dict(server)
                host = server['host'] if server['port'] == 22 else '[%s]:%s' % (server['host'], server['port'])
                row['host_key_trusted'] = any(l.split() and host in l.split()[0].split(',') for l in known)
                row.update({k: bool(self.secret_status.get(server['id'], {}).get(k)) for k in ('has_password', 'has_key_passphrase')})
                row.update(self._session_runtime_state(server['id'], tunnels, paths))
                row['firewall_path'] = paths[server['id']]
                row['dependent_session_count'] = dependent_counts[server['id']]
                servers.append(row)
            return {'servers': servers, 'tunnels': tunnels, 'logs': self.logs.snapshot(),
                    'service': {'version': MAC_VERSION if sys.platform == 'darwin' else VERSION,
                                'build': MAC_BUILD if sys.platform == 'darwin' else BUILD,
                                'port': self.port, 'started_at': self.started_at,
                                'platform': 'linux' if sys.platform.startswith('linux') else sys.platform,
                                'credential_store': ('Windows Credential Manager' if sys.platform == 'win32'
                                                     else 'GNOME Keyring' if sys.platform.startswith('linux') else 'Keychain'),
                                'fd_soft_limit': self.fd_limits['soft'], 'fd_hard_limit': self.fd_limits['hard'],
                                'fd_limit_warning': self.fd_limits['warning'],
                                'log_policy': {'retention': 'local-day', 'max_events': 200,
                                               'max_message_chars': 800, 'repeat_window_seconds': 30,
                                               'disk_file_bytes': 262144, 'disk_files': 2,
                                               'cleanup_interval_seconds': 60, 'archives': 0},
                                'release': self.release_checker.snapshot() if hasattr(self, 'release_checker') else {'status': 'unchecked'},
                                'import_undo_available': bool(getattr(self, 'import_undo', None)),
                                'default_identity_file': self.config.get('default_identity_file', '')},
                    'migration': self.config.get('migration', {})}

    def save_verified_endpoint(self, ident, data):
        """Commit the verified address and reconnect exactly the confirmed active set."""
        with self.lock:
            previous = self.config
            current = json.loads(json.dumps(previous))
            record = next(s for s in current['servers'] if s['id'] == ident)
            permitted = {'host', 'port', 'name', 'color'}
            for key in permitted:
                if key in data:
                    record[key] = data[key]
            # Proof authenticates using the saved SSH settings. Reject combinations
            # of credentials/routing edits with this endpoint operation.
            for key in ('username', 'identity_file', 'jump_id', 'auth_mode',
                        'keepalive_interval', 'keepalive_count'):
                if key in data and data[key] != record.get(key):
                    raise ValueError('Change the endpoint separately from SSH authentication, Firewall and keepalive settings.')
            if any(data.get(key) for key in ('host_key', 'password', 'key_passphrase')):
                raise ValueError('Change the endpoint separately from authentication and manual trust settings.')
            self.validate_all(current)
            pin = self.verified_pin(ident, record, data.get('trust_ticket'))
            proof = self.trust_proofs[ident]
            tasks = self.endpoint_tasks(ident)
            if proof['tasks'] != self.endpoint_task_snapshot(tasks):
                raise ValueError('Dependent connections changed since verification. Save again to review the current connections.')
            if tasks and data.get('confirm_reconnect') is not True:
                raise ValueError('Confirm disconnecting and reconnecting the affected connections before saving.')
            self.trust_proofs.pop(ident)
            known = self.data / 'known_hosts'
            old_known = self.read_private(known)
            original_ssh = self.read_private(self.data / 'ssh_config')
            stopped = []

            def restore_connections(items):
                failures = []
                for kind, item, _, name, _ in items:
                    try:
                        (self.start if kind == 'tunnel' else self.start_session_transport)(item)
                    except Exception as error:
                        failures.append(name + ': ' + str(error))
                return failures

            try:
                for task in reversed(tasks):
                    kind, item, _, name, _ = task
                    (self.stop if kind == 'tunnel' else self.stop_session_transport)(item)
                    stopped.insert(0, task)
            except Exception as error:
                failures = restore_connections(stopped)
                raise ValueError('The endpoint was not changed because a dependent connection could not stop. '
                                 'Reconnect any stopped connection using its original settings. ' + str(error) +
                                 (' Recovery errors: ' + '; '.join(failures) if failures else ''))
            try:
                # Append only the key that the new SSH transport proved.
                if pin.strip() not in old_known.splitlines():
                    self.write_private(known, old_known + ('\n' if old_known and not old_known.endswith('\n') else '') + pin)
                self.config = current
                self.write_ssh_config()
                self.save()
            except Exception as error:
                self.config = previous
                try:
                    self.write_private(known, old_known)
                    self.write_private(self.data / 'ssh_config', original_ssh)
                    self.save()
                except Exception:
                    raise ValueError('Could not save or restore the original endpoint files. Connections remain stopped. '
                                     'Check storage and configuration before reconnecting.')
                failures = restore_connections(stopped)
                raise ValueError('Could not save the verified endpoint. Original settings were restored. '
                                 'Check connection status and reconnect any stopped connection. ' + str(error) +
                                 (' Recovery errors: ' + '; '.join(failures) if failures else ''))
            failures = restore_connections(stopped)
            return {'ok': True, 'id': ident, 'reconnect_requested': len(stopped),
                    'reconnect_targets': [{'kind': kind, 'id': item, 'name': name} for kind, item, _, name, _ in stopped],
                    'reconnect_errors': failures}

    def mutate(self, collection, ident, data, delete=False):
        with self.lock:
            current = json.loads(json.dumps(self.config))
            items = current[collection]
            existing = next((x for x in items if x['id'] == ident), None) if ident else None
            if ident and not existing:
                raise KeyError('Item not found.')
            if collection == 'servers' and existing and not delete and data.get('trust_ticket'):
                return self.save_verified_endpoint(ident, data)
            # Color-only metadata updates are safe while this Session is in use.
            # Preserve order, SSH configuration, credentials and owned processes.
            if collection == 'servers' and existing and not delete and set(data) == {'color'}:
                color = normalize_color(data['color'])
                if existing.get('color') == color:
                    return {'ok': True, 'id': ident}
                existing['color'] = color
                previous = self.config
                self.config = current
                try:
                    self.save()
                except Exception:
                    self.config = previous
                    raise
                return {'ok': True, 'id': ident}
            if collection == 'tunnels' and ident in self.runtime:
                raise ValueError('Stop this port forwarding entry before editing or deleting it.')
            if collection == 'servers' and ident:
                affected = {ident}
                for _ in self.config['servers']:
                    affected.update(s['id'] for s in self.config['servers'] if s.get('jump_id') in affected)
                if affected.intersection(getattr(self, 'session_runtime', {})) or any(t['server_id'] in affected and t['id'] in self.runtime for t in self.config['tunnels']):
                    raise ValueError('Stop the port forwarding entries that depend on this session first.')
                if delete and (any(t['server_id'] == ident for t in self.config['tunnels']) or
                               any(s.get('jump_id') == ident for s in self.config['servers'])):
                    raise ValueError('This session is still used by a port forwarding entry or firewall chain.')
            if existing:
                items.remove(existing)
            if not delete:
                allowed = {'id', 'name', 'host', 'port', 'username', 'identity_file', 'jump_id', 'auth_mode',
                           'keepalive_interval', 'keepalive_count', 'color'} if collection == 'servers' else {
                    'id', 'name', 'server_id', 'kind', 'local_port', 'remote_host', 'remote_port', 'pool_size', 'autostart', 'probe_type'}
                record = dict(existing or {})
                record.update({k: v for k, v in data.items() if k in allowed})
                record['id'] = ident or uuid.uuid4().hex[:12]
                if collection == 'servers' and record.get('identity_required') and record.get('auth_mode') not in ('key', 'key_password'):
                    record['identity_required'] = False
                items.append(record)
            self.validate_all(current)
            credentials = {}
            if collection == 'servers' and not delete:
                for field in ('password', 'key_passphrase'):
                    value = data.get(field)
                    if value is not None and (not isinstance(value, str) or len(value) > 8192):
                        raise ValueError('Invalid authentication credentials.')
                    if value:
                        if sys.platform == 'win32':
                            try:
                                encoded = value.encode('utf-8')
                            except UnicodeError:
                                raise ValueError('Invalid authentication credentials.')
                            if len(encoded) > 1022 or any(c in value for c in ('\0', '\r', '\n')):
                                raise ValueError('Windows passwords and key passphrases must fit within 1022 UTF-8 bytes and contain no line breaks.')
                        credentials[field] = value
            pin = None
            if collection == 'servers' and not delete and data.get('host_key'):
                key = data['host_key'].strip().split()
                if len(key) < 2 or key[0] not in ('ssh-rsa', 'ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'):
                    raise ValueError('The host key must be a valid OpenSSH public key.')
                try:
                    raw = base64.b64decode(key[1], validate=True)
                    n = int.from_bytes(raw[:4], 'big')
                    if raw[4:4+n].decode() != key[0] or len(raw) < n + 10:
                        raise ValueError()
                except Exception:
                    raise ValueError('Invalid host public key.')
                host = record['host'] if record['port'] == 22 else '[%s]:%s' % (record['host'], record['port'])
                pin = host + ' ' + key[0] + ' ' + key[1] + '\n'
                # Endpoint pins are shared by all Sessions, including copies.
                # A new Session must not silently extend another one's trust.
                self.check_destination_trust(record, [' '.join(key[:2])])
                if ' '.join(key[:2]) in self.trusted_keys(record):
                    pin = None
            if (collection == 'servers' and not delete and existing
                    and (record['host'], record['port']) != (existing['host'], existing['port'])
                    and not data.get('host_key')):
                raise ValueError('Verify the new endpoint with the previously trusted key, or enter a manually trusted host key before saving. The original endpoint is unchanged.')
            if credentials:
                self.keychain('put', dict(credentials, server_id=record['id']))
            if collection == 'servers' and delete:
                # Entries are owned by this app's service namespace only.
                self.keychain('delete', {'server_id': ident})
            self.config = current
            if pin:
                fd = private_open(self.data / 'known_hosts', os.O_WRONLY | os.O_CREAT | os.O_APPEND)
                with os.fdopen(fd, 'a', encoding='utf-8', newline='\n') as f:
                    f.write(pin)
            self.save()
            self.write_ssh_config()
            if collection == 'servers' and not delete:
                self.refresh_secret_status(record['id'])
            return {'ok': True, 'id': ident or record['id']}

    def shutdown(self):
        self.halt.set()
        self.watch_requested.set()
        errors = []
        for cleanup in (self.stop_endpoint_proofs,
                        lambda: self.stop_session_transports(list(getattr(self, 'session_runtime', {})))):
            try:
                cleanup()
            except Exception as error:
                errors.append(str(error))
        for tid in list(self.runtime):
            try:
                self.stop(tid)
            except Exception as error:
                errors.append(str(error))
        if errors:
            raise RuntimeError('Some owned components could not stop: ' + '; '.join(errors))
        if getattr(self, 'mac_recovery', None):
            self.mac_recovery.probes.shutdown(wait=False, cancel_futures=True)
            self.mac_controls.cleanup()
        if self.service_lock is not None:
            if sys.platform == 'win32':
                self.service_lock.close()
            else:
                fcntl.flock(self.service_lock, fcntl.LOCK_UN)
                os.close(self.service_lock)
            self.service_lock = None


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = 'LocalProxyManager'
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    @property
    def manager(self):
        return self.server.manager

    def trusted_host(self):
        return self.headers.get('Host') == '127.0.0.1:' + str(self.manager.port)

    def reply(self, status, data, content_type='application/json; charset=utf-8', headers=None):
        body = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def auth(self):
        try:
            c = http.cookies.SimpleCookie(self.headers.get('Cookie', ''))
            session = c['pm_session'].value
            expiry = self.manager.cookies.get(session, 0)
            if expiry > time.monotonic():
                self.manager.cookies[session] = time.monotonic() + 12 * 3600
                return True
        except (KeyError, http.cookies.CookieError):
            pass
        return False

    def read_json(self):
        if self.headers.get('Content-Type', '').split(';')[0] != 'application/json':
            raise ValueError('The request content type must be JSON.')
        n = int(self.headers.get('Content-Length', 0))
        path = urllib.parse.urlsplit(self.path).path
        limit = 1572864 if path == '/api/config/preview-openssh' else 262144 if path == '/api/config/preview' else 65536
        if not 0 <= n <= limit:
            raise ValueError('The request is too large.')
        def unique_fields(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError('Duplicate JSON fields are not allowed.')
                result[key] = value
            return result
        try:
            data = json.loads(self.rfile.read(n) or b'{}', object_pairs_hook=unique_fields)
        except UnicodeError:
            raise ValueError('The request must contain valid UTF-8 JSON.')
        if not isinstance(data, dict):
            raise ValueError('Invalid request.')
        return data

    def do_GET(self):
        if not self.trusted_host():
            return self.reply(403, {'error': 'Request host is not allowed.'})
        path = urllib.parse.urlsplit(self.path).path
        if path == '/api/service/health' and sys.platform == 'win32':
            return self.reply(200, {'ok': True, 'version': VERSION, 'build': BUILD, 'platform': 'win32'}) \
                if self.auth() else self.reply(401, {'error': 'Panel authentication is required. Reopen the app.'})
        if path == '/api/state':
            return self.reply(200, self.manager.state()) if self.auth() else self.reply(401, {'error': 'Panel authentication is required. Reopen the app.'})
        if path in ('/api/config/export', '/api/config/export-openssh'):
            if not self.auth():
                return self.reply(401, {'error': 'Panel authentication is required.'})
            return self.reply(200, self.manager.export_openssh() if path.endswith('-openssh') else self.manager.export_configuration())
        if path.startswith('/api/'):
            return self.reply(404, {'error': 'Endpoint not found.'})
        if path not in ('/', '/index.html', '/app.js'):
            return self.reply(404, {'error': 'File not found.'})
        try:
            filename = 'app.js' if path == '/app.js' else 'index.html'
            ctype = 'application/javascript; charset=utf-8' if filename.endswith('.js') else 'text/html; charset=utf-8'
            self.reply(200, (self.manager.app / 'web' / filename).read_bytes(), ctype)
        except FileNotFoundError:
            self.reply(503, {'error': 'The management panel is not ready yet.'})

    def change(self):
        origin = 'http://127.0.0.1:' + str(self.manager.port)
        if not self.trusted_host() or self.headers.get('Origin') != origin or self.headers.get('X-Requested-With') != 'ProxyManager':
            return self.reply(403, {'error': 'Requests from outside this panel are not allowed.'})
        try:
            data = self.read_json()
            parts = urllib.parse.urlsplit(self.path).path.strip('/').split('/')
            if parts == ['api', 'session'] and self.command == 'POST':
                token = data.get('token', '')
                if not isinstance(token, str) or not hmac.compare_digest(token, self.manager.token):
                    return self.reply(401, {'error': 'Invalid panel access token.'})
                session = secrets.token_urlsafe(32)
                self.manager.cookies[session] = time.monotonic() + 12 * 3600
                return self.reply(200, {'ok': True}, headers={'Set-Cookie': 'pm_session=' + session + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200'})
            if not self.auth():
                return self.reply(401, {'error': 'Panel authentication is required.'})
            if parts == ['api', 'service', 'stop'] and self.command == 'POST' and sys.platform == 'win32':
                self.reply(200, {'ok': True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            if parts == ['api', 'release', 'check'] and self.command == 'POST':
                self.manager.release_checker.check(manual=True)
                return self.reply(200, self.manager.release_checker.snapshot())
            if parts == ['api', 'config', 'preview'] and self.command == 'POST':
                return self.reply(200, self.manager.preview_import(data))
            if parts == ['api', 'config', 'preview-openssh'] and self.command == 'POST':
                return self.reply(200, self.manager.preview_import(data.get('text'), openssh=True))
            if parts == ['api', 'config', 'apply'] and self.command == 'POST':
                return self.reply(200, self.manager.apply_import(data.get('ticket')))
            if parts == ['api', 'config', 'undo'] and self.command == 'POST':
                return self.reply(200, self.manager.undo_import())
            if len(parts) == 4 and parts[:2] == ['api', 'bulk'] and self.command == 'POST':
                return self.reply(200, self.manager.bulk_action(parts[2], parts[3]))
            if len(parts) == 4 and parts[:2] == ['api', 'servers'] and parts[3] == 'verify-endpoint' and self.command == 'POST':
                return self.reply(200, self.manager.prove_endpoint(parts[2], data))
            if len(parts) >= 2 and parts[0] == 'api' and parts[1] in ('servers', 'tunnels'):
                collection = parts[1]
                if len(parts) == 2 and self.command == 'POST':
                    return self.reply(201, self.manager.mutate(collection, None, data))
                if len(parts) == 3 and self.command in ('PUT', 'DELETE'):
                    return self.reply(200, self.manager.mutate(collection, parts[2], data, self.command == 'DELETE'))
                if len(parts) == 4 and collection == 'servers' and self.command == 'POST':
                    return self.reply(200, self.manager.session_action(parts[2], parts[3]))
                if len(parts) == 4 and collection == 'tunnels' and self.command == 'POST':
                    tid, action = parts[2:]
                    if action == 'test':
                        return self.reply(200, self.manager.test(tid))
                    if action not in ('start', 'stop', 'restart'):
                        raise KeyError('Action not found.')
                    if action in ('stop', 'restart'):
                        self.manager.stop(tid)
                    if action in ('start', 'restart'):
                        self.manager.start(tid)
                    return self.reply(200, {'ok': True})
            return self.reply(404, {'error': 'Endpoint not found.'})
        except KeyError as e:
            return self.reply(404, {'error': str(e).strip("'")})
        except EndpointProofError as e:
            return self.reply(400, {'error': str(e), 'reason': e.reason})
        except (ValueError, json.JSONDecodeError) as e:
            return self.reply(400, {'error': str(e)})
        except subprocess.TimeoutExpired:
            return self.reply(504, {'error': 'The connection test timed out.'})
        except Exception:
            self.manager.log('error', 'Internal error while processing the request.')
            return self.reply(500, {'error': 'Internal error. Check the event log.'})

    do_POST = change
    do_PUT = change
    do_DELETE = change


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--data-dir', required=True)
    p.add_argument('--app-dir', default=str(Path(__file__).parent))
    p.add_argument('--port', type=int, default=17777)
    a = p.parse_args()
    os.umask(0o077)
    data_dir = Path(a.data_dir).expanduser()
    if sys.platform == 'win32':
        windows_support().ensure_private_directory(data_dir)
        data_dir = data_dir.resolve()
    else:
        data_dir = data_dir.resolve()
        data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        data_dir.chmod(0o700)
    streams = install_service_streams(data_dir / 'logs')
    sys.stdout, sys.stderr = streams
    httpd = http.server.ThreadingHTTPServer(('127.0.0.1', a.port), Handler)
    httpd.daemon_threads = True
    try:
        port = httpd.server_address[1] if sys.platform == 'win32' else a.port
        manager = Manager(a.data_dir, a.app_dir, port, service_streams=streams)
    except Exception:
        httpd.server_close()
        raise
    httpd.manager = manager
    def stop(*_):
        threading.Thread(target=httpd.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    manager.log('info', 'HopHarbor background service is ready.')
    try:
        httpd.serve_forever(poll_interval=1)
    finally:
        manager.shutdown()
        httpd.server_close()


if __name__ == '__main__':
    main()
