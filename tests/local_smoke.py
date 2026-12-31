#!/usr/bin/env python3
"""Bounded native OpenSSH/GOST integration test, entirely on loopback.

Creates its own temporary SSH servers, keys, HTTP origin, and private TLS CA.
It does not use a user's SSH agent, Keychain credentials, remote servers,
installed HopHarbor service, proxy settings, or production tunnel ports.
"""
import contextlib
import getpass
import http.server
import importlib.util
import json
import os
from pathlib import Path
import select
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
RESULT_PATH = Path(os.environ.get('HOPHARBOR_SMOKE_REPORT', ROOT / 'tests' / 'local-smoke-results.json'))
APP_ROOT = Path(os.environ.get('HOPHARBOR_SMOKE_APP', ROOT))
SPEC = importlib.util.spec_from_file_location('hopharbor_local_smoke', ROOT / 'manager.py')
pm = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(pm)


def command(argv, timeout=15):
    q = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if q.returncode:
        raise RuntimeError('Local command failed: %s; %s' %
                           (Path(argv[0]).name, q.stderr[-1500:]))
    return q


def free_port(excluded):
    while True:
        with socket.socket() as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]
        if port not in excluded and port != 17777:
            excluded.add(port)
            return port


def port_open(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=.2):
            return True
    except OSError:
        return False


def wait_for(predicate, timeout=35, description='condition'):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(.15)
    raise RuntimeError('Timed out waiting for ' + description)


def redact(text, temporary):
    return str(text).replace(str(temporary), '<local-smoke>') \
        .replace(str(Path.home()), '<home>') \
        .replace(getpass.getuser(), '<local-user>')


class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_GET(self):
        body = ('HopHarbor local origin: ' + self.path + '\n').encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def log_message(self, *_):
        pass


class LocalManager(pm.Manager):
    allow_release_network = False
    def keychain(self, action, payload):
        # This test exercises unencrypted synthetic keys, not OS secret storage.
        if action == 'has':
            return {'has_password': False, 'has_key_passphrase': False}
        raise AssertionError('The local smoke test must not access Keychain secrets')

    def ssh_config_text(self, known, **options):
        options['isolated_auth'] = True
        return super().ssh_config_text(known, **options)


class SSHShutter(socketserver.ThreadingTCPServer):
    """A loopback-only relay that can blackhole existing fixture sockets."""
    daemon_threads = True

    def __init__(self, upstream):
        self.upstream = upstream
        self.gates = set()
        self.lock = threading.Lock()
        self.halt = threading.Event()
        super().__init__(('127.0.0.1', 0), SSHShutterHandler)
        self.worker = threading.Thread(target=self.serve_forever, daemon=True)
        self.worker.start()

    def freeze_existing(self):
        with self.lock:
            for gate in self.gates:
                gate.set()
            return len(self.gates)

    def resume_existing(self):
        with self.lock:
            for gate in self.gates:
                gate.clear()

    def close(self):
        self.halt.set()
        self.shutdown()
        self.server_close()
        self.worker.join()


class SSHShutterHandler(socketserver.BaseRequestHandler):
    def handle(self):
        frozen = threading.Event()
        with self.server.lock:
            self.server.gates.add(frozen)
        try:
            with socket.create_connection(('127.0.0.1', self.server.upstream), timeout=1) as other:
                peers = {self.request: other, other: self.request}
                while not self.server.halt.is_set():
                    if frozen.wait(.01):
                        self.server.halt.wait(.05)
                        continue
                    readable, _, _ = select.select(peers, [], [], .1)
                    for source in readable:
                        data = source.recv(65536)
                        if not data:
                            return
                        peers[source].sendall(data)
        except OSError:
            return
        finally:
            with self.server.lock:
                self.server.gates.discard(frozen)


def make_ssh_server(folder, prefix, port, username, cleanup, host_type='ed25519'):
    host = folder / (prefix + '-host')
    client = folder / (prefix + '-client')
    for path, role in [(host, 'host'), (client, 'client')]:
        command(['/usr/bin/ssh-keygen', '-q', '-t', host_type if role == 'host' else 'ed25519', '-N', '',
                 '-C', 'hopharbor-local-smoke-' + role, '-f', str(path)])
    authorized = folder / (prefix + '-authorized_keys')
    authorized.write_text(client.with_suffix('.pub').read_text())
    authorized.chmod(0o600)
    config = folder / (prefix + '-sshd_config')
    config.write_text('\n'.join([
        'Port ' + str(port), 'ListenAddress 127.0.0.1',
        'HostKey ' + pm.quote(str(host)),
        'PidFile ' + pm.quote(str(folder / (prefix + '.pid'))),
        'AuthorizedKeysFile ' + pm.quote(str(authorized)),
        'PasswordAuthentication no', 'KbdInteractiveAuthentication no',
        # Ubuntu cloud users can have a locked password while public-key login
        # remains valid through PAM; this does not change the account or password.
        'UsePAM ' + ('yes' if sys.platform == 'linux' else 'no'),
        'PermitRootLogin no', 'AllowUsers ' + username,
        'StrictModes yes', 'AllowTcpForwarding yes', 'GatewayPorts no',
        'X11Forwarding no', 'PrintMotd no', 'PrintLastLog no',
        'MaxStartups 50', 'LogLevel ERROR', ''
    ]))
    config.chmod(0o600)
    command(['/usr/sbin/sshd', '-t', '-f', str(config)])
    log = (folder / (prefix + '-sshd.log')).open('ab')
    proc = subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', str(config)],
                            stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                            start_new_session=True, close_fds=True)

    def stop():
        if proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=2)
        log.close()

    cleanup.append(stop)
    wait_for(lambda: proc.poll() is not None or port_open(port), timeout=5,
             description='local SSH listener')
    if proc.poll() is not None:
        raise RuntimeError('Local SSH server exited: ' +
                           (folder / (prefix + '-sshd.log')).read_text()[-1500:])
    return client, host.with_suffix('.pub')


def make_origin(cleanup, tls_context=None):
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    server.daemon_threads = True
    if tls_context:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    worker = threading.Thread(target=server.serve_forever,
                              kwargs={'poll_interval': .05}, daemon=True)
    worker.start()

    def stop():
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)

    cleanup.append(stop)
    return server.server_address[1]


def make_tls(folder):
    ca = folder / 'ca.crt'
    ca_key = folder / 'ca.key'
    key = folder / 'tls.key'
    cert = folder / 'tls.crt'
    csr = folder / 'tls.csr'
    ext = folder / 'tls-ext.cnf'
    ext.write_text('basicConstraints=critical,CA:FALSE\n'
                   'keyUsage=critical,digitalSignature,keyEncipherment\n'
                   'extendedKeyUsage=serverAuth\n'
                   'subjectAltName=DNS:localhost,IP:127.0.0.1\n')
    command(['/usr/bin/openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', str(ca_key), '-out', str(ca), '-days', '1', '-sha256',
             '-subj', '/CN=HopHarbor Local Smoke CA'])
    command(['/usr/bin/openssl', 'req', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', str(key), '-out', str(csr), '-subj', '/CN=localhost'])
    command(['/usr/bin/openssl', 'x509', '-req', '-in', str(csr), '-CA', str(ca),
             '-CAkey', str(ca_key), '-CAcreateserial', '-out', str(cert),
             '-days', '1', '-sha256', '-extfile', str(ext)])
    for p in [ca_key, key]:
        p.chmod(0o600)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    return context, ca


def proxy_get(proxy_scheme, proxy_port, target, expected_path, ca=None):
    args = ['/usr/bin/curl', '-q', '--silent', '--show-error', '--fail',
            '--connect-timeout', '3', '--max-time', '6', '--noproxy', '',
            '--proxy', '%s://127.0.0.1:%s' % (proxy_scheme, proxy_port)]
    if ca:
        args += ['--cacert', str(ca)]
    args.append(target)
    q = command(args, timeout=8)
    expected = 'HopHarbor local origin: ' + expected_path + '\n'
    if q.stdout != expected:
        raise RuntimeError('Unexpected synthetic origin response')


def degraded_wake_load(manager, tunnel_id, port, http_port, cleanup):
    """Keep one established stream and queue 180 new real GOST requests."""
    class Echo(socketserver.BaseRequestHandler):
        def handle(self):
            while (data := self.request.recv(4096)):
                self.request.sendall(data)

    listener = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Echo)
    listener.daemon_threads = True
    worker = threading.Thread(target=listener.serve_forever, daemon=True)
    worker.start()
    cleanup.append(listener.server_close)
    cleanup.append(listener.shutdown)
    socks = tunnel_id == 'smoke_socks'
    record = manager.runtime[tunnel_id]
    queue = record['queue']
    selected = []
    original = queue.dial

    async def observe(deadline, queued):
        result = await original(deadline, queued)
        if result:
            selected.append((time.monotonic(), result[1].get_extra_info('peername')[1]))
        return result

    queue.dial = observe
    request_sockets = []
    paused = []
    route = [True]
    original_route = manager.mac_recovery.route
    def handshake_socks(sock, stream, destination):
        assert stream.read(2) == b'\x05\x00'
        sock.sendall(b'\x05\x01\x00\x01\x7f\x00\x00\x01' + destination.to_bytes(2, 'big'))
        assert stream.read(10)[:2] == b'\x05\x00'

    try:
        with socket.create_connection(('127.0.0.1', port), timeout=12) as existing:
            authority = '127.0.0.1:%s' % listener.server_address[1]
            with existing.makefile('rb') as stream:
                if socks:
                    existing.sendall(b'\x05\x01\x00')
                    handshake_socks(existing, stream, listener.server_address[1])
                else:
                    existing.sendall(('CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' % (authority, authority)).encode())
                    assert b'200' in stream.readline()
                    while stream.readline() not in (b'\r\n', b''):
                        pass
                existing.sendall(b'before')
                assert stream.read(6) == b'before'
                survivor = selected[0][1]
                siblings = [child.proc for p, child in zip(record['ports'], record['ssh']) if p != survivor]
                route[0] = False
                manager.mac_recovery.route = lambda _: route[0]
                manager.watch_requested.set()
                wait_for(lambda: not queue.available, timeout=4, description='selector closed during interface transition')
                for process in siblings:
                    os.killpg(process.pid, signal.SIGSTOP)  # Only these exact SSH children belong to the fixture.
                    paused.append(process)
                for index in range(180):
                    sock = socket.create_connection(('127.0.0.1', port), timeout=8)
                    sock.settimeout(15)
                    request_sockets.append(sock)
                    if socks:
                        sock.sendall(b'\x05\x01\x00')
                    else:
                        target = f'http://127.0.0.1:{http_port}/burst-{index}'
                        sock.sendall(f'GET {target} HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n'.encode())
                wait_for(lambda: queue.pending == 180, timeout=6, description='180 queued GOST upstream streams')
                assert len(selected) == 1
                existing.sendall(b'during')
                assert stream.read(6) == b'during'
                route[0] = True
                manager.watch_requested.set()
                for index, sock in enumerate(request_sockets):
                    with sock.makefile('rb') as reply:
                        if socks:
                            handshake_socks(sock, reply, http_port)
                            sock.sendall(f'GET /burst-{index} HTTP/1.1\r\nHost: 127.0.0.1:{http_port}\r\nConnection: close\r\n\r\n'.encode())
                        response = reply.read()
                    assert b'200 OK' in response and response.endswith(f'/burst-{index}\n'.encode()), (index, response[:50])
                wait_for(lambda: queue.pending == 0, timeout=2, description='release of queue reservations')
                assert record['healthy'] == 1
                assert len(selected) == 181 and {member for _, member in selected} == {survivor}
                elapsed = selected[-1][0] - selected[1][0]
                assert elapsed >= 2.5, elapsed
                existing.sendall(b'after')
                assert stream.read(5) == b'after'
                for process in paused:
                    os.killpg(process.pid, signal.SIGCONT)
                paused.clear()
                wait_for(lambda: record['healthy'] == len(record['ssh']), timeout=15,
                         description='proven return of the paused SSH sibling')
                if socks:
                    return round(elapsed, 2)
                original_processes = {child.proc.pid for child in record['ssh']}
                for child in record['ssh']:
                    child.mac_socket.unlink()
                manager.watch_requested.set()
                wait_for(lambda: any(child.proc and child.proc.pid not in original_processes
                                     for child in record['ssh']) and len(queue.backends) == 1,
                         timeout=16, description='verified replacement after both control sockets disappeared')
                existing.sendall(b'preserved')
                assert stream.read(9) == b'preserved'
                proxy_get('http', port, f'http://127.0.0.1:{http_port}/replacement', '/replacement')
    finally:
        route[0] = True
        manager.mac_recovery.route = original_route
        for process in paused:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGCONT)
        queue.dial = original
        for sock in request_sockets:
            sock.close()
        manager.watch_requested.set()
    return round(elapsed, 2)


def main():
    os.umask(0o077)
    started = time.monotonic()
    results = {'test': 'local-native-ssh-gost-smoke', 'external_connections': False,
               'production_settings_changed': False, 'checks': []}
    scratch = Path(os.environ.get('HOPHARBOR_SMOKE_SCRATCH', ROOT / 'tests' / 'tmp'))
    scratch.mkdir(parents=True, exist_ok=True)
    cleanup = []
    manager = None
    ok = False
    with tempfile.TemporaryDirectory(prefix='local smoke ', dir=scratch) as temp:
        temporary = Path(temp).resolve()
        try:
            if not (APP_ROOT / 'bin/gost').is_file():
                raise RuntimeError('Build or install the verified GOST binary first')
            excluded = set()
            jump_port, edge_port = free_port(excluded), free_port(excluded)
            jump_key, jump_host = make_ssh_server(temporary, 'jump', jump_port,
                                                  getpass.getuser(), cleanup)
            edge_key, edge_host = make_ssh_server(temporary, 'edge', edge_port,
                                                  getpass.getuser(), cleanup)
            if sys.platform == 'darwin':
                shutter = SSHShutter(edge_port)
                edge_port = shutter.server_address[1]
                excluded.add(edge_port)
                cleanup.append(shutter.close)
            results['checks'].append({'name': 'two-isolated-local-ssh-servers', 'ok': True})
            http_port = make_origin(cleanup)
            tls_context, ca = make_tls(temporary)
            tls_port = make_origin(cleanup, tls_context)
            excluded.update([http_port, tls_port])
            socks_port, proxy_port, local_port = [free_port(excluded) for _ in range(3)]
            panel_port = free_port(excluded)
            marker = uuid.uuid4().hex[:8]
            jump_id, edge_id = 'smoke_jump_' + marker, 'smoke_edge_' + marker
            data = temporary / 'manager data'
            data.mkdir(mode=0o700)
            config = {
                'servers': [
                    {'id': jump_id, 'name': 'Synthetic jump', 'host': '127.0.0.1',
                     'port': jump_port, 'username': getpass.getuser(), 'auth_mode': 'key',
                     'identity_file': str(jump_key), 'jump_id': None},
                    {'id': edge_id, 'name': 'Synthetic edge', 'host': '127.0.0.1',
                     'port': edge_port, 'username': getpass.getuser(), 'auth_mode': 'key',
                     'identity_file': str(edge_key), 'jump_id': jump_id},
                ],
                'tunnels': [
                    {'id': 'smoke_socks', 'name': 'Synthetic SOCKS pool', 'server_id': edge_id,
                     'kind': 'socks', 'probe_type': 'socks', 'local_port': socks_port,
                     'pool_size': 4, 'autostart': False},
                    {'id': 'smoke_http', 'name': 'Synthetic HTTP pool', 'server_id': edge_id,
                     'kind': 'http', 'local_port': proxy_port, 'pool_size': 2, 'autostart': False},
                    {'id': 'smoke_local', 'name': 'Synthetic TCP forward', 'server_id': edge_id,
                     'kind': 'local', 'local_port': local_port, 'pool_size': 1,
                     'remote_host': '127.0.0.1', 'remote_port': http_port, 'autostart': False},
                ],
            }
            pm.atomic_json(data / 'config.json', config)
            lines = []
            for port, public in [(jump_port, jump_host), (edge_port, edge_host)]:
                key_type, blob = public.read_text().split()[:2]
                lines.append('[127.0.0.1]:%s %s %s' % (port, key_type, blob))
            (data / 'known_hosts').write_text('\n'.join(lines) + '\n')
            (data / 'known_hosts').chmod(0o600)
            manager = LocalManager(data, APP_ROOT, panel_port)
            # Keep the test independent of the user's existing agent and avoid
            # adding synthetic keys to it through AddKeysToAgent.
            manager.child_env.pop('SSH_AUTH_SOCK', None)
            if sys.platform == 'darwin':
                manager.mac_recovery.displays = lambda: True
                manager.mac_recovery.network_stamp = lambda: None
            ssh_config = data / 'ssh_config'
            ssh_config.write_text(ssh_config.read_text().replace(
                'Host *\n', 'Host *\n  IdentityAgent none\n', 1))
            for tid in ['smoke_socks', 'smoke_http', 'smoke_local']:
                manager.start(tid)

            expected = {'smoke_socks': 4, 'smoke_http': 2, 'smoke_local': 1}

            def all_ready():
                rows = {row['id']: row for row in manager.state()['tunnels']}
                return all(rows[tid]['status'] == 'connected' and
                           rows[tid]['healthy_sessions'] == count
                           for tid, count in expected.items())

            try:
                wait_for(all_ready, timeout=45, description='4/2/1 SSH pools through a jump')
            except Exception as e:
                raise RuntimeError(str(e) + '; ' + json.dumps(manager.state()['logs'][-10:]))
            results['checks'].append({'name': 'native-ssh-two-hop-pools', 'ok': True,
                                      'healthy_sessions': expected})
            target = 'http://127.0.0.1:%s' % http_port
            proxy_get('socks5h', socks_port, target + '/socks', '/socks')
            results['checks'].append({'name': 'socks-http-get', 'ok': True})
            proxy_get('http', proxy_port, target + '/http', '/http')
            results['checks'].append({'name': 'http-proxy-absolute-uri', 'ok': True})
            proxy_get('http', proxy_port, 'https://127.0.0.1:%s/connect-tls' % tls_port,
                      '/connect-tls', ca)
            results['checks'].append({'name': 'http-connect-tls-private-ca-verified', 'ok': True})
            proxy_get('socks5h', socks_port, 'https://127.0.0.1:%s/socks-tls' % tls_port,
                      '/socks-tls', ca)
            results['checks'].append({'name': 'socks-tls-private-ca-verified', 'ok': True})
            direct = command(['/usr/bin/curl', '-q', '--silent', '--show-error', '--fail',
                              '--connect-timeout', '3', '--max-time', '6', '--noproxy', '*',
                              'http://127.0.0.1:%s/local-forward' % local_port])
            if direct.stdout != 'HopHarbor local origin: /local-forward\n':
                raise RuntimeError('Unexpected local TCP forward response')
            results['checks'].append({'name': 'local-tcp-forward', 'ok': True})

            child = manager.runtime['smoke_socks']['ssh'][0]
            victim = child.proc
            assert victim and victim.poll() is None
            assert str(data / 'ssh_config') in child.argv
            original_pid = victim.pid
            os.killpg(original_pid, signal.SIGTERM)
            victim.wait(timeout=4)
            successes = 0
            for attempt in range(5):
                try:
                    proxy_get('socks5h', socks_port, target + '/surviving-pool', '/surviving-pool')
                    successes += 1
                except RuntimeError:
                    pass
                if successes >= 2:
                    break
                time.sleep(.2)
            if successes < 2:
                raise RuntimeError('Remaining SSH pool sessions did not carry local traffic')
            wait_for(lambda: bool(child.proc and child.proc.pid != original_pid and
                                  child.proc.poll() is None and
                                  port_open(manager.runtime['smoke_socks']['ports'][0])),
                     timeout=20, description='failed SSH pool child to reconnect')
            results['checks'].append({'name': 'one-child-failure-survival-and-reconnect',
                                      'ok': True, 'successful_requests_during_recovery': successes})
            wait_for(all_ready, description='full pool recovery')
            if any(row['last_error'] for row in manager.state()['tunnels']):
                raise RuntimeError('Recovered processes retained an old status error: ' + json.dumps([
                    {'id': row['id'], 'error': row['last_error']} for row in manager.state()['tunnels']]))
            results['checks'].append({'name': 'reconnect-clears-stale-status-errors', 'ok': True})

            old_fronts = {tid: manager.runtime[tid]['gost'].proc.pid for tid in expected}
            old_ssh = {c.proc.pid for tid in expected for c in manager.runtime[tid]['ssh']}
            wake_started = time.monotonic()
            # Exercise a confirmed-wake handler with synthetic, loopback-only SSH.
            # This never puts the Mac to sleep or touches the installed service.
            manager.recover_after_wake()
            if sys.platform == 'darwin':
                from mac_recovery import probe_ssh
                sample = manager.runtime['smoke_socks']['ssh'][0]
                if probe_ssh(sample.mac_socket, 2) is not True:
                    base = ['/usr/bin/ssh', '-F', '/dev/null', '-S', str(sample.mac_socket),
                            '-o', 'BatchMode=yes', '-o', 'ProxyCommand=/usr/bin/false']
                    info = [subprocess.run([*base, *args, 'hopharbor-wake'], stdin=subprocess.DEVNULL,
                                           capture_output=True, text=True, timeout=3)
                            for args in (['-O', 'check'], ['-W', '/dev/null'])]
                    raise RuntimeError('No encrypted mux reply: %r' % [(p.returncode, p.stderr) for p in info])
                time.sleep(1)
            wait_for(all_ready, timeout=35, description='synthetic wake recovery')
            if any(manager.runtime[tid]['gost'].proc.pid != pid for tid, pid in old_fronts.items()):
                raise RuntimeError('Wake recovery replaced a stable proxy frontend')
            new_ssh = {c.proc.pid for tid in expected for c in manager.runtime[tid]['ssh']}
            if sys.platform == 'darwin' and old_ssh != new_ssh:
                raise RuntimeError('Wake replaced %s healthy authenticated SSH transports; %s' %
                                   (len(old_ssh - new_ssh), json.dumps(manager.state()['logs'][-25:])))
            if sys.platform != 'darwin' and old_ssh & new_ssh:
                raise RuntimeError('Wake recovery kept an old SSH transport')
            if any(row['last_error'] for row in manager.state()['tunnels']):
                raise RuntimeError('Synthetic wake left stale connection errors')
            proxy_get('socks5h', socks_port, target + '/after-wake-socks', '/after-wake-socks')
            proxy_get('http', proxy_port, 'https://127.0.0.1:%s/after-wake-http' % tls_port,
                      '/after-wake-http', ca)
            results['checks'].append({'name': 'wake-verifies-ssh-and-preserves-proxy-frontends',
                                      'ok': True, 'recovery_seconds': round(time.monotonic() - wake_started, 2)})
            if sys.platform == 'darwin':
                time.sleep(2.1)
                assert shutter.freeze_existing() >= 7
                thaw = threading.Timer(4.2, shutter.resume_existing)
                thaw.start()
                manager.recover_after_wake()
                try:
                    wait_for(lambda: manager.runtime['smoke_http']['queue'].available and all_ready(),
                             timeout=15, description='delayed authenticated health reply')
                finally:
                    thaw.join()
                assert old_ssh == {c.proc.pid for tid in expected for c in manager.runtime[tid]['ssh']}
                results['checks'].append({'name': 'slow-live-ssh-survives-first-probe-timeout', 'ok': True})
                # Run the real matcher through the Firewall. Existing edge
                # TCP sockets stay open but stop carrying any SSH packets.
                manager.start_session_transport(jump_id)
                wait_for(lambda: manager.session_runtime[jump_id]['status'] == 'connected')
                mother = manager.session_runtime[jump_id]['child'].proc.pid
                assert shutter.freeze_existing() >= 7
                time.sleep(2.1)
                started_recovery = time.monotonic()
                manager.recover_after_wake()
                assert not manager.runtime['smoke_http']['queue'].available
                reply = subprocess.run(['/usr/bin/curl', '-q', '--silent', '--show-error', '--fail',
                                        '--max-time', '22', '--noproxy', '', '--proxy',
                                        f'http://127.0.0.1:{proxy_port}', target + '/queued-after-wake'],
                                       capture_output=True, text=True, timeout=25)
                if reply.returncode or not reply.stdout.endswith('/queued-after-wake\n'):
                    raise RuntimeError('Queued wake request failed: %s; %s' %
                                       (reply.stderr, json.dumps(manager.state()['logs'][-22:])))
                wait_for(all_ready, timeout=20, description='replacement of blackholed SSH')
                assert not old_ssh & {c.proc.pid for tid in expected for c in manager.runtime[tid]['ssh']}
                assert manager.session_runtime[jump_id]['child'].proc.pid == mother
                assert all(manager.runtime[tid]['gost'].proc.pid == pid for tid, pid in old_fronts.items())
                results['checks'].append({'name': 'half-dead-wake-through-firewall-keeps-mother-and-queues-http',
                                          'ok': True, 'recovery_seconds': round(time.monotonic()-started_recovery, 2)})
                route = [False]
                manager.mac_recovery.route = lambda _: route[0]
                wait_for(lambda: not manager.runtime['smoke_socks']['queue'].available,
                         timeout=6, description='proxy admission through an unavailable route')
                trial = manager.runtime['smoke_socks']['ssh'][0]
                process = trial.proc
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=4)
                time.sleep(1.25)
                with manager.lock:
                    assert trial.proc is None or trial.proc is process
                route[0] = True
                wait_for(all_ready, timeout=20, description='SSH restart after route recovery')
                assert trial.proc.pid != process.pid
                proxy_get('socks5h', socks_port, target + '/route-returned', '/route-returned')
                results['checks'].append({'name': 'route-unavailable-defers-retry-and-recovers-on-return', 'ok': True})
                for tid, port in (('smoke_socks', socks_port), ('smoke_http', proxy_port)):
                    elapsed = degraded_wake_load(manager, tid, port, http_port, cleanup)
                    results['checks'].append({'name': 'degraded-' + tid + '-drains-180-requests-to-sole-proven-member',
                                              'ok': True, 'drain_seconds': elapsed, 'established_stream_survived': True})
                results['checks'].append({'name': 'missing-control-sockets-verify-one-replacement-with-established-stream',
                                          'ok': True})
            for tid in list(expected):
                manager.stop(tid)
            wait_for(lambda: not any(port_open(p) for p in [socks_port, proxy_port, local_port]),
                     timeout=5, description='test tunnel ports to be released')
            results['checks'].append({'name': 'stop-releases-all-test-listeners', 'ok': True})
            ok = True
        except Exception as e:
            results['error'] = redact(e, temporary)
            results['traceback'] = redact(traceback.format_exc(), temporary)
        finally:
            if manager is not None:
                with contextlib.suppress(Exception):
                    manager.shutdown()
            for stop in reversed(cleanup):
                with contextlib.suppress(Exception):
                    stop()
    results['ok'] = ok
    results['duration_seconds'] = round(time.monotonic() - started, 2)
    pm.atomic_json(RESULT_PATH, results)
    print(json.dumps(results, indent=2))
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
