#!/usr/bin/python3
"""Opt-in real WKWebView and OpenSSH acceptance with fresh loopback fixtures."""

import argparse
import contextlib
import getpass
import json
import os
from pathlib import Path
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import uuid

from local_smoke import ROOT, command, free_port, pm, port_open, redact, wait_for


def write(path, value):
    path.write_text(value, encoding='utf-8')
    path.chmod(0o600)


def make_listener(root, name, port, permitted, cleanup):
    node = root / name
    node.mkdir(mode=0o700)
    for role in ('host', 'client'):
        command(['/usr/bin/ssh-keygen', '-q', '-t', 'ed25519', '-N', '',
                 '-C', 'hopharbor-native-fixture', '-f', str(node / role)])
    accepted = node / 'accepted'
    write(accepted, (node / 'client.pub').read_text())
    banner = node / 'banner'
    write(banner, 'SYNTHETIC_PREAUTH_BANNER\n')
    path = node / 'sshd_config'
    console = ROOT / 'tests/macos_terminal_fixture_console.py'
    write(path, '\n'.join([
        f'Port {port}', 'ListenAddress 127.0.0.1',
        'HostKey ' + pm.quote(str(node / 'host')), 'PidFile ' + pm.quote(str(node / 'pid')),
        'AuthorizedKeysFile ' + pm.quote(str(accepted)), 'Banner ' + pm.quote(str(banner)),
        'AllowUsers ' + getpass.getuser(), 'PasswordAuthentication no',
        'KbdInteractiveAuthentication no', 'UsePAM no', 'PermitRootLogin no',
        'PermitTTY yes', 'PermitUserRC no', 'AllowAgentForwarding no',
        'X11Forwarding no', 'StrictModes yes', 'GatewayPorts no', 'AllowStreamLocalForwarding no',
        'AllowTcpForwarding ' + ('local' if permitted else 'no'),
        'PermitOpen ' + (f'127.0.0.1:{permitted}' if permitted else 'none'),
        f'SetEnv "HOME={node}" "ZDOTDIR={node}" HISTFILE=/dev/null ENV=/dev/null',
        'ForceCommand /usr/bin/python3 -I -B ' + shlex.quote(str(console)),
        'PrintMotd no', 'PrintLastLog no', 'LogLevel ERROR', '',
    ]))
    command(['/usr/sbin/sshd', '-t', '-f', str(path)])
    log = (node / 'sshd.log').open('wb')
    cleanup.callback(log.close)
    proc = subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', str(path)],
                            stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)

    def stop():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
    cleanup.callback(stop)
    wait_for(lambda: proc.poll() is not None or port_open(port), timeout=5,
             description='isolated SSH listener')
    if proc.poll() is not None:
        raise RuntimeError('Isolated sshd did not start')
    return node


def prepare_runtime(data, app, firewall, target, ports):
    data.mkdir(mode=0o700)
    (data / 'runtime').mkdir(mode=0o700)
    app.mkdir(mode=0o700)
    for name in ('manager.py', 'askpass.py', 'mac_askpass.py', 'mac_recovery.py', 'ssh_hop.py',
                 'log_policy.py', 'wake_monitor.py',
                 'agent_environment.py', 'session_tools.py', 'configuration_portability.py', 'release_check.py'):
        shutil.copy2(ROOT / name, app / name)
    records = []
    for ident, node, port, jump in [('firewall', firewall, ports[0], None),
                                     ('jump', target, ports[1], 'firewall'),
                                     ('direct', target, ports[1], None)]:
        records.append(dict(id=ident, name='Synthetic ' + ident, host='127.0.0.1', port=port,
                            username=getpass.getuser(), auth_mode='key',
                            identity_file=str(node / 'client'), jump_id=jump, color='#7195bb'))
    write(data / 'config.json', json.dumps({'servers': records, 'tunnels': []}))
    write(data / 'known_hosts', ''.join(
        f'[127.0.0.1]:{port} ' + ' '.join((node / 'host.pub').read_text().split()[:2]) + '\n'
        for node, port in zip((firewall, target), ports)))


def build_probe(root):
    contents = root / 'HopHarbor Native Terminal Test.app/Contents'
    binary = contents / 'MacOS/TerminalTest'
    binary.parent.mkdir(parents=True)
    source = ROOT / 'packaging'
    res = contents / 'Resources'
    shutil.copytree(source / 'terminal', res / 'terminal')
    shutil.copy2(source / 'terminal_pty.py', res / 'terminal_pty.py')
    (contents / 'Info.plist').write_bytes(plistlib.dumps(dict(
        CFBundleExecutable=binary.name, CFBundlePackageType='APPL',
        CFBundleIdentifier='local.hopharbor.test.terminal.' + uuid.uuid4().hex,
        CFBundleName='HopHarbor Native Terminal Test', LSUIElement=True,
        HopHarborTerminalLoopbackOnly=True)))
    command(['/usr/bin/xcrun', 'swiftc', '-swift-version', '5', '-parse-as-library',
             '-D', 'HOPHARBOR_TERMINAL_TESTING', str(source / 'TerminalWindow.swift'),
             str(ROOT / 'tests/macos_terminal_native_smoke.swift'), '-o', str(binary)], timeout=120)
    command(['/usr/bin/codesign', '--force', '--sign', '-', str(contents.parent)], timeout=30)
    return binary


def check(report):
    with tempfile.TemporaryDirectory(prefix='hh-macos-native-', dir=Path.home()) as scratch, contextlib.ExitStack() as cleanup:
        root = Path(scratch)
        data, app = root / 'private data', root / 'runtime app'
        binary = build_probe(root)
        used = set()
        ports = (free_port(used), free_port(used))
        firewall = make_listener(root, 'firewall', ports[0], ports[1], cleanup)
        target = make_listener(root, 'target', ports[1], None, cleanup)
        prepare_runtime(data, app, firewall, target, ports)
        original = {name: (data / name).read_bytes() for name in ('config.json', 'known_hosts')}
        env = {key: os.environ[key] for key in ('PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'TMPDIR') if key in os.environ}
        args = [str(binary), str(data), str(app), str(target / 'accepted'), str(firewall / 'client.pub')]
        outcome = subprocess.run(args, env=env, capture_output=True, text=True, timeout=95)
        if outcome.returncode:
            raise RuntimeError(redact(outcome.stdout + outcome.stderr[-2000:], root))
        result = json.loads(outcome.stdout.strip().splitlines()[-1])
        if not result or not all(result.values()):
            raise AssertionError(result)
        if list((data / 'runtime').glob('terminal-*')):
            raise AssertionError('Terminal worker scratch survived shutdown')
        if not all((data / name).read_bytes() == payload for name, payload in original.items()):
            raise AssertionError('The fixture configuration or host trust changed')

        # A second test-only copy of the launcher runs a deliberately delayed
        # banner failure. The real loopback case above never uses the stub.
        previous_bundle = binary.parents[2]
        stub_bundle = root / 'HopHarbor Native Banner Test.app'
        shutil.copytree(previous_bundle, stub_bundle)
        stub = stub_bundle / 'Contents/Resources/terminal_pty.py'
        shutil.copyfile(ROOT / 'tests/macos_terminal_banner_worker.py', stub)
        stub_info = stub_bundle / 'Contents/Info.plist'
        plist = plistlib.loads(stub_info.read_bytes())
        plist['CFBundleIdentifier'] += '.banner'
        stub_info.write_bytes(plistlib.dumps(plist))
        command(['/usr/bin/codesign', '--force', '--sign', '-', str(stub_bundle)], timeout=30)
        synthetic = root / 'banner-data'
        synthetic.mkdir(mode=0o700)
        write(synthetic / 'config.json', json.dumps({'servers': [{'id': 'synthetic', 'name': 'Synthetic banner'}]}))
        (synthetic / 'test-only').touch()
        args = [str(stub_bundle / 'Contents/MacOS/TerminalTest'), str(synthetic), str(app), '--banner-stub']
        delayed = subprocess.run(args, env=env, capture_output=True, text=True, timeout=25)
        if delayed.returncode:
            raise RuntimeError(redact(delayed.stdout + delayed.stderr[-2000:], root))
        delayed_report = json.loads(delayed.stdout.strip().splitlines()[-1])
        if delayed_report != {'delayed_banner_preserved_original': True}:
            raise AssertionError(delayed_report)
        result.update(delayed_report)
    result.update(loopback_only=True, generated_keys=True, credentials_unused=True, clean_fixture_shutdown=True)
    report.write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
    print(json.dumps(result, sort_keys=True, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', required=True, type=Path)
    args = parser.parse_args()
    report = args.report.resolve()
    if sys.platform != 'darwin' or os.getuid() == 0:
        parser.error('Run with Apple command-line tools as an ordinary macOS user.')
    if not args.report.is_absolute() or report.exists() or report.is_relative_to(ROOT):
        parser.error('Choose a new absolute private report path outside the checkout.')
    os.umask(0o077)
    check(report)


if __name__ == '__main__':
    main()
