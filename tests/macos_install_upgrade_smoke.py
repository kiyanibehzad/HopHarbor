#!/usr/bin/python3
"""Build and stage a fresh macOS install and a private previous-version upgrade."""

import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[1]


def installer_at(root):
    spec = importlib.util.spec_from_file_location('isolated_hopharbor_installer', root / 'install.py')
    installer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(installer)
    return installer


def stage(root, home, label, archive):
    installer = installer_at(root)
    installer.LABEL = label
    destination = home / 'Applications/HopHarbor.app'
    data = home / 'Library/Application Support/HopHarbor'
    commands = []
    native_run = installer.run

    def isolated_run(args, check=True):
        args = list(map(str, args))
        if args[0] == '/bin/launchctl':
            assert args == ['/bin/launchctl', 'bootout', f'gui/{os.getuid()}/{label}']
            commands.append('isolated-bootout')
            return subprocess.CompletedProcess(args, 0)
        if len(args) > 1 and Path(args[1]).name == 'build_app.py':
            assert args[args.index('--output') + 1] == str(destination)
            assert args[args.index('--data-dir') + 1] == str(data)
            args.extend(['--bundle-id', label, '--bundle-name', 'HopHarbor Isolated Installer Test',
                         '--terminal-loopback-only'])
        return native_run(args, check=check)

    def refresh(bundle):
        assert bundle == destination
        commands.append('isolated-registration')

    def cached_download(url, timeout):
        assert url.endswith('/gost_3.3.1_darwin_arm64.tar.gz')
        return io.BytesIO(archive)

    home.mkdir(mode=0o700, exist_ok=True)
    with patch.object(installer.Path, 'home', return_value=home), patch.object(installer, 'run', isolated_run), \
            patch.object(installer, 'refresh_app_registration', refresh), \
            patch.object(installer.urllib.request, 'urlopen', cached_download), \
            patch.object(sys, 'argv', ['install.py', '--no-start', '--data-dir', str(data)]):
        installer.main()

    if commands != ['isolated-bootout', 'isolated-registration']:
        raise AssertionError('Unexpected LaunchAgent or application-registration path')
    launcher = destination / 'Contents/MacOS/HopHarbor'
    subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(destination)], check=True)
    subprocess.run(['/usr/bin/codesign', '--verify', '--strict', str(data/'app/bin/keychain-helper')], check=True)
    if 'arm64' not in subprocess.check_output(['/usr/bin/lipo', '-archs', str(launcher)], text=True).split():
        raise AssertionError('Signed test launcher has no arm64 slice')
    info = plistlib.loads((destination / 'Contents/Info.plist').read_bytes())
    assert info['CFBundleIdentifier'] == label and info['HopHarborDataDirectory'] == str(data)
    assert info['HopHarborTerminalLoopbackOnly'] is True
    agent = home / 'Library/LaunchAgents' / (label + '.plist')
    definition = plistlib.loads(agent.read_bytes())
    assert definition['Label'] == label and all(str(data) in value for value in definition['ProgramArguments'][1:5:2])
    assert hashlib.sha256(archive).hexdigest() == installer.GOST_SHA256
    for item in ('manager.py', 'session_tools.py', 'ssh_hop.py', 'web/app.js', 'web/index.html'):
        assert (data / 'app' / item).read_bytes() == (root / item).read_bytes(), item
    assets = root / 'packaging/terminal'
    for item in assets.rglob('*'):
        if item.is_file():
            result = destination / 'Contents/Resources/terminal' / item.relative_to(assets)
            assert item.read_bytes() == result.read_bytes(), item.name
    assert (root/'packaging/terminal_pty.py').read_bytes() == (destination/'Contents/Resources/terminal_pty.py').read_bytes()
    return (info['CFBundleShortVersionString'], int(info['CFBundleVersion'])), data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--previous-ref', required=True)
    parser.add_argument('--gost-archive', required=True, type=Path)
    parser.add_argument('--report', required=True, type=Path)
    args = parser.parse_args()
    report = args.report.resolve()
    if sys.platform != 'darwin' or os.getuid() == 0:
        parser.error('Run as an ordinary macOS user.')
    if not args.report.is_absolute() or report.exists() or report.is_relative_to(ROOT):
        parser.error('Choose a fresh absolute private report outside the checkout.')
    os.umask(0o077)
    archive = args.gost_archive.read_bytes()
    with tempfile.TemporaryDirectory(prefix='hh-mac-install-', dir='/tmp') as folder:
        scratch = Path(folder).resolve()
        previous = scratch / 'previous-source'
        previous.mkdir()
        tar = scratch / 'previous.tar'
        commit = subprocess.check_output(['git', '-C', str(ROOT), 'rev-parse', '--verify',
                                          args.previous_ref + '^{commit}'], text=True).strip()
        subprocess.run(['git', '-C', str(ROOT), 'archive', '--format=tar', '-o', str(tar), commit], check=True)
        subprocess.run(['/usr/bin/tar', '-xf', str(tar), '-C', str(previous)], check=True)
        fresh_label = 'local.hopharbor.test.install.' + uuid.uuid4().hex
        upgrade_label = 'local.hopharbor.test.upgrade.' + uuid.uuid4().hex
        new_version, fresh = stage(ROOT, scratch / 'fresh-home', fresh_label, archive)
        old_version, data = stage(previous, scratch / 'upgrade-home', upgrade_label, archive)
        fixtures = {
            'config.json': json.dumps({'servers': [{'id': 'synthetic_stopped',
                'host': '192.0.2.10', 'name': 'Synthetic stopped Session', 'username': 'demo', 'port': 22}],
                'tunnels': []}).encode(),
            'known_hosts': b'# fixture trust file\n',
            'control.json': json.dumps({'port': 21345, 'token': uuid.uuid4().hex}).encode(),
        }
        for name, value in fixtures.items():
            (data / name).write_bytes(value)
            (data / name).chmod(0o600)
        helper = data / 'app/bin/keychain-helper'
        before_helper = helper.read_bytes()
        upgraded_version, after = stage(ROOT, scratch / 'upgrade-home', upgrade_label, archive)
        assert new_version == upgraded_version == ('1.5.1', 19)
        assert old_version == ('1.5.0', 18)
        assert after == data
        assert all((data / name).read_bytes() == value for name, value in fixtures.items())
        assert helper.read_bytes() == before_helper
        for data_root in (fresh, after):
            for name in ('mac_askpass.py', 'mac_recovery.py'):
                assert (data_root / 'app' / name).read_bytes() == (ROOT / name).read_bytes(), name
        result = dict(fresh_version=new_version, previous_version=old_version,
                      upgraded_version=upgraded_version, network_download=False, sha_verified_gost=True,
                      native_signature=True, arm64=True, terminal_assets_exact=True, controller_payload_exact=True,
                      launch_agent_plist_validated=True, preserved_config_trust_control=True,
                      preserved_keychain_helper_bytes=True, real_keychain_calls=False,
                      isolated_launchd_and_registration_shims=True, service_started=False)
    report.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    main()
