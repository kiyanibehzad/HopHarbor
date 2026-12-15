#!/usr/bin/env python3
"""Native GTK/WebKit/OpenSSH test using generated loopback fixtures in a disposable VM.

Run inside Xvfb. The process starts its own D-Bus session and keyring and
never uses the host's SSH connections, agent, or config.
"""
import argparse
import base64
import contextlib
import getpass
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from local_smoke import ROOT, Origin, command, free_port, make_ssh_server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--app-dir', type=Path, default=ROOT)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--private-bus-child', action='store_true', help=argparse.SUPPRESS)
    options = parser.parse_args()
    if not options.private_bus_child:
        env = dict(os.environ)
        env.pop('DBUS_SESSION_BUS_ADDRESS', None)
        env.pop('SSH_AUTH_SOCK', None)
        os.execvpe('dbus-run-session', ['dbus-run-session', '--', sys.executable, *sys.argv,
                                       '--private-bus-child'], env)
    assert sys.platform == 'linux' and os.getenv('DISPLAY') and os.getenv('DBUS_SESSION_BUS_ADDRESS')
    assert options.report.is_absolute() and not options.report.exists()
    app_dir = options.app_dir.resolve()
    sys.path.insert(0, str(app_dir))
    import gi
    gi.require_version('WebKit2', '4.1')
    gi.require_version('Gtk', '3.0')
    gi.require_version('Gdk', '3.0')
    from gi.repository import Gdk, GLib, Gtk, WebKit2
    import http.server
    import threading
    import linux_desktop
    import manager

    class LocalController(manager.Manager):
        allow_release_network = False

    ctx = GLib.MainContext.default()
    checks = []

    def check(label):
        checks.append(label)
        print('PASS: ' + label, flush=True)

    def wait(predicate, label, seconds=16):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            while ctx.pending():
                ctx.iteration(False)
            if value := predicate():
                return value
            time.sleep(.02)
        raise AssertionError('Timed out: ' + label)

    def evaluate(view, source):
        results = []

        def finished(browser, result, *_args):
            try:
                results.append(json.loads(browser.evaluate_javascript_finish(result).to_string()))
            except (GLib.Error, ValueError) as error:
                results.append(error)

        view.evaluate_javascript('JSON.stringify((' + source + ') ?? null)', -1, None, None, None, finished)
        wait(lambda: bool(results), 'WebKit evaluation')
        if isinstance(results[0], Exception):
            raise results[0]
        return results[0]

    def key(value):
        subprocess.run(['xdotool', 'key', value], check=True)

    def send(view, **message):
        evaluate(view, '(window.webkit.messageHandlers.terminal.postMessage(' + json.dumps(message) + '),true)')

    os.umask(0o077)
    temp_parent = Path.home() / '.cache'
    temp_parent.mkdir(mode=0o700, exist_ok=True)
    cleanup = []
    with tempfile.TemporaryDirectory(prefix='hh-terminal-smoke-', dir=temp_parent) as scratch:
        folder = Path(scratch)
        data = folder / 'private'
        data.mkdir()
        home = folder / 'keyring-home'
        home.mkdir()
        keyring_runtime = folder / 'keyring-runtime'
        keyring_runtime.mkdir()
        daemon = subprocess.Popen(['gnome-keyring-daemon','--foreground','--unlock','--components=secrets',
                                   '--control-directory', str(keyring_runtime)],
                                  stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  env=dict(os.environ, HOME=str(home), XDG_DATA_HOME=str(home/'share')),
                                  start_new_session=True)
        daemon.stdin.write(b'synthetic-keyring-unlock\n')
        daemon.stdin.close()
        cleanup.append(lambda: (daemon.terminate(), daemon.wait(timeout=5)))
        controller = httpd = app = None
        try:
            username = getpass.getuser()
            used = set()
            ports = [free_port(used) for _ in range(3)]
            parent_key, parent_host = make_ssh_server(folder, 'parent', ports[0], username, cleanup)
            edge_key, edge_host = make_ssh_server(folder, 'edge', ports[1], username, cleanup)
            wrong_key, _ = make_ssh_server(folder, 'wrong', ports[2], username, cleanup)
            passphrase = 'synthetic-encrypted-identity'
            command(['/usr/bin/ssh-keygen','-p','-P','','-N',passphrase,'-f',str(edge_key)])
            for _ in range(20):
                credential = subprocess.run([sys.executable, str(app_dir / 'credentials.py'), 'put'],
                                            input=json.dumps({'server_id':'edge','key_passphrase':passphrase}),
                                            text=True, capture_output=True, timeout=13)
                if credential.returncode == 0:
                    break
                time.sleep(.2)
            else:
                raise AssertionError('Synthetic Secret Service setup failed')
            entries = [
                dict(id='parent', name='Synthetic parent', port=ports[0], identity_file=str(parent_key), color='#7D9DD3'),
                dict(id='edge', name='Synthetic edge', port=ports[1], identity_file=str(edge_key), jump_id='parent'),
            ]
            for entry in entries:
                entry.update(host='127.0.0.1', username=username, auth_mode='key')
            proxy_port = free_port(used)
            forwarding = dict(id='socks',name='Synthetic proxy',kind='socks',server_id='parent',
                              local_port=proxy_port,pool_size=1,autostart=False)
            manager.atomic_json(data/'config.json', {'servers': entries, 'tunnels': [forwarding]})
            manager.write_private_text(data/'known_hosts', ''.join(
                f'[127.0.0.1]:{port} ' + ' '.join(host.read_text().split()[:2]) + '\n'
                for port,host in zip(ports,(parent_host,edge_host))))
            httpd = http.server.ThreadingHTTPServer(('127.0.0.1',0), manager.Handler)
            controller = LocalController(data, app_dir, httpd.server_address[1]); httpd.manager = controller
            threading.Thread(target=httpd.serve_forever, daemon=True).start()
            origin = http.server.ThreadingHTTPServer(('127.0.0.1',0), Origin)
            threading.Thread(target=origin.serve_forever, daemon=True).start()
            cleanup.append(lambda: (origin.shutdown(), origin.server_close()))
            controller.start('socks')
            wait(lambda: controller.runtime['socks']['status']=='connected', 'independent SOCKS forwarding')
            proxy = controller.runtime['socks']
            independent = proxy['ssh'][0].proc
            frontend = proxy['gost'].proc

            def request_through_proxy():
                result = command(['curl','--silent','--show-error','--noproxy','',
                                  '--socks5',f'127.0.0.1:{proxy_port}',
                                  f'http://127.0.0.1:{origin.server_address[1]}/terminal-ownership'])
                assert result.stdout.strip() == 'HopHarbor local origin: /terminal-ownership'

            request_through_proxy()
            private_files = {name: (data/name).read_bytes() for name in ('known_hosts','ssh_config','control.json')}
            app = linux_desktop.desktop_application(data, app_dir)
            assert app.register(None)
            app.activate()
            wait(lambda: app.panel_authenticated, 'authenticated GTK panel')
            panel = app.browser
            assert evaluate(panel, 'window.HopHarborNativeTerminal') is True
            assert evaluate(panel, "$('appVersion').textContent") == f'v{manager.VERSION} · build {manager.BUILD}'
            evaluate(panel, "(goView('servers'), document.querySelector('[data-action=open-terminal][data-id=parent]').click(), true)")
            wait(lambda: app.terminal and app.terminal.ready and len(app.terminal.tabs)==1, 'main panel opens offline terminal')
            terminal = app.terminal; view = terminal.view
            ident = next(iter(terminal.tabs))
            wait(lambda: terminal.tabs[ident].worker and terminal.tabs[ident].worker.authenticated, 'native direct SSH authentication')
            wait(lambda: evaluate(view,"document.getElementById('statusText').textContent.includes('SSH')"), 'xterm authentication state')
            assert view.get_uri() == 'hopharbor-terminal://bundle/index.html'
            assert evaluate(view, "!!window.webkit.messageHandlers.terminalReceiver") is False
            assert evaluate(panel,"typeof window.hopTerminal") == 'undefined'
            evaluate(view,"(location.href='https://example.invalid/terminal',true)")
            wait(lambda: not view.is_loading(), 'offline terminal blocks external navigation')
            assert view.get_uri() == 'hopharbor-terminal://bundle/index.html'
            check('Embedded native terminal uses a separate offline WebKit origin and acknowledges real SSH authentication')

            worker = terminal.tabs[ident].worker
            view.grab_focus()
            key('ctrl+shift+d')
            wait(lambda: len(terminal.tabs)==2, 'GTK Linux Duplicate shortcut')
            wait(lambda: all(tab.worker and tab.worker.authenticated for tab in terminal.tabs.values()), 'duplicate SSH PTY')
            duplicate = next(i for i in terminal.tabs if i != ident)
            key('ctrl+shift+w')
            wait(lambda: duplicate not in terminal.tabs, 'GTK Linux tab-scoped Close shortcut')
            assert independent.poll() is None and app.panel_active
            key('ctrl+shift+t')
            wait(lambda: evaluate(view,"!document.getElementById('picker').hidden"), 'GTK Linux New terminal shortcut')
            evaluate(view,"(Array.from(document.querySelectorAll('#choices button')).find(b=>b.textContent.includes('Synthetic edge')).click(),true)")
            wait(lambda: len(terminal.tabs)==2, 'picker opens Firewall tab')
            edge = next(i for i in terminal.tabs if i != ident)
            wait(lambda: terminal.tabs[edge].worker and terminal.tabs[edge].worker.authenticated,
                 'encrypted key authentication through Firewall using actual Secret Service')
            check('Linux keyboard shortcuts scope tab lifecycle and encrypted-key SSH authenticates through its Firewall')

            # Verify that the bytes at the native pipe reach xterm, never the panel.
            received = []
            original = terminal.tabs[edge].worker.receiver
            def capture(owner, events):
                for item in events:
                    if item['type']=='output':
                        received.append(base64.b64decode(item['data']))
                original(owner, events)
            terminal.tabs[edge].worker.receiver = capture
            def input_text(tab_id, token, text):
                send(view, action='input', id=tab_id, inputID=token,
                     data=base64.b64encode(text.encode()).decode())
            edge_worker = terminal.tabs[edge].worker
            old_token = edge_worker.input_id
            terminal.sleep(True); terminal.sleep(False)
            assert edge_worker.input_id != old_token
            input_text(edge, old_token, 'echo STALE-INPUT-REJECT-MARKER\n')
            input_text(edge, edge_worker.input_id, "printf 'HH-PTY-%s\\n' OUTPUT\n")
            wait(lambda: b'HH-PTY-OUTPUT' in b''.join(received), 'terminal output from authenticated PTY')
            assert b'STALE-INPUT-REJECT-MARKER' not in b''.join(received)
            check('Authenticated PTY executes input after synthetic resume and rejects stale input IDs')

            clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
            clipboard.set_text("printf 'HH-PASTE-%s\\n' FIRST\nprintf 'HH-PASTE-%s\\n' SECOND", -1)
            key('ctrl+shift+v')
            wait(lambda: evaluate(view,"document.getElementById('pasteDialog').open"), 'multiline clipboard confirmation')
            evaluate(view,"(document.getElementById('pasteCancel').click(),true)")
            assert b'HH-PASTE-FIRST' not in b''.join(received)
            key('ctrl+shift+v')
            wait(lambda: evaluate(view,"document.getElementById('pasteDialog').open"), 'multiline clipboard reopened')
            evaluate(view,"(document.getElementById('pasteConfirm').click(),true)")
            key('Return')
            wait(lambda: b'HH-PASTE-SECOND' in b''.join(received), 'confirmed clipboard input reached PTY')
            clipboard.clear()
            check('GTK paste asks before running multiline terminal input and cancellation sends no commands')

            config = json.loads((data/'config.json').read_text())
            for row in config['servers']:
                if row['id']=='parent':
                    row['identity_file']=str(wrong_key)
            original_config = (data/'config.json').read_bytes()
            manager.atomic_json(data/'config.json',config)
            try:
                send(view, action='reconnect', id=ident)
                wait(lambda: ident in terminal.replacements, 'staged reconnect exists')
                wait(lambda: ident not in terminal.replacements, 'failed replacement is reaped')
                assert terminal.tabs[ident].worker is worker and worker.authenticated and not worker.exited
            finally:
                (data/'config.json').write_bytes(original_config)
            send(view, action='reconnect', id=ident)
            wait(lambda: terminal.tabs[ident].worker is not worker, 'authenticated reconnect replaces old PTY')
            assert terminal.tabs[ident].worker.authenticated
            wait(lambda: worker.exited, 'replaced worker reaped')
            check('Failed Reconnect keeps the current PTY; successful authentication swaps and reaps it')

            evaluate(panel,"(goView('servers'),true)")
            wait(lambda: not terminal.shown, 'terminal hidden when navigating away')
            assert len(terminal.tabs)==2 and independent.poll() is None
            evaluate(panel,"(goView('terminal'),true)")
            wait(lambda: terminal.shown, 'existing terminal restored in same window')
            for tab_id in list(terminal.tabs):
                send(view, action='close', id=tab_id)
            wait(lambda: not terminal.tabs and not terminal.workers, 'owned terminal processes reaped')
            assert independent.poll() is None and frontend.poll() is None
            assert proxy['ssh'][0].proc is independent and proxy['gost'].proc is frontend
            request_through_proxy()
            assert all((data/name).read_bytes()==value for name,value in private_files.items())
            check('Leaving the workspace preserves tabs; closing them preserves SOCKS traffic, PIDs and trust files')

            evaluate(panel,"(goView('servers'),$('toolsToggle').click(),$('exportOpenSSH').click(),true)")
            wait(lambda:evaluate(panel,"$('exportSSHDialog').open"), 'OpenSSH export review')
            evaluate(panel,"($('saveOpenSSH').click(),true)")
            wait(lambda: app.file_dialog, 'native OpenSSH Save dialog')
            output = folder / 'fixture.conf'
            app.file_dialog.set_current_folder(str(folder)); app.file_dialog.set_current_name(output.name)
            app.file_dialog.response(Gtk.ResponseType.ACCEPT)
            wait(output.exists, 'saved OpenSSH config')
            exported = output.read_text()
            assert exported.startswith('# HopHarbor OpenSSH interchange') and output.stat().st_mode & 0o777 == 0o600
            assert 'ProxyJump' in exported and str(edge_key) not in exported and passphrase not in exported
            synthetic_import = folder / 'config'
            synthetic_import.write_text('Host synthetic-new\n HostName example.invalid\n User smoke\n')
            evaluate(panel,"($('configFile').click(),true)")
            wait(lambda: app.file_dialog, 'native file chooser')
            chooser = app.file_dialog
            assert chooser.set_filename(str(synthetic_import))
            wait(lambda: chooser.get_filename() == str(synthetic_import), 'native selection loaded')
            chooser.response(Gtk.ResponseType.ACCEPT)
            wait(lambda:evaluate(panel,"$('importDialog').open && ($('importError').textContent || !$('applyImport').disabled)"), 'OpenSSH preview')
            assert not evaluate(panel, "$('importError').textContent"), evaluate(panel, "$('importError').textContent")
            evaluate(panel,"($('applyImport').click(),true)")
            wait(lambda:any(row['host']=='example.invalid' for row in controller.config['servers']), 'apply OpenSSH config')
            assert independent.poll() is None
            check('OpenSSH export uses native private Save and native Open imports a config without a filename extension')

            evaluate(panel, "(goView('servers'), document.querySelector('[data-action=open-terminal][data-id=parent]').click(), true)")
            active = wait(lambda: next((tab.worker for tab in terminal.tabs.values()
                                        if tab.worker and tab.worker.authenticated), None), 'authenticated tab before panel quit')
            app.quit_panel()
            app = None
            wait(lambda: active.exited, 'quitting the panel reaps the active terminal')
            assert proxy['ssh'][0].proc is independent and proxy['gost'].proc is frontend
            request_through_proxy()
            check('Quitting the panel closes an active terminal while the SOCKS proxy still serves requests')
        finally:
            if app:
                app.quit_panel()
            if httpd:
                httpd.shutdown(); httpd.server_close()
            if controller:
                controller.shutdown()
            for stop in reversed(cleanup):
                with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                    stop()
    result = {'ok':True,'version':manager.VERSION,'build':manager.BUILD,'checks':checks,
              'app_dir':str(app_dir),'loopback_only':True,'webkit':WebKit2.get_major_version()}
    options.report.write_text(json.dumps(result,indent=2)+'\n')


if __name__ == '__main__':
    main()
