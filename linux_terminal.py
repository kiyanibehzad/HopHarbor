"""Offline GTK terminal workspace and bounded private OpenSSH worker protocol."""
from collections import deque
from dataclasses import dataclass
import base64
import binascii
import json
import os
from pathlib import Path
import re
import stat
import uuid


ORIGIN = 'hopharbor-terminal://bundle'
URL = ORIGIN + '/index.html'
RESOURCES = ('index.html', 'terminal.css', 'terminal.js', 'vendor/xterm.css',
             'vendor/xterm.js', 'vendor/addon-fit.js')
RESOURCE_TYPES = {'.html': 'text/html', '.css': 'text/css', '.js': 'application/javascript'}
MAX_TABS = 8
MAX_SEND = 256 * 1024
MAX_LINE = 32 * 1024


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', value) is not None


def layout_rectangle(message):
    if (set(message) != {'action', 'visible', 'x', 'y', 'width', 'height', 'theme'}
            or message['visible'] is not True or message['theme'] not in ('dark', 'light')):
        return None
    values = tuple(message[key] for key in ('x', 'y', 'width', 'height'))
    if all(type(n) is int and -16384 <= n <= 16384 for n in values) and min(values[2:]) > 0:
        return values
    return None


def session_list(data):
    try:
        with os.fdopen(os.open(Path(data) / 'config.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                return []
            raw = stream.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                return []
        rows = json.loads(raw)['servers']
        if not isinstance(rows, list) or len(rows) > 100:
            return []
        return [dict(id=row['id'], name=row['name'][:256], color=str(row.get('color') or '')[:7])
                for row in rows if isinstance(row, dict) and valid_id(row.get('id'))
                and isinstance(row.get('name'), str)]
    except (OSError, ValueError, TypeError, KeyError):
        return []


def terminal_bridge():
    # The native handler lives in an isolated world. CSP disables frames; only
    # the immutable bundled document can invoke the narrow pipe protocol.
    guard = "if(window!==window.top||location.href!==" + json.dumps(URL) + ")return;"
    facade = """Object.defineProperty(window,'HopHarborTerminalPlatform',{value:'linux'});
      Object.defineProperty(window,'webkit',{value:Object.freeze({messageHandlers:Object.freeze({terminal:window})})});"""
    receiver = """const send=window.webkit.messageHandlers.terminalReceiver.postMessage.bind(window.webkit.messageHandlers.terminalReceiver);
      addEventListener('message',event=>{
        if(!event.isTrusted||event.source!==window||event.origin!==location.origin||!event.data||typeof event.data!=='object'||Array.isArray(event.data))return;
        try{const text=JSON.stringify(event.data);if(text.length<=16384)send(text)}catch{}
      });"""
    return tuple('(()=>{' + guard + code + '})();' for code in (facade, receiver))


class Worker:
    """One worker, one asynchronous read and write per pipe."""
    def __init__(self, gio, glib, app, data, server_id):
        self.Gio, self.GLib = gio, glib
        self.input_id = uuid.uuid4().hex
        self.authenticated = self.closed = self.exited = False
        self.receiver = self.on_exit = None
        self.read_buffer = bytearray()
        self.pending = deque()
        self.queued = 0
        self.writing = False
        self.cancel = gio.Cancellable()
        flags = gio.SubprocessFlags.STDIN_PIPE | gio.SubprocessFlags.STDOUT_PIPE | gio.SubprocessFlags.STDERR_SILENCE
        helper = app / 'terminal_pty.py'
        if not helper.is_file():
            helper = app / 'packaging/terminal_pty.py'
        self.process = gio.Subprocess.new(['/usr/bin/python3', str(helper),
                                           str(data), str(app), server_id], flags)
        self.input = self.process.get_stdin_pipe()
        self.output = self.process.get_stdout_pipe()
        self.process.wait_async(None, self.process_done)

    def process_done(self, process, result, *_args):
        self.exited = True
        process.wait_finish(result)
        if self.on_exit:
            self.on_exit(self)

    def send(self, **command):
        if self.closed or self.exited:
            return
        payload = (json.dumps(command, separators=(',', ':')) + '\n').encode('ascii')
        if self.queued + len(payload) > MAX_SEND:
            self.fail()
            return
        self.queued += len(payload)
        self.pending.append(payload)
        self.write_next()

    def write_next(self):
        if self.writing or self.closed or not self.pending:
            return
        payload = self.pending.popleft()
        self.writing = True

        def written(stream, result, *_args):
            self.queued -= len(payload)
            self.writing = False
            try:
                stream.write_all_finish(result)
            except self.GLib.Error:
                if not self.closed:
                    self.fail()
            if self.closed:
                self.close_input()
            else:
                self.write_next()

        self.input.write_all_async(payload, self.GLib.PRIORITY_DEFAULT, self.cancel, written)

    def close_input(self):
        if not self.input.is_closed():
            try:
                self.input.close(None)
            except self.GLib.Error:
                pass

    def stop(self):
        if self.closed:
            return
        self.closed = True
        self.pending.clear()
        self.cancel.cancel()
        if not self.writing:
            self.close_input()

    def fail(self):
        if self.closed:
            return
        self.stop()
        if self.receiver:
            self.receiver(self, [{'type': 'error', 'message': 'The terminal pipe closed. Reconnect to try again.'}])

    def read_next(self):
        if not self.closed:
            self.output.read_bytes_async(MAX_LINE, self.GLib.PRIORITY_DEFAULT, self.cancel, self.read_done)

    def read_done(self, stream, result, *_args):
        if self.closed:
            return
        events = []
        try:
            data = stream.read_bytes_finish(result).get_data()
            if not data:
                events.append({'type': 'exit', 'code': 255})
            else:
                self.read_buffer.extend(data)
                lines = self.read_buffer.split(b'\n')
                self.read_buffer = lines.pop()
                if len(self.read_buffer) > MAX_LINE or any(len(line) > MAX_LINE for line in lines):
                    raise ValueError('Oversized worker event')
                events = [json.loads(line) for line in lines]
                if any(event.get('type') == 'authenticated' for event in events):
                    self.authenticated = True
        except (self.GLib.Error, ValueError, TypeError, AttributeError):
            self.fail()
            return
        if events and self.receiver:
            self.receiver(self, events)
        else:
            self.read_next()


@dataclass
class Tab:
    session: dict
    worker: Worker
    size: tuple = None


class Terminal:
    def __init__(self, gio, glib, webkit, data, app, on_count, on_expand, on_failure):
        self.Gio, self.GLib, self.WebKit = gio, glib, webkit
        self.data, self.app = Path(data), Path(app)
        self.root = self.app / 'terminal' if (self.app / 'terminal').is_dir() else self.app / 'packaging/terminal'
        self.on_count, self.on_expand, self.on_failure = on_count, on_expand, on_failure
        self.ready = self.shown = self.asleep = False
        self.theme = 'dark'
        self.expanded = False
        self.pending = []
        self.tabs, self.replacements = {}, {}
        self.workers = set()
        self.deliveries = deque()
        self.processing = False
        self.context = self.WebKit.WebContext.new_ephemeral()
        self.context.register_uri_scheme('hopharbor-terminal', self.resource)
        self.context.get_security_manager().register_uri_scheme_as_secure('hopharbor-terminal')
        self.context.connect('download-started', lambda _, download: download.cancel())
        scripts = self.WebKit.UserContentManager()
        if not scripts.register_script_message_handler_in_world('terminalReceiver', 'HopHarborTerminal'):
            raise RuntimeError('Could not register terminal bridge')
        scripts.connect('script-message-received::terminalReceiver', self.message)
        facade, receiver = terminal_bridge()
        top = self.WebKit.UserContentInjectedFrames.TOP_FRAME
        start = self.WebKit.UserScriptInjectionTime.START
        scripts.add_script(self.WebKit.UserScript.new_for_world(receiver, top, start, 'HopHarborTerminal', None, None))
        scripts.add_script(self.WebKit.UserScript.new(facade, top, start, None, None))
        self.view = self.WebKit.WebView(web_context=self.context, user_content_manager=scripts,
                                      default_content_security_policy="default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-src 'none'; child-src 'none'; connect-src 'none'; base-uri 'none'; form-action 'none'")
        self.view.set_no_show_all(True)
        self.view.get_settings().set_property('javascript-can-open-windows-automatically', False)
        self.view.get_settings().set_property('allow-file-access-from-file-urls', False)
        self.view.get_settings().set_property('allow-universal-access-from-file-urls', False)
        self.view.connect('decide-policy', self.policy)
        self.view.connect('create', lambda *_: None)
        self.view.connect('permission-request', lambda _, request: (request.deny(), True)[1])
        self.view.connect('run-file-chooser', lambda _, request: (request.cancel(), True)[1])
        self.view.connect('load-failed', self.failed)
        self.view.connect('web-process-terminated', self.failed)
        self.initial_navigation = True
        self.load_timeout = self.GLib.timeout_add_seconds(15, self.timed_out)
        self.view.load_uri(URL)

    def resource(self, request, *_args):
        uri = request.get_uri()
        name = uri.removeprefix(ORIGIN + '/')
        try:
            if uri != ORIGIN + '/' + name or name not in RESOURCES or request.get_http_method() != 'GET':
                raise ValueError('Unavailable terminal resource')
            path = self.root / name
            with path.open('rb') as resource:
                data = resource.read(4 * 1024 * 1024 + 1)
            if len(data) > 4 * 1024 * 1024:
                raise ValueError('Oversized terminal resource')
        except (ValueError, OSError):
            request.finish_error(self.GLib.Error.new_literal(self.Gio.io_error_quark(), 'Unavailable terminal resource',
                                                            self.Gio.IOErrorEnum.NOT_FOUND))
            return
        request.finish(self.Gio.MemoryInputStream.new_from_bytes(self.GLib.Bytes.new(data)),
                       len(data), RESOURCE_TYPES[path.suffix])

    def policy(self, _view, decision, kind):
        if kind == self.WebKit.PolicyDecisionType.RESPONSE:
            return False
        action = decision.get_navigation_action()
        if (self.initial_navigation and kind == self.WebKit.PolicyDecisionType.NAVIGATION_ACTION
                and action.get_request().get_uri() == URL
                and action.get_navigation_type() == self.WebKit.NavigationType.OTHER):
            self.initial_navigation = False
            decision.use()
        else:
            decision.ignore()
        return True

    def timed_out(self):
        self.load_timeout = None
        self.failed()
        return self.GLib.SOURCE_REMOVE

    def failed(self, *_args):
        if self.view is not None:
            self.shutdown()
            self.on_failure()
        return True

    def deliver(self, events, current=lambda: True, done=lambda: None):
        if not self.ready or self.view is None:
            done()
            return
        self.deliveries.append((events, current, done))
        self.drain()

    def drain(self):
        if self.processing or self.view is None:
            return
        while self.deliveries:
            events, current, done = self.deliveries.popleft()
            if current():
                break
            done()
        else:
            return
        self.processing = True
        view = self.view
        body = 'for(const event of ' + json.dumps(events) + ')await window.hopTerminal.receive(event);'

        def delivered(browser, result, *_args):
            if browser is not self.view:
                return
            try:
                browser.call_async_javascript_function_finish(result)
            except self.GLib.Error:
                self.failed()
                return
            self.processing = False
            done()
            self.drain()

        view.call_async_javascript_function(body, -1, None, None, None, None, delivered)

    def show(self, theme, expanded):
        if self.view is None:
            return
        first = not self.shown
        change = theme != self.theme
        self.shown, self.theme, self.expanded = True, theme, expanded
        self.view.show()
        if first:
            self.view.grab_focus()
            self.focus()
        elif change:
            self.deliver([{'type': 'theme', 'theme': theme}])

    def focus(self):
        if self.shown:
            events = [{'type': 'theme', 'theme': self.theme}, {'type': 'focus', 'expanded': self.expanded}]
            if not self.asleep:
                events.insert(1, self.resume_event())
            self.deliver(events, lambda: self.shown)

    def resume_event(self):
        tokens = {}
        for ident, tab in self.tabs.items():
            if tab.worker:
                tab.worker.input_id = tokens[ident] = uuid.uuid4().hex
        return {'type': 'resume', 'inputIDs': tokens}

    def hide(self):
        if self.shown:
            self.shown = False
            self.deliver([{'type': 'suspend'}])
        self.pending.clear()
        if self.view is not None:
            self.view.hide()

    def sleep(self, sleeping):
        self.asleep = sleeping
        if sleeping:
            self.deliver([{'type': 'suspend'}])
        elif self.shown:
            self.deliver([self.resume_event()])

    def sessions(self):
        self.deliver([{'type': 'sessions', 'sessions': session_list(self.data)}])

    def notice(self, text, ident=None, kind='error'):
        event = {'type': kind, 'message': text}
        if ident is not None:
            event['id'] = ident
        self.deliver([event])

    def open(self, server_id, ident=None):
        if not self.shown or self.asleep:
            return
        if not self.ready:
            if len(self.pending) < MAX_TABS:
                self.pending.append(server_id)
            return
        previous = self.tabs.get(ident)
        if ident in self.replacements:
            return
        session = next((item for item in session_list(self.data) if item['id'] == server_id), None)
        if session is None or (previous is None and len(self.tabs) >= MAX_TABS) or len(self.workers) >= MAX_TABS + 2:
            self.notice('The saved Session is unavailable or the terminal has reached its tab limit.', ident,
                        'notice' if previous and previous.worker else 'error')
            return
        ident = ident or uuid.uuid4().hex
        try:
            worker = Worker(self.Gio, self.GLib, self.app, self.data, server_id)
        except self.GLib.Error:
            self.notice('Unable to start SSH for this Session.', ident, 'notice' if previous and previous.worker else 'error')
            return
        self.workers.add(worker)

        def exited(candidate):
            self.workers.discard(candidate)
            if self.replacements.get(ident) is candidate:
                self.reject(ident, candidate)

        worker.on_exit = exited
        if previous and previous.worker:
            self.stage(ident, session, worker, previous.size)
        else:
            self.attach(ident, session, worker)
        self.on_count(len(self.tabs))

    def stage(self, ident, session, worker, size):
        self.replacements[ident] = worker
        if size:
            worker.send(action='resize', cols=size[0], rows=size[1])

        def promote(events):
            if self.replacements.get(ident) is worker:
                if worker.exited:
                    self.reject(ident, worker)
                else:
                    self.replacements.pop(ident)
                    self.attach(ident, session, worker, events)
            return self.GLib.SOURCE_REMOVE

        def staged(candidate, events):
            if self.replacements.get(ident) is not candidate:
                return
            if self.ended(events):
                self.reject(ident, candidate)
            elif candidate.authenticated:
                self.GLib.timeout_add(500, promote, events)
            else:
                candidate.read_next()

        worker.receiver = staged
        worker.read_next()
        self.GLib.timeout_add_seconds(31, self.reject, ident, worker)

    def reject(self, ident, worker):
        if self.replacements.get(ident) is worker:
            self.replacements.pop(ident)
            worker.stop()
            still_connected = self.tabs.get(ident) and self.tabs[ident].worker
            self.notice('The replacement SSH connection could not start.', ident,
                        'notice' if still_connected else 'error')
        return self.GLib.SOURCE_REMOVE

    @staticmethod
    def ended(events):
        return any(event['type'] in ('exit', 'error') for event in events)

    def attach(self, ident, session, worker, initial=None):
        old = self.tabs.get(ident)
        tab = self.tabs[ident] = Tab(session, worker, old.size if old else None)
        if old and old.worker:
            old.worker.stop()

        def owns():
            return self.tabs.get(ident) is tab and tab.worker is worker

        def received(_worker, events):
            ended = self.ended(events)

            def current():
                if not owns():
                    return False
                if ended:
                    tab.worker = None
                return True

            self.deliver([dict(event, id=ident) for event in events], current,
                         worker.stop if ended else worker.read_next)

        worker.receiver = received
        opened = dict(type='opened', id=ident, serverId=session['id'], inputID=worker.input_id,
                      name=session['name'], color=session['color'])
        self.deliver([opened] + [dict(event, id=ident) for event in initial or ()], owns, worker.read_next)

    def message(self, scripts, result):
        if self.view is None or scripts is not self.view.get_user_content_manager() or self.view.get_uri() != URL:
            return
        try:
            raw = result.get_js_value().to_string()
            if len(raw.encode('utf-8')) > 16384:
                return
            body = json.loads(raw)
        except (ValueError, TypeError):
            return
        if isinstance(body, dict):
            self.command(body)

    def command(self, body):
        if body == {'action': 'ready'} and not self.ready:
            self.ready = True
            if self.load_timeout is not None:
                self.GLib.source_remove(self.load_timeout)
                self.load_timeout = None
            self.sessions()
            self.focus()
            pending, self.pending = self.pending, []
            for server_id in pending:
                self.open(server_id)
            return
        if not self.ready or not self.shown or self.asleep:
            return
        action = body.get('action')
        if body == {'action': 'sessions'}:
            self.sessions()
        elif action == 'open' and set(body) == {'action', 'serverId'} and valid_id(body['serverId']):
            self.open(body['serverId'])
        elif action == 'expand' and set(body) == {'action', 'expanded'} and type(body['expanded']) is bool:
            self.expanded = body['expanded']
            self.on_expand(self.expanded)
        elif valid_id(body.get('id')) and body['id'] in self.tabs:
            self.tab_command(action, body)

    def tab_command(self, action, body):
        ident = body['id']
        tab = self.tabs[ident]
        worker = tab.worker
        if action == 'input' and set(body) == {'action', 'id', 'inputID', 'data'}:
            payload = body['data']
            if (ident not in self.replacements and worker and worker.authenticated and body['inputID'] == worker.input_id
                    and isinstance(payload, str) and len(payload) <= 10924):
                try:
                    if 0 < len(base64.b64decode(payload, validate=True)) <= 8192:
                        worker.send(action='input', data=payload)
                except (ValueError, binascii.Error):
                    pass
        elif action == 'resize' and set(body) == {'action', 'id', 'cols', 'rows'}:
            cols, rows = body['cols'], body['rows']
            if type(cols) is int and type(rows) is int and 2 <= cols <= 512 and 2 <= rows <= 300:
                tab.size = (cols, rows)
                for candidate in (worker, self.replacements.get(ident)):
                    if candidate:
                        candidate.send(action='resize', cols=cols, rows=rows)
        elif set(body) == {'action', 'id'}:
            if action in ('close', 'disconnect'):
                replacement = self.replacements.pop(ident, None)
                if replacement:
                    replacement.stop()
                if worker:
                    worker.stop()
                tab.worker = None
                if action == 'close':
                    self.tabs.pop(ident)
                    self.on_count(len(self.tabs))
                self.deliver([{'type': 'closed' if action == 'close' else 'disconnected', 'id': ident}])
            elif action == 'duplicate':
                self.open(tab.session['id'])
            elif action == 'reconnect' or (action == 'connect' and worker is None):
                self.open(tab.session['id'], ident)

    def shutdown(self):
        if self.load_timeout is not None:
            self.GLib.source_remove(self.load_timeout)
            self.load_timeout = None
        for worker in tuple(self.workers):
            worker.stop()
        self.ready = self.shown = False
        self.pending.clear()
        self.tabs.clear()
        self.replacements.clear()
        self.deliveries.clear()
        if self.view is not None:
            view, self.view = self.view, None
            view.get_user_content_manager().unregister_script_message_handler_in_world('terminalReceiver', 'HopHarborTerminal')
            view.stop_loading()
            view.destroy()
        self.on_count(0)
