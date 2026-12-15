"""Strict portable configuration: no credentials, local key paths or host trust."""
import copy
import hashlib
import getpass
import json
import re
import secrets
import shlex
import time
import uuid

SESSION = {'id', 'name', 'host', 'port', 'username', 'jump_id', 'auth_mode',
           'keepalive_interval', 'keepalive_count', 'identity_required', 'color'}
FORWARD = {'id', 'name', 'server_id', 'kind', 'local_port', 'remote_host', 'remote_port',
           'pool_size', 'autostart', 'probe_type'}
FORMAT = 'HopHarbor configuration'
LIMIT = 262144
SESSION_COLORS = ('#58A6A6', '#A28BCB', '#D9A25F', '#76A978', '#7D9DD3', '#C67E9B', '#D38B75', '#98A5B3')


def normalize_color(value):
    if not isinstance(value, str) or not re.fullmatch(r'#[0-9a-fA-F]{6}', value):
        raise ValueError('Session color must be a six-digit hexadecimal color such as #58A6A6.')
    return value.upper()


def session_color(server):
    if 'color' in server:
        return normalize_color(server['color'])
    # Match the UI's unsigned FNV-1a hash. Imported legacy records retain their
    # original ID, so display and portable roundtrips use the same fallback.
    value = 2166136261
    for character in str(server.get('portable_id') or server.get('id', '')):
        value = ((value ^ ord(character)) * 16777619) & 0xffffffff
    return SESSION_COLORS[value % len(SESSION_COLORS)]


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def portable_session(server):
    result = {k: copy.deepcopy(v) for k, v in server.items() if k in SESSION and k != 'identity_required'}
    result['identity_required'] = bool(server.get('identity_file') or server.get('identity_required'))
    result['color'] = session_color(server)
    return result


def portable_forward(forward):
    return {k: copy.deepcopy(v) for k, v in forward.items() if k in FORWARD}


def export_configuration(config):
    return {'format': FORMAT, 'schema_version': 1, 'origin': config['portable_origin'],
            'sessions': [portable_session(s) for s in config['servers']],
            'forwards': [portable_forward(t) for t in config['tunnels']], 'settings': {}}


# The OpenSSH interchange adapter deliberately parses only a documented subset.
# No subprocess, DNS lookup, file expansion, key access or directive evaluation.
SSH_ORIGIN = hashlib.sha256(b'HopHarbor OpenSSH interchange v1').hexdigest()[:32]
SSH_SCALARS = {'hostname', 'user', 'port', 'serveraliveinterval', 'serveralivecountmax', 'proxyjump'}
SSH_OMITTED = {
    'identityfile': 'IdentityFile (local key path omitted; choose a local key)',
    'identitiesonly': 'IdentitiesOnly (local authentication policy omitted)',
    'identityagent': 'IdentityAgent (local agent setting omitted)',
    'userknownhostsfile': 'UserKnownHostsFile (host trust omitted)',
    'globalknownhostsfile': 'GlobalKnownHostsFile (host trust omitted)',
    'stricthostkeychecking': 'StrictHostKeyChecking (host trust policy omitted)',
    'updatehostkeys': 'UpdateHostKeys (host trust policy omitted)',
    'passwordauthentication': 'PasswordAuthentication (authentication policy omitted)',
    'pubkeyauthentication': 'PubkeyAuthentication (authentication policy omitted)',
    'kbdinteractiveauthentication': 'KbdInteractiveAuthentication (authentication policy omitted)',
    'compression': 'Compression (transport setting omitted)',
    'tcpkeepalive': 'TCPKeepAlive (transport setting omitted)',
    'connecttimeout': 'ConnectTimeout (transport setting omitted)',
    'controlmaster': 'ControlMaster (multiplexing omitted)',
    'controlpath': 'ControlPath (local path omitted)',
    'controlpersist': 'ControlPersist (multiplexing omitted)',
    'remoteforward': 'RemoteForward (unsupported forwarding omitted)',
    'forwardagent': 'ForwardAgent (agent forwarding omitted)',
    'forwardx11': 'ForwardX11 (X11 forwarding omitted)',
    'forwardx11trusted': 'ForwardX11Trusted (X11 forwarding omitted)',
    'loglevel': 'LogLevel (local logging policy omitted)',
    'addkeystoagent': 'AddKeysToAgent (local authentication policy omitted)',
    'usekeychain': 'UseKeychain (local authentication policy omitted)',
    'exitonforwardfailure': 'ExitOnForwardFailure (transport setting omitted)',
}


def _ssh_error(line, message):
    # A line number is safe to report; never echo arbitrary directives or values.
    raise ValueError('OpenSSH line %s: %s' % (line, message))


def _ssh_id(namespace, value):
    return hashlib.sha256((namespace + ':' + value).encode('utf-8')).hexdigest()[:24]


def _ssh_number(value, low, high, line, name):
    if not re.fullmatch(r'[0-9]{1,5}', value):
        _ssh_error(line, name + ' must be a decimal integer.')
    number = int(value)
    if not low <= number <= high:
        _ssh_error(line, '%s must be between %s and %s.' % (name, low, high))
    return number


def _ssh_literal(value, line):
    if not value or any(c in value for c in ('%', '$', '~', '*', '?', '!', '\\', '/', '@')):
        _ssh_error(line, 'Use a literal hostname or address; expansion, tokens and patterns are unsupported.')
    return value


def _ssh_endpoint(value, line, local=False):
    if local and re.fullmatch(r'[0-9]+', value):
        host, port = '127.0.0.1', value
    elif value.startswith('['):
        match = re.fullmatch(r'\[([^\]]+)\]:([0-9]+)', value)
        if not match:
            _ssh_error(line, 'Use host:port or [IPv6]:port.')
        host, port = match.groups()
    elif value.count(':') == 1:
        host, port = value.rsplit(':', 1)
    else:
        _ssh_error(line, 'Use host:port or [IPv6]:port.')
    if local and host.lower() not in ('127.0.0.1', 'localhost'):
        _ssh_error(line, 'Only IPv4 loopback local listeners are supported. Use 127.0.0.1 or localhost.')
    return _ssh_literal(host, line), _ssh_number(port, 1024 if local else 1, 65535, line, 'Forwarding port')


def parse_openssh(text, local_username=None):
    """Translate explicit OpenSSH Host blocks to a JSON v1 merge document."""
    if not isinstance(text, str) or len(text.encode('utf-8')) > LIMIT or '\x00' in text:
        raise ValueError('The OpenSSH file must be UTF-8 text, at most 256 KiB.')
    if text.lstrip('\ufeff \t\r\n').startswith(('{', '[', '<')):
        raise ValueError('Unsupported file format. Choose an OpenSSH config or a HopHarbor JSON v1 backup. RDM exports are not supported.')
    # Default directives may appear before Host or in a literal Host * block.
    # Process them in file order, matching OpenSSH first-value-wins for scalars.
    stanzas = [(None, [])]
    aliases = {}
    omitted = {}
    for number, raw in enumerate(text.lstrip('\ufeff').splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith('#'):
            continue
        if any(ord(ch) < 32 and ch not in '\t' for ch in raw):
            _ssh_error(number, 'Control characters are unsupported.')
        try:
            # Parse directive=value and directive value, including quoted values.
            match = re.match(r'^\s*([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(.*)$', raw)
            if not match:
                _ssh_error(number, 'Unsupported OpenSSH syntax or file type. RDM exports are not supported.')
            key = match[1].lower()
            values = shlex.split(match[2], comments=True, posix=True)
        except ValueError:
            _ssh_error(number, 'Invalid or unsupported OpenSSH syntax. RDM exports are not supported.')
        if not values:
            _ssh_error(number, 'A directive value is missing.')
        if key == 'host':
            if len(values) != 1:
                _ssh_error(number, 'Use one literal alias per Host block.')
            alias = values[0]
            if alias == '*':
                stanzas.append((None, []))
                continue
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', alias):
                _ssh_error(number, 'Host patterns, negations and special aliases are unsupported.')
            normalized = alias.lower()
            if normalized in aliases:
                _ssh_error(number, 'Duplicate Host aliases are unsupported; combine the blocks first.')
            aliases[normalized] = alias
            stanzas.append((normalized, []))
            continue
        if key in ('include', 'match', 'proxycommand', 'localcommand', 'permitlocalcommand', 'canonicalizehostname',
                   'canonicaldomains', 'hostnamecanonicalization', 'hostkeyalias', 'clearallforwardings'):
            _ssh_error(number, 'This directive can change scope, routing, trust or command execution; remove it or use a supported explicit Host block.')
        if key not in SSH_SCALARS and key not in SSH_OMITTED and key not in ('localforward', 'dynamicforward'):
            _ssh_error(number, 'An unsupported directive was found. Only the documented OpenSSH interchange subset is accepted; RDM and other formats are unsupported.')
        if stanzas[-1][0] is None and key in ('proxyjump', 'localforward', 'dynamicforward', 'hostname'):
            _ssh_error(number, 'HostName, ProxyJump and forwarding must be in a named Host block.')
        stanzas[-1][1].append((key, values, number))
        if key in SSH_OMITTED:
            omitted[key] = omitted.get(key, 0) + 1
    if not aliases:
        raise ValueError('No supported literal OpenSSH Host blocks were found. RDM and other external formats are not supported.')
    if len(aliases) > 100:
        raise ValueError('At most 100 OpenSSH Host aliases are supported.')
    sessions, forwards = [], []
    defaulted_users = 0
    for alias, label in aliases.items():
        scalars = {}
        identity_required = False
        ident = _ssh_id('session', alias)
        for selector, options in stanzas:
            if selector is not None and selector != alias:
                continue
            for key, values, line in options:
                if key in SSH_SCALARS:
                    if len(values) != 1:
                        _ssh_error(line, 'This directive requires one value.')
                    scalars.setdefault(key, (values[0], line))
                elif key == 'identityfile':
                    if len(values) != 1:
                        _ssh_error(line, 'IdentityFile requires one value; the local path itself is omitted.')
                    identity_required |= values[0].lower() != 'none'
                elif key == 'identitiesonly' and values[0].lower() == 'yes':
                    identity_required = True
                elif key in ('localforward', 'dynamicforward'):
                    if len(values) != (2 if key == 'localforward' else 1):
                        _ssh_error(line, 'Forwarding requires a local port and, for LocalForward, a destination.')
                    _, port = _ssh_endpoint(values[0], line, local=True)
                    forward = dict(id=_ssh_id('forward', alias + ':' + str(port)), name=label + ' ' + str(port),
                                   server_id=ident, kind='local' if key=='localforward' else 'socks',
                                   local_port=port, pool_size=1, autostart=False)
                    if key == 'localforward':
                        host, remote_port = _ssh_endpoint(values[1], line)
                        forward.update(remote_host=host, remote_port=remote_port, probe_type='tcp')
                    forwards.append(forward)
        if 'user' not in scalars:
            if local_username is None:
                try:
                    local_username = getpass.getuser()
                except (KeyError, OSError):
                    local_username = ''
            if not isinstance(local_username, str) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}', local_username):
                raise ValueError('A valid local username is unavailable. Specify User in the OpenSSH configuration.')
            scalars['user'] = (local_username, 0)
            defaulted_users += 1
        def value(name, default):
            return scalars.get(name, (default, 0))[0]
        def numeric(name, default, low, high):
            raw, line = scalars.get(name, (str(default), 0))
            return _ssh_number(raw, low, high, line, name)
        host, line = scalars.get('hostname', (label, 0))
        _ssh_literal(host, line)
        jump, line = scalars.get('proxyjump', ('none', 0))
        path = [] if jump.lower() == 'none' else jump.lower().split(',')
        if any(item not in aliases for item in path):
            _ssh_error(line, 'ProxyJump must reference declared literal Host aliases (no inline user, port or external address).')
        row = dict(id=ident, name=label, host=host, username=value('user',''),
                   port=numeric('port',22,1,65535), jump_id=_ssh_id('session',path[-1]) if path else None,
                   auth_mode='key' if identity_required else 'agent', identity_required=identity_required,
                   keepalive_interval=numeric('serveraliveinterval',0,0,600),
                   keepalive_count=numeric('serveralivecountmax',3,1,10))
        sessions.append((row, path, line))
    by_id = {row['id']: row for row, _, _ in sessions}
    for _, path, line in sessions:
        for index in range(1, len(path)):
            if by_id[_ssh_id('session', path[index])]['jump_id'] != _ssh_id('session', path[index-1]):
                _ssh_error(line, 'A multi-hop ProxyJump must match the declared jump chain of its aliases.')
        if len(path) > 1 and by_id[_ssh_id('session', path[0])]['jump_id'] is not None:
            _ssh_error(line, 'A multi-hop ProxyJump must begin with a direct declared alias.')
    if len(forwards) > 100:
        raise ValueError('At most 100 OpenSSH forwarding entries are supported.')
    warnings = ['OpenSSH imports use IPv4 loopback listeners, one SSH transport per forward and disabled auto-connect.',
                'HTTP proxy type, SSH pools, colors and device-specific authentication settings are not represented.']
    if defaulted_users:
        warnings.append("User omitted for %s Session(s); defaulting to this device's local username: %s. Review before applying." % (defaulted_users, local_username))
    warnings.extend('%s: %s occurrence(s).' % (SSH_OMITTED[key], count) for key, count in sorted(omitted.items()))
    return dict(format=FORMAT, schema_version=1, origin=SSH_ORIGIN,
                sessions=[row for row, _, _ in sessions], forwards=forwards, settings={}), warnings


def openssh_aliases(servers):
    # Reserve literal names first, so a generated slug cannot steal a usable
    # existing alias. Sorted IDs make collisions independent of display order.
    # "ProxyJump none" disables the route, even when a Host of that name exists.
    aliases, used = {}, {'none'}
    ordered = sorted(servers, key=lambda s: s['id'])
    for server in ordered:
        name = server.get('name', '')
        if re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}', name) and name.lower() not in used:
            aliases[server['id']] = name
            used.add(name.lower())
    for server in ordered:
        ident = server['id']
        if ident in aliases:
            continue
        base = re.sub(r'[^A-Za-z0-9_.-]+', '-', server.get('name','')).strip('_.-') or 'session'
        candidate = base[:100]
        if candidate.lower() in used:
            suffix = '-' + _ssh_id('alias', ident)[:8]
            candidate = base[:100-len(suffix)] + suffix
            index = 2
            while candidate.lower() in used:
                extra = suffix + '-' + str(index)
                candidate = base[:100-len(extra)] + extra
                index += 1
        aliases[ident] = candidate
        used.add(candidate.lower())
    return aliases


def export_openssh(config):
    """Generate a literal OpenSSH config, using stable readable aliases and no secrets."""
    aliases = openssh_aliases(config['servers'])
    lines = ['# HopHarbor OpenSSH interchange (review before use).',
             '# Select local authentication and verify host keys separately.']
    http = pools = identity = count = 0
    for server in config['servers']:
        identity += bool(server.get('identity_file') or server.get('identity_required'))
        lines += ['', 'Host ' + aliases[server['id']], '    HostName ' + server['host'],
                  '    User ' + server['username'], '    Port ' + str(server.get('port',22)),
                  '    ServerAliveInterval ' + str(server.get('keepalive_interval',30)),
                  '    ServerAliveCountMax ' + str(server.get('keepalive_count',3))]
        if server.get('jump_id'):
            lines.append('    ProxyJump ' + aliases[server['jump_id']])
        for forward in config['tunnels']:
            if forward['server_id'] != server['id']:
                continue
            pools += int(forward.get('pool_size',1) > 1)
            if forward['kind'] == 'http':
                http += 1
                continue
            local = '127.0.0.1:' + str(forward['local_port'])
            if forward['kind'] == 'local':
                host = forward['remote_host']
                remote = ('['+host+']' if ':' in host else host) + ':' + str(forward['remote_port'])
                lines.append('    LocalForward ' + local + ' ' + remote)
            else:
                lines.append('    DynamicForward ' + local)
            count += 1
    return {'format':'OpenSSH config','text':'\n'.join(lines)+'\n',
            'summary':{'sessions':len(config['servers']),'forwards':count,'http_omitted':http,'pools_omitted':pools},
            'warnings':['HTTP proxy forwards omitted: %s.' % http,
                        'Forwarding pools reduced to one SSH connection: %s.' % pools,
                        'Local key paths or identity requirements omitted: %s. Authentication and host trust are not exported.' % identity,
                        'Simple Session names are retained as aliases; complex or duplicate names get stable distinct aliases. Display colors, auto-connect and probe types are omitted.',
                        'OpenSSH will use the exported forwards when you explicitly invoke an alias. Review local ports and supply your own authentication.']}


def exact_fields(value, allowed, required):
    if not isinstance(value, dict) or set(value) - allowed or not required <= set(value):
        raise ValueError('Missing or unknown configuration fields.')


def preview(manager, document):
    exact_fields(document, {'format', 'schema_version', 'origin', 'sessions', 'forwards', 'settings'},
                 {'format', 'schema_version', 'origin', 'sessions', 'forwards', 'settings'})
    if document['format'] != FORMAT or type(document['schema_version']) is not int or document['schema_version'] != 1:
        raise ValueError('Unsupported configuration format or schema version.')
    origin = document['origin']
    if not isinstance(origin, str) or not re.fullmatch('[a-f0-9]{32}', origin):
        raise ValueError('Invalid configuration origin.')
    if document['settings'] != {} or not isinstance(document['settings'], dict):
        raise ValueError('Unknown global settings. Device settings are not portable.')
    if any(not isinstance(document[k], list) or len(document[k]) > 100 for k in ('sessions', 'forwards')):
        raise ValueError('Invalid configuration collections.')
    if len(json.dumps(document).encode()) > LIMIT:
        raise ValueError('Configuration is too large.')
    for row in document['sessions']:
        exact_fields(row, SESSION, {'id', 'host', 'username', 'identity_required'})
        if type(row['identity_required']) is not bool:
            raise ValueError('Invalid identity requirement.')
    for row in document['forwards']:
        exact_fields(row, FORWARD, {'id', 'server_id', 'kind', 'local_port'})
    # Reject coercible wrong types, duplicate IDs, cycles and references before merge.
    for rows in (document['sessions'], document['forwards']):
        for row in rows:
            for key, value in row.items():
                if key in ('port', 'local_port', 'remote_port', 'pool_size', 'keepalive_interval', 'keepalive_count'):
                    if type(value) is not int:
                        raise ValueError('Numeric configuration fields must be integers.')
                elif key in ('autostart', 'identity_required'):
                    if type(value) is not bool:
                        raise ValueError('Invalid boolean setting.')
                elif key == 'jump_id' and value is None:
                    continue
                elif not isinstance(value, str) or len(value) > 1024:
                    raise ValueError('Invalid configuration text.')
    incoming = {'servers': copy.deepcopy(document['sessions']), 'tunnels': copy.deepcopy(document['forwards'])}
    manager.validate_all(incoming)
    current = copy.deepcopy(manager.config)
    counts = {'sessions_added': 0, 'forwards_added': 0, 'skipped': 0}
    mappings = {}
    existing_records = {}
    # Resolve every Session ID before comparing any reference. Session and
    # forwarding IDs intentionally occupy separate namespaces.
    for row in incoming['servers']:
        existing = next((x for x in current['servers']
                         if (x.get('portable_origin') == origin and x.get('portable_id') == row['id'])
                         or (origin == current['portable_origin'] and x['id'] == row['id'])), None)
        mappings[row['id']] = existing['id'] if existing else uuid.uuid4().hex[:12]
        existing_records[row['id']] = existing
    for collection, source, encode in (('servers', incoming['servers'], portable_session),
                                       ('tunnels', incoming['tunnels'], portable_forward)):
        for row in source:
            ident = row['id']
            existing = existing_records[ident] if collection == 'servers' else next((x for x in current[collection]
                         if (x.get('portable_origin') == origin and x.get('portable_id') == ident)
                         or (origin == current['portable_origin'] and x['id'] == ident)), None)
            expected = copy.deepcopy(row)
            if collection == 'servers':
                expected['color'] = session_color(row)
                expected['jump_id'] = mappings.get(row.get('jump_id'))
            else:
                expected['server_id'] = mappings[row['server_id']]
            if existing:
                actual = encode(existing)
                actual['id'] = expected['id']
                if existing.get('portable_origin') == origin and collection == 'tunnels':
                    actual['autostart'] = expected.get('autostart', False)
                if actual != expected:
                    raise ValueError('An imported ID conflicts with saved configuration. No changes were applied.')
                counts['skipped'] += 1
                continue
            entry = expected
            entry.update(id=mappings[ident] if collection == 'servers' else uuid.uuid4().hex[:12],
                         portable_origin=origin, portable_id=ident)
            if collection == 'servers':
                entry['identity_file'] = ''
            else:
                entry['autostart'] = False
                if manager.port_is_open(entry['local_port']):
                    raise ValueError('An imported local port is occupied. No changes were applied.')
            current[collection].append(entry)
            counts['sessions_added' if collection == 'servers' else 'forwards_added'] += 1
    manager.validate_all(current)
    return current, counts


class ConfigurationTools:
    def export_configuration(self):
        with self.lock:
            return export_configuration(self.config)

    def export_openssh(self):
        with self.lock:
            return export_openssh(self.config)

    def preview_import(self, document, openssh=False):
        with self.lock:
            self.import_preview = None
            extra_warnings = []
            if openssh:
                document, extra_warnings = parse_openssh(document)
            elif not isinstance(document, dict) or document.get('format') != FORMAT:
                raise ValueError('Unsupported configuration format. Choose a HopHarbor JSON v1 backup or the OpenSSH import option. RDM exports are not supported.')
            proposed, counts = preview(self, document)
            token = secrets.token_urlsafe(32)
            self.import_preview = (token, time.monotonic() + 300, digest(self.config), proposed)
            old_sessions = {s['id'] for s in self.config['servers']}
            old_forwards = {t['id'] for t in self.config['tunnels']}
            names = {s['id']: s['name'] for s in proposed['servers']}
            changes = []
            for session in proposed['servers']:
                if session['id'] in old_sessions:
                    continue
                route = names.get(session.get('jump_id'), 'Direct')
                host = session['host']
                endpoint = ('[' + host + ']' if ':' in host else host) + ':' + str(session['port'])
                changes.append('Session: %s — %s, User %s, Firewall %s, Keepalive %ss / %s' %
                               (session['name'], endpoint, session['username'], route,
                                session['keepalive_interval'], session['keepalive_count']))
            for forward in proposed['tunnels']:
                if forward['id'] in old_forwards:
                    continue
                kind = {'local': 'TCP', 'socks': 'SOCKS', 'http': 'HTTP'}[forward['kind']]
                details = 'Forward: %s — %s 127.0.0.1:%s, Session %s' % (
                    forward['name'], kind, forward['local_port'], names[forward['server_id']])
                if forward['kind'] == 'local':
                    host = forward['remote_host']
                    details += ', Destination %s:%s' % ('[' + host + ']' if ':' in host else host, forward['remote_port'])
                changes.append(details)
            return dict(ok=True, ticket=token, summary=counts, changes=changes,
                        warnings=['Imported entries stay disconnected and auto-connect is disabled.',
                                  'Host trust and credentials are not imported. Verify host keys and supply local credentials.',
                                  'Identity-file paths are omitted. Choose a local key before using key authentication.'] + extra_warnings)

    def apply_import(self, ticket):
        with self.lock:
            pending = getattr(self, 'import_preview', None)
            if (not pending or not isinstance(ticket, str) or not secrets.compare_digest(ticket, pending[0])
                    or time.monotonic() > pending[1] or digest(self.config) != pending[2]):
                raise ValueError('Import preview expired or configuration changed. Preview the file again.')
            self.validate_all(pending[3])
            old = self.config
            if digest(old) == digest(pending[3]):
                self.import_preview = None
                return {'ok': True, 'changed': False}
            # Persistent rollback contains only this device's private configuration.
            self.write_config_backup(old)
            self.config = pending[3]
            try:
                self.save()
                self.write_ssh_config()
            except Exception:
                self.config = old
                self.save()
                self.write_ssh_config()
                raise
            self.import_preview = None
            self.import_undo = (old, digest(self.config))
            return {'ok': True, 'changed': True}

    def undo_import(self):
        with self.lock:
            pending = getattr(self, 'import_undo', None)
            if not pending or digest(self.config) != pending[1]:
                raise ValueError('Configuration changed after import. The private pre-import backup remains available.')
            before = pending[0]
            added_sessions = {s['id'] for s in self.config['servers']} - {s['id'] for s in before['servers']}
            added_forwards = {t['id'] for t in self.config['tunnels']} - {t['id'] for t in before['tunnels']}
            if added_sessions.intersection(getattr(self, 'session_runtime', {})) or added_forwards.intersection(self.runtime):
                raise ValueError('Disconnect imported entries before undoing the import.')
            after = self.config
            self.config = before
            try:
                self.save()
                self.write_ssh_config()
            except Exception:
                self.config = after
                self.save()
                self.write_ssh_config()
                raise
            self.import_undo = None
            self.import_preview = None
            return {'ok': True}
