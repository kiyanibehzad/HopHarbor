"""Static, synthetic OpenSSH parsing and portable merge tests."""
import copy
import json
from pathlib import Path
import tempfile
import shutil
import subprocess
import unittest
from unittest import mock
from configuration_portability import (parse_openssh, export_openssh, openssh_aliases,
                                       export_configuration)
from test_security import bare_manager

SAMPLE = '''
Host edge
    HostName 192.0.2.31
    User demo
    Port 2222
Host app-demo
    HostName 192.0.2.32
    ProxyJump edge
    IdentityFile /private/synthetic/KEY-MUST-NOT-LEAK
    UserKnownHostsFile /private/synthetic/TRUST-MUST-NOT-LEAK
    LocalForward 127.0.0.1:54810 [2001:db8::12]:8080
    DynamicForward 54811
Host *
    ServerAliveInterval 45
    ServerAliveCountMax 4
'''


class OpenSSHTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.manager = bare_manager(self.tmp.name)
        self.manager.config['portable_origin'] = 'a'*32
        self.manager.validate_all(self.manager.config)
        self.manager.write_ssh_config()
        self.manager.save()

    def test_parse_structural_fields_defaults_and_omissions(self):
        document, warnings = parse_openssh(SAMPLE, 'localdemo')
        first, second = document['sessions']
        tcp, socks = document['forwards']
        self.assertEqual(first['port'], 2222)
        self.assertEqual(second['jump_id'], first['id'])
        self.assertEqual(second['username'], 'localdemo')
        self.assertTrue(second['identity_required'])
        self.assertEqual(second['auth_mode'], 'key')
        self.assertEqual((first['keepalive_interval'], second['keepalive_count']), (45, 4))
        self.assertEqual((tcp['kind'],tcp['remote_host'],tcp['remote_port']), ('local','2001:db8::12',8080))
        self.assertEqual((socks['kind'],socks['local_port']), ('socks',54811))
        self.assertTrue(all(not t['autostart'] and t['pool_size']==1 for t in document['forwards']))
        text=json.dumps([document,warnings])
        self.assertNotIn('KEY-MUST-NOT-LEAK',text)
        self.assertNotIn('TRUST-MUST-NOT-LEAK',text)
        self.assertIn('localdemo',text)
        self.assertIn('IdentityFile',text)

    def test_missing_user_explicit_default_and_invalid_local_username(self):
        doc,warnings=parse_openssh('Host alpha\n HostName 192.0.2.50\n IdentityFile none\n','localdemo')
        self.assertEqual(doc['sessions'][0]['username'],'localdemo')
        self.assertFalse(doc['sessions'][0]['identity_required'])
        self.assertTrue(any('localdemo' in x for x in warnings))
        with self.assertRaisesRegex(ValueError,'Specify User'):
            parse_openssh('Host alpha\n HostName 192.0.2.50\n','invalid local name')

    @unittest.skipUnless(shutil.which('node'),'Node is unavailable')
    def test_content_detection_is_independent_of_extension(self):
        source=(Path(__file__).parents[1]/'web/app.js').read_text()
        function=source[source.index('function detectConfiguration('):source.index('function showImportError(')]
        cases=[
            ('\ufeff  \nHost demo\n User tester','openssh'),
            ('  # comment\nHost=demo\n HostName 192.0.2.10','openssh'),
            ('\ufeff {"format":"HopHarbor configuration","schema_version":1}','json'),
            ('{"format":"Remote Desktop Manager"}','unknown'),
            ('<RDM />','unknown'),
            ('{"format":','json'),
        ]
        code=function+'\nconst cases='+json.dumps(cases)+';for(const [s,type] of cases){if(detectConfiguration(s).type!==type)process.exit(1)}'
        subprocess.run(['node','-e',code],check=True,timeout=5)

    def test_static_parser_rejects_unrepresentable_scope_and_unsafe_values_without_echo(self):
        snippets = [
            'Include /private/DO-NOT-ECHO',
            'Match exec "DO-NOT-ECHO"',
            'Host pattern*\n User demo',
            'Host alpha beta\n User demo',
            'Host edge\n User demo',
            'Host other\n User demo\n ProxyCommand DO-NOT-ECHO',
            'Host other\n User demo\n ProxyJump root@unlisted:22',
            'Host other\n User demo\n HostName %h',
            'Host other\n User demo\n LocalForward 0.0.0.0:54812 localhost:80',
            'Host other\n User demo\n DynamicForward [::1]:54812',
            'Host other\n User demo\n UnknownDirective DO-NOT-ECHO',
        ]
        for snippet in snippets:
            with self.subTest(snippet=snippet.splitlines()[0]), self.assertRaises(ValueError) as error:
                self.manager.preview_import(SAMPLE+'\n'+snippet, openssh=True)
            self.assertNotIn('DO-NOT-ECHO',str(error.exception))
        for text in ('<RDM>secret</RDM>', '{"FileType":"RDM"}', 'not a config'):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError,'RDM'):
                parse_openssh(text)

    def test_preview_merge_repeat_conflict_undo_and_no_connection(self):
        before=copy.deepcopy(self.manager.config)
        pins=(self.manager.data/'known_hosts').read_bytes()
        with mock.patch.object(self.manager,'port_is_open',return_value=False), \
             mock.patch.object(self.manager,'start') as start, \
             mock.patch.object(self.manager,'start_session_transport') as session, \
             mock.patch.object(self.manager,'keychain') as keychain, \
             mock.patch('configuration_portability.getpass.getuser',return_value='localdemo'):
            result=self.manager.preview_import(SAMPLE,openssh=True)
            self.assertEqual(result['summary'],{'sessions_added':2,'forwards_added':2,'skipped':0})
            self.assertEqual(self.manager.config,before)
            self.manager.apply_import(result['ticket'])
            self.assertTrue(all(not t['autostart'] for t in self.manager.config['tunnels'][-2:]))
            repeated=self.manager.preview_import(SAMPLE,openssh=True)
            self.assertEqual(repeated['summary'],{'sessions_added':0,'forwards_added':0,'skipped':4})
            self.manager.apply_import(repeated['ticket'])
            with self.assertRaisesRegex(ValueError,'conflicts'):
                self.manager.preview_import(SAMPLE.replace('192.0.2.32','192.0.2.33'),openssh=True)
            self.manager.undo_import()
            start.assert_not_called(); session.assert_not_called(); keychain.assert_not_called()
        self.assertEqual(self.manager.config,before)
        self.assertEqual((self.manager.data/'known_hosts').read_bytes(),pins)

    def test_multihop_alias_chain_matches_declared_firewalls_and_first_value_wins(self):
        text = 'User globaldemo\nHost edge\n HostName 192.0.2.40\n User ignored\nHost jump\n HostName 192.0.2.41\n ProxyJump edge\nHost leaf\n HostName 192.0.2.42\n ProxyJump edge,jump\nHost *\n ServerAliveInterval 30\n'
        doc,_=parse_openssh(text,'localdemo')
        edge,jump,leaf=doc['sessions']
        self.assertEqual(edge['username'],'globaldemo')
        self.assertEqual(jump['jump_id'],edge['id'])
        self.assertEqual(leaf['jump_id'],jump['id'])
        with self.assertRaisesRegex(ValueError,'multi-hop'):
            parse_openssh(text.replace('ProxyJump edge\n','ProxyJump none\n'),'localdemo')

    def test_occupied_port_and_cycle_fail_closed(self):
        initial=copy.deepcopy(self.manager.config)
        with mock.patch.object(self.manager,'port_is_open',return_value=True), self.assertRaisesRegex(ValueError,'occupied'):
            self.manager.preview_import(SAMPLE,openssh=True)
        self.assertEqual(initial,self.manager.config)
        with self.assertRaisesRegex(ValueError,'loop'):
            self.manager.preview_import(SAMPLE.replace('Port 2222','Port 2222\n    ProxyJump app-demo'),openssh=True)

    def test_aliases_preserve_simple_names_and_resolve_case_collisions_stably(self):
        rows=[{'id':'a','name':'app-demo'},{'id':'b','name':'APP-DEMO'},
              {'id':'c','name':'App Demo'},{'id':'d','name':'Example Firewall'}]
        aliases=openssh_aliases(rows)
        self.assertEqual(aliases['a'],'app-demo')
        self.assertEqual(aliases,openssh_aliases(list(reversed(rows))))
        self.assertEqual(len({x.lower() for x in aliases.values()}),4)
        self.assertEqual(aliases['d'],'Example-Firewall')

    def test_reserved_jump_alias_preserves_firewall_on_roundtrip(self):
        for name in ('none', 'NONE', 'None!'):
            with self.subTest(name=name):
                config = {'servers': [
                    dict(id='one', name=name, host='192.0.2.1', username='demo'),
                    dict(id='two', name='app', host='192.0.2.2', username='demo', jump_id='one')
                ], 'tunnels': []}
                text = export_openssh(config)['text']
                document, _ = parse_openssh(text, 'demo')
                gateway, endpoint = document['sessions']
                self.assertNotEqual(gateway['name'].lower(), 'none')
                self.assertEqual(endpoint['jump_id'], gateway['id'])

    def test_export_roundtrip_reports_unsupported_and_never_exports_secrets(self):
        source=json.loads((Path(__file__).parents[1]/'docs/examples/hopharbor-config-v1.example.json').read_text())
        config={'servers':source['sessions'],'tunnels':source['forwards']}
        config['servers'][0].update(name='edge-demo',identity_file='/private/NO-KEY',password='NO-PASSWORD')
        config['servers'][1]['name']='app-demo'
        result=export_openssh(config)
        self.assertEqual(result['summary'],{'sessions':2,'forwards':2,'http_omitted':1,'pools_omitted':1})
        self.assertIn('Host app-demo',result['text'])
        self.assertIn('ProxyJump edge-demo',result['text'])
        self.assertNotIn('NO-KEY',result['text'])
        self.assertNotIn('NO-PASSWORD',result['text'])
        imported,_=parse_openssh(result['text'],'demo')
        self.assertEqual(len(imported['sessions']),2)
        self.assertEqual({t['kind'] for t in imported['forwards']},{'local','socks'})
        self.assertEqual(imported['sessions'][1]['jump_id'],imported['sessions'][0]['id'])

    def test_json_example_is_runtime_compatible_and_rdm_explicit(self):
        root=Path(__file__).parents[1]
        sample=json.loads((root/'docs/examples/hopharbor-config-v1.example.json').read_text())
        with mock.patch.object(self.manager,'port_is_open',return_value=False):
            self.assertEqual(self.manager.preview_import(sample)['summary']['forwards_added'],3)
        with self.assertRaisesRegex(ValueError,'RDM'):
            self.manager.preview_import({'format':'RDM'})
        self.assertEqual(json.loads((root/'docs/schema/hopharbor-config-v1.schema.json').read_text())['$schema'],
                         'https://json-schema.org/draft/2020-12/schema')
