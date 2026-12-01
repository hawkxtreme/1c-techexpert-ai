import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import discovery, investigations, profiles
from src.techexpert.inputs import InputError
from src.techexpert import operation_state as fs
from src.techexpert.profile_resources import effective_profile
from src.techexpert.setup_profile import SetupProfile, check_source
from src.techexpert.terminal_setup import TerminalSetup, run_setup

ROOT = Path(__file__).resolve().parents[1]


class TerminalSetupTest(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory(dir=Path(tempfile.gettempdir()).resolve())
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.state = self.root / 'state'

    def configure(self, answers, *options, exit_code=0):
        result = subprocess.run(
            [sys.executable, '-X', 'utf8', str(ROOT / 'techexpert.py'), '--state-dir', str(self.state),
             'init', '--cli', *options],
            input='\n'.join([*map(str, answers), '']), capture_output=True, text=True, encoding='utf-8',
            cwd=ROOT, timeout=90, env=dict(os.environ, APPDATA=str(self.root / 'appdata')))
        self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr[-4000:])
        return json.loads(result.stdout), result.stderr

    def test_initial_menu_without_actions_creates_no_profile_or_investigation(self):
        result, prompt = self.configure(['0'])
        self.assertEqual(result['status'], 'closed')
        self.assertIn('Добавить готовый журнал', prompt)
        self.assertIsNone(result['profile_revision'])
        self.assertIsNone(result['investigation_id'])
        self.assertFalse((self.state / 'profiles').exists())
        self.assertFalse((self.state / 'investigations').exists())

    def test_first_starter_selection_saves_and_returns_the_linked_case(self):
        starter = self.root / 'ibases.v8i'
        starter.write_text('[Бухгалтерия]\nConnect=Srvr="one-c-1";Ref="acc";\nID=first\n'
                           '[Бухгалтерия]\nConnect=Srvr="one-c-2";Ref="acc";\nID=second\n', encoding='utf-8')
        case = investigations.create(self.state, {'task': 'Проверка обмена'})
        out = io.StringIO()
        with patch.object(discovery, 'default_starter_path', return_value=starter), \
             patch.object(discovery, 'inspect_ras', side_effect=AssertionError('starter contacted RAS')):
            result = run_setup(self.state, investigation_id=case['investigation_id'],
                               stdin=io.StringIO('one-c-2\n1\n'), output=out)
        self.assertEqual(result['status'], 'saved')
        self.assertEqual(result['investigation_id'], case['investigation_id'])
        self.assertEqual(result['investigation_revision'], case['revision'] + 1)
        saved = investigations.load(self.state, case['investigation_id'])['profile_snapshot']
        self.assertEqual(result['profile_revision'], saved['revision'])
        self.assertEqual(saved['bases'][0]['registrations'][0]['entry_id'], 'second')
        self.assertEqual(effective_profile(saved)['bases'][0]['connection'], 'Srvr=one-c-2;Ref=acc')
        self.assertIn('Найдено 1 из 2.', out.getvalue())

    def test_start_from_tj_then_select_exchange_participants_and_shared_ras(self):
        journal = self.root / 'first.log'
        journal.write_bytes(b'2026-11-24T12:15:10.123456-0,CALL,1,Context=PrivateMember\n')
        result, _ = self.configure(['1', '1', journal, '', '2', '+03:00', '8'])
        self.assertEqual(result['status'], 'materials_saved')
        self.assertIsNone(result['profile_revision'])
        self.assertNotIn('PrivateMember', str(result))
        self.assertNotIn(str(journal), str(result))
        case_id = result['investigation_id']
        attachment = result['materials'][0]['attachment']
        saved_case = investigations.load(self.state, case_id)
        self.assertEqual(saved_case['revision'], result['investigation_revision'])
        self.assertIsNone(saved_case['profile_snapshot'])
        self.assertEqual(saved_case['attachments'][0]['id'], attachment)

        starter = self.root / 'selected.v8i'
        entries = [(f'Другая-{i:03d}', f'other_{i}') for i in range(128)]
        entries.extend([('Обмен Отправитель', 'sending'), ('Обмен Получатель', 'receiving')])
        starter.write_text('\n'.join(f'[{label}]\nConnect=Srvr="dev.invalid";Ref="{ref}";\n'
                                     for label, ref in entries), encoding='utf-8')
        result, prompt = self.configure([
            '3', '1', starter, 'обмен', '1,2',
            '2', '4', '1,2', 'ras.invalid:1545', '', '',
            '2', '1', '1', '', journal, '', '',
            '4', 'Технологический', '1',
            '8',
        ], '--investigation', case_id)
        self.assertIn('Найдено 130 из 130', prompt)
        self.assertIn('Найдено 2 из 130', prompt)
        self.assertNotIn('Другая-127', prompt)
        self.assertIn('Заголовок прочитан', prompt)
        self.assertEqual(result['status'], 'saved')
        self.assertEqual(result['investigation_id'], case_id)
        after = investigations.load(self.state, case_id)
        self.assertEqual(after['revision'], saved_case['revision'] + 1)
        self.assertEqual(after['attachments'], saved_case['attachments'])
        graph = after['profile_snapshot']
        self.assertEqual(graph['revision'], result['profile_revision'])
        self.assertEqual(len([c for c in graph['connections'] if c['kind'] == 'rac']), 1)
        self.assertEqual([row['name'] for row in graph['bases']], ['Обмен Отправитель', 'Обмен Получатель'])
        sources = {row['type']: row for row in graph['sources']}
        self.assertEqual(sources['rac']['base_ids'], [base['id'] for base in graph['bases']])
        self.assertEqual(sources['tj']['base_ids'], [graph['bases'][0]['id']])

    def test_journal_registration_without_infobase_is_attached_to_a_case(self):
        journal = ROOT / 'tests' / 'fixtures' / 'native-jr'
        result, _ = self.configure(['1', '2', journal, '', '+03:00', '8'])
        self.assertEqual(result['status'], 'materials_saved')
        self.assertIsNone(result['profile_revision'])
        case = investigations.load(self.state, result['investigation_id'])
        self.assertEqual(case['attachments'][0]['id'], result['materials'][0]['attachment'])
        self.assertEqual(case['attachments'][0]['kind'], 'artifact')

    def test_file_base_draft_is_private_and_can_be_resumed_and_saved(self):
        result, prompt = self.configure(['3', '3', 'Файловая ИБ', '2', self.root / 'infobase', '9'])
        self.assertEqual(result['status'], 'draft_saved')
        self.assertIn('--resume ' + result['draft_id'], prompt)
        self.assertIsNone(profiles.load_profile(self.state))
        resumed, prompt = self.configure(['8'], '--resume', result['draft_id'])
        self.assertEqual(resumed['status'], 'saved')
        self.assertIn('Файловая ИБ', prompt)
        view = effective_profile(profiles.load_profile(self.state))
        self.assertEqual(view['bases'][0]['mode'], 'file')
        self.configure([], '--resume', result['draft_id'], exit_code=2)
        self.assertEqual(profiles.load_profile(self.state)['revision'], resumed['profile_revision'])

    def test_prepare_local_source_before_identifying_its_infobase(self):
        journal = self.root / 'future.log'
        result, prompt = self.configure(['2', '1', '1', '1', journal, '', '', '8'])
        self.assertEqual(result['status'], 'saved')
        self.assertIn('Продолжить без известной ИБ', prompt)
        view = effective_profile(profiles.load_profile(self.state))
        self.assertEqual([(base['mode'], base['connection']) for base in view['bases']], [('unknown', '')])
        self.assertEqual(view['sources'][0]['base_ids'], [view['bases'][0]['id']])
        self.assertEqual(view['sources'][0]['path'], str(journal))
        self.assertFalse(journal.exists())
        self.assertFalse((self.state / 'investigations').exists())

    def test_conflicting_investigation_revision_leaves_draft_unpublished(self):
        case = investigations.create(self.state, dict(task='Обмен остановился'))
        editor = SetupProfile(self.state, case['investigation_id'])
        editor.add_bases([dict(id='sender', mode='server', name='Отправитель', connection='Srvr=dev;Ref=send')])
        draft = editor.save_draft()
        investigations.revise(self.state, case['investigation_id'], dict(episode=dict(operation='Выгрузка')),
                              expected_revision=case['revision'])
        with self.assertRaisesRegex(InputError, 'Ревизия расследования изменилась'):
            editor.save()
        with self.assertRaisesRegex(InputError, 'изменились после сохранения'):
            SetupProfile.resume(self.state, draft['draft_id'])
        self.assertIsNone(profiles.load_profile(self.state))

    def test_edit_case_profile_preserves_another_active_profile(self):
        setup = SetupProfile(self.state)
        setup.add_bases([dict(id='sender', mode='server', name='Отправитель', connection='Srvr=dev;Ref=send')])
        setup.save()
        case = investigations.create(self.state, dict(task='Обмен остановился'))
        active = profiles.save_profile(self.state, dict(setup.saved, name='Другое окружение'),
                                       expected_revision=setup.saved['revision'])

        editor = SetupProfile(self.state, case['investigation_id'])
        editor.add_bases([dict(id='receiver', mode='server', name='Получатель', connection='Srvr=dev;Ref=receive')])
        result = editor.save()
        self.assertEqual(result['status'], 'saved')
        self.assertEqual(profiles.load_profile(self.state), active)
        saved = investigations.load(self.state, case['investigation_id'])
        self.assertEqual(saved['revision'], case['revision'] + 1)
        self.assertEqual({base['id'] for base in saved['profile_snapshot']['bases']}, {'sender', 'receiver'})

    def test_client_and_apdex_profiles_use_passive_setup_and_explicit_checks(self):
        from src.techexpert import update_state

        trace = self.root / 'apdex.json'
        trace.write_text(json.dumps([dict(id='1', operation='Открытие', started_at='2026-11-25T10:00:00+03:00',
                                          duration_seconds=3, success=True)], ensure_ascii=False), encoding='utf-8')
        result, _ = self.configure([
            '2', '7', '1', '16995', r'C:\Tools\testpilot\Scripts\python.exe', '3',
            '2', '8', trace, 'Открытие', 'v1', '3,5', '8'
        ])
        self.assertEqual(result['status'], 'saved')
        graph = profiles.load_profile(self.state)
        view = effective_profile(graph)
        by_type = {row['type']: row for row in view['sources']}
        self.assertEqual(by_type['client']['settings']['platform_build'], '8.3.27.2074')
        self.assertEqual(by_type['apdex']['settings']['target_seconds'], 3.5)
        self.assertFalse((self.state / 'operations').exists())
        self.assertEqual(update_state.inspect_state(self.state)['schemata']['profile-source-types'], [1])

        with patch('src.techexpert.client_endpoint.describe_endpoint', return_value=dict(
                platform_build='8.3.27.2074', endpoint=dict(port=16995, pid=1000, lifetime='123'))) as endpoint:
            ready = check_source(self.state, graph, by_type['client']['id'])
        endpoint.assert_called_once_with(16995)
        self.assertEqual(ready['status'], 'client_endpoint_verified')
        self.assertFalse((self.state / 'operations').exists())
        inventory = check_source(self.state, graph, by_type['apdex']['id'])
        self.assertEqual((inventory['status'], inventory['measurement_count'], inventory['operation_count']),
                         ('inventory', 1, 1))
        self.assertEqual(profiles.load_profile(self.state), graph)

    def test_endpoint_checks_use_managed_run_and_selected_sql_database(self):
        setup = SetupProfile(self.state)
        setup.add_bases([dict(id=bid, name=bid, mode='server', connection=f'Srvr=dev;Ref={bid}') for bid in ('a', 'b')])
        setup.put_source(dict(id='ras', type='rac', path='ras.invalid:1545', host='', base_ids=['a', 'b'],
                              settings=dict(executable=str(self.root / 'missing' / 'rac.exe'))))
        setup.put_source(dict(id='db', type='sql', path='', host='sql.invalid', base_ids=['a', 'b'],
                              settings=dict(engine='sqlserver', port=1434, databases={'a': 'source', 'b': 'receiver'},
                                            executable=str(self.root / 'missing' / 'sqlcmd.exe'))))
        checks = (('ras', None, 'rac.observe'), ('db', 'b', 'sqlserver.observe'))
        for source, bid, operation in checks:
            with self.subTest(source=source):
                result = check_source(self.state, setup.draft, source, base_id=bid)
                self.assertEqual(result['status'], 'unavailable', result)
                plan = fs.plan(fs.folder(self.state, result['run_id']))
                self.assertEqual(plan['request']['operation'], operation)
                if bid:
                    arguments = plan['request']['arguments']
                    self.assertEqual((arguments['database'], arguments['port']), ('receiver', 1434))

    def test_mode_change_preserves_other_members_of_shared_connections(self):
        setup = SetupProfile(self.state)
        sender = dict(id='a', name='Отправитель', mode='server', connection='Srvr=dev;Ref=send')
        receiver = dict(id='b', name='Получатель', mode='server', connection='Srvr=dev;Ref=receive')
        setup.add_bases([sender, receiver])
        setup.put_source(dict(id='shared-ras', type='rac', path='ras.invalid:1545', host='',
                              base_ids=['a', 'b'], settings={}))
        setup.put_source(dict(id='shared-sql', type='sql', path='', host='db.invalid', base_ids=['a', 'b'],
                              settings=dict(engine='postgresql', databases={'a': 'send_sql', 'b': 'receive_sql'})))
        setup.save()
        previous = setup.saved
        setup.replace_base(dict(sender, mode='file', connection=str(self.root / 'file-ib')))
        self.assertEqual([row['base_ids'] for row in setup.view['sources']], [['b'], ['b']])
        self.assertEqual(setup.view['sources'][1]['settings']['databases'], {'b': 'receive_sql'})
        self.assertEqual(profiles.load_profile(self.state, revision=previous['revision']), previous)

    def test_selected_ras_properties_suggest_sql_without_overwriting_an_existing_source(self):
        cluster = '7125a978-19ea-4363-9c5e-5811fe993d84'
        infobase = '8ea52bf8-1af9-4338-a8ca-2bd6cb77d25b'
        texts = {
            'clusters': f'cluster : {cluster}\nhost : app.invalid\nport : 1541\n',
            'infobases': f'infobase : {infobase}\nname : orders\n',
            'servers': '',
            'infobase_info': (f'infobase : {infobase}\nname : orders\ndbms : MSSQLServer\n'
                              'db-server : reported.invalid\ndb-name : orders_sql\ndb-pwd : private-value\n'),
        }
        with patch('src.techexpert.rac.RacClient.execute', side_effect=lambda operation, **_: texts[operation]) as run:
            found = discovery.inspect_ras('ras.invalid:1545', cluster=cluster)
            setup = SetupProfile(self.state)
            setup.add_bases(found['bases'], found)
            base = setup.view['bases'][0]
            selected = dict(id='manual-sql', type='sql', path='', host='manual.invalid', base_ids=[base['id']],
                            settings=dict(engine='sqlserver', databases={base['id']: 'manual_name'}))
            setup.put_source(selected)
            output = io.StringIO()
            terminal = TerminalSetup(setup, io.StringIO('1\n'), output)
            run.reset_mock()
            terminal.ras_properties()
            run.assert_called_once()
            self.assertEqual(run.call_args.args, ('infobase_info',))
            self.assertEqual(run.call_args.kwargs['infobase'], infobase)
        self.assertIn('reported.invalid', output.getvalue())
        self.assertNotIn('private-value', output.getvalue())
        self.assertEqual(setup.view['sources'][0]['host'], 'manual.invalid')
        terminal = TerminalSetup(setup, io.StringIO('\n' * 6), io.StringIO())
        source, settings = dict(host=''), {}
        self.assertTrue(terminal.sql_fields(source, settings, [base]))
        self.assertEqual(source['host'], 'reported.invalid')
        self.assertEqual(settings['databases'], {base['id']: 'orders_sql'})
