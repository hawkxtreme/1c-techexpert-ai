import http.client
from html.parser import HTMLParser
import importlib
import importlib.util
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile


class GuiHTTPTests(unittest.TestCase):
    def draft_form(self):
        return dict(
            step='sources',
            view=dict(schema_version=1, name='Подготовка', bases=[dict(id='unknown', name='ИБ пока неизвестна',
                      mode='unknown', connection='')], sources=[dict(id='tj', type='tj', path='', host='',
                      base_ids=['unknown'], settings={'platform_version': '8.3.27.1989'})]),
            selected_base_ids=['unknown'], editor_profile=None, connection_edits={}, connection_bindings={},
            base_registrations={}, discovery_resources=dict(nodes=[], clusters=[], connections=[]),
            journal_drafts={}, prior_base_labels={},
            inputs={'starter-path': '', 'ras-endpoint': '', 'rac-executable': 'rac', 'rac-container': '',
                    'manual-name': 'Пока уточняю', 'manual-mode': 'unknown', 'manual-connection': ''},
        )

    def test_source_export_command_keeps_the_portal_workspace_and_uses_console_python(self):
        from src.techexpert import profiles, source_export

        self.state_dir = Path(self.temp.name) / "Выгрузка 'ERP’ $учебная"
        self.server, self.thread = self.start_server(desktop=True)
        self.origin = self.server.origin
        saved = profiles.save_profile(self.state_dir, self.profile)
        plan_id, plan_sha256 = 'a' * 32, 'b' * 64
        plan = dict(plan_id=plan_id, plan_sha256=plan_sha256, output_directory=str(self.state_dir / 'sources'),
                    platform={'version': '8.3.27.2074'})
        interpreter = Path(self.temp.name) / 'Runtime with spaces' / 'pythonw.exe'
        request = dict(base_id='file-1', reference=None, output_directory='', database_closed=True,
                       expected_investigation_revision=None, platform_executable=None)
        with patch.object(source_export, 'prepare', return_value=plan) as prepare, \
                patch.object(source_export.sys, 'executable', str(interpreter)):
            response, _, body = self.request('POST', '/api/source-export-plan', request,
                                             headers={'If-Match': f'"profile-{saved["revision"]}"'})
        self.assertEqual(response, 200, body)
        self.assertEqual(prepare.call_args.args[0], self.state_dir)
        result = json.loads(body)
        self.assertFalse(result['execution_started'])
        command = result['powershell_command']
        self.assertTrue(command.startswith(f"& '{interpreter.with_name('python.exe')}' "))
        quoted_workspace = str(self.state_dir).replace("'", "''").replace('’', '’’')
        self.assertIn(f"--state-dir '{quoted_workspace}'", command)
        self.assertTrue(command.endswith(f"source-export {plan_id} --expected-sha256 {plan_sha256}"))

    def test_incomplete_wizard_draft_reopens_and_saves_the_same_scope(self):
        from unittest.mock import patch
        from src.techexpert import profiles, update_state

        def api(method, body=None, **kwargs):
            return self.request(method, '/api/profile-draft', body, **kwargs)

        self.assertEqual(api('GET', token=False)[0], 401)
        self.assertEqual(json.loads(api('GET')[2]), {'status': 'empty'})
        self.assertFalse((self.state_dir / 'setup-drafts').exists())
        form = self.draft_form()
        request = dict(action='save', form=form, expected_investigation_revision=None)
        headers = {'If-Match': '"profile-0"'}
        self.assertEqual(api('POST', request)[0], 428)
        self.assertEqual(api('POST', request, headers=headers, origin=False, send_body=False)[0], 403)
        with patch('src.techexpert.profiles.discover_ras', side_effect=AssertionError('connected to RAS')), \
             patch('src.techexpert.profile_files.inspect', side_effect=AssertionError('examined source files')):
            status, _, raw = api('POST', request, headers=headers)
        self.assertEqual(status, 200, raw)
        saved = json.loads(raw)
        self.assertEqual(saved['status'], 'available')
        observed = update_state.inspect_state(self.state_dir)['schemata']
        self.assertEqual(observed['gui-drafts'], [1])
        contract = dict(state_contract=update_state.STATE_CONTRACT, knowledge_schema=1)
        self.assertFalse(update_state.supports(contract, observed))
        self.assertTrue(update_state.supports(contract, observed, gui_draft_schemas=[1]))
        self.assertIsNone(profiles.load_profile(self.state_dir))

        self.stop_server(self.server, self.thread)
        self.server, self.thread = self.start_server()
        self.origin = self.server.origin

        self.assertEqual(json.loads(api('GET')[2]), saved)
        resume = dict(action='resume', expected_investigation_revision=None, draft_id=saved['draft_id'])
        status, _, raw = api('POST', resume, headers=headers)
        self.assertEqual(status, 200, raw)
        restored = json.loads(raw)['form']
        self.assertEqual(restored, form)
        self.assertIsNone(profiles.load_profile(self.state_dir))

        view = restored['view']
        view['sources'][0]['path'] = str(Path(self.temp.name) / 'future.log')
        status, _, raw = self.request('POST', '/api/profile-compose', {'view': view}, headers=headers)
        self.assertEqual(status, 200, raw)
        graph = json.loads(raw)['profile']
        self.assertEqual(self.request('POST', '/api/profile', graph, headers=headers)[0], 200)
        active = profiles.load_profile(self.state_dir)
        self.assertEqual(active['bases'][0]['mode'], 'unknown')
        self.assertEqual(active['sources'][0]['base_ids'], ['unknown'])
        self.assertEqual(json.loads(api('GET')[2]), {'status': 'stale'})

    def test_wizard_draft_rejects_secrets_conflicts_and_reuse_in_another_scope(self):
        from src.techexpert import investigations

        first = investigations.create(self.state_dir, {'task': 'Первое наблюдение'})
        second = investigations.create(self.state_dir, {'task': 'Другое наблюдение'})
        self.server.investigation_id = first['investigation_id']
        path = '/api/profile-draft'
        headers = {'If-Match': '"profile-0"'}
        form = self.draft_form()
        request = dict(action='save', form=form, expected_investigation_revision=first['revision'])
        form['inputs']['manual-connection'] = 'Pwd=fixture'
        self.assertEqual(self.request('POST', path, request, headers=headers)[0], 400)
        self.assertFalse((self.state_dir / 'setup-drafts').exists())
        form['inputs']['manual-connection'] = ''
        form['view']['sources'].append(dict(id='apdex', type='apdex', path='', host='', base_ids=['unknown'], settings={}))
        status, _, raw = self.request('POST', path, request, headers=headers)
        self.assertEqual(status, 200, raw)
        previous = json.loads(raw)
        from src.techexpert.update_state import inspect_state

        self.assertEqual(inspect_state(self.state_dir)['schemata']['profile-source-types'], [1])
        status, _, raw = self.request('POST', path, request, headers=headers)
        self.assertEqual(status, 200, raw)
        latest = json.loads(raw)
        self.assertNotEqual(previous['draft_id'], latest['draft_id'])

        resume = dict(action='resume', expected_investigation_revision=first['revision'], draft_id=previous['draft_id'])
        self.assertEqual(self.request('POST', path, resume, headers=headers)[0], 409)
        folder = self.state_dir / 'setup-drafts' / 'gui' / first['investigation_id']
        self.assertTrue((folder / (previous['draft_id'] + '.json')).is_file())
        resume['draft_id'] = latest['draft_id']
        self.server.investigation_id = second['investigation_id']
        self.assertEqual(json.loads(self.request('GET', path)[2]), {'status': 'empty'})
        self.assertEqual(self.request('POST', path, resume, headers=headers)[0], 409)

        self.server.investigation_id = first['investigation_id']
        investigations.revise(self.state_dir, first['investigation_id'], {'episode': {'operation': 'Выгрузка'}},
                              expected_revision=first['revision'])
        self.assertEqual(json.loads(self.request('GET', path)[2]), {'status': 'stale'})
        self.assertEqual(self.request('POST', path, resume, headers=headers)[0], 409)

    def test_card_check_probes_only_the_selected_database_and_projects_capabilities(self):
        from unittest.mock import patch
        from src.techexpert import profiles

        view = dict(schema_version=1, name='Две ИБ', bases=[
            dict(id=bid, name=bid, mode='server', connection='Srvr=sample;Ref=' + bid) for bid in ('a', 'b')],
            sources=[dict(id='db', type='sql', path='', host='sample.invalid', base_ids=['a', 'b'],
                          settings=dict(engine='sqlserver', port=1434, databases=dict(a='sender', b='receiver'),
                                        executable='C:/Tools/sqlcmd.exe'))])
        route = '/api/source-check'
        body = dict(view=view, source_id='db', base_id='b', expected_investigation_revision=None)
        headers = {'If-Match': '"profile-0"'}
        self.assertEqual(self.request('POST', route, body, headers=headers, token=False, send_body=False)[0], 401)
        self.assertEqual(self.request('POST', route, body)[0], 428)
        reply = dict(status='succeeded', run_id='checked', data=dict(result=dict(status='observed', metadata=dict(
            product_major_version=16, view_server_performance_state=True, view_database_performance_state=False,
            login='PRIVATE-LOGIN', query_store_options=dict(actual_state_desc='READ_ONLY')))))
        with patch('src.techexpert.setup_profile._invoke', return_value=reply) as invoke:
            status, _, raw = self.request('POST', route, dict(body, base_id='elsewhere'), headers=headers)
            self.assertEqual(status, 400, raw)
            self.assertEqual(self.request('POST', route, body, headers={'If-Match': '"profile-8"'})[0], 409)
            self.assertFalse(invoke.called)
            status, _, raw = self.request('POST', route, body, headers=headers)
            self.assertEqual(status, 200, raw)
        call = invoke.call_args.args
        self.assertEqual(invoke.call_count, 1)
        self.assertEqual(call[0], self.state_dir)
        self.assertEqual(call[2]['operation'], 'sqlserver.observe')
        self.assertEqual(call[2]['arguments']['database'], 'receiver')
        self.assertEqual(call[2]['arguments']['query'], 'capabilities')
        self.assertEqual(call[2]['arguments']['executable'], 'C:/Tools/sqlcmd.exe')
        self.assertEqual(call[2]['executor_id'], 'gui-setup')
        result = json.loads(raw)
        self.assertEqual(result['status'], 'observed')
        self.assertNotIn(b'PRIVATE-LOGIN', raw)
        self.assertEqual(result['capabilities']['query_store'], 'READ_ONLY')
        self.assertIs(result['capabilities']['server_read'], True)
        self.assertIs(result['capabilities']['database_read'], False)
        self.assertIsNone(result['capabilities']['history_window_probe'])
        self.assertIsNone(profiles.load_profile(self.state_dir))

    def test_winrm_source_card_checks_only_the_selected_endpoint_after_explicit_action(self):
        view = dict(schema_version=1, name='Окружение', bases=[
            dict(id='base', name='ИБ', mode='server', connection='Srvr=sample;Ref=base')], sources=[
            dict(id='host', type='os', path='', host='chosen.example', base_ids=['base'],
                 settings=dict(transport='winrm', port=5986, use_ssl=True))])
        request = dict(view=view, source_id='host', base_id=None, expected_investigation_revision=None)
        with patch('src.techexpert.os_metrics.check_winrm',
                   return_value=dict(status='unavailable', reason='winrm_port_refused')) as check:
            self.assertEqual(self.request('GET', '/api/profile')[0], 200)
            self.assertEqual(self.request('POST', '/api/source-check', request,
                                          headers={'If-Match': '"profile-2"'})[0], 409)
            check.assert_not_called()
            status, _, raw = self.request('POST', '/api/source-check', request,
                                          headers={'If-Match': '"profile-0"'})
        self.assertEqual(status, 200, raw)
        check.assert_called_once_with('chosen.example', port=5986, use_ssl=True)
        self.assertEqual(json.loads(raw)['reason'], 'winrm_port_refused')
        from src.techexpert import profiles
        self.assertIsNone(profiles.load_profile(self.state_dir))

    def test_repeated_source_check_compares_only_the_same_selected_database(self):
        from unittest.mock import patch

        view = dict(schema_version=1, name='Две ИБ', bases=[
            dict(id=bid, name=bid, mode='server', connection='Srvr=sample;Ref=' + bid) for bid in ('a', 'b')],
            sources=[dict(id='sql', type='sql', path='', host='sample.invalid', base_ids=['a', 'b'],
                          settings=dict(engine='sqlserver', port=1433, databases=dict(a='sender', b='receiver')))])
        request = dict(view=view, source_id='sql', base_id='b', expected_investigation_revision=None)
        route = '/api/source-check'
        headers = {'If-Match': '"profile-0"'}

        def managed_result(permission):
            metadata = dict(product_major_version=16, view_database_performance_state=permission,
                            query_store_options=dict(actual_state_desc='READ_ONLY'))
            return dict(status='succeeded', run_id='checked', data=dict(result=dict(status='observed', metadata=metadata)))

        with patch('src.techexpert.setup_profile._invoke', side_effect=[managed_result(False),
                   managed_result(True), managed_result(True), managed_result(True)]):
            status, _, raw = self.request('POST', route, request, headers=headers)
            self.assertEqual(status, 200, raw)
            initial = json.loads(raw)
            self.assertNotIn('comparison', initial)
            status, _, raw = self.request('POST', route, dict(request, previous_check=initial), headers=headers)
            self.assertEqual(status, 200, raw)
            updated = json.loads(raw)
            self.assertEqual(updated['check_scope_sha256'], initial['check_scope_sha256'])
            self.assertEqual(updated['comparison']['changes'], [dict(field='database_read', before=False, after=True)])
            status, _, raw = self.request('POST', route, dict(request, previous_check=updated), headers=headers)
            self.assertEqual(status, 200, raw)
            self.assertEqual(json.loads(raw)['comparison']['status'], 'unchanged')
            status, _, raw = self.request('POST', route, dict(request, base_id='a', previous_check=updated), headers=headers)
            self.assertEqual(status, 200, raw)
            self.assertEqual(json.loads(raw)['comparison']['status'], 'different_or_unknown_scope')
            self.assertEqual(json.loads(raw)['comparison']['changes'], [])

    def test_sql_check_requires_exact_window_and_only_returns_summary_for_selected_database(self):
        from unittest.mock import patch

        view = dict(schema_version=1, name='Обмен', bases=[
            dict(id=bid, name=bid, mode='server', connection='Srvr=sample;Ref=' + bid) for bid in ('a', 'b')],
            sources=[dict(id='sql', type='sql', path='', host='sample.invalid', base_ids=['a', 'b'],
                          settings=dict(engine='sqlserver', port=1433, databases=dict(a='sender', b='receiver')))])
        window = dict(start='2026-11-26T08:00:00+03:00', end='2026-11-26T09:00:00+03:00')
        body = dict(view=view, source_id='sql', base_id='b', expected_investigation_revision=None,
                    query='query_store', window=window)
        response = dict(status='succeeded', run_id='checked', data=dict(result=dict(
            status='observed', rows=[dict(plan_id=10, query_text='PRIVATE-SQL'), dict(plan_id=10), dict(plan_id=20)],
            metadata=dict(query_store_options=dict(actual_state_desc='READ_ONLY')),
            rows_may_be_truncated=False, temporal_scope='query_store_interval_aggregates',
            visibility='database_state_permission_reported', historical_window_coverage=None,
            finished_at='2026-11-26T06:01:00+00:00')))
        headers = {'If-Match': '"profile-0"'}
        route = '/api/source-check'
        with patch('src.techexpert.setup_profile._invoke', return_value=response) as invoke:
            for change in (dict(window=None), dict(window=dict(window, end='2026-11-26T09:00:00')),
                           dict(query='locks'), dict(query='statements', window=None)):
                status, _, raw = self.request('POST', route, dict(body, **change), headers=headers)
                self.assertEqual(status, 400, raw)
            invoke.assert_not_called()
            status, _, raw = self.request('POST', route, body, headers=headers)
            self.assertEqual(status, 200, raw)
            self.assertEqual(invoke.call_count, 1)
        args = invoke.call_args.args[2]['arguments']
        self.assertEqual(args['database'], 'receiver')
        self.assertEqual(args['query'], 'query_store')
        self.assertEqual(args['window'], dict(start='2026-11-26T05:00:00+00:00', end='2026-11-26T06:00:00+00:00'))
        result = json.loads(raw)
        self.assertEqual(result['run_id'], 'checked')
        self.assertNotIn(b'PRIVATE-SQL', raw)
        self.assertEqual(result['observation'], dict(query='query_store', window=args['window'], row_count=3,
            plan_id_count=2, query_store_state='READ_ONLY', rows_may_be_truncated=False,
            finished_at='2026-11-26T06:01:00+00:00', temporal_scope='query_store_interval_aggregates',
            visibility='database_state_permission_reported', historical_window_coverage=None))

    def test_find_file_tj_is_an_explicit_local_check_without_saving(self):
        base = self.state_dir.parent / 'file-infobase-without-a-database'
        request = dict(tj_bases=[dict(id='ib', mode='file', connection=str(base))])
        self.assertEqual(self.request('POST', '/api/file-check', request, token=False, send_body=False)[0], 401)
        self.assertFalse(self.state_dir.exists())
        status, _, raw = self.request('POST', '/api/file-check', request, timeout=25)
        self.assertEqual(status, 200, raw)
        result = json.loads(raw)
        expected = 'base_file_not_found' if os.name == 'nt' else 'process_platform_unsupported'
        self.assertEqual([(item['id'], item['kind'], item['status']) for item in result['items']], [('ib', 'file_tj', expected)])
        self.assertFalse(result['collection_started'])
        self.assertFalse(result['database_opened'])
        self.assertFalse((self.state_dir / 'profiles').exists())

    def test_file_check_admission_timeout_keeps_access_unknown(self):
        call_id = '1' * 32
        request = dict(bases=[dict(id='ib', mode='file', connection=str(self.state_dir.parent / 'orders'))])
        outcome = dict(status='failed', stop_reason='kernel_admission_timeout', kernel_call_id=call_id)

        def emit(call, out):
            out.write(json.dumps(outcome))

        with patch('src.techexpert.kernel.invoke', return_value=dict(exit_code=3, call_id=call_id)) as invoke, \
             patch('src.techexpert.kernel.emit', side_effect=emit):
            status, _, raw = self.request('POST', '/api/file-check', request)
        self.assertEqual(status, 503, raw)
        body = json.loads(raw)
        self.assertEqual(body['code'], 'kernel_admission_timeout')
        self.assertEqual(body['kernel_call_id'], call_id)
        self.assertIn('Доступность пути пока неизвестна', body['error'])
        self.assertEqual(invoke.call_count, 1)
        self.assertFalse((self.state_dir / 'profiles').exists())

    def test_explicit_local_check_shows_a_missing_path_without_saving_the_profile(self):
        root = self.state_dir.parent
        profile = dict(schema_version=1, name='File infobase', bases=[
            dict(id='ib', name='Orders', mode='file', connection=str(root / 'orders'))], sources=[
            dict(id='tj', type='tj', path=str(root / 'missing-tj'), host='', base_ids=['ib'], settings={})])
        self.assertEqual(self.request('GET', '/api/file-check')[0], 404)
        self.assertEqual(self.request('POST', '/api/file-check', dict(profile=profile), token=False, send_body=False)[0], 401)
        self.assertFalse(self.state_dir.exists())
        status, _, raw = self.request('POST', '/api/file-check', dict(profile=profile), timeout=30)
        self.assertEqual(status, 200, raw)
        data = json.loads(raw)
        self.assertEqual(data['items'][0]['status'], 'not_found')
        self.assertFalse(data['collection_started'])
        self.assertFalse((self.state_dir / 'profiles').exists())
        self.assertFalse((self.state_dir / 'cases').exists())

    def test_readiness_shows_low_space_before_the_local_file_check(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        base = self.state_dir.parent / 'file-infobase'
        request = dict(tj_bases=[dict(id='ib', mode='file', connection=str(base))])
        free = 5 * 1024**3
        with patch('shutil.disk_usage', return_value=SimpleNamespace(free=free)):
            status, _, body = self.request('GET', '/api/readiness')
            self.assertEqual(status, 200)
            ready = json.loads(body)
            self.assertEqual(ready['status'], 'state_storage_blocked')
            self.assertEqual(ready['state_storage']['free_bytes'], free)
            self.assertTrue(ready['capabilities']['run_synthetic_demo'])
            status, _, body = self.request('POST', '/api/file-check', request)
        self.assertEqual(status, 409)
        self.assertIn('служебном хранилище', json.loads(body)['error'])
        self.assertIn('10 ГиБ', json.loads(body)['error'])
        self.assertFalse(self.state_dir.exists())

    def storage(self, action, **data):
        status, _, body = self.request('POST', '/api/storage', dict(action=action, **data))
        return status, json.loads(body)

    def test_storage_explains_every_allowed_category_without_showing_an_old_grant_as_current(self):
        from unittest.mock import patch
        from src.techexpert import context_policy, gui_storage, investigations

        self.assertEqual(set(gui_storage._CONTEXT_LABELS), set(context_policy.CATEGORIES))
        self.assertTrue(all(title and explanation for title, explanation in gui_storage._CONTEXT_LABELS.values()))
        initial = json.loads(self.request('GET', '/api/storage')[2])['model_context']
        self.assertEqual(initial['categories'], [])
        self.assertIn('не выбран', initial['scope_label'])
        self.assertFalse(initial['limit'])
        case = investigations.create(self.state_dir, {'task': 'Synthetic locks'})
        key = self.server.investigation_id = case['investigation_id']

        def change(categories):
            preview = context_policy.plan(self.state_dir, key, 1, categories, 8192)
            context_policy.save(self.state_dir, key, 1, categories, 8192, preview['plan_sha256'])

        change(['lock_waits', 'jr', 'apdex'])
        shown = json.loads(self.request('GET', '/api/storage')[2])['model_context']
        self.assertIn('без профиля', shown['scope_label'])
        self.assertIn('8 192', shown['limit'])
        rows = {r['id']: r for r in shown['categories']}
        self.assertEqual(set(rows), {'lock_waits', 'jr', 'apdex'})
        self.assertEqual(rows['lock_waits']['title'], 'Ожидания на блокировках')
        self.assertIn('сеансов', rows['lock_waits']['description'])
        self.assertNotIn('alias_key', json.dumps(shown))
        with patch.object(context_policy, 'RULE_VERSION', context_policy.RULE_VERSION + 1):
            outdated = gui_storage.model_context(self.state_dir, key)
            self.assertEqual(outdated['status'], 'review_required')
            self.assertIn('проверить заново', outdated['message'])
            self.assertFalse(outdated['limit'])
        change([])
        empty = gui_storage.model_context(self.state_dir, key)
        self.assertEqual(empty['policy']['revision'], 2)
        self.assertIn('отключена', empty['message'])
        self.assertFalse(empty['limit'] or empty['categories'])
        with patch.object(context_policy, 'describe_scope', side_effect=ValueError('private detail')):
            failed = gui_storage.model_context(self.state_dir, key)
            self.assertEqual(failed['status'], 'unavailable')
            self.assertFalse(failed['categories'] or failed['limit'])
            self.assertNotIn('private detail', str(failed))

    def test_storage_shows_bound_policy_and_credential_references_without_disclosing_alias_keys(self):
        from src.techexpert import context_policy, investigations, profiles

        def profile(reference):
            return dict(schema_version=1, name='Synthetic environment', bases=[
                dict(id='test', name='Test', mode='server', connection='Srvr=example.invalid;Ref=test')],
                sources=[dict(id='ras', type='rac', path='example.invalid:1545', host='', base_ids=['test'],
                              settings=dict(credential_ref=reference))])

        profiles.save_profile(self.state_dir, profile('saved-ras-access'), expected_revision=0)
        case = investigations.create(self.state_dir, {'task': 'Observe an existing case'})
        self.server.investigation_id = case['investigation_id']
        categories = ['jr', 'client']
        plan = context_policy.plan(self.state_dir, case['investigation_id'], 1, categories, 8192)
        context_policy.save(self.state_dir, case['investigation_id'], 1, categories, 8192, plan['plan_sha256'])
        profiles.save_profile(self.state_dir, profile('other-ras-access'), expected_revision=1)

        self.assertEqual(self.request('GET', '/api/storage', token=False)[0], 401)
        status, _, raw = self.request('GET', '/api/storage')
        self.assertEqual(status, 200, raw)
        data = json.loads(raw)['model_context']
        self.assertEqual(data['profile_revision'], 1)
        self.assertEqual(data['status'], 'configured')
        self.assertEqual(data['policy'], dict(revision=1, categories=['client', 'jr'], max_bytes=8192, rule_version=1))
        self.assertEqual(data['credential_references'], [dict(kind='rac', reference='saved-ras-access')])
        self.assertNotIn(b'other-ras-access', raw)
        self.assertNotIn(b'alias_key', raw)

        self.server.investigation_id = None
        available = json.loads(self.request('GET', '/api/storage')[2])['model_context']
        self.assertEqual(available['profile_revision'], 2)
        self.assertEqual(available['policy']['categories'], [])
        self.assertEqual(available['credential_references'], [dict(kind='rac', reference='other-ras-access')])

    def test_storage_defaults_are_passive_and_policies_are_independently_revisioned(self):
        from unittest.mock import patch
        from src.techexpert import investigation_materials, retention_policy

        with patch.object(investigation_materials, 'view', side_effect=AssertionError('unsolicited material scan')):
            status, _, raw = self.request('GET', '/api/storage')
            self.assertEqual(status, 200, raw)
            result = json.loads(raw)
        self.assertIsNone(result['investigation_id'])
        self.assertEqual(Path(result['state_dir']), self.state_dir)
        self.assertEqual(set(result['policies']), set(retention_policy.CATEGORIES))
        self.assertTrue(all(item == {'revision': 0, 'days': None} for item in result['policies'].values()))
        self.assertFalse(self.state_dir.exists())
        self.assertEqual(self.storage('materials')[0], 400)
        policy = dict(action='save_policy', category='reports', revision=0, days=30)
        self.assertEqual(self.request('POST', '/api/storage', policy, token=False, send_body=False)[0], 401)
        self.assertEqual(self.request('POST', '/api/storage', policy, origin=False, send_body=False)[0], 403)
        self.assertEqual(self.request('GET', '/api/storage', token=False)[0], 401)
        self.assertEqual(self.storage('save_policy', category='reports', revision=0, days=True)[0], 400)
        status, saved = self.storage('save_policy', category='reports', revision=0, days=30)
        self.assertEqual((status, saved), (200, {'revision': 1, 'days': 30}))
        self.assertEqual(self.storage('save_policy', category='reports', revision=0, days=2)[0], 409)
        _, _, raw = self.request('GET', '/api/storage')
        self.assertEqual(json.loads(raw)['policies']['case-inputs'], {'revision': 0, 'days': None})
        self.assertFalse((self.state_dir / 'investigations').exists())

    def test_gui_cleanup_uses_the_reviewed_report_and_can_resume_after_reopening(self):
        from unittest.mock import patch
        from src.techexpert import investigation_retention as retention, investigations

        selected, other = [investigations.create(self.state_dir, {'task': 'Private investigation'})['investigation_id']
                           for _ in range(2)]
        self.server.investigation_id = selected
        status, materials = self.storage('materials', category='reports')
        self.assertEqual(status, 200, materials)
        self.assertEqual((materials['investigation_id'], materials['head_revision']), (selected, 1))
        self.assertEqual(materials['categories']['reports']['files'], 2)
        self.assertNotIn(other, json.dumps(materials))
        self.assertEqual(self.storage('preview', category='reports', revision=1, use_policy=True)[1]['status'],
                         'retained_by_policy')
        status, reviewed = self.storage('preview', category='reports', revision=1, use_policy=False)
        self.assertEqual(status, 200, reviewed)
        self.assertEqual(reviewed['file_count'], 4)
        self.assertGreater(reviewed['logical_bytes'], 0)
        digest = reviewed['plan_sha256']
        flush = {'action': 'apply', 'plan_sha256': digest}
        self.assertEqual(self.request('POST', '/api/storage', flush, origin=False, send_body=False)[0], 403)
        self.assertEqual(self.storage('apply', plan_sha256='0'*64)[0], 409)
        self.assertEqual(investigations.load(self.state_dir, selected)['revision'], 1)

        with patch.object(retention, '_remove_file', side_effect=OSError('disposal interrupted')):
            self.assertEqual(self.storage('apply', plan_sha256=digest)[0], 400)
        self.assertEqual(self.storage('materials')[1]['status'], 'cleanup_pending')
        server, _ = self.start_server(investigation_id=selected)
        self.server, self.origin = server, server.origin
        self.assertEqual(self.storage('apply', plan_sha256=digest)[0], 409)
        self.assertIsNone(json.loads(self.request('GET', '/api/context')[2]))
        status, resumed = self.storage('preview', category='reports', revision=1, use_policy=False)
        self.assertEqual((status, resumed['status'], resumed['plan_sha256']), (200, 'ready', digest))
        self.assertTrue(resumed['resuming'])
        status, removed = self.storage('apply', plan_sha256=digest)
        self.assertEqual((status, removed['status'], removed['logical_bytes_removed']),
                         (200, 'removed', reviewed['logical_bytes']))
        self.assertEqual(self.storage('materials')[1]['status'], 'removed')
        self.assertEqual(investigations.load(self.state_dir, other)['revision'], 1)

    def test_gui_cleanup_fences_changed_revision_and_out_of_scope_material(self):
        from src.techexpert import investigations, operation_state as fs, storage

        selected = investigations.create(self.state_dir, {'task': 'Private investigation'})['investigation_id']
        self.server.investigation_id = selected
        manifest = storage.ROOT / 'examples/sc01/case.json'
        attached, unrelated = [storage.investigate(manifest, self.state_dir)['case_id'] for _ in range(2)]
        investigations.revise(self.state_dir, selected, {'attachments': [dict(id='A-1', kind='case', target_id=attached)]},
                             expected_revision=1)
        status, copies = self.storage('materials', category='copies')
        self.assertEqual(status, 200, copies)
        self.assertEqual([row['product_id'] for row in copies['entries']], [attached])
        row = dict(copies['entries'][0])
        cursor = row.pop('cleanup_selection', None)
        if not cursor:  # The underlying raw-snapshot cleanup is Windows-specific.
            import os
            self.assertNotEqual(os.name, 'nt')
        else:
            forged = dict(cursor, row_sha256=fs.digest(dict(row, product_id=unrelated)))
            self.assertEqual(self.storage('preview', **forged, use_policy=False)[0], 409)
        status, report = self.storage('preview', category='reports', revision=2, use_policy=False)
        self.assertEqual(status, 200, report)
        investigations.revise(self.state_dir, selected, {'time_mode': 'past'}, expected_revision=2)
        self.assertEqual(self.storage('materials', category='copies', revision=2, offset=0)[0], 409)
        status, _ = self.storage('apply', plan_sha256=report['plan_sha256'])
        self.assertEqual(status, 409)
        self.assertTrue((self.state_dir / 'cases' / unrelated / 'sources' / 's1.bin').is_file())
        self.assertEqual(investigations.load(self.state_dir, selected)['revision'], 3)
        if cursor:
            status, copies = self.storage('materials', category='copies')
            self.assertEqual(status, 200, copies)
            status, reviewed = self.storage('preview', **copies['entries'][0]['cleanup_selection'], use_policy=False)
            self.assertEqual(status, 200, reviewed)
            self.assertTrue(reviewed['impact']['case_reverification_lost'])
            self.assertEqual({row['investigation_id'] for row in reviewed['impact']['investigations']}, {selected})
            status, removed = self.storage('apply', plan_sha256=reviewed['plan_sha256'])
            self.assertEqual((status, removed['status']), (200, 'removed'))
            self.assertFalse((self.state_dir / 'cases' / attached / 'sources' / 's1.bin').exists())
            self.assertTrue((self.state_dir / 'cases' / unrelated / 'sources' / 's1.bin').is_file())
            self.assertEqual(json.loads(self.request('GET', '/api/context')[2])['revision'], 3)

    def test_report_preview_blocks_on_damaged_related_operation_with_a_json_error(self):
        import hashlib
        from src.techexpert import investigation_retention, investigations, operation_state as fs

        selected = investigations.create(self.state_dir, {'task': 'Private investigation'})['investigation_id']
        self.server.investigation_id = selected
        key = 'damaged-operation-state'
        run_id = hashlib.sha256(key.encode()).hexdigest()
        folder = fs.private(self.state_dir / 'operations' / run_id)
        request = dict(operation_key=key, operation='investigation.sources', arguments=dict(investigation_id=selected, revision=1))
        sealed = dict(schema_version=1, request=request)
        fs.write(folder / 'plan.json', sealed)
        fs.write(folder / 'plan-receipt.json', dict(sha256=fs.digest(sealed)))
        for damaged in ([], dict(run_id=run_id, status=['succeeded'], stop_verified=True)):
            with self.subTest(damaged=damaged):
                fs.write(folder / 'status.json', damaged)
                status, body = self.storage('preview', category='reports', revision=1, use_policy=False)
                self.assertEqual(status, 400)
                self.assertIn('related operation', body['error'])
        fs.write(folder / 'plan-receipt.json', [])
        status, body = self.storage('preview', category='reports', revision=1, use_policy=False)
        self.assertEqual(status, 400)
        self.assertIn('saved operation relationship cannot be verified', body['error'])
        self.assertIsNone(investigation_retention.status(self.state_dir, selected))
        self.assertEqual(investigations.load(self.state_dir, selected)['revision'], 1)

    def test_lost_private_template_head_does_not_block_retained_gui_context(self):
        from src.techexpert.incident_templates import save_custom
        from src.techexpert.investigations import create,load
        first=save_custom(self.state_dir,dict(id='USR-lost',base_template_id='TPL-00',base_template_revision=1,
                          title='Retained'),expected_revision=0)
        case=create(self.state_dir,dict(task='Task',template_id='USR-lost',template_revision=1))
        self.server.investigation_id=case['investigation_id']
        head=self.state_dir/'custom-templates'/'USR-lost'/'head.json';head.unlink()
        status,_,raw=self.request('GET','/api/templates')
        self.assertEqual(status,200,'An unavailable private catalogue blocked the whole GUI')
        book=json.loads(raw)
        self.assertEqual(book['private_catalogue']['status'],'unavailable')
        self.assertEqual(book['private_catalogue']['error_type'],'FileNotFoundError')
        self.assertEqual(len(book['templates']),11)
        status,_,raw=self.request('GET','/api/context')
        self.assertEqual(status,200);self.assertEqual(json.loads(raw)['template_title'],'Retained')
        status,_,raw=self.request('POST','/api/profile',self.profile)
        self.assertEqual(status,200,raw)
        status,_,raw=self.request('POST','/api/context',dict(expected_revision=1,profile_revision=json.loads(raw)['revision']))
        self.assertEqual(status,200);self.assertEqual(json.loads(raw)['template_revision'],1)
        self.assertEqual(load(self.state_dir,case['investigation_id'])['template'],first['template'])
        self.assertFalse(head.exists(),'GUI reconstructed private template history')

    def test_unrelated_corrupt_private_template_does_not_block_initial_setup(self):
        from src.techexpert.incident_templates import save_custom
        save_custom(self.state_dir,dict(id='USR-bad',base_template_id='TPL-00',base_template_revision=1,title='Bad'),expected_revision=0)
        head=self.state_dir/'custom-templates'/'USR-bad'/'head.json';original=b'not json';head.write_bytes(original)
        status,_,raw=self.request('GET','/api/templates')
        self.assertEqual(status,200)
        book=json.loads(raw);self.assertEqual(book['private_catalogue']['status'],'unavailable')
        self.assertEqual(len(book['templates']),11);self.assertEqual(head.read_bytes(),original)
        self.assertEqual(self.request('GET','/api/profile')[0],200)

    def test_private_templates_are_visible_only_in_the_selected_local_state(self):
        from src.techexpert.incident_templates import save_custom
        save_custom(self.state_dir,dict(id='USR-local',base_template_id='TPL-00',base_template_revision=1,
                    title='<script>window.unsafe=1</script>',questions=['Дополнительный вопрос?']),expected_revision=0)
        self.assertEqual(self.request('GET','/api/templates',token=False)[0],401)
        status,_,raw=self.request('GET','/api/templates')
        self.assertEqual(status,200)
        found=next((t for t in json.loads(raw)['templates'] if t['id']=='USR-local'),None)
        self.assertIsNotNone(found,'The GUI does not expose the selected private template catalogue')
        self.assertEqual(found['title'],'<script>window.unsafe=1</script>')
        self.assertFalse((self.state_dir/'cases').exists());self.assertFalse((self.state_dir/'artifacts').exists())

    def test_gui_saves_sources_and_leaves_incident_questions_to_the_chat(self):
        from src.techexpert.incident_templates import save_custom
        from src.techexpert.investigations import create,load
        first=save_custom(self.state_dir,dict(id='USR-local',base_template_id='TPL-00',base_template_revision=1,
                          title='First'),expected_revision=0)
        case=create(self.state_dir,dict(task='Task',template_id='USR-local',template_revision=1,time_mode='past',scale='one'))
        self.server.investigation_id=case['investigation_id']
        save_custom(self.state_dir,dict(id='USR-local',title='Second'),expected_revision=1)
        status,_,raw=self.request('GET','/api/context');context=json.loads(raw)
        self.assertEqual(status,200);self.assertEqual(context.get('template_revision'),1)
        self.assertEqual(context.get('template_title'),'First')
        status,_,raw=self.request('GET','/');self.assertEqual(status,200)
        for field in ('incident-template','incident-time','incident-scale','incident-variant'):
            self.assertNotIn(('id="'+field+'"').encode(),raw)
        self.assertEqual(self.request('POST','/api/context',dict(expected_revision=1,template_revision=2))[0],400)
        self.assertEqual(self.request('POST','/api/context',dict(expected_revision=1,profile_revision=1))[0],400)
        status,_,raw=self.request('POST','/api/profile',self.profile)
        self.assertEqual(status,200,raw);saved=json.loads(raw)
        link=dict(expected_revision=1,profile_revision=saved['revision'])
        self.assertEqual(self.request('POST','/api/context',dict(link,time_mode='current'))[0],400)
        self.assertEqual(self.request('POST','/api/context',link)[0],200)
        current=load(self.state_dir,case['investigation_id'])
        self.assertEqual(current['template'],first['template'])
        self.assertEqual((current['time_mode'],current['scale']),('past','one'))
        self.assertEqual(current['profile_snapshot'],saved)
        self.assertEqual(load(self.state_dir,case['investigation_id'],revision=1),case)
        self.assertEqual(self.request('POST','/api/context',link)[0],400)

    def test_ras_invalid_types_are_rejected_before_any_connection(self):
        from unittest.mock import patch
        with patch('src.techexpert.profiles.discover_ras',side_effect=AssertionError('invalid request connected')):
            for key,value in [('endpoint',0),('executable',None),('cluster',False),('infobase',0),('docker_container',[])] :
                with self.subTest(key=key):
                    request=dict(endpoint='host.invalid:1545');request[key]=value
                    self.assertEqual(self.request('POST','/api/ras',request)[0],400)

    def test_matching_choices_compose_without_save_or_database_access(self):
        from test_registration_matches import profile
        from src.techexpert.profile_resources import effective_profile
        value=profile();body=dict(view=effective_profile(value),draft_profile=value)
        status,_,raw=self.request('POST','/api/profile-compose',body,headers={'If-Match':'"profile-0"'})
        self.assertEqual(status,200);found=json.loads(raw);gid=found['matches']['groups'][0]['id']
        body['registration_decisions']={gid:'separate'}
        status,_,raw=self.request('POST','/api/profile-compose',body,headers={'If-Match':'"profile-0"'})
        self.assertEqual(status,200);self.assertEqual(json.loads(raw)['matches']['groups'][0]['status'],'separate')
        body.pop('registration_decisions');body['base_merge']=dict(keep_id='a',remove_ids=['b'])
        status,_,raw=self.request('POST','/api/profile-compose',body,headers={'If-Match':'"profile-0"'})
        self.assertEqual(status,200);self.assertEqual([b['id'] for b in json.loads(raw)['profile']['bases']],['a']);self.assert_no_profile()

    def test_starter_location_is_a_passive_suggestion_and_requires_authorization(self):
        from unittest.mock import patch
        self.assertEqual(self.request('GET','/api/starter-location',token=False)[0],401)
        with patch('src.techexpert.discovery.read_snapshot',side_effect=AssertionError('GET read a starter list')):
            status,_,raw=self.request('GET','/api/starter-location')
        self.assertEqual(status,200);body=json.loads(raw)
        self.assertEqual(set(body), {'path', 'checked', 'discover_on_open'})
        self.assertFalse(body['checked'])
        self.assertFalse(body['discover_on_open'])
        self.assert_no_profile()

    def test_removing_the_current_connection_requires_its_revision_and_retains_case_snapshot(self):
        from src.techexpert import investigations, operation_state, profiles

        saved = profiles.save_profile(self.state_dir, self.profile)
        case = investigations.create(self.state_dir, dict(task='Check retained connection history'))
        route = '/api/catalogue-editor'
        request = dict(action='clear-current', profile_revision=saved['revision'],
                       profile_sha256=operation_state.digest(saved))
        self.assertEqual(self.request('POST', route, request, token=False)[0], 401)
        self.assertEqual(self.request('POST', route, dict(request, profile_sha256='0'*64))[0], 409)
        self.assertEqual(profiles.load_profile(self.state_dir), saved)
        status, _, raw = self.request('POST', route, request)
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw), dict(status='archived', replayed=False))
        self.assertIsNone(profiles.load_profile(self.state_dir))
        self.assertEqual(profiles.load_profile(self.state_dir, revision=saved['revision']), saved)
        self.assertEqual(investigations.load(self.state_dir, case['investigation_id'])['profile_snapshot'], saved)
        self.assertTrue(json.loads(self.request('POST', route, request)[2])['replayed'])
        replacement = profiles.save_profile(self.state_dir, self.profile, expected_revision=0)
        self.assertGreater(replacement['revision'], saved['revision'])
        self.assertEqual(self.request('POST', route, request)[0], 409)

    def test_catalogue_opens_exact_reference_without_changing_the_case_or_active_profile(self):
        from src.techexpert import investigations, profile_setup, profiles

        active = profiles.save_profile(self.state_dir, self.profile, expected_revision=0)
        case = investigations.create(self.state_dir, {'task': 'Исходный чат'})
        self.server.investigation_id = case['investigation_id']
        setup = profile_setup.inspect(self.state_dir, connection_id='new')
        named = dict(self.profile, name='Получатель')
        prepared = profile_setup.preview(self.state_dir, dict(selection=setup['selection'], edit=dict(view=named)))
        profile_setup.apply(self.state_dir, prepared['plan'], expected_sha256=prepared['plan_sha256'])
        route = '/api/profile-catalogue'
        self.assertEqual(self.request('GET', route, token=False)[0], 401)
        status, _, raw = self.request('GET', route)
        self.assertEqual(status, 200, raw)
        listing = json.loads(raw)
        self.assertEqual(listing['active_profile']['profile_revision'], active['revision'])
        self.assertEqual(listing['connections'][0]['name'], 'Получатель')
        reference = listing['connections'][0]['reference']
        status, _, raw = self.request('POST', route, dict(reference=reference))
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)['profile']['revision'], reference['profile_revision'])
        altered = dict(reference, profile_revision=active['revision'])
        self.assertEqual(self.request('POST', route, dict(reference=altered))[0], 400)
        observed = investigations.load(self.state_dir, case['investigation_id'])
        self.assertEqual(observed['revision'], case['revision'])
        self.assertEqual(observed['profile_snapshot'], active)
        self.assertEqual(profiles.load_profile(self.state_dir), active)

    def test_catalogue_editor_persists_starter_and_edit_at_exact_revisions_without_linking_case(self):
        from unittest.mock import patch
        from src.techexpert import discovery, investigations, profile_catalogue, profiles

        active = profiles.save_profile(self.state_dir, self.profile, expected_revision=0)
        case = investigations.create(self.state_dir, {'task': 'Проверить обмен'})
        self.server.investigation_id = case['investigation_id']
        path = Path(self.temp.name) / 'ibases.v8i'
        path.write_text('[Источник]\nConnect=Srvr="one";Ref="erp";\nID=a\n'
                        '[Источник]\nConnect=Srvr="two";Ref="erp";\nID=b\n', 'utf-8')
        route = '/api/catalogue-editor'

        def request(action, **data):
            status, _, raw = self.request('POST', route, dict(action=action, **data))
            return status, json.loads(raw)

        with patch.object(discovery, 'default_starter_path', return_value=path):
            status, opened = request('inspect', space_id=None, catalogue_revision=0, reference=None)
        self.assertEqual(status, 200, opened)
        self.assertEqual(len(opened['starter']['bases']), 2)
        base_id = opened['starter']['bases'][1]['id']
        selection = dict(starter_key=opened['starter_key'], base_id=base_id)
        path.unlink()
        status, card = request('select', **selection)
        self.assertEqual(status, 200, card)
        reference = card['reference']
        self.assertIn('two', card['editor']['view']['bases'][0]['connection'])
        self.assertFalse(card['replayed'])
        status, replay = request('select', **selection)
        self.assertEqual((status, replay['reference'], replay['replayed']), (200, reference, True))
        self.assertEqual(request('select', **dict(selection, base_id=opened['starter']['bases'][0]['id']))[0], 409)

        shown = dict(space_id=reference['space_id'], catalogue_revision=1, reference=reference)
        status, editor = request('inspect', **shown)
        self.assertEqual(status, 200, editor)
        view = dict(editor['editor']['view'], name='Приёмник')
        status, review = request('preview', selection=editor['selection'], edit=dict(view=view))
        self.assertEqual(status, 200, review)
        self.assertEqual(profile_catalogue.listing(self.state_dir)['catalogue_revision'], 1)
        self.assertEqual(request('save', plan=review['plan'], plan_sha256='0' * 64)[0], 400)
        status, revised = request('save', plan=review['plan'], plan_sha256=review['plan_sha256'])
        self.assertEqual(status, 200, revised)
        self.assertEqual(revised['reference']['connection_id'], reference['connection_id'])
        self.assertGreater(revised['reference']['profile_revision'], reference['profile_revision'])
        self.assertEqual(revised['editor']['view']['name'], 'Приёмник')
        self.assertEqual(request('inspect', **dict(shown, catalogue_revision=2))[0], 409)
        self.assertEqual(profile_catalogue.resolve(self.state_dir, reference)['name'], 'Источник')
        self.assertEqual(profiles.load_profile(self.state_dir), active)
        self.assertEqual(investigations.load(self.state_dir, case['investigation_id'])['revision'], case['revision'])

    def test_catalogue_can_bind_distinct_saved_connections_only_to_the_window_case(self):
        from src.techexpert import investigations, profile_catalogue, profile_setup, profiles

        active = profiles.save_profile(self.state_dir, self.profile)
        case = investigations.create(self.state_dir, {'task': 'Сравнить очереди обмена'})
        other = investigations.create(self.state_dir, {'task': 'Проверить время проведения'})
        self.server.investigation_id = case['investigation_id']
        for node in ('sender', 'receiver'):
            view = dict(self.profile, bases=[dict(id='erp', name='ERP', mode='server',
                                                connection=f'Srvr={node};Ref=erp')], sources=[])
            selection = profile_setup.inspect(self.state_dir, connection_id='new')['selection']
            review = profile_setup.preview(self.state_dir, dict(selection=selection, edit=dict(view=view)))
            profile_setup.apply(self.state_dir, review['plan'], expected_sha256=review['plan_sha256'])
        refs = [row['reference'] for row in profile_catalogue.listing(self.state_dir)['connections']]
        endpoint = '/api/profile-catalogue'
        status, _, raw = self.request('POST', endpoint, dict(action='bind-preview',
                                     expected_revision=case['revision'], references=refs))
        self.assertEqual(status, 200, raw)
        preview = json.loads(raw)
        request = dict(action='bind-apply', plan=preview['plan'], plan_sha256=preview['plan_sha256'])
        self.assertEqual(self.request('POST', endpoint, dict(request,
                         plan=dict(preview['plan'], investigation_id=other['investigation_id'])))[0], 400)
        status, _, raw = self.request('POST', endpoint, request)
        self.assertEqual(status, 200, raw)
        result = json.loads(raw)
        self.assertEqual(result['investigation_revision'], 2)
        self.assertEqual(len(result['connections']), 2)
        self.assertEqual(self.server.configuration_result, (result['profile_revision'], 2))
        status, _, raw = self.request('POST', endpoint, request)
        self.assertEqual((status, json.loads(raw)['replayed']), (200, True))
        status, _, raw = self.request('GET', '/api/context')
        self.assertEqual(status, 200, raw)
        self.assertEqual([row['reference'] for row in json.loads(raw)['named_connections']], refs)
        self.assertEqual(investigations.load(self.state_dir, other['investigation_id']), other)
        self.assertEqual(profiles.load_profile(self.state_dir), active)

    def test_first_window_reads_starter_once_and_selects_one_base_for_its_case(self):
        from time import monotonic, sleep
        from unittest.mock import patch
        from src.techexpert import discovery, investigations, profiles

        case = investigations.create(self.state_dir, {'task': 'Медленно записывается документ'})
        unrelated = profiles.save_profile(self.state_dir, self.profile, expected_revision=0)
        starter = Path(self.temp.name) / 'ibases.v8i'
        starter.write_text(''.join(
            f'[{"Бухгалтерия" if n in (84, 129) else "База " + str(n)}]\n'
            f'Connect=Srvr="one-c-{n}";Ref="acc";\nID=fixture-{n}\n'
            for n in range(130)
        ), encoding='utf-8-sig')
        self.stop_server(self.server, self.thread)
        with patch.object(discovery, 'default_starter_path', return_value=starter), \
             patch.object(discovery, 'inspect_starter', wraps=discovery.inspect_starter) as reads, \
             patch.object(discovery, 'inspect_ras', side_effect=AssertionError('startup contacted RAS')):
            self.server, self.thread = self.start_server(investigation_id=case['investigation_id'], first_starter=True)
            self.origin = self.server.origin
            route = '/api/first-starter'
            self.assertEqual(self.request('GET', route, token=False)[0], 401)
            deadline = monotonic() + 4
            while True:
                status, _, raw = self.request('GET', route)
                self.assertEqual(status, 200, raw)
                found = json.loads(raw)
                if found['status'] != 'checking' or monotonic() >= deadline:
                    break
                sleep(0.02)
            self.assertEqual(found['status'], 'available')
            self.assertEqual(len(found['bases']), 130)
            rows = [base for base in found['bases'] if base['name'] == 'Бухгалтерия']
            self.assertEqual(len(rows), 2)
            base = next(row for row in rows if 'one-c-129;' in row['connection'])
            self.assertEqual(json.loads(self.request('GET', route)[2]), found)
            self.assertEqual(investigations.load(self.state_dir, case['investigation_id'])['revision'], case['revision'])
            payload = dict(base_id=base['id'], expected_investigation_revision=case['revision'])
            self.assertEqual(self.request('POST', route, payload)[0], 428)
            bad = dict(payload, expected_investigation_revision=case['revision'] + 1)
            headers = {'If-Match': '"profile-0"'}
            self.assertEqual(self.request('POST', route, bad, headers=headers)[0], 409)
            status, _, raw = self.request('POST', route, payload, headers=headers)
            self.assertEqual(status, 200, raw)
            saved = json.loads(raw)
            self.assertEqual(saved['status'], 'saved')
            self.assertEqual(saved['editor_view']['bases'], [base])
            self.assertEqual(json.loads(self.request('POST', route, payload, headers=headers)[2]), saved)
            self.assertEqual(reads.call_count, 1)
        revised = investigations.load(self.state_dir, case['investigation_id'])
        self.assertEqual(revised['revision'], case['revision'] + 1)
        self.assertEqual(revised['profile_snapshot']['revision'], saved['profile_revision'])
        self.assertEqual(self.server.configuration_result, (saved['profile_revision'], revised['revision']))
        self.assertEqual(revised['profile_snapshot']['bases'][0]['registrations'][0]['entry_id'], 'fixture-129')
        self.assertEqual(profiles.load_profile(self.state_dir), unrelated)

    def test_detailed_starter_registration_reaches_saved_graph_only_on_explicit_save(self):
        starter=Path(self.temp.name)/'ibases.v8i';entry='11111111-1111-1111-1111-111111111111'
        starter.write_text('[Accounting]\nConnect=File="C:\\Data\\Accounting";\nID='+entry+'\n',encoding='utf-8-sig')
        status,_,raw=self.request('POST','/api/starter',dict(path=str(starter),include_registrations=True))
        self.assertEqual(status,200);found=json.loads(raw);self.assert_no_profile()
        value=dict(schema_version=1,name='Imported',bases=found['bases'],sources=[])
        status,_,raw=self.request('POST','/api/profile-compose',dict(view=value,base_registrations=found['registrations']),headers={'If-Match':'"profile-0"'})
        self.assertEqual(status,200);prepared=json.loads(raw);self.assert_no_profile()
        self.assertEqual(prepared['profile']['bases'][0]['registrations'][0]['entry_id'],entry)
        self.assertEqual(self.request('POST','/api/profile',prepared['profile'],headers={'If-Match':'"profile-0"'})[0],200)
        status,_,raw=self.request('GET','/api/profile');saved=json.loads(raw)
        self.assertEqual(saved['bases'][0]['mode_origin']['origin'],'starter_connect_file')
        self.assertFalse((self.state_dir/'artifacts').exists());self.assertFalse((self.state_dir/'cases').exists())

    def test_preflight_legacy_os_with_omitted_settings_defaults_returns_a_response(self):
        value=dict(schema_version=1,name='Legacy',bases=[dict(id='a',name='File',mode='file',connection='//file.invalid/main')],sources=[dict(id='os',type='os',path='',host='',base_ids=['a'],settings={})])
        status,_,raw=self.request('POST','/api/check',value)
        self.assertEqual(status,200);self.assertEqual(json.loads(raw)['sources'][0]['status'],'local_collector_available')
        self.assertFalse(self.state_dir.exists())

    def test_shared_profile_editor_is_protected_and_configuration_only(self):
        from test_profile_resources import graph
        from src.techexpert.profiles import save_profile,load_profile
        value=save_profile(self.state_dir,graph(),expected_revision=0)
        self.assertEqual(self.request('POST', '/api/profile-editor', {'profile': value}, token=False, send_body=False)[0],401)
        self.assertEqual(self.request('POST', '/api/profile-editor', {'profile': value}, origin=False, send_body=False)[0],403)
        status,_,raw=self.request('POST','/api/profile-editor',{'profile':value})
        self.assertEqual(status,200);opened=json.loads(raw)
        self.assertEqual(opened['view']['sources'][0]['host'],'db.internal')
        self.assertEqual(opened['connection_bindings']['sql-a'],opened['connection_bindings']['sql-b'])
        self.assertEqual(load_profile(self.state_dir),value)
        self.assertFalse((self.state_dir/'artifacts').exists())

    def test_shared_compose_previews_all_affected_bases_before_an_explicit_save(self):
        from test_profile_resources import graph
        from src.techexpert.profiles import save_profile,load_profile
        from src.techexpert.profile_resources import effective_profile
        value=save_profile(self.state_dir,graph(),expected_revision=0)
        body=dict(view=effective_profile(value),draft_profile=value,connection_edits={'sql':dict(address='replacement')})
        status,_,raw=self.request('POST','/api/profile-compose',body,headers={'If-Match':'"profile-1"'})
        self.assertEqual(status,200);prepared=json.loads(raw)
        self.assertFalse(prepared['saved']);self.assertEqual(prepared['impact']['affected_base_ids'],['a','b'])
        self.assertEqual(load_profile(self.state_dir),value)
        self.assertFalse((self.state_dir/'profiles/2.json').exists())
        self.assertEqual(self.request('POST','/api/profile',prepared['profile'],headers={'If-Match':'"profile-1"'})[0],200)
        self.assertEqual(load_profile(self.state_dir)['schema_version'],2)
        self.assertEqual(load_profile(self.state_dir)['connections'][1]['address'],'replacement')

    def test_shared_compose_rejects_missing_and_stale_profile_revisions(self):
        from test_profile_resources import graph
        from src.techexpert.profiles import save_profile,load_profile
        from src.techexpert.profile_resources import effective_profile
        value=save_profile(self.state_dir,graph(),expected_revision=0);body=dict(view=effective_profile(value))
        self.assertEqual(self.request('POST','/api/profile-compose',body)[0],428)
        second=save_profile(self.state_dir,dict(value,name='Different environment'),expected_revision=1)
        self.assertEqual(self.request('POST','/api/profile-compose',body,headers={'If-Match':'"profile-1"'})[0],409)
        self.assertEqual(load_profile(self.state_dir),second)

    def test_readiness_is_protected_read_only_and_has_separate_demo_action(self):
        self.assertEqual(self.request('GET','/api/readiness',token=False)[0],401)
        status,_,body=self.request('GET','/api/readiness');self.assertEqual(status,200)
        report=json.loads(body);self.assertTrue(report['capabilities']['run_synthetic_demo'])
        self.assertFalse(self.state_dir.exists())
        self.assertEqual(self.request('GET','/api/demo')[0],404)
        self.assertEqual(self.request('POST', '/api/demo', {}, token=False, send_body=False)[0],401)
        self.assertEqual(self.request('POST', '/api/demo', {}, origin=False, send_body=False)[0],403)
        self.assertEqual(self.request('POST','/api/demo',{'path':'//private/source'})[0],400)
        self.assertFalse(self.state_dir.exists())

    def test_explicit_gui_demo_is_synthetic_reused_and_keeps_case_profile(self):
        from src.techexpert import readiness
        from src.techexpert.investigations import create,load
        from src.techexpert.profiles import save_profile,load_profile
        original=save_profile(self.state_dir,self.profile)
        case=create(self.state_dir,dict(task='Existing SC01',template_id='TPL-02',time_mode='past',scale='background'))
        self.server.investigation_id=case['investigation_id']

        with patch.object(readiness, 'check', wraps=readiness.check) as verify_bundle:
            status, _, body = self.request('POST', '/api/demo', {}, timeout=30)
        verify_bundle.assert_called_once_with(self.state_dir, root=readiness.ROOT)
        self.assertEqual(status, 200)
        result=json.loads(body);self.assertEqual(result['origin'],'synthetic')
        self.assertEqual(result['durations_seconds']['execution'],2460)
        with patch.object(readiness, 'check', wraps=readiness.check) as verify_bundle:
            status, _, body = self.request('POST', '/api/demo', {}, timeout=30)
        verify_bundle.assert_not_called()
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['case_id'], result['case_id'])
        status, _, body = self.request('GET', '/api/readiness', timeout=30)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['demonstration']['case_id'], result['case_id'])
        self.assertEqual(load_profile(self.state_dir),original)
        self.assertEqual(load(self.state_dir,case['investigation_id'])['revision'],case['revision'])
        broken=self.state_dir/'cases'/result['case_id']/'sources/s1.bin';broken.write_bytes(b'changed')
        self.assertEqual(self.request('POST','/api/demo',{})[0],400)
        self.assertEqual(len(list((self.state_dir/'cases').iterdir())),1)

    def test_gui_shows_readiness_without_requiring_a_profile(self):
        status,_,body=self.request('GET','/');self.assertEqual(status,200)
        html=body.decode('utf-8')
        self.assertTrue('id="readiness-panel"' in html,'readiness view is missing')
        self.assertTrue('id="run-demo"' in html,'separate safe demo action is missing')

    def test_stale_gui_does_not_remove_a_source_added_by_the_cli_writer(self):
        from src.techexpert.profiles import save_profile,load_profile
        first=save_profile(self.state_dir,self.profile)
        self.request('GET','/api/profile')
        changed=json.loads(json.dumps(self.profile));changed['sources'].append(dict(id='fresh-code',type='source',path='D:/fresh-code',host='',base_ids=['file-1']))
        fresh=save_profile(self.state_dir,changed,expected_revision=first['revision'])
        status,_,body=self.request('POST','/api/profile',self.profile,headers={'If-Match':'"profile-'+str(first['revision'])+'"'})
        self.assertEqual(status,409,'stale GUI replaced the fresh CLI source configuration')
        self.assertEqual(load_profile(self.state_dir)['revision'],fresh['revision'])
        self.assertTrue(any(x['id']=='fresh-code' for x in load_profile(self.state_dir)['sources']))

    def test_pinned_gui_saves_changes_for_the_case_without_replacing_current_profile(self):
        from src.techexpert.profiles import save_profile,load_profile
        from src.techexpert.investigations import create,load
        first=save_profile(self.state_dir,self.profile)
        doc=create(self.state_dir,dict(task='Pinned A',template_id='TPL-02',time_mode='past',scale='background'))
        self.server.investigation_id=doc['investigation_id']
        other=json.loads(json.dumps(self.profile));other['name']='Other environment'
        fresh=save_profile(self.state_dir,other,expected_revision=first['revision'])
        current_file = self.state_dir / 'profiles/current.json'
        current_bytes = current_file.read_bytes()
        _, headers, body = self.request('GET', '/api/profile')
        view = json.loads(body)
        self.assertEqual(view, first)
        view['sources'][0]['path'] = str(self.state_dir.parent / 'independent diagnostic journal')
        tag = {'If-Match': headers['ETag']}
        status, _, raw = self.request('POST', '/api/profile-compose', {'view': view}, headers=tag)
        self.assertEqual(status, 200, raw)
        self.assertEqual(current_file.read_bytes(), current_bytes)
        self.assertFalse((self.state_dir / 'profiles/3.json').exists())

        status, _, raw = self.request('POST', '/api/profile', json.loads(raw)['profile'], headers=tag)
        self.assertEqual(status, 200, raw)
        saved = json.loads(raw)
        self.assertEqual(saved['revision'], 3)
        self.assertEqual(load(self.state_dir, doc['investigation_id']), doc)
        status, _, raw = self.request('POST', '/api/context', dict(expected_revision=1, profile_revision=3))
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)['profile_revision'], 3)
        self.assertEqual(load(self.state_dir, doc['investigation_id'])['profile_snapshot'], saved)
        self.assertEqual(load(self.state_dir, doc['investigation_id'], revision=1), doc)
        self.assertEqual(current_file.read_bytes(), current_bytes)
        self.assertEqual(load_profile(self.state_dir), fresh)
        self.assertEqual(self.request('POST', '/api/profile', self.profile, headers=tag)[0], 409)

        next_default = save_profile(self.state_dir, other, expected_revision=fresh['revision'])
        self.assertEqual(next_default['revision'], 4)
        self.assertEqual(json.loads((self.state_dir / 'profiles/3.json').read_bytes()), saved)

    def test_unconfigured_pinned_gui_saves_for_the_case_without_adopting_a_later_profile(self):
        from src.techexpert.profiles import save_profile,load_profile
        from src.techexpert.investigations import create,load
        doc=create(self.state_dir,dict(task='Initially unconfigured',template_id='TPL-02',time_mode='past',scale='background'))
        self.server.investigation_id = doc['investigation_id']
        fresh = save_profile(self.state_dir, dict(self.profile, name='Other environment'))
        self.assertIsNone(json.loads(self.request('GET','/api/profile')[2]))
        status, _, raw = self.request('POST', '/api/profile', self.profile, headers={'If-Match': '"profile-0"'})
        self.assertEqual(status, 200, raw)
        saved = json.loads(raw)
        status, _, raw = self.request('POST', '/api/context', dict(expected_revision=1, profile_revision=saved['revision']))
        self.assertEqual(status, 200, raw)
        self.assertEqual(load(self.state_dir, doc['investigation_id'])['profile_snapshot'], saved)
        self.assertEqual(load_profile(self.state_dir), fresh)

    def test_pending_profile_cannot_replace_a_concurrently_rebound_case(self):
        from src.techexpert.investigations import create, load, revise
        from src.techexpert.profiles import save_profile

        other = save_profile(self.state_dir, dict(self.profile, name='Reviewed in chat'))
        save_profile(self.state_dir, self.profile, expected_revision=other['revision'])
        doc = create(self.state_dir, {'task': 'Check pinned source configuration'})
        iid = self.server.investigation_id = doc['investigation_id']
        self.request('GET', '/api/profile')
        status, _, raw = self.request('POST', '/api/profile', dict(self.profile, name='Pending from wizard'))
        self.assertEqual(status, 200, raw)
        pending = json.loads(raw)['revision']

        # Another agent explicitly pins an older, different profile while the wizard is open.
        changed = revise(self.state_dir, iid, {'profile_revision': other['revision']}, expected_revision=1)
        status, _, raw = self.request('POST', '/api/context', dict(expected_revision=changed['revision'], profile_revision=pending))
        self.assertEqual(status, 400, raw)
        self.assertIn('profile', json.loads(raw)['error'])
        self.assertEqual(load(self.state_dir, iid), changed)

    def test_profile_etag_is_returned_and_updates_only_after_a_successful_save(self):
        status,headers,_=self.request('GET','/api/profile');self.assertEqual(status,200)
        self.assertEqual(headers.get('ETag'),'"profile-0"')
        status,headers,body=self.request('POST','/api/profile',self.profile)
        self.assertEqual(status,200);self.assertEqual(headers.get('ETag'),'"profile-'+str(json.loads(body)['revision'])+'"')

    def test_profile_write_requires_one_explicit_loaded_revision(self):
        status,_,_=self.request('POST','/api/profile',self.profile,profile_tag=False)
        self.assertEqual(status,428)
        for value in ('*','profile-0','"profile-01"','"profile-0", "profile-1"'):
            with self.subTest(value=value):
                self.assertEqual(self.request('POST','/api/profile',self.profile,headers={'If-Match':value})[0],400)
        self.assert_no_profile()
    def test_selected_investigation_loads_its_pinned_profile_instead_of_global_current(self):
        from src.techexpert.investigations import create
        from src.techexpert.profiles import save_profile
        a=save_profile(self.state_dir,dict(schema_version=1,name='A',bases=[dict(id='a',name='IB A',mode='file',connection='D:/A')],sources=[]))
        doc=create(self.state_dir,dict(task='Case A',template_id='TPL-02',time_mode='past',scale='background'))
        self.server.investigation_id=doc['investigation_id']
        save_profile(self.state_dir,dict(schema_version=1,name='B',bases=[dict(id='b',name='IB B',mode='file',connection='D:/B')],sources=[]))
        status,_,body=self.request('GET','/api/profile');self.assertEqual(status,200)
        self.assertEqual(json.loads(body)['name'],'A')
        self.assertEqual(json.loads(body)['revision'],a['revision'])
        self.server.investigation_id=None
        self.assertEqual(json.loads(self.request('GET','/api/profile')[2])['name'],'B')

    def test_unconfigured_investigation_does_not_inherit_a_later_unrelated_profile(self):
        from src.techexpert.investigations import create
        from src.techexpert.profiles import save_profile
        doc=create(self.state_dir,dict(task='Unconfigured case',template_id='TPL-02',time_mode='past',scale='background'))
        self.server.investigation_id=doc['investigation_id']
        save_profile(self.state_dir,dict(schema_version=1,name='Other',bases=[dict(id='other',name='Other',mode='file',connection='D:/Other')],sources=[]))
        self.assertIsNone(json.loads(self.request('GET','/api/profile')[2]))

    def test_source_help_requires_auth_and_includes_offline_preparation(self):
        self.assertEqual(self.request('GET','/api/source-help',token=False)[0],401)
        status,_,body=self.request('GET','/api/source-help');self.assertEqual(status,200)
        value=json.loads(body)
        self.assertIn('1Cv8.lgf',value['sources']['jr']['expected_format'])
        self.assertTrue(value['sources']['tj']['windows_steps'])
        self.assertFalse(self.state_dir.exists())

    def test_source_export_help_is_available_without_starting_export_or_saving_profile(self):
        from unittest.mock import patch
        with patch('src.techexpert.source_export.prepare') as prepare,patch('src.techexpert.windows_native.run') as launch:
            status,_,body=self.request('GET','/')
            self.assertEqual(status,200);self.assertTrue(b'id="source-export-help"' in body,'source preparation route is missing')
            self.assertTrue('Помочь получить исходники' in body.decode('utf-8'))
            status,_,body=self.request('GET','/api/source-help');self.assertEqual(status,200)
            self.assertTrue(json.loads(body)['sources']['source']['export_help']['request_in_chat'])
            prepare.assert_not_called();launch.assert_not_called();self.assertFalse(self.state_dir.exists())

    def test_investigation_profile_link_requires_auth_and_only_updates_selected_investigation(self):
        from src.techexpert.investigations import create,load
        investigation=create(self.state_dir,dict(task='Загрузка медленная',template_id='TPL-02',time_mode='past',scale='background'))
        self.server.investigation_id=investigation['investigation_id']
        self.assertEqual(self.request('GET','/api/context',token=False)[0],401)
        status,_,body=self.request('GET','/api/context');self.assertEqual(status,200)
        context=json.loads(body);self.assertEqual(context['task'],investigation['task'])
        self.assertEqual(self.request('GET','/api/templates',token=False)[0],401)
        status,_,body=self.request('GET','/api/templates');self.assertEqual(status,200)
        self.assertEqual(len(json.loads(body)['templates']),11)
        status,_,raw=self.request('POST','/api/profile',self.profile)
        self.assertEqual(status,200,raw)
        body=dict(expected_revision=1,profile_revision=json.loads(raw)['revision'])
        self.assertEqual(self.request('POST', '/api/context', body, origin=False, send_body=False)[0],403)
        self.assertEqual(self.request('POST','/api/context',dict(body,investigation_id='other'))[0],400)
        status,_,result=self.request('POST','/api/context',body);self.assertEqual(status,200,result)
        self.assertEqual(json.loads(result)['revision'],2)
        self.assertEqual(load(self.state_dir,investigation['investigation_id'])['task'],investigation['task'])
        self.assertEqual(self.request('POST','/api/context',body)[0],400)
        self.assertFalse((self.state_dir/'artifacts').exists())

    def test_new_checks_require_auth_and_local_preflight_has_no_side_effects(self):
        status,_,_=self.request('POST', '/api/check', self.profile, token=False, send_body=False)
        self.assertEqual(status,401)
        status,_,body=self.request('POST','/api/check',self.profile)
        self.assertEqual(status,200)
        result=json.loads(body)
        self.assertFalse(result['connected'])
        self.assertFalse(result['collection_started'])
        self.assertFalse(self.state_dir.exists())
        status,_,_=self.request('POST','/api/ras',{'endpoint':'localhost:1545','executable':'cmd.exe'})
        self.assertEqual(status,400)

    def test_manual_base_selector_contains_file_server_unknown(self):
        class SelectParser(HTMLParser):
            active = False
            values = None
            def handle_starttag(self, tag, attrs):
                attrs = dict(attrs)
                if tag == 'select':
                    self.active = attrs.get('id') == 'manual-mode'
                elif tag == 'option' and self.active:
                    self.values.append(attrs.get('value'))
            def handle_endtag(self, tag):
                if tag == 'select':
                    self.active = False
        status, _, body = self.request('GET', '/', token=False, origin=False)
        self.assertEqual(status, 200)
        parser = SelectParser()
        parser.values = []
        parser.feed(body.decode('utf-8'))
        self.assertCountEqual(parser.values, ['file', 'server', 'unknown'])

    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.gui'),
                             'The local init HTTP boundary is not implemented yet')
        self.gui = importlib.import_module('src.techexpert.gui')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state_dir = Path(self.temp.name) / 'state'
        self.server, self.thread = self.start_server()
        self.origin = self.server.origin
        self.profile = {
            'schema_version': 1, 'name': 'Local test',
            'bases': [{'id': 'file-1', 'name': 'Accounting', 'mode': 'file',
                       'connection': str(Path(self.temp.name) / 'Accounting')}],
            'sources': [{'id': 'tj-1', 'type': 'tj', 'path': str(Path(self.temp.name) / 'logs'),
                         'host': '', 'base_ids': ['file-1']}],
        }

    def start_server(self, **settings):
        server = self.gui.create_server(self.state_dir, **settings)
        server.daemon_threads = False
        server.block_on_close = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.stop_server, server, thread)
        return server, thread

    def stop_server(self, server, thread):
        server.shutdown()
        thread.join(timeout=45)
        self.assertFalse(thread.is_alive(), 'Request handlers must finish before the test state is removed')

    def request(self, method, route, body=None, *, token=True, origin=True, headers=None, profile_tag=True,
                send_body=True, timeout=3):
        options = {'Origin': self.origin} if origin else {}
        if profile_tag and method=='POST' and route=='/api/profile':options['If-Match']=getattr(self,'profile_etag','"profile-0"')
        if token:
            options['Authorization'] = 'Bearer ' + self.server.token
        if body is not None:
            options['Content-Type'] = 'application/json'
            if not isinstance(body, (str, bytes)):
                body = json.dumps(body).encode('utf-8')
        options.update(headers or {})
        if not send_body:
            # Exercise early rejection with a declared body and wait for the response headers.
            options.update({'Expect': '100-continue', 'Content-Length': str(len(body))})
            body = None
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=timeout)
        try:
            connection.request(method, route, body=body, headers=options)
            response = connection.getresponse()
            response_headers=dict(response.getheaders());raw=response.read()
            if route=='/api/profile' and response.status==200 and 'ETag' in response_headers:self.profile_etag=response_headers['ETag']
            return response.status,response_headers,raw
        finally:
            connection.close()

    def test_native_picker_requires_desktop_click_and_never_opens_a_supplied_path(self):
        from src.techexpert import windows_path_picker

        route = '/api/pick-path'
        request = {'kind': 'starter'}
        with patch.object(windows_path_picker, 'choose', return_value={'status': 'cancelled'}) as choose:
            self.assertEqual(self.request('POST', route, request)[0], 403)
            self.server.path_picker_enabled = True
            self.assertEqual(self.request('GET', route)[0], 404)
            self.assertEqual(self.request('POST', route, request, token=False)[0], 401)
            self.assertEqual(self.request('POST', route, request, origin=False)[0], 403)
            self.assertEqual(self.request('POST', route, dict(request, path='supplied'))[0], 400)
            self.assertEqual(self.request('POST', route, {'kind': 'other'})[0], 400)
            with self.server.path_picker_lock:
                self.assertEqual(self.request('POST', route, request)[0], 409)
            choose.assert_not_called()
            self.assertEqual(json.loads(self.request('POST', route, request)[2]), {'status': 'cancelled'})
            choose.assert_called_once_with('starter', self.server.stop_requested)
        self.assert_no_profile()

    def assert_no_profile(self):
        status, _, body = self.request('GET', '/api/profile')
        self.assertEqual(status, 200)
        self.assertIsNone(json.loads(body))

    def test_loopback_and_page_do_not_expose_token(self):
        self.assertEqual(self.server.server_address[0], '127.0.0.1')
        status, headers, body = self.request('GET', '/', token=False, origin=False)
        self.assertEqual(status, 200)
        self.assertNotIn(self.server.token.encode(), body)
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        self.assertEqual(headers['Referrer-Policy'], 'no-referrer')
        self.assertIn('no-store', headers['Cache-Control'])

    def test_portal_shares_case_context_and_finds_bundled_knowledge(self):
        from src.techexpert import investigations

        case = investigations.create(self.state_dir, dict(task='Открытие карточки'))
        self.server, _ = self.start_server(investigation_id=case['investigation_id'])
        self.origin = self.server.origin
        status, _, page = self.request('GET', '/', token=False)
        self.assertEqual(status, 200)
        for label in ('Мои базы', 'Замеры', 'База знаний'):
            self.assertIn(label.encode(), page)
        status, _, raw = self.request('GET', '/api/observation-settings')
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw)['run']['investigation_id'], case['investigation_id'])
        self.assertEqual(self.request('GET', '/api/knowledge', token=False)[0], 401)
        _, _, raw = self.request('GET', '/api/knowledge')
        self.assertEqual(json.loads(raw)['mode'], 'bundled')
        _, _, raw = self.request('POST', '/api/knowledge/search', {'query':'SC01-LIFECYCLE'})
        result = json.loads(raw)
        card_id = result['cards'][0]['id']
        self.assertEqual(card_id, 'SC01-LIFECYCLE')
        status, _, raw = self.request('POST', '/api/knowledge/card', {'id':card_id,'digest':result['digest']})
        self.assertEqual(status, 200, raw)
        self.assertTrue(json.loads(raw)['body'])
        self.assertFalse((self.state_dir / 'observation-runs').exists())

    def test_bundled_knowledge_uses_verified_articles_when_its_offline_page_is_stale(self):
        from src.techexpert import portal_library

        reader = portal_library.READER.read_bytes()
        first, embedded, last = portal_library._reader_parts(reader)
        rendered = json.loads(embedded)
        target = next(item for item in rendered['articles'] if item['id'] == 'SC01-LIFECYCLE')
        original_title = target['title']
        target['title'] = 'Название из несверенной локальной копии'
        local_reader = Path(self.temp.name) / 'knowledge-library.html'
        local_reader.write_bytes(portal_library._employee_reader((first, embedded, last), rendered))

        with patch.object(portal_library, 'READER', local_reader):
            status, _, raw = self.request('GET', '/api/knowledge')
            self.assertEqual(status, 200, raw)
            result = json.loads(raw)
            self.assertEqual(result['digest'], rendered['knowledge_digest'])
            self.assertTrue(result['reader_unavailable'])
            self.assertNotIn('url', result)
            status, _, raw = self.request('POST', '/api/knowledge/search', {'query':'SC01-LIFECYCLE'})
            self.assertEqual(status, 200, raw)
            hits = json.loads(raw)
            self.assertEqual(hits['digest'], result['digest'])
            self.assertEqual(hits['cards'][0]['title'], original_title)
            status, _, raw = self.request('POST', '/api/knowledge/card', {
                'id': 'CASE-CKTP-384-003', 'digest': hits['digest'],
            })
            self.assertEqual(status, 200, raw)
            article = json.loads(raw)
            examples = article['recorded_environments']
            self.assertEqual([x['dbms_engine'] for x in examples], ['sqlserver', 'postgresql'])
            self.assertEqual([x['dbms_version'] for x in examples], ['2019', '17.4'])
            self.assertTrue(article['applicability'])
            self.assertEqual(article['applicability_constraints'], {})
            self.assertTrue(article['signs'])
            self.assertTrue(article['steps'])
            self.assertTrue(all(source['url'] and source['title'] for source in article['sources']))
            status, _, raw = self.request('POST', '/api/knowledge/card', {
                'id': 'SC01-LIFECYCLE', 'digest': hits['digest'],
            })
            self.assertEqual(status, 200, raw)
            article = json.loads(raw)
            self.assertFalse(article['recorded_environment'])
            self.assertNotIn('recorded_environments', article)
            self.assertEqual(article['applicability_constraints'], {
                'database_mode': ['file'], 'platform_version': ['8.3.27.1989'],
            })

            local_reader.write_bytes(reader.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n'))
            status, _, raw = self.request('GET', '/api/knowledge')
            self.assertEqual(status, 200, raw)
            restored = json.loads(raw)
            self.assertEqual(restored['digest'], result['digest'])
            self.assertNotIn('reader_unavailable', restored)
            self.assertEqual(self.request('GET', restored['url'], token=False)[0], 200)

    def test_rejected_post_returns_a_readable_restart_hint_without_parsing_or_extending_the_session(self):
        with patch.object(self.gui.InitHandler, '_read_json', side_effect=AssertionError('unexpected parsing')):
            original = self.server.deadline
            status, _, data = self.request('POST','/api/saved-client-measurement',dict(artifact_id='a'*32),token=False)
            self.assertEqual(status, 401)
            self.assertIn('ярлык', json.loads(data)['error'])
            self.assertEqual(self.server.deadline, original)

    def test_finishing_a_rejected_post_discards_only_its_declared_tail_after_the_response(self):
        import io
        import socket
        from http.client import HTTPMessage
        from unittest.mock import Mock

        handler = object.__new__(self.gui.InitHandler)
        handler.wfile = io.BytesIO()
        handler.request = Mock()
        handler.headers = HTTPMessage()
        handler.headers['Content-Length'] = '5'
        handler.rfile = io.BytesIO(b'body!extra')
        handler._finish_rejected_post()
        handler.request.shutdown.assert_called_once_with(socket.SHUT_WR)
        self.assertTrue(handler.close_connection)
        self.assertEqual(handler.rfile.read(), b'extra')
        self.assertLessEqual(handler.request.settimeout.call_args.args[0], 0.15)
        for size in ('0',str(self.gui.MAX_BODY + 1),'not-set'):
            handler.headers.replace_header('Content-Length',size)
            handler.rfile = io.BytesIO(b'untouched')
            handler._finish_rejected_post()
            self.assertEqual(handler.rfile.tell(), 0)
        handler.headers.replace_header('Content-Length','5')
        with patch.object(self.gui.time, 'monotonic', side_effect=[1.0,1.3]):
            handler._finish_rejected_post()
        self.assertEqual(handler.rfile.tell(),0)

    def test_active_portal_renews_only_authenticated_requests_and_closes(self):
        self.server, self.thread = self.start_server(ttl=30, idle_timeout=3600, first_starter=True)
        self.origin = self.server.origin
        deadline = self.server.deadline
        self.assertEqual(self.request('GET', '/', token=False)[0], 200)
        self.assertEqual(self.request('GET', '/api/portal-session', token=False)[0], 401)
        self.assertEqual(self.server.deadline, deadline)
        self.assertEqual(self.server.starter_snapshot['status'], 'not_requested')

        status, _, raw = self.request('GET', '/api/portal-session')
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw), {'status': 'open', 'lifetime': 'active'})
        self.assertGreater(self.server.deadline, deadline + 3500)
        self.assertEqual(self.request('POST', '/api/portal-close', {}, origin=False)[0], 403)
        status, _, raw = self.request('POST', '/api/portal-close', {})
        self.assertEqual(status, 200, raw)
        self.assertEqual(json.loads(raw), {'status': 'closed'})
        self.thread.join(timeout=3)
        self.assertFalse(self.thread.is_alive())

    def test_configured_duration_does_not_extend(self):
        deadline = self.server.deadline
        status, _, raw = self.request('GET', '/api/portal-session')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)['lifetime'], 'fixed')
        self.assertEqual(self.server.deadline, deadline)

    def test_a_claimed_portal_survives_the_original_deadline_and_expires_when_idle(self):
        from types import SimpleNamespace
        clock = SimpleNamespace(monotonic=lambda: 0)
        with patch.object(self.gui, 'time', clock):
            with self.gui.create_server(self.state_dir, ttl=15, idle_timeout=120) as server:
                clock.monotonic = lambda: 5
                self.assertTrue(server.session_available(touch=True))
                clock.monotonic = lambda: 16
                self.assertTrue(server.session_available())
                clock.monotonic = lambda: 125
                self.assertFalse(server.session_available(touch=True))

    def test_portal_archive_keeps_its_exact_read_only_sandbox(self):
        path = Path(self.temp.name) / 'library.zip'
        with ZipFile(path, 'w') as archive:
            for name in ('index.html', 'all-search.html', 'archives.html', 'registries.html'):
                archive.writestr(name, '<!doctype html><head></head><h1>Research library</h1>')
            index = Path(__file__).resolve().parents[1] / 'knowledge/index.json'
            archive.writestr('plugin/knowledge/index.json', index.read_bytes())
            archive.writestr('plugin/techexpert.py', 'not part of the browser library')
        self.server, _ = self.start_server(expert_library=path)
        self.origin = self.server.origin
        self.assertEqual(self.request('GET', '/library/unknown/index.html', token=False)[0], 404)
        status, _, raw = self.request('GET', '/api/knowledge')
        self.assertEqual(status, 200, raw)
        selected = json.loads(raw)
        self.assertEqual(selected['mode'], 'archive')
        url = selected['url']
        self.assertNotIn(self.server.token, url)
        path.write_bytes(b'different archive bytes')
        status, headers, raw = self.request('GET', url, token=False)
        self.assertEqual(status, 200, raw)
        self.assertIn(b'Research library', raw)
        self.assertIn('sandbox allow-scripts', headers['Content-Security-Policy'])
        self.assertNotIn('allow-same-origin', headers['Content-Security-Policy'])
        self.assertEqual(self.request('GET', url.replace('index.html','plugin/techexpert.py'), token=False)[0], 404)

    def test_portal_accepts_a_library_with_one_reader(self):
        from src.techexpert import portal_library

        path = Path(self.temp.name) / 'library.zip'
        project = Path(__file__).resolve().parents[1]
        article = 'knowledge/methods/ras-identity.md'
        with ZipFile(path, 'w') as archive:
            archive.writestr('index.html', portal_library.READER.read_bytes())
            archive.writestr('plugin/knowledge/index.json', (project / 'knowledge/index.json').read_bytes())
            archive.writestr('plugin/' + article, (project / article).read_bytes())
            archive.writestr('plugin/knowledge/previous-note.md', 'Ранее поставлявшаяся памятка')
        self.server, _ = self.start_server(expert_library=path)
        self.origin = self.server.origin

        status, _, raw = self.request('GET', '/api/knowledge')
        self.assertEqual(status, 200, raw)
        selected = json.loads(raw)
        self.assertEqual(selected['mode'], 'archive')
        self.assertNotIn('archive_unavailable', selected)
        url = selected['url']
        status, _, raw = self.request('GET', url, token=False)
        self.assertEqual(status, 200, raw)
        _, embedded, _ = portal_library._reader_parts(raw)
        payload = json.loads(embedded)
        self.assertEqual(payload['knowledge_digest'], selected['digest'])
        self.assertTrue(payload['employee_portal'])
        directory = url.removesuffix('index.html')
        self.assertEqual(self.request('GET', directory + 'plugin/' + article, token=False)[0], 200)
        self.assertEqual(self.request('GET', directory + 'plugin/knowledge/previous-note.md', token=False)[0], 404)

    def test_portal_shows_bundled_knowledge_when_archive_contents_are_older(self):
        from src.techexpert import portal_library

        project = Path(__file__).resolve().parents[1]
        reader = portal_library.READER.read_bytes()
        before, encoded, after = portal_library._reader_parts(reader)
        previous = json.loads(encoded)
        previous['articles'][0]['title'] = 'Название из предыдущей редакции'
        old_reader = portal_library._employee_reader((before, encoded, after), previous)
        article = 'knowledge/methods/ras-identity.md'
        for variant in ('offline_reader', 'markdown'):
            with self.subTest(variant=variant):
                path = Path(self.temp.name) / (variant + '.zip')
                with ZipFile(path, 'w') as archive:
                    archive.writestr('plugin/knowledge/index.json', (project / 'knowledge/index.json').read_bytes())
                    archive.writestr('index.html', old_reader if variant == 'offline_reader' else reader)
                    if variant == 'markdown':
                        archive.writestr('plugin/' + article, 'Текст предыдущей редакции статьи')
                self.server, _ = self.start_server(expert_library=path)
                self.origin = self.server.origin

                status, _, raw = self.request('GET', '/api/knowledge')
                self.assertEqual(status, 200, raw)
                selected = json.loads(raw)
                self.assertEqual(selected['mode'], 'bundled')
                self.assertTrue(selected['archive_content_mismatch'])
                self.assertNotIn('archive_revision_mismatch', selected)
                self.assertIsNone(self.server.library.snapshot)
                status, _, html = self.request('GET', selected['url'], token=False)
                self.assertEqual(status, 200, html[:200])
                _, embedded, _ = portal_library._reader_parts(html)
                installed = json.loads(embedded)
                self.assertEqual(installed['knowledge_digest'], selected['digest'])
                self.assertNotEqual(installed['articles'][0]['title'], previous['articles'][0]['title'])

    def test_portal_explains_why_a_different_library_revision_was_not_opened(self):
        path = Path(self.temp.name) / 'library.zip'
        index_path = Path(__file__).resolve().parents[1] / 'knowledge/index.json'
        index = json.loads(index_path.read_bytes())
        index['revision'] = 'test-older-library'
        with ZipFile(path, 'w') as archive:
            for name in ('index.html', 'all-search.html', 'archives.html', 'registries.html'):
                archive.writestr(name, '<!doctype html><head></head><h1>Old library</h1>')
            archive.writestr('plugin/knowledge/index.json', json.dumps(index))
        self.server, _ = self.start_server(expert_library=path)
        self.origin = self.server.origin

        status, _, raw = self.request('GET', '/api/knowledge')
        self.assertEqual(status, 200, raw)
        selected = json.loads(raw)
        self.assertEqual(selected['mode'], 'bundled')
        self.assertTrue(selected['archive_unavailable'])
        self.assertTrue(selected['archive_revision_mismatch'])
        self.assertNotIn(index['revision'].encode(), raw)
        self.assertIsNone(self.server.library.snapshot)
        self.assertEqual(self.request('GET', selected['url'], token=False)[0], 200)

    def test_portal_reads_only_the_selected_cases_saved_timeline(self):
        from src.techexpert import investigations, observation_runner, observation_timeline

        case = investigations.create(self.state_dir, dict(task='Открытие карточки'))
        self.server, _ = self.start_server(investigation_id=case['investigation_id'])
        self.origin = self.server.origin
        owned, other = 'a' * 64, 'b' * 64
        route = '/api/observation-timeline'
        with patch.object(observation_runner, 'latest', return_value={'run_id': owned, 'result_reference': {'run_id': owned}}) as latest, \
             patch.object(observation_timeline, 'build', return_value={'case_title': '<Измерение>'}) as build:
            self.assertEqual(self.request('POST', route, token=False)[0], 401)
            self.assertEqual(self.request('POST', route, {'run_id':other})[0], 400)
            build.assert_not_called()
            status, _, raw = self.request('POST', route, {'run_id':owned})
            self.assertEqual(status, 200, raw)
            latest.assert_called_with(self.state_dir, case['investigation_id'])
            build.assert_called_once_with(self.state_dir, owned)
            html = json.loads(raw)['html']
            self.assertIn('__PORTAL_FRAME_NONCE__', html)
            self.assertNotIn('<Измерение>', html)

        browse_status, _, browse = self.request('POST', '/api/saved-measurements', {'before': None})
        self.assertEqual(browse_status, 200)
        self.assertEqual(json.loads(browse), {'available': False})
        self.assertEqual(self.request('POST', '/api/saved-measurements', {'client_choices_before': None})[0], 400)
        self.assertEqual(self.request('POST', '/api/saved-measurements',
                         {'client_choices_before': None, 'query': 'заказ', 'first_measurement_id': 'a' * 32})[0], 400)
        self.assertEqual(self.request('POST', '/api/saved-timeline', {})[0], 400)
        self.assertEqual(self.request('POST', '/api/saved-client-measurement', {})[0], 400)
        self.assertEqual(self.request('POST', '/api/saved-measurement-request', {})[0], 400)

    def test_doctor_reports_this_helpers_state_directory(self):
        status,_,body=self.request('GET','/api/doctor')
        self.assertEqual(status,200)
        self.assertEqual(Path(json.loads(body)['state_dir']),self.state_dir.resolve())
        self.assertFalse(self.state_dir.exists())

    def test_missing_or_wrong_token_cannot_read_profile(self):
        for headers in ({}, {'Authorization': 'Bearer incorrect'}):
            with self.subTest(headers=headers):
                status, _, _ = self.request('GET', '/api/profile', token=False, headers=headers)
                self.assertEqual(status, 401)

    def test_query_token_is_not_an_authentication_route(self):
        status, _, _ = self.request('GET', '/api/profile?token=' + self.server.token, token=False)
        self.assertIn(status, (400, 401))

    def test_foreign_host_is_rejected_even_with_token(self):
        status, _, _ = self.request('POST', '/api/profile', self.profile,
                                    headers={'Host': 'attacker.example'}, send_body=False)
        self.assertEqual(status, 403)
        self.assert_no_profile()

    def test_foreign_or_absent_origin_cannot_save(self):
        for origin in ('https://attacker.example', 'null', None):
            with self.subTest(origin=origin):
                # The origin check must reject the headers before accepting a body.
                headers = {'Expect': '100-continue', 'Content-Type': 'application/json', 'Content-Length': '2'}
                if origin is not None:
                    headers['Origin'] = origin
                status, _, _ = self.request('POST', '/api/profile', origin=False, headers=headers)
                self.assertEqual(status, 403)
        self.assert_no_profile()

    def test_cross_origin_read_is_rejected(self):
        status, _, _ = self.request('GET', '/api/profile',
                                    headers={'Origin': 'http://attacker.example'})
        self.assertEqual(status, 403)

    def test_non_json_cannot_save(self):
        status, _, _ = self.request('POST', '/api/profile', json.dumps(self.profile),
                                    headers={'Content-Type': 'text/plain'}, send_body=False)
        self.assertEqual(status, 415)
        self.assert_no_profile()

    def test_malformed_or_oversized_json_does_not_save(self):
        for body, expected in (('{broken', 400), ('x' * 70000, 413), ('[]', 400)):
            with self.subTest(expected=expected, size=len(body)):
                status, _, _ = self.request('POST', '/api/profile', body, send_body=expected != 413)
                self.assertEqual(status, expected)
        self.assert_no_profile()

    def test_save_validation_does_not_overwrite_previous_profile(self):
        status, _, saved = self.request('POST', '/api/profile', self.profile)
        self.assertEqual(status, 200)
        bad = json.loads(json.dumps(self.profile))
        bad['sources'][0]['type'] = 'sql'
        bad['sources'][0]['host'] = 'not-contacted.example'
        status, _, _ = self.request('POST', '/api/profile', bad)
        self.assertEqual(status, 400)
        status, _, loaded = self.request('GET', '/api/profile')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(loaded), json.loads(saved))

    def test_authorized_save_and_load_return_backend_revision(self):
        status, _, raw = self.request('POST', '/api/profile', self.profile)
        self.assertEqual(status, 200)
        saved = json.loads(raw)
        self.assertTrue(saved['revision'])
        self.assertEqual(saved['bases'][0]['mode'], 'file')
        self.assertEqual(saved['sources'][0]['status'], 'not_checked')
        status, _, raw = self.request('GET', '/api/profile', origin=False)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw), saved)

    def test_starter_import_reads_only_explicit_file(self):
        starter = Path(self.temp.name) / 'ibases.v8i'
        starter.write_text('[Accounting]\nConnect=File="C:\\Data\\Accounting";\n', encoding='utf-8-sig')
        status, _, raw = self.request('POST', '/api/starter', {'path': str(starter)})
        self.assertEqual(status, 200)
        bases = json.loads(raw)
        self.assertEqual(len(bases), 1)
        self.assertEqual(bases[0]['mode'], 'file')
        self.assert_no_profile()

    def test_ttl_ends_server_lifetime(self):
        _, thread = self.start_server(ttl=0.15)
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive(), 'The helper must terminate when its token expires')


if __name__ == '__main__':
    unittest.main()
