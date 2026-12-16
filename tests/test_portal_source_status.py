
import tempfile
from pathlib import Path
import unittest

from src.techexpert import profiles


class PortalSourceStatusTests(unittest.TestCase):
    def test_export_plan_defaults_and_pickers_keep_the_current_choice(self):
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, source_export, windows_path_picker

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            base = dict(id='sample-file', name='Учебная', mode='file', connection=str(root / 'closed-copy'))
            initial = profiles.save_profile(state, dict(schema_version=1, name='Учебная', bases=[base], sources=[]))
            server = gui.create_server(state, desktop=True)
            server.path_picker_enabled = True
            seen = []
            picks = []

            def prepare(selected, request):
                self.assertEqual(selected, state)
                seen.append(request)
                return dict(plan_id='1'*32, plan_sha256='2'*64, platform=dict(version='8.3.27.2074'),
                            output_directory=request['output_directory'] or str(state / 'private-export'))

            def export_status(selected, plan_id, *, expected_sha256):
                self.assertEqual((selected, plan_id, expected_sha256), (state, '1'*32, '2'*64))
                return dict(status='failed_export',reason_code='license_unavailable',
                            reason='Private diagnostic message',output_directory='Private export path')

            def pick(kind, _):
                picks.append(kind)
                return dict(status='selected', path={'export-tool':r'C:\Tools\ibcmd.exe', 'export-parent':r'C:\Results'}[kind])

            scenario = r"""
                await click(q('#catalogue-list button.catalogue-title'));
                await click(q('#source-status-nav [data-source-pane=source]'));
                q('#source-export-help').open = true;
                const checkbox=q('#source-export-closed'), prepare=q('#source-export-prepare');
                const result=q('#source-export-result'), cmd=q('#source-export-command');
                const controls=q('#source-export-copy-row');
                check(q('#source-export-destination input').value==='', 'the private destination is automatic');
                await click(checkbox);
                await click(prepare);
                check(!controls.hidden && result.textContent.includes('private-export') &&
                      cmd.value.includes('--expected-sha256'), 'prepare without entering a path');
                let clipboardText, confirmCopy;
                Object.defineProperty(navigator, 'clipboard', {value: {
                    writeText(text) {
                        clipboardText = text;
                        return new Promise(resolve => { confirmCopy = resolve; });
                    }
                }});
                await click(q('#source-export-copy'));
                const status=q('#source-export-copy-status');
                check(!status.hidden && status.textContent.includes('Команда выделена') &&
                      cmd.selectionStart===0 && cmd.selectionEnd===cmd.value.length &&
                      clipboardText===cmd.value, 'select the checked command while the clipboard is pending');
                confirmCopy();
                await new Promise(resolve=>setTimeout(resolve,0));
                check(status.textContent.includes('Команда скопирована'), 'confirm the matching clipboard write');
                const refresh=q('#source-export-refresh'), execution=q('#source-export-execution-status');
                const connect=q('#source-export-connect');
                check(connect.hidden, 'a planned export cannot be connected');
                await click(refresh);
                while (refresh.disabled) await new Promise(resolve=>setTimeout(resolve,20));
                check(!execution.hidden && execution.textContent.includes('отсутствии лицензии') &&
                      !execution.textContent.includes('Private'), 'show the reviewed failure beside the export plan');
                check(connect.hidden, 'a failed export cannot be connected');
                q('#source-export-platform').closest('details').open=true;
                await click(q('#source-export-platform button[data-pick-path=export-tool]'));
                check(q('#source-export-platform input').value.endsWith('ibcmd.exe') &&
                      controls.hidden && !cmd.value && execution.hidden, 'changing the utility clears the old run status');
                await click(q('#source-export-destination button[data-pick-path=export-parent]'));
                check(q('#source-export-destination input').value.includes('Исходники 1С'), 'choose a parent and generate a new directory');
                await click(prepare);
                check(!controls.hidden && result.textContent.includes('Исходники 1С'), 'check the selected destination');
            """
            with (patch.object(source_export, 'prepare', side_effect=prepare),
                  patch.object(source_export, 'status', side_effect=export_status) as refresh,
                  patch.object(windows_path_picker, 'choose', side_effect=pick)):
                run_portal_scenario(self, root, server, scenario)
            refresh.assert_called_once()
            self.assertEqual(len(seen), 2)
            self.assertEqual(picks, ['export-tool', 'export-parent'])
            self.assertEqual((seen[0]['output_directory'], seen[0]['platform_executable']), ('', None))
            self.assertTrue(seen[1]['output_directory'].startswith(r'C:\Results\Исходники 1С '))
            self.assertEqual(seen[1]['platform_executable'], r'C:\Tools\ibcmd.exe')
            self.assertTrue(all(request['database_closed'] and request['database_mode']=='file' for request in seen))
            self.assertEqual(profiles.load_profile(state), initial)

    def test_completed_export_connects_only_to_the_chosen_base_and_preserves_a_draft(self):
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, source_export
        from src.techexpert.profile_resources import effective_profile

        for dirty in (False, True):
            with self.subTest(draft=dirty), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                state = root / 'state'
                folder = state / 'private-export'
                bases = [
                    dict(id='left', name='Для выгрузки', mode='file', connection=str(root / 'left')),
                    dict(id='right', name='Вторая база', mode='file', connection=str(root / 'right')),
                ]
                sources = [
                    dict(id='keep', type='source', path=str(root / 'keep'), host='', base_ids=['left'],
                         settings=dict(kind='catalog')),
                    dict(id='other', type='source', path=str(root / 'other'), host='', base_ids=['right'],
                         settings=dict(kind='catalog')),
                ]
                initial = profiles.save_profile(state, dict(schema_version=1, name='Окружение', bases=bases, sources=sources))
                plan = dict(plan_id='1'*32, plan_sha256='2'*64, platform=dict(version='8.3.27.2074'),
                            output_directory=str(folder))
                scenario = r"""
                    await click(q('#catalogue-list button.catalogue-title'));
                    await click(q('#first-members-list [data-member-id="left"]'));
                    await click(q('#source-status-nav [data-source-pane=keep]'));
                    const dirty = __DIRTY__;
                    const requests = [];
                    const originalFetch = window.fetch;
                    window.fetch = (...args) => {
                        if (args[1]?.method === 'POST') requests.push(args[0]);
                        return originalFetch(...args);
                    };
                    if (dirty) {
                        const oldPath = q('input[data-source-path=keep]');
                        oldPath.value += '-edit';
                        oldPath.dispatchEvent(new Event('input',{bubbles:true}));
                        check(!q('#card-save').disabled, 'existing edit is still in the draft');
                    }
                    q('#source-export-help').open = true;
                    await click(q('#source-export-closed'));
                    await click(q('#source-export-prepare'));
                    const connect = q('#source-export-connect');
                    const refresh = q('#source-export-refresh');
                    check(connect.hidden, 'a prepared plan cannot be connected');
                    await click(refresh);
                    while (refresh.disabled) await new Promise(resolve=>setTimeout(resolve,20));
                    check(!connect.hidden && connect.offsetHeight, 'verified export offers a connection in the same card');
                    check(!requests.includes('/api/profile'), 'preparing and reading the export did not save the profile');
                    await click(connect);
                    const added = [...document.querySelectorAll('input[data-source-path]')].find(
                        input => input.value.endsWith('private-export'));
                    check(added, 'the output directory fills a catalogue source');
                    if(dirty){
                        check(!requests.includes('/api/profile') && !q('#card-save').disabled &&
                              q('input[data-source-path=keep]').value.endsWith('keep-edit'),
                              'preserve other work for explicit saving');
                        await click(q('#card-save'));
                    }
                    check(requests.filter(path=>path==='/api/profile').length===1 && q('#card-save').disabled,
                          'save the selected base exactly once');
                    check(!requests.includes('/api/source-check'), 'connecting the catalogue does not start a source check');
                """.replace('__DIRTY__', str(dirty).lower())
                with (patch.object(source_export, 'prepare', return_value=plan) as prepare,
                      patch.object(source_export, 'status', return_value=dict(status='completed')) as status,
                      patch.object(source_export, 'execute') as execute):
                    run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario)
                prepare.assert_called_once()
                self.assertEqual(prepare.call_args.args[1]['database_path'], str(root / 'left'))
                status.assert_called_once_with(state, plan['plan_id'], expected_sha256=plan['plan_sha256'])
                execute.assert_not_called()
                final = profiles.load_profile(state)
                self.assertEqual(final['revision'], initial['revision'] + 1)
                before = effective_profile(initial)
                after = effective_profile(final)
                self.assertEqual(after['bases'], before['bases'])
                actual = {source['id']: source for source in after['sources']}
                prior = {source['id']: source for source in before['sources']}
                self.assertEqual(actual['other'], prior['other'])
                self.assertEqual(actual['keep']['path'], str(root / ('keep-edit' if dirty else 'keep')))
                added, = [source for ident, source in actual.items() if ident not in prior]
                self.assertEqual((added['type'], added['path'], added['base_ids']), ('source', str(folder), ['left']))
                self.assertEqual(added['settings']['kind'], 'catalog')
                self.assertEqual(added['settings']['match_status'], 'unknown')

    def test_journal_part_choice_matches_terminal_without_import_or_disclosing_the_path(self):
        from datetime import date, timedelta
        import io
        import json
        import shutil
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, setup_profile, terminal_setup

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root/'state'
            kit = Path(__file__).parent/'fixtures'/'native-jr'
            folder = root/'private-journal-location'
            folder.mkdir()
            shutil.copyfile(kit/'1Cv8.lgf',folder/'1Cv8.lgf')
            for n in range(44):
                stamp = (date(2026,11,30)-timedelta(days=n)).strftime('%Y%m%d000000')
                shutil.copyfile(kit/'20261116000000.lgp',folder/(stamp+'.lgp'))
            base = dict(id='ib',name='Test',mode='server',connection='Srvr=example.invalid;Ref=sample')
            source = dict(id='jr',type='jr',path=str(folder),host='',base_ids=['ib'],settings=dict(platform_version='8.3.27.2074'))
            saved = profiles.save_profile(state,dict(schema_version=1,name='Example',bases=[base],sources=[source]))
            screen = io.StringIO()
            terminal = terminal_setup.TerminalSetup(setup_profile.SetupProfile(state),io.StringIO('26.11\n1\n'),screen)
            terminal.select_journal_part()
            prompt = screen.getvalue().splitlines()[-1]
            self.assertIn('20261126000000.lgp',prompt)
            self.assertIn('короче 20 минут',prompt)
            self.assertNotIn('private-journal-location',prompt)
            server = gui.create_server(state,desktop=True)
            run_portal_scenario(self,root,server,r"""
                await click(q('#catalogue-list button.catalogue-title'));
                await click(q('#source-status-nav [data-source-pane=jr]'));
                const pane=q('#source-list > [data-source-id=jr]');
                const box=pane.querySelector('[data-journal-choice]');
                check(box.hidden,'no discovery on open');
                await click(pane.querySelector('[data-check-source]'));
                const select=box.querySelector('[data-journal-part]'), field=box.querySelector('textarea');
                check(!box.hidden && select.options.length===44 && select.value==='20261130000000','latest listed first');
                check(box.textContent.includes('Период записей ещё не проверен'),'filename is not coverage');
                const month=box.querySelector('[data-journal-month]');
                month.value='202610';month.dispatchEvent(new Event('change'));
                check(select.options.length===14 && field.value.includes('20261031000000.lgp'),'change the month');
                month.value='202611';month.dispatchEvent(new Event('change'));
                check(select.options.length===30 && field.value.includes('20261130000000.lgp'),'switch the month');
                select.value='20261126000000';select.dispatchEvent(new Event('change'));
                month.value='';month.dispatchEvent(new Event('change'));
                check(select.options.length===44 && select.value==='20261126000000','retain selected file after clearing month');
                check(field.value===__PROMPT__,'same request as the terminal');
                const path=pane.querySelector('[data-source-path]');
                path.value+='-changed';path.dispatchEvent(new Event('input',{bubbles:true}));
                check(box.hidden && !box.children.length,'clear stale selection');
            """.replace('__PROMPT__',json.dumps(prompt)))
            self.assertEqual(profiles.load_profile(state),saved)
            self.assertFalse((state/'cases').exists() and list((state/'cases').glob('*/report.json')))

    def test_check_persists_only_for_the_exact_saved_source_and_revision(self):
        from src.techexpert import portal_source_status

        with tempfile.TemporaryDirectory() as home:
            state = Path(home)
            view = dict(schema_version=1, name='Example',
                bases=[dict(id='ib', name='Example', mode='file', connection='C:/IB')],
                sources=[dict(id='tj', type='tj', path='C:/logs', host='', base_ids=['ib'], settings={})])
            profile = profiles.save_profile(state, view)
            altered = dict(view, sources=[dict(view['sources'][0], path='C:/other')])
            result = dict(status='header_seen', detail='not stored')
            portal_source_status.record(state, profile, altered, 'tj', None, result)
            self.assertEqual(portal_source_status.read(state, profile), [])
            portal_source_status.record(state, profile, view, 'tj', None, result)
            summary, = portal_source_status.read(state, profile)
            self.assertEqual(summary['status'], 'header_seen')
            self.assertEqual(summary['source_id'], 'tj')
            self.assertNotIn('detail', summary)
            self.assertEqual(portal_source_status.read(state, dict(profile, revision=profile['revision']+1)), [])

    def test_history_evicts_only_whole_old_results_within_the_reader_size_limit(self):
        from src.techexpert import operation_state as fs, portal_source_status as status

        rows = [dict(index=i, notes='Проверка' * 55) for i in range(500)]
        kept = status._bounded_history(rows)
        self.assertEqual(kept, rows[-len(kept):])
        self.assertLessEqual(len(fs.encode(kept)), 256 * 1024)
        self.assertGreater(len(fs.encode(rows[-len(kept)-1:])), 256 * 1024)

    def test_sql_checks_are_separate_for_each_base_and_cli_reopens_without_connecting(self):
        import io
        from unittest.mock import patch
        from src.techexpert import portal_source_status, terminal_setup
        from src.techexpert.setup_profile import SetupProfile

        with tempfile.TemporaryDirectory() as work:
            state = Path(work)
            bases = [dict(id=bid, name=bid, mode='server', connection='Srvr=example.invalid;Ref='+bid)
                     for bid in ('first','second')]
            sql = dict(id='sql', type='sql', path='', host='db.invalid', base_ids=['first','second'],
                       settings=dict(engine='sqlserver',port=1433,databases={'first':'a','second':'b'}))
            view = dict(schema_version=1,name='Test',bases=bases,sources=[sql])
            saved = profiles.save_profile(state, view)
            def record(base, query, result, **kwargs):
                return portal_source_status.record(state, saved, view, 'sql', base, result, query=query, **kwargs)
            denied = dict(status='unavailable', reason='permission_denied')
            period = dict(start='2026-11-26T08:23:07.289482+03:00', end='2026-11-26T08:26:07+03:00')
            sample = dict(status='observed', observation=dict(query='query_store', row_count=2, plan_id_count=1,
                          rows=['NEVER_STORE'], visibility='permission_limited_or_unknown'), run_id='NEVER_STORE')
            self.assertTrue(record('first','query_store',sample,window=period))
            self.assertTrue(record('first','requests',denied))
            self.assertTrue(record('second','locks',denied))
            self.assertFalse(record('third','requests',denied))
            self.assertFalse(record('first','activity',denied))
            self.assertFalse(record('first','query_store',sample))
            self.assertTrue(record('first','requests',dict(status='observed',observation=dict(query='requests',row_count=0))))
            history = portal_source_status.read(state, saved)
            self.assertNotIn('NEVER_STORE',str(history))
            self.assertEqual(len(history), 2)
            self.assertEqual([x['query'] for x in history[-1]['sql_checks']], ['query_store','requests'])
            self.assertNotIn('permission_denied', str(history[-1]))
            from src.techexpert.sqlserver_queries import OPERATIONS
            for key in ('waits', 'locks', 'capabilities', 'blockers'):
                self.assertTrue(record('second', key, dict(status='unavailable', reason='sqlcmd_not_found')))
            self.assertTrue(record('second','query_store',sample,window=period))
            self.assertTrue(record('second','requests',denied))
            self.assertTrue(record('second','blockers',dict(status='observed', observation=dict(query='blockers',row_count=1))))
            checks = portal_source_status.read(state, saved)[-1]['sql_checks']
            self.assertCountEqual([row['query'] for row in checks], OPERATIONS)
            self.assertEqual((checks[-1]['query'], checks[-1]['row_count']), ('blockers', 1))
            self.assertEqual(checks[0]['reason'], 'sqlcmd_not_found')
            self.assertCountEqual([key for key, _ in terminal_setup.SQL_CHECKS['sqlserver']], OPERATIONS)
            screen = io.StringIO()
            wizard = terminal_setup.TerminalSetup(SetupProfile(state), io.StringIO('1\n1\n0\n'), screen)
            with patch.object(terminal_setup,'check_source') as run:
                wizard.source_action('sql-check')
            run.assert_not_called()
            for word in ('Нет записей в выборке','2026-11-26T05:23:07.289482','идентификаторов планов 1',
                         'видимость ограничена','Блокировки · Не проверяли','Блокирующие сеансы · Не проверяли'):
                self.assertIn(word, screen.getvalue())

    def test_postgres_cli_replaces_only_the_checked_probe_in_saved_profile(self):
        import io
        from unittest.mock import patch
        from src.techexpert import portal_source_status, terminal_setup
        from src.techexpert.setup_profile import SetupProfile

        with tempfile.TemporaryDirectory() as work:
            state = Path(work)
            base = dict(id='ib',name='Test',mode='server',connection='Srvr=example.invalid;Ref=sample')
            sql = dict(id='sql',type='sql',path='',host='db.invalid',base_ids=['ib'],
                       settings=dict(engine='postgresql',port=5432,databases={'ib':'sample'}))
            saved = profiles.save_profile(state,dict(schema_version=1,name='Test',bases=[base],sources=[sql]))
            wizard = terminal_setup.TerminalSetup(SetupProfile(state),io.StringIO('1\n4\n1\n5\n'),io.StringIO())
            replies = [dict(status='unavailable',reason='statements_unavailable'), dict(status='observed')]
            with patch.object(terminal_setup,'check_source',side_effect=replies) as run:
                wizard.source_action('sql-check')
                wizard.source_action('sql-check')
            self.assertEqual([c.kwargs['query'] for c in run.call_args_list], ['statements','capabilities'])
            row, = portal_source_status.read(state, saved)
            self.assertEqual([x['query'] for x in row['sql_checks']], ['statements','capabilities'])
            self.assertEqual(row['sql_checks'][0]['reason'],'statements_unavailable')
            self.assertEqual(profiles.load_profile(state), saved)

    def test_sql_probes_retain_separate_results_and_refresh_repeated_query_in_place(self):
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, setup_profile, portal_source_status

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            base = dict(id='ib',name='Test',mode='server',connection='Srvr=example.invalid;Ref=sample')
            sql = dict(id='sql',type='sql',path='',host='db.invalid',base_ids=['ib'],
                       settings=dict(engine='sqlserver',port=1433,databases={'ib':'sample'}))
            saved = profiles.save_profile(state,dict(schema_version=1,name='Test',bases=[base],sources=[sql]))
            server = gui.create_server(state,desktop=True)
            replies = [dict(status='unavailable',reason='permission_denied'), dict(status='observed'),
                       dict(status='observed',observation=dict(query='requests',row_count=0))]
            with patch.object(setup_profile,'check_source',side_effect=replies) as run:
                run_portal_scenario(self,root,server,r"""
                    await click(q('#catalogue-list button.catalogue-title'));
                    await click(q('#source-status-nav [data-source-pane=sql]'));
                    const pane=q('#source-list > [data-source-id=sql]');
                    const probe=k=>pane.querySelector('[data-sql-probe='+k+']');
                    const act=pane.querySelector('[data-check-source]');
                    check(pane.querySelectorAll('[data-sql-probe]').length===6,'six checks');
                    await click(probe('blockers'));
                    check(probe('blockers').getAttribute('aria-pressed')==='true' &&
                          probe('blockers').textContent.includes('Блокирующие сеансы'), 'inspect current blockers explicitly');
                    await click(probe('requests'));
                    check(probe('requests').getAttribute('aria-pressed')==='true','choice only');
                    await click(act);
                    await click(probe('capabilities'));
                    await click(act);
                    check(probe('requests').textContent.includes('Нужны права') &&
                          probe('capabilities').textContent.includes('Подключение есть') &&
                          probe('waits').textContent.includes('Не проверяли') &&
                          q('#source-status-nav [data-source-pane=sql]').textContent.includes('Нужны права'),'rights and data are separate');
                    await click(probe('requests'));
                    await click(act);
                    check(probe('requests').textContent.includes('Нет записей в выборке') &&
                          pane.querySelector('summary').textContent.includes('Нет записей в выборке') &&
                          q('#source-status-nav [data-source-pane=sql]').textContent.includes('Частично'),'repeat replaces old result');
                    const port=pane.querySelector('input[type=number]');
                    port.value='1444'; port.dispatchEvent(new Event('input',{bubbles:true}));
                    check(pane.querySelector('summary').textContent.includes('Требует проверки') &&
                          [...pane.querySelectorAll('[data-sql-probe]')].every(x=>x.textContent.includes('Не проверяли')),
                          'changing port clears the whole previous scope');
                """)
            self.assertEqual([c.kwargs['query'] for c in run.call_args_list],['requests',None,'requests'])
            row, = portal_source_status.read(state,saved)
            self.assertEqual(row['sql_checks'][-1]['row_count'],0)
            self.assertEqual(profiles.load_profile(state),saved)

    def test_legacy_server_address_format_keeps_the_same_receipt_scope(self):
        from src.techexpert import portal_source_status

        with tempfile.TemporaryDirectory() as work:
            state = Path(work)
            connection = 'Srvr="example.invalid";Ref="sample";'
            base = dict(id='ib', name='Test', mode='server', connection=connection)
            sql = dict(id='sql', type='sql', path='', host='db.invalid', base_ids=['ib'],
                       settings=dict(engine='sqlserver', port=1433, databases={'ib': 'sample'}))
            view = dict(schema_version=1, name='Test', bases=[base], sources=[sql])
            saved = profiles.save_profile(state, view)
            alternate = dict(view, bases=[dict(base, connection='ref=sample;srvr=example.invalid')])
            result = dict(status='unavailable', reason='tls_certificate_time_invalid')
            self.assertTrue(portal_source_status.record(state, saved, alternate, 'sql', 'ib', result))
            receipt, = portal_source_status.read(state, saved)
            self.assertEqual(receipt['sql_checks'][0]['reason'], result['reason'])
            for changed in (
                'Srvr=example.invalid;Ref=another',
                'Srvr=another.invalid;Ref=sample',
                'Srvr=example.invalid;Ref=sample;Locale=ru',
            ):
                with self.subTest(connection=changed):
                    edited = dict(view, bases=[dict(base, connection=changed)])
                    self.assertFalse(portal_source_status.record(state, saved, edited, 'sql', 'ib',
                                                                dict(status='observed')))
            self.assertEqual(portal_source_status.read(state, saved), [receipt])
            self.assertEqual(profiles.load_profile(state), saved)

    def test_sql_certificate_guide_returns_without_repeating_the_connection(self):
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, portal_source_status, setup_profile

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            base = dict(id='ib', name='Test', mode='server', connection='Srvr="example.invalid";Ref="sample";')
            sql = dict(id='sql',type='sql',path='',host='db.invalid',base_ids=['ib'],
                       settings=dict(engine='sqlserver',port=1433,databases={'ib':'sample'}))
            saved = profiles.save_profile(state, dict(schema_version=1,name='Test',bases=[base],sources=[sql]))
            failure = dict(status='unavailable', reason='tls_certificate_time_invalid')
            times = dict(client_time='2025-03-08T11:06:07+00:00', not_after='2025-03-08T11:00:00+00:00')
            sample = dict(failure, tls_certificate_time=times)
            self.assertTrue(portal_source_status.record(state, saved, saved, 'sql', 'ib', sample))
            prior, = portal_source_status.read(state, saved)
            self.assertEqual(prior['sql_checks'][0]['tls_certificate_time'], times)
            server = gui.create_server(state, desktop=True)
            with patch.object(server.library, 'open', return_value={}), \
                    patch.object(setup_profile, 'check_source', side_effect=[sample, failure, dict(status='unavailable')]) as check_sql:
                run_portal_scenario(self, root, server, r"""
                    await click(tab('knowledge'));
                    q('#knowledge-query').value='KB-CLIENT-REFRESH';
                    q('#knowledge-form').requestSubmit();
                    await ready();
                    check(q('#knowledge-code').value==='KB-CLIENT-REFRESH', 'an independent library selection');
                    await click(tab('sources'));
                    await click(q('#catalogue-list button.catalogue-title'));
                    await click(q('#source-status-nav [data-source-pane=sql]'));
                    const pane=q('#source-list > [data-source-id=sql]');
                    const guide=pane.querySelector('[data-sql-time-guide]'), help=pane.querySelector('[data-sql-time-help]');
                    const read=pane.querySelector('button[data-check-source]');
                    const status=pane.querySelector('[data-source-check-status]');
                    check(!guide.hidden && !help.hidden && !status.hidden &&
                          status.textContent.includes('Последняя проверка') && status.textContent.includes('сертификат TLS'),
                          'the saved TLS failure appears next to the button on a fresh portal');
                    check(!pane.querySelector('.sql-probes').nextElementSibling.textContent.includes('сертификат TLS'),
                          'the status is shown in one place');
                    check(help.querySelector('textarea').value.includes('2025-03-08T11:00:00'),
                          'retain the driver time in the saved handoff');
                    await click(read);
                    check(!guide.hidden && !help.hidden,'an article only for this failure');
                    help.open=true;
                    const text=help.querySelector('textarea').value;
                    check(text.includes('2025-03-08T11:06:07') && text.includes('2025-03-08T11:00:00'), 'copy both driver times');
                    check(text.includes('db.invalid:1433') && text.includes('База sample'), 'copy the checked SQL server and database');
                    await click(guide);
                    check(q('#knowledge-code').value==='PLAYBOOK-SQL-CERTIFICATE-TIME', 'SQL certificate article');
                    await click(q('#knowledge-back-measurement'));
                    check(document.activeElement===guide && help.open && text && help.querySelector('textarea').value===text,
                          'retain the error and the handoff');
                    await click(tab('knowledge'));
                    check(q('#knowledge-code').value==='KB-CLIENT-REFRESH' && !q('#knowledge-card').hidden &&
                          q('#knowledge-return').hidden, 'the independent library selection is restored');
                    await click(tab('sources'));
                    await click(read);
                    const genericText=help.querySelector('textarea').value;
                    check(!guide.hidden && !genericText.includes('2025-03-08'), 'unreported dates cleared');
                    check(genericText.includes('db.invalid:1433') && genericText.includes('База sample'), 'generic error identifies the checked target');
                    const port=pane.querySelector('input[type=number]');
                    port.value='1444'; port.dispatchEvent(new Event('input',{bubbles:true}));
                    check(guide.hidden && help.hidden && status.hidden && !help.querySelector('textarea').value,
                          'connection edit clears the prior status and handoff');
                    await click(read);
                    check(guide.hidden && help.hidden && !help.querySelector('textarea').value, 'obsolete guidance cleared');
                """)
            self.assertEqual(check_sql.call_count, 3)
            self.assertEqual(profiles.load_profile(state), saved)
            after, = portal_source_status.read(state, saved)
            self.assertEqual(after['sql_checks'][0]['reason'], 'tls_certificate_time_invalid')
            self.assertNotIn('tls_certificate_time', after['sql_checks'][0])

    def test_query_store_employee_picks_a_window_without_connecting_until_check(self):
        from datetime import datetime
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, setup_profile

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            base = dict(id='ib', name='Test', mode='server', connection='Srvr=example.invalid;Ref=sample')
            sql = dict(id='sql',type='sql',path='',host='db.invalid',base_ids=['ib'],
                       settings=dict(engine='sqlserver',port=1433,databases={'ib':'sample'}))
            saved = profiles.save_profile(state, dict(schema_version=1,name='Test',bases=[base],sources=[sql]))
            server = gui.create_server(state, desktop=True)
            with patch.object(setup_profile, 'check_source', return_value={'status':'unavailable'}) as check_sql:
                run_portal_scenario(self, root, server, r"""
                    await click(q('#catalogue-list button.catalogue-title'));
                    await click(q('#source-status-nav [data-source-pane=sql]'));
                    const panel = q('#source-list > [data-source-id=sql]');
                    const select = (el,val) => {el.value=val; el.dispatchEvent(new Event('change',{bubbles:true}));};
                    const edit = (el,val) => {el.value=val; el.dispatchEvent(new Event('input',{bubbles:true}));};
                    await click(panel.querySelector('[data-sql-probe=query_store]'));
                    const range=panel.querySelector('[data-sql-period]'), preset=range.querySelector('select');
                    check(!range.hidden && preset.value==='5' && ![...range.querySelectorAll('input')].some(el=>el.checkVisibility()),
                      'recent interval is ready without typing');
                    const read=panel.querySelector('button[data-check-source]');
                    await click(read);
                    select(preset,'calendar');
                    const dates=range.querySelectorAll('[type=datetime-local]'), zone=range.querySelectorAll('select')[1];
                    edit(dates[0],'2026-11-26T08:00:00'); edit(dates[1],'2026-11-26T08:05:00'); select(zone,'+05:45');
                    await click(read);
                    select(preset,'exact');
                    const exact=range.querySelectorAll('input[type=text]');
                    edit(exact[0],'2026-11-26T08:23:07.289482+03:00'); edit(exact[1],'2026-11-26T08:23:10.914153+03:00');
                    await click(read);
                    select(preset,'15'); select(preset,'calendar');
                    check(dates[0].value.startsWith('2026-11-26T08:00') && zone.value==='+05:45' &&
                          q('#card-save').disabled, 'period selection preserved custom data without editing the saved base');
                """)
            self.assertEqual(check_sql.call_count, 3)
            windows = [call.kwargs['window'] for call in check_sql.call_args_list]
            self.assertEqual((datetime.fromisoformat(windows[0]['end']) - datetime.fromisoformat(windows[0]['start'])).total_seconds(), 300)
            self.assertEqual(windows[1], {'start':'2026-11-26T08:00:00+05:45','end':'2026-11-26T08:05:00+05:45'})
            self.assertEqual(windows[2]['start'], '2026-11-26T08:23:07.289482+03:00')
            self.assertEqual(profiles.load_profile(state), saved)

    def test_sql_history_offers_the_bound_case_period_at_microsecond_precision(self):
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, investigations, setup_profile

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            base = dict(id='ib',name='Test',mode='server',connection='Srvr=example.invalid;Ref=sample')
            sql = dict(id='sql',type='sql',path='',host='db.invalid',base_ids=['ib'],
                       settings=dict(engine='sqlserver',port=1433,databases={'ib':'sample'}))
            profiles.save_profile(state, dict(schema_version=1,name='Test',bases=[base],sources=[sql]))
            episode = {'start':'2026-11-26T08:23:07.289482+03:00','end':'2026-11-26T08:23:10.914153+03:00'}
            case = investigations.create(state, dict(task='Медленно открывается карточка',episode=episode))
            server = gui.create_server(state, investigation_id=case['investigation_id'])
            with patch.object(setup_profile,'check_source',return_value={'status':'unavailable'}) as check_sql:
                run_portal_scenario(self, root, server, r"""
                    if (shown('catalogue')) await click(q('#catalogue-list button.catalogue-title'));
                    if (shown('first-card')) await click(q('#first-edit'));
                    if (q('#source-list > [data-source-id=sql]').hidden)
                      await click(q('#source-status-nav [data-source-pane=sql]'));
                    const panel = q('#source-list > [data-source-id=sql]');
                    await click(panel.querySelector('[data-sql-probe=query_store]'));
                    check(panel.querySelector('[data-sql-period] select').value==='case','the bound episode comes first');
                    await click(panel.querySelector('[data-check-source]'));
                """)
            check_sql.assert_called_once()
            self.assertEqual(check_sql.call_args.kwargs['window'],
                             {'start':'2026-11-26T05:23:07.289482+00:00','end':'2026-11-26T05:23:10.914153+00:00'})

    def test_browsing_empty_source_keeps_the_profile_clean_until_a_path_is_chosen(self):
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import discovery, gui, windows_path_picker
        from src.techexpert.profile_resources import effective_profile

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            base = dict(id='sample', name='Проверка', mode='server', connection='Srvr=training.invalid;Ref=sample')
            original = profiles.save_profile(state, dict(schema_version=1, name='Проверка', bases=[base], sources=[]))
            selected = root / 'selected' / '1Cv8Log'
            selected.mkdir(parents=True)
            server = gui.create_server(state, desktop=True)
            server.path_picker_enabled = True
            picks = [{'status':'cancelled'}, {'status':'selected', 'path':str(selected)}]
            scenario = r"""
                await click(q('#catalogue-list button.catalogue-title'));
                check(q('#card-participants').hidden, 'one base needs no participant selector');
                const nav = () => q('#source-status-nav');
                const choose = type => click(nav().querySelector('[data-source-pane="'+type+'"]'));
                await choose('jr');
                check(q('#card-save').disabled && !q('#source-list details'), 'viewing a missing source must stay read-only');
                check(!q('#card-new-source').hidden && document.activeElement === q('#card-journal-path'), 'focus the path of the selected journal');
                const badge = nav().querySelector('[data-source-pane="jr"] .badge-text');
                check(badge.getBoundingClientRect().width > 30 && badge.textContent === 'Не добавлен', 'show the status in words');
                check(nav().querySelectorAll('[aria-current=true]').length === 1, 'one selected section');
                await choose('sql');
                check(q('#card-save').disabled && q('#card-new-pick').hidden && !q('#card-new-manual').hidden,
                      'the SQL settings offer an explicit next action');
                await choose('source');
                check(document.activeElement !== document.body && q('#card-save').disabled, 'navigation to source code keeps keyboard focus');
                await choose('jr');
                await click(q('#card-new-pick'));
                check(q('#card-save').disabled && q('#card-new-status').textContent.includes('отмен'),
                      'cancelling the folder picker leaves the source absent');
                await click(q('#card-new-pick'));
                check(!q('#card-save').disabled && q('#source-list details[open] [data-source-path]').value.endsWith('1Cv8Log'),
                      'the selected folder immediately fills the source editor');
                check(nav().querySelector('[aria-current=true] .badge-text').textContent === 'Не проверен',
                      'choosing a path and verifying the source have separate visible states');
                await click(q('#card-save'));
                check(q('#card-save').disabled, 'the saved source is clean');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'), \
                 patch.object(discovery, 'inspect_ras', side_effect=AssertionError('browsing contacted RAS')), \
                 patch.object(windows_path_picker, 'choose', side_effect=picks) as choose:
                run_portal_scenario(self, root, server, scenario)
            self.assertEqual([call.args[0] for call in choose.call_args_list], ['folder', 'folder'])
            latest = profiles.load_profile(state)
            self.assertEqual(latest['revision'], original['revision'] + 1)
            saved, = effective_profile(latest)['sources']
            self.assertEqual((saved['type'], saved['path'], saved['base_ids']), ('jr', str(selected), ['sample']))

    def test_typing_a_journal_path_in_a_named_card_keeps_the_member_and_active_environment(self):
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import discovery, gui, profile_catalogue, profile_setup
        from src.techexpert.profile_resources import effective_profile

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            state = folder / 'state'
            def base(key):
                return dict(id=key, name='База ' + key, mode='server', connection='Srvr=example.invalid;Ref=' + key)
            active = profiles.save_profile(state, dict(schema_version=1,name='Основная',bases=[base('active')],sources=[]))
            view = dict(schema_version=1,name='Проверка обмена',bases=[base('from'),base('to')],sources=[])
            selection = profile_setup.inspect(state, connection_id='new')['selection']
            plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view)))
            profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
            scenario = r"""
                const open = [...q('#catalogue-list').querySelectorAll('button.catalogue-title')].find(x=>x.textContent.includes('обмена'));
                await click(open);
                await click(q('#first-members-list [data-member-id="to"]'));
                await click(q('#source-status-nav [data-source-pane=jr]'));
                const initial = q('#card-journal-path');
                initial.value = 'C:/Копии';
                initial.setSelectionRange(3,3);
                initial.dispatchEvent(new InputEvent('input',{bubbles:true,isComposing:true}));
                check(q('#card-save').disabled && !q('#source-list details'), 'composition is still in the original field');
                initial.dispatchEvent(new CompositionEvent('compositionend',{bubbles:true}));
                const path = q('#source-list details[open] [data-source-path]');
                check(path && path.value === 'C:/Копии' && document.activeElement===path && path.selectionStart===3,
                      'the first entered value and caret transfer to the source editor');
                path.value += '/1Cv8Log'; path.dispatchEvent(new Event('input',{bubbles:true}));
                await click(tab('knowledge')); await click(tab('sources'));
                check(q('#source-list [data-source-path]').value===path.value, 'other sections preserve the draft');
                await click(q('#card-save'));
                check(shown('sources') && q('#sources-heading').textContent==='База to' &&
                      q('#card-save').disabled && q('#card-save-status').textContent.includes('сохранены'),
                      'the exact participant remains open after saving');
                const current = q('#source-status-nav [aria-current=true]');
                check(current.querySelector('strong').textContent==='Журнал регистрации' &&
                      q('#source-list details[open][data-source-type=jr] [data-source-path]').value==='C:/Копии/1Cv8Log',
                      'the saved journal is selected after revision changes');
            """
            with patch.object(discovery, 'default_starter_path', return_value=folder / 'absent.v8i'), \
                 patch.object(discovery, 'inspect_ras', side_effect=AssertionError('editing contacted RAS')):
                run_portal_scenario(self, folder, gui.create_server(state, desktop=True), scenario)
            self.assertEqual(profiles.load_profile(state), active)
            saved, = profile_catalogue.listing(state)['connections']
            editor = profile_setup.inspect(state, connection_id=saved['reference']['connection_id'])
            journal, = effective_profile(editor['editor']['profile'])['sources']
            self.assertEqual((journal['path'], journal['base_ids']), ('C:/Копии/1Cv8Log', ['to']))

    def test_a_late_journal_check_cannot_restore_the_previous_sources_request(self):
        import json
        from portal_browser import run_portal_scenario
        from test_native_jr_lgd import write_lgd
        from src.techexpert import gui

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            state = folder / 'state'
            chosen = folder / 'private-original.lgd'
            later = folder / 'private-replacement.lgd'
            write_lgd(chosen)
            base = dict(id='sample', name='Учебная', mode='file', connection=str(folder))
            source = dict(id='selected-jr', type='jr', path=str(chosen), host='', base_ids=['sample'])
            profiles.save_profile(state, dict(schema_version=1, name='Работа', bases=[base], sources=[source]))
            scenario = r'''
                await click(q('#catalogue-list button.catalogue-title'));
                const journal = [...q('#source-status-nav').querySelectorAll('button')]
                    .find(item => item.textContent.trim().startsWith('Журнал регистрации'));
                await click(journal);
                const checkButton = q('[data-check-source="selected-jr"]');
                const prompt = '[data-journal-choice="selected-jr"] textarea';
                await click(checkButton);
                const text = q(prompt)?.value || '';
                check(text.includes('[ТЭ1:') && text.includes('"source":"j1"')
                     && text.includes('"selection_sha256"'), 'ready source has a pinned chat request');
                check(!text.includes('private-original'), 'the selected path stays local');

                const fetchOriginal = window.fetch;
                let release;
                window.fetch = async (...args) => {
                    if (args[0]!=='/api/source-check') return fetchOriginal(...args);
                    const previous = JSON.parse(args[1].body).previous_check;
                    check(previous && !Object.hasOwn(previous,'journal_choice'),
                          'repeat check must not resend generated journal prompts');
                    const response = await fetchOriginal(...args);
                    await new Promise(resolve => { release = resolve; });
                    return response;
                };
                checkButton.click();
                for (let tries=0; tries<120 && !release; tries++) {
                    await new Promise(resolve => setTimeout(resolve, 20));
                }
                check(Boolean(release),'test check did not reach the server');
                const path = q('#source-list details[open] [data-source-path]');
                path.value = LATER;
                path.dispatchEvent(new Event('input',{bubbles:true}));
                path.dispatchEvent(new Event('change',{bubbles:true}));
                release();
                await ready();
                window.fetch = fetchOriginal;
                check(!q(prompt) || q(prompt).hidden || q(prompt).parentElement.hidden,
                      'the former request was restored after the source changed');
            '''.replace('LATER', json.dumps(str(later)))
            run_portal_scenario(self, folder, gui.create_server(state, desktop=True), scenario)
            self.assertEqual(profiles.load_profile(state)['revision'], 1)

    def test_pasted_apdex_source_is_focused_and_has_optional_targets(self):
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import discovery, gui, profile_resources

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            state = folder / 'state'
            base = dict(id='chosen', name='Проверка', mode='file', connection='File="training";')
            profiles.save_profile(state, dict(schema_version=1, name='Работа', bases=[base], sources=[]))
            scenario = r"""
                await click(q('#catalogue-list button.catalogue-title'));
                await click(q('#source-status-nav [data-source-pane="apdex"]'));
                const address = q('#card-journal-path');
                check(q('#card-save').disabled && document.activeElement===address &&
                      q('#card-journal-address span').textContent==='Путь к JSON с замерами',
                      'opening APDEX focuses the file path without staging a source');
                address.value='C:/Замеры/проведение.json';
                address.dispatchEvent(new Event('input',{bubbles:true}));
                const panel=q('#source-list details[open]'), path=panel.querySelector('[data-source-path]');
                check(path.value===address.value && document.activeElement===path, 'paste stages just one source');
                const options=panel.querySelector('.journal-options');
                check(!options.open && options.textContent.includes('Операция и целевое время'), 'optional goals stay folded');
                await click(q('#card-save'));
                check(q('#card-save').disabled,'saving an inventory requires only the selected source');
            """
            with patch.object(discovery, 'default_starter_path', return_value=folder / 'absent.v8i'):
                run_portal_scenario(self, folder, gui.create_server(state, desktop=True), scenario)
            source, = profile_resources.effective_profile(profiles.load_profile(state))['sources']
            self.assertEqual((source['type'], source['path'], source['base_ids']),
                             ('apdex', 'C:/Замеры/проведение.json', ['chosen']))
            self.assertNotIn('target_seconds', source['settings'])

    def test_begin_another_source_is_passive_and_returns_to_the_exact_previous_source(self):
        from portal_browser import run_portal_scenario
        from src.techexpert import gui
        from src.techexpert.profile_resources import effective_profile

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            state = folder / 'state'
            base = dict(id='sample', name='Пример', mode='server', connection='Srvr=example.invalid;Ref=sample')
            original = [dict(id='code1', type='source', path='C:/sample/src/cf', host='', base_ids=['sample'],
                             settings=dict(kind='catalog')),
                        dict(id='code2', type='source', path='C:/sample/repo', host='', base_ids=['sample'],
                             settings=dict(kind='git',ref='sample-branch'))]
            initial = profiles.save_profile(state, dict(schema_version=1, name='Пример', bases=[base], sources=original))
            run_portal_scenario(self, folder, gui.create_server(state, desktop=True), r"""
                await click(q('#catalogue-list [data-open-source=source]'));
                check(q('#card-base-overview').offsetHeight && q('#card-save-status').innerText.includes('несколько'),
                      'rows of the same kind require an explicit choice');
                check(document.activeElement.dataset.sourcePane==='code1' &&
                      q('#source-status-nav [data-source-pane=code1]').getAttribute('aria-current')==='false',
                      'keyboard focus is not selection');
                await click(q('#source-status-nav [data-source-pane=code2]'));
                const panel=q('#source-list [data-source-id=code2]'), path=panel.querySelector('[data-source-path]');
                const options=panel.querySelector('details.journal-options');
                check(path.getClientRects().length && !options.open && !options.contains(path) &&
                      options.contains(panel.querySelector('[data-source-host]')), 'path primary, host folded');
                const ref=[...panel.querySelectorAll('input')].find(x=>x.value==='sample-branch');
                check(ref?.getClientRects().length, 'git revision stays visible');
                await click(q('#card-source-more'));
                check(q('#card-save').disabled && !q('#card-new-back').hidden && document.activeElement===q('#card-journal-path'),
                      'starting another source does not mark the profile dirty');
                check(q('#source-list').querySelectorAll('[data-source-id]').length===2, 'no phantom source');
                await click(q('#card-new-back'));
                check(!q('#source-list [data-source-id=code2]').hidden && q('#source-list [data-source-id=code1]').hidden &&
                      q('#card-save').disabled, 'returned to the previously opened Git source without changing it');
                await click(q('#card-source-more'));
                const direct=q('#card-journal-path');
                direct.value='C:/another/src/cf';direct.dispatchEvent(new Event('input',{bubbles:true}));
                check(!q('#card-save').disabled && q('#source-list').querySelectorAll('[data-source-id]').length===3,
                      'only typing an actual path creates the additional draft');
                await click(q('#card-save'));
            """)
            saved = profiles.load_profile(state)
            self.assertEqual(saved['revision'], initial['revision'] + 1)
            inputs = effective_profile(saved)['sources']
            self.assertEqual([row['path'] for row in inputs], [row['path'] for row in original] + ['C:/another/src/cf'])
            self.assertEqual(inputs[1]['settings']['ref'], 'sample-branch')

    def test_pasted_source_folder_is_resolved_only_by_the_explicit_button(self):
        import json
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, profile_files
        from src.techexpert.profile_resources import effective_profile

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            state = folder / 'state'
            project = folder / 'ERP reference'
            export = project / 'src' / 'cf'
            export.mkdir(parents=True)
            (export / 'Configuration.xml').touch()
            base = dict(id='sample', name='Пример', mode='server', connection='Srvr=example.invalid;Ref=sample')
            initial = profiles.save_profile(state, dict(schema_version=1, name='Пример', bases=[base], sources=[]))
            script = r"""
                await click(q('#catalogue-list button.catalogue-title'));
                await click(q('#source-status-nav [data-source-pane=source]'));
                const entry = q('#card-journal-path');
                check(document.activeElement === entry && q('#card-save').disabled, 'selecting the type takes focus to the path');
                entry.value = PROJECT;
                entry.dispatchEvent(new Event('input',{bubbles:true}));
                const path=q('[data-source-path]');
                check(path.value === PROJECT && document.activeElement === path, 'typing keeps the literal path and caret');
                await click(q('[data-find-export]'));
                check(path.value === EXPORT && q('[data-path-feedback]').textContent.includes('Найдена выгрузка'),
                      'explicit marker lookup fills the detected source root and explains it by the field');
                await click(q('#card-save'));
                check(q('#card-save').disabled && q('#card-save-status').textContent.includes('сохранены'), 'save retains the selected folder');
            """.replace('PROJECT', json.dumps(str(project))).replace('EXPORT', json.dumps(str(export)))
            with patch.object(profile_files, 'select_source_folder', wraps=profile_files.select_source_folder) as locate:
                run_portal_scenario(self, folder, gui.create_server(state, desktop=True), script)
            locate.assert_called_once_with(str(project), explain=True)
            actual = profiles.load_profile(state)
            self.assertEqual(actual['revision'], initial['revision'] + 1)
            self.assertEqual(effective_profile(actual)['sources'][0]['path'], str(export))

    def test_source_check_timeout_is_shown_by_the_button_and_the_same_source_can_be_checked_again(self):
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, setup_profile

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            state = folder / 'state'
            export = folder / 'src' / 'cf'
            export.mkdir(parents=True)
            (export / 'Configuration.xml').touch()
            ib = dict(id='sample', name='Пример', mode='file', connection=str(folder / 'ib'))
            source = dict(id='config', type='source', path=str(export), host='', base_ids=[ib['id']], settings={})
            saved = profiles.save_profile(state, dict(schema_version=1, name='Пример', bases=[ib], sources=[source]))
            invoke = setup_profile._invoke

            def check(selected, action, request, **kwargs):
                if observed.call_count == 1:
                    return dict(status='failed', stop_reason='kernel_admission_timeout', data=None)
                return invoke(selected, action, request, **kwargs)

            script = r"""
                const registration = q('#catalogue-list button.catalogue-title');
                check(registration, 'the saved registration appears in the catalogue');
                await click(registration);
                const sourceSection = q('#source-status-nav [data-source-pane=config]');
                check(sourceSection, 'the source page appears in this base');
                await click(sourceSection);
                const card = q('#source-list details[data-source-type=source]');
                check(card, 'the saved source is shown inside the card');
                const button = card.querySelector('[data-check-source]');
                check(button, 'the saved source offers the explicit check');
                await click(button);
                const feedback = card.querySelector('[role=alert]');
                check(feedback?.textContent.includes('Доступность источника пока неизвестна') &&
                      !feedback.textContent.includes('kernel_admission_timeout') && !button.disabled,
                      'timeout appears at the explicit action with an unknown access result');
                await click(button);
                check(card.textContent.includes('Найдены файлы исходников XML/BSL'),
                      'another explicit click can check the same source successfully');
            """
            with patch.object(setup_profile, '_invoke', side_effect=check) as observed:
                run_portal_scenario(self, folder, gui.create_server(state, desktop=True), script)
            self.assertEqual(observed.call_count, 2)
            self.assertEqual(observed.call_args_list[0], observed.call_args_list[1])
            self.assertEqual(profiles.load_profile(state), saved)

    def test_existing_source_tree_and_local_git_can_be_picked_and_checked_in_the_card(self):
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import discovery, gui, windows_path_picker
        from src.techexpert.profile_resources import effective_profile

        for kind in ('catalog', 'git'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                state = root / 'state'
                folder = root / ('src/cf' if kind == 'catalog' else 'repo')
                folder.mkdir(parents=True)
                if kind == 'catalog':
                    (folder / 'Configuration.xml').write_text('<MetaDataObject/>', encoding='utf-8')
                else:
                    (folder / '.git').mkdir()
                base = dict(id='sample', name='Учебная', mode='server', connection='Srvr=lab.invalid;Ref=sample')
                initial = profiles.save_profile(state, dict(schema_version=1, name='Учебная', bases=[base], sources=[]))
                server = gui.create_server(state, desktop=True)
                server.path_picker_enabled = True
                scenario = r"""
                    await click(q('#catalogue-list button.catalogue-title'));
                    await click(q('#source-status-nav [data-source-pane=source]'));
                    const pane = q('#card-new-source');
                    check(!pane.hidden && pane.textContent.includes('src/cf') && !q('#source-export-help').open &&
                          q('#card-save').disabled, 'existing source trees are available before the optional export');
                    const pick = q('PICK_SELECTOR');
                    check(pick && !pick.hidden, 'a direct Windows folder chooser is available for this format');
                    await click(pick);
                    check(q('#card-save').disabled && !q('#source-list details'), 'cancelling the source chooser stays read-only');
                    await click(pick);
                    if (pick.id === 'card-new-pick') {
                      check(q('[data-source-path]').value.split(String.fromCharCode(92)).join('/').endsWith('/src/cf') &&
                            q('[data-path-feedback]').textContent.includes('Найдена выгрузка'), 'the selected project fills the exact export path with feedback');
                    }
                    await click(q('#card-save'));
                    const source = q('#source-list details[data-source-type=source]');
                    await click(source.querySelector('[data-check-source]'));
                    check(source.innerText.includes('EXPECTED_STATUS') && !source.innerText.includes('TECHNICAL_STATUS'),
                          'the real file observation is shown next to the explicit check in employee language');
                    check(q('#source-status-nav [aria-current=true] .badge-text').textContent === 'Найден',
                          'locating source files is distinguished from checking a runtime revision');
                    await click(q('#card-to-catalogue'));
                    await click(q('#catalogue-list button.catalogue-title'));
                    check(q('#source-status-nav [aria-current=true] .badge-text').textContent === 'Найден',
                          'the exact checked profile retains its observation across opening');
                """
                status = 'source_files_seen' if kind == 'catalog' else 'repository_marker_seen'
                script = scenario.replace('PICK_SELECTOR', '#card-new-pick' if kind == 'catalog' else '#card-new-git').replace(
                    'EXPECTED_STATUS', 'Найдены файлы исходников XML/BSL' if kind == 'catalog' else 'Найден признак репозитория').replace('TECHNICAL_STATUS', status)
                responses = [{'status':'cancelled'}, {'status':'selected','path':str(root if kind == 'catalog' else folder)}]
                with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'), \
                     patch.object(windows_path_picker, 'choose', side_effect=responses) as chooser:
                    run_portal_scenario(self, root, server, script)
                self.assertEqual([call.args[0] for call in chooser.call_args_list], ['folder', 'folder'])
                saved = profiles.load_profile(state)
                self.assertEqual(saved['revision'], initial['revision'] + 1)
                source, = effective_profile(saved)['sources']
                self.assertEqual((source['path'], source['settings']['kind']), (str(folder),kind))


if __name__ == '__main__':
    unittest.main()
