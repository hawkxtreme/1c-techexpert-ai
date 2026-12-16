"""Verify the RAS picker without connecting to a 1C cluster."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from portal_browser import run_portal_scenario
from src.techexpert import discovery, gui, profile_setup


class PortalRasSelectionTest(unittest.TestCase):
    def test_journal_picker_resolves_srvinfo_to_the_one_registered_base(self):
        from src.techexpert import profiles, rac, windows_path_picker
        from src.techexpert.profile_resources import effective_profile, prepare_editor_profile

        cluster = '11111111-1111-1111-1111-111111111111'
        ib = '22222222-2222-2222-2222-222222222222'
        node = '33333333-3333-3333-3333-333333333333'
        replies = dict(clusters=f'cluster : {cluster}\nname : Lab\nhost : training.invalid\nport : 2541\n',
                       infobases=f'infobase : {ib}\nname : Учебная база\n',
                       servers=f'server : {node}\nagent-host : training.invalid\nagent-port : 1540\n')
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            with patch.object(rac.RacClient,'execute', lambda _,operation,**kwargs: replies[operation]):
                found = discovery.inspect_ras('manager.invalid:1545',cluster=cluster)
            base_id = found['bases'][0]['id']
            flat = dict(schema_version=1, name='Учебная', bases=found['bases'], sources=[])
            graph = prepare_editor_profile(None, dict(view=flat, base_registrations=found['registrations'],
                                                      discovery_resources=found['resources']))['profile']
            original = profiles.save_profile(state,graph)
            directory = r'\\training.invalid\lab$\srvinfo'
            target = directory + r'\reg_2541' + '\\' + ib + r'\1Cv8Log'
            server = gui.create_server(state,desktop=True)
            server.path_picker_enabled = True
            script = r"""
                await click(q('#catalogue-list button.catalogue-title'));
                await click(q('#source-status-nav [data-source-pane=jr]'));
                await click(q('#card-new-pick'));
                check(q('#card-new-status').textContent.includes('узл') && q('#card-save').disabled && !q('#source-list details'),
                      'choosing a root on another host leaves the profile unchanged and explains how to recover');
                await click(q('#card-new-pick'));
                const panel = q('#source-list details[open][data-source-type=jr]');
                const path = panel.querySelector('[data-source-path]');
                const options = panel.querySelector('.journal-options'), feedback = panel.querySelector('[data-path-feedback]');
                check(path.value === EXPECTED && feedback.textContent.includes('RAS') && feedback.parentElement.contains(path),
                      'the selected path and its explanation stay together');
                check(document.activeElement === path && !options.open && !options.contains(path) &&
                      !options.contains(panel.querySelector('[data-source-check-status]')) && options.contains(panel.querySelector('[data-source-base]')),
                      'the new path has keyboard focus and the employee can check it before opening extra fields');
                await click(options.querySelector('summary'));
                const inputs = [...options.querySelectorAll('input[list]')];
                const [version, offset] = inputs;
                check(inputs.length === 2 && !version.value && !offset.value &&
                      [...version.list.options].map(row => row.value).join('|') === '8.3.27.1989|8.3.27.2074' &&
                      [...offset.list.options].some(row => row.value === '+03:00'),
                      'known builds and offsets are offered without attributing either to the source');
                version.value = '8.3.28.1234'; version.dispatchEvent(new Event('input',{bubbles:true}));
                offset.value = '+05:45'; offset.dispatchEvent(new Event('input',{bubbles:true}));
                await click(options.querySelector('summary'));
                path.value = MISSING_LOCAL;
                path.dispatchEvent(new Event('input',{bubbles:true}));
                const inspect = [...panel.querySelectorAll('button')].find(x => x.textContent === 'Проверить источник');
                inspect.focus(); await click(inspect);
                check(document.activeElement === inspect && panel.querySelector('[data-source-check-status]').textContent.includes('Путь не найден'),
                      'local source error stays next to the button and preserves keyboard focus');
                path.value = ROOT_PATH;
                path.dispatchEvent(new Event('input',{bubbles:true}));
                const resolve = panel.querySelector('[data-journal-folder]');
                check(resolve && !resolve.hidden,'a manually pasted cluster root has a visible action');
                await click(resolve);
                check(path.value === EXPECTED && resolve.hidden, 'manual and picked roots resolve identically');
                path.value = ROOT_PATH;
                path.dispatchEvent(new Event('input',{bubbles:true}));
                await click(q('#card-save'));
                check(q('#card-save').disabled, 'a direct save of a newly pasted root also stores only the specific path');
            """
            import json
            script = script.replace('EXPECTED', json.dumps(target)).replace('ROOT_PATH',json.dumps(directory))
            script = script.replace('MISSING_LOCAL',json.dumps(str(root/'missing-journal')))
            responses = [dict(status='selected',path=directory.replace('training.invalid','another.invalid')),
                         dict(status='selected',path=directory)]
            with patch.object(discovery,'default_starter_path',return_value=root/'missing.v8i'), \
                 patch.object(discovery,'inspect_ras',side_effect=AssertionError('path selection requested a network query')), \
                 patch.object(windows_path_picker,'choose',side_effect=responses):
                run_portal_scenario(self,root,server,script)
            final = profiles.load_profile(state)
            self.assertEqual(final['revision'], original['revision']+1)
            source, = effective_profile(final)['sources']
            self.assertEqual((source['path'],source['base_ids']), (target,[base_id]))
            self.assertEqual((source['settings']['platform_version'], source['settings']['utc_offset']),
                             ('8.3.28.1234', '+05:45'))

    def test_link_from_overview_copies_request_only_on_unique_match(self):
        from src.techexpert import profiles, rac, bsp_posting, bsp_posting_session
        cluster = '11111111-1111-1111-1111-111111111111'
        ib = '22222222-2222-2222-2222-222222222222'
        for mode in ('one', 'named', 'missing', 'ambiguous'):
            with self.subTest(mode), tempfile.TemporaryDirectory() as work:
                folder = Path(work)
                state = folder / 'state'
                base = dict(id='mine', name='Моя база', mode='server', connection='Srvr=example.invalid;Ref=erp;')
                view = dict(schema_version=1, name=base['name'], bases=[base], sources=[])
                if mode == 'named':
                    from src.techexpert import profile_setup, profile_catalogue
                    other = dict(id='active', name='Другая база', mode='file', connection=str(folder/'other'))
                    previous = profiles.save_profile(state, dict(view, name=other['name'], bases=[other]))
                    selection = profile_setup.inspect(state, connection_id='new')['selection']
                    plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view)))
                    reference = profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
                else:
                    profiles.save_profile(state, view)
                success = mode in ('one', 'named')
                catalogue = dict(clusters=f'cluster : {cluster}\nhost : example.invalid\nport : 1541\n',
                                 infobases=f'infobase : {ib}\nname : erp\n', servers='')
                if mode == 'missing':
                    catalogue['infobases'] = f'infobase : {ib}\nname : other\n'
                if mode == 'ambiguous':
                    catalogue['infobases'] += '\ninfobase : 33333333-3333-3333-3333-333333333333\nname : erp\n'
                calls = []
                def execute(client, operation, **options):
                    self.assertEqual(client.endpoint, 'admin.invalid:1645')
                    calls.append(operation)
                    return catalogue[operation]
                scenario = r"""
                    await click([...document.querySelectorAll('#catalogue-list button.catalogue-title')].find(
                      b => b.textContent.includes('Моя база')));
                    const copy = q('#posting-copy'), field = q('#posting-prompt'), period = q('#posting-period');
                    check(!q('#posting-tools').hidden && !q('#posting-details').hidden &&
                          q('#posting-hint').textContent.includes('example.invalid:1545') && copy.textContent.includes('Подключить'),
                          'explain the target before reading');
                    await click(q('#posting-details summary'));
                    const endpoint = q('#posting-endpoint');
                    endpoint.value='admin.invalid:1645'; endpoint.dispatchEvent(new Event('input'));
                    check(q('#posting-hint').textContent.includes(endpoint.value), 'preview actual server');
                    period.value='7'; period.dispatchEvent(new Event('change'));
                    let sent='';
                    Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{sent=t;}}});
                    await click(copy);
                    if (SUCCESS) {
                      check(sent.includes('days=7') && sent.includes('версия профиля REVISION') &&
                            sent.includes('LOCATION') && sent.includes('registration_sha256='),
                            'request for the saved connection and revision');
                      check(q('#posting-details').hidden && field.hidden && q('#card-save').disabled &&
                            !q('#posting-tools').hidden && q('#posting-status').textContent.includes('скопирован'),
                            'stay on saved overview after a single click');
                      await click(copy);
                    } else {
                      check(!sent && !field.value && q('#card-save').disabled && !q('#posting-status').hidden &&
                            !q('#posting-details').hidden, 'keep correction available without saving or copying');
                    }
                """.replace('SUCCESS', 'true' if success else 'false')
                revision = 3 if mode == 'named' else 2 if success else 1
                location = reference['connection_id'] if mode == 'named' else 'Текущее подключение'
                scenario = scenario.replace('REVISION', str(revision)).replace('LOCATION', location)
                with (patch.object(discovery, 'default_starter_path', return_value=folder/'absent.v8i'),
                      patch.object(rac.RacClient, 'execute', autospec=True, side_effect=execute),
                      patch.object(bsp_posting_session, 'capture') as capture):
                    run_portal_scenario(self, folder, gui.create_server(state, desktop=True), scenario)
                capture.assert_not_called()
                self.assertEqual(calls.count('infobases'), 1)
                self.assertNotIn('infobase_info', calls)
                after = profiles.load_profile(state)
                if mode == 'named':
                    self.assertEqual(after, previous)
                    _, after = profile_catalogue.inspect(state, reference['connection_id'])
                self.assertEqual(after['revision'], revision)
                self.assertEqual([b['id'] for b in after['bases']], ['mine'])
                target, = bsp_posting.targets(after)
                if success:
                    self.assertEqual(target['infobase'], ib)
                else:
                    self.assertIsNone(target)

    def test_existing_manual_address_fetches_sql_for_one_exact_base_without_showing_the_cluster_list(self):
        from src.techexpert import profiles, rac
        from src.techexpert.profile_resources import effective_profile

        cluster = '11111111-1111-1111-1111-111111111111'
        ib = '22222222-2222-2222-2222-222222222222'
        catalogue = dict(clusters=f'cluster : {cluster}\nhost : example.invalid\nport : 1541\n',
                         infobases=f'infobase : {ib}\nname : erp\n', servers='',
                         infobase_info=f'infobase : {ib}\nname : erp\ndbms : MSSQLServer\ndb-server : sql.invalid\ndb-name : separate_name\n')
        for index in range(120):
            catalogue['infobases'] += f'\ninfobase : 00000000-0000-0000-0000-{index:012d}\nname : alternate-{index}\n'
        calls=[]
        def execute(client, operation, **options):
            self.assertEqual(client.endpoint, 'example.invalid:1545')
            calls.append((operation, options.get('infobase')))
            return catalogue[operation]
        with tempfile.TemporaryDirectory() as work:
            folder=Path(work)
            state=folder/'state'
            base=dict(id='mine',name='Моя ИБ',mode='server',connection='Srvr=example.invalid;Ref=erp;')
            profiles.save_profile(state, dict(schema_version=1,name=base['name'],bases=[base],sources=[]))
            scenario=r"""
                await click(q('#catalogue-list button.catalogue-title'));
                await click(q('#source-status-nav [data-source-pane=sql]'));
                check(q('#card-new-sql').textContent.includes('example.invalid:1545') && !q('#card-other-ras').hidden,
                      'the employee sees the address before the first RAS request');
                await click(q('#card-new-sql'));
                check(shown('sources') && q('#sources-heading').textContent==='Моя ИБ' &&
                      q('#card-save-status').textContent.includes('1433') && !q('#source-list').hidden,
                      'a single action fills SQL for the exact base and returns a local result');
                const current=q('#source-list > [data-source-id]:not([hidden])');
                check(current.dataset.sourceType==='sql' && current.querySelector('[data-source-host]').value==='sql.invalid',
                      'only the confirmed SQL server is proposed');
                await click(q('#card-save'));
                check(q('#card-save-status').textContent.includes('сохранены'), 'save is explicit');
            """
            with patch.object(discovery, 'default_starter_path', return_value=folder/'absent.v8i'), \
                 patch.object(rac.RacClient, 'execute', autospec=True, side_effect=execute):
                run_portal_scenario(self, folder, gui.create_server(state, desktop=True), scenario)
            saved=effective_profile(profiles.load_profile(state))
            self.assertEqual([b['id'] for b in saved['bases']], ['mine'])
            self.assertEqual(saved['sources'][0]['settings']['databases'], {'mine':'separate_name'})
            self.assertEqual([key for name,key in calls if name=='infobase_info'], [ib])

    def test_denied_selected_ras_properties_continue_with_windows_in_one_action(self):
        self._windows_sql(registered=True)

    def test_windows_sql_by_manual_address_skips_the_denied_properties_request(self):
        self._windows_sql(registered=False)

    def _windows_sql(self, *, registered):
        import os
        from src.techexpert import profiles, rac, windows_cluster
        from src.techexpert.profile_resources import effective_profile, prepare_editor_profile

        if os.name != 'nt':
            self.skipTest('the Windows account action is offered on Windows')
        cluster = '11111111-1111-1111-1111-111111111111'
        ib = '22222222-2222-2222-2222-222222222222'
        node = '33333333-3333-3333-3333-333333333333'
        host = 'training.invalid'
        endpoint = host + ':1545'
        summaries = dict(
            clusters=f'cluster : {cluster}\nname : Lab\nhost : {host}\nport : 1541\n',
            infobases=f'infobase : {ib}\nname : training\n',
            servers=f'server : {node}\nagent-host : {host}\nagent-port : 1540\ncluster-port : 1541\n',
            processes=f'process : {node}\nhost : {host}\nport : 1560\npid : 9001\n'
                      'started-at : 2026-11-26T01:00:00\nrunning : yes\n',
        )
        requests = []
        def read_ras(_, operation, **options):
            requests.append((operation, options.get('infobase')))
            if operation == 'infobase_info':
                self.assertEqual(options['infobase'], ib)
                raise rac.InfobaseAccessDenied('Недостаточно прав для чтения свойств ИБ.')
            return summaries[operation]

        def read_windows(actual_host, registration, workers, *, timeout):
            self.assertEqual((actual_host, registration['name'], set(workers)), (host, 'training', {1560}))
            self.assertLessEqual(timeout, 23)
            return {'dbms':'MSSQLServer', 'db-server':'sql.invalid', 'db-name':'training_sql'}, 1560

        scenario = r"""
            await click(q('#catalogue-list button.catalogue-title'));
            await click(q('#source-status-nav [data-source-pane=sql]'));
            const alternate = q('#card-new-sql-windows');
            check(!alternate.hidden && q('#card-save').disabled, 'Windows can be chosen before reading properties');
            await click(SQL_ACTION);
            const panel = q('#source-list details[open][data-source-type=sql]');
            check(panel && !panel.hidden && !q('#card-save').disabled, 'one Windows read fills the draft source');
            const fields = [...panel.querySelectorAll('input')].map(field => field.value);
            check(fields.includes('sql.invalid') && fields.includes('training_sql') &&
                  q('#card-save-status').textContent.includes('порт') &&
                  q('#card-save-status').textContent.includes('Windows'), 'the selected reader, address and proposed port are visible');
            await click(q('#card-save'));
        """
        scenario = scenario.replace('SQL_ACTION', "q('#card-new-sql')" if registered else 'alternate')
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            with patch.object(rac.RacClient, 'execute', autospec=True, side_effect=read_ras):
                found = discovery.inspect_ras(endpoint, cluster=cluster)
                base_id = found['bases'][0]['id']
                view = dict(schema_version=1, name='Учебная', bases=found['bases'], sources=[])
                graph = prepare_editor_profile(None, dict(view=view, base_registrations=found['registrations'],
                                                          discovery_resources=found['resources']))['profile']
                if not registered:
                    graph = prepare_editor_profile(None, dict(view=view))['profile']
                saved = profiles.save_profile(state, graph, expected_revision=0)
                requests.clear()
                with patch.object(windows_cluster, 'require_platform', return_value=host), \
                     patch.object(windows_cluster, '_read_com', side_effect=read_windows) as com:
                    server = gui.create_server(state, desktop=True)
                    run_portal_scenario(self, root, server, scenario)
                com.assert_called_once()
            self.assertEqual(requests.count(('infobase_info', ib)), int(registered))
            final = profiles.load_profile(state)
            self.assertEqual(final['revision'], saved['revision'] + 1)
            source, = effective_profile(final)['sources']
            self.assertEqual((source['host'], source['base_ids'], source['settings']['databases']),
                             ('sql.invalid', [base_id], {base_id:'training_sql'}))
            self.assertEqual(source['settings']['port'], 1433)
            self.assertIn('windows_com_info', [r['kind'] for r in final['bases'][0]['registrations']])

    def test_sql_card_fills_only_the_selected_database_from_fresh_or_saved_ras_properties(self):
        from src.techexpert import profiles, rac
        from src.techexpert.inputs import InputError
        from src.techexpert.profile_resources import effective_profile, prepare_editor_profile

        cluster = '11111111-1111-1111-1111-111111111111'
        ib = '22222222-2222-2222-2222-222222222222'
        node = '33333333-3333-3333-3333-333333333333'
        replies = dict(clusters=f'cluster : {cluster}\nname : Lab\nhost : training.invalid\nport : 1541\n',
                       infobases=f'infobase : {ib}\nname : sample\n',
                       servers=f'server : {node}\nagent-host : training.invalid\nagent-port : 1540\n',
                       infobase_info=f'infobase : {ib}\nname : sample\ndbms : PostgreSQL\ndb-server : sql.invalid\ndb-name : sample_sql\n')
        for cached, named_instance in ((False, False), (True, False), (True, True)):
            with self.subTest(cached=cached, named_instance=named_instance), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                state = root / 'state'
                calls = []
                reject_first = [False]

                def execute(client, operation, cluster=None, **options):
                    calls.append((operation, cluster, options.get('infobase')))
                    if operation == 'infobase_info' and reject_first[0]:
                        reject_first[0] = False
                        raise InputError('Недостаточно прав для чтения свойств')
                    response = replies[operation]
                    if named_instance and operation == 'infobase_info':
                        response = response.replace('PostgreSQL', 'MSSQLServer').replace('sql.invalid', r'sql.invalid\ERP')
                    return response

                with patch.object(rac.RacClient, 'execute', autospec=True, side_effect=execute), \
                     patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                    found = discovery.inspect_ras('manager.invalid:1545', cluster=cluster)
                    base_id = found['bases'][0]['id']
                    flat = dict(schema_version=1, name='Учебная база', bases=found['bases'], sources=[])
                    graph = prepare_editor_profile(None, dict(view=flat, base_registrations=found['registrations'],
                                                               discovery_resources=found['resources']))['profile']
                    if cached:
                        info = discovery.inspect_ras('manager.invalid:1545', cluster=cluster, infobase=ib)
                        graph = prepare_editor_profile(graph, dict(view=effective_profile(graph), base_registrations=info['registrations'],
                                                                  discovery_resources=info['resources']))['profile']
                    original = profiles.save_profile(state, graph, expected_revision=0)
                    calls.clear()
                    reject_first[0] = not cached
                    scenario = r"""
                        await click(q('#catalogue-list button.catalogue-title'));
                        await click(q('#source-status-nav [data-source-pane=sql]'));
                        const fill = q('#card-new-sql');
                        check(fill && !fill.hidden && q('#card-save').disabled, 'SQL has an explicit shortcut without probing on view');
                        RAW_OR_CACHED
                        await click(fill);
                        const panel = q('#source-list details[open][data-source-type=sql]');
                        check(panel && !panel.hidden && !q('#card-save').disabled, 'one action fills the draft source');
                        const values = [...panel.querySelectorAll('input')].map(field => field.value);
                        check(values.includes('sql.invalid') && values.includes('sample_sql'), 'the selected SQL host and database are visible');
                        check(q('#card-save-status').textContent.includes('порт') && q('#source-status-nav [aria-current=true] .badge-text').textContent === 'Не проверен',
                              'the default port and unverified SQL access are distinguished');
                        await click(q('#card-save'));
                    """
                    branch = ("""check(fill.textContent.includes('сохранён'), 'saved properties can be used offline');""" if cached else r"""
                        check(fill.textContent.includes('свойствам 1С'), 'fresh read is labelled');
                        await click(fill);
                        check(q('#card-new-status').textContent.includes('прав') && q('#card-save').disabled &&
                              !q('#source-list details') && q('#card-new-sql-windows').hidden,
                              'an unclassified error stays next to the button and preserves manual entry');
                    """)
                    if named_instance:
                        scenario = r"""
                            await click(q('#catalogue-list button.catalogue-title'));
                            await click(q('#source-status-nav [data-source-pane=sql]'));
                            const reports = q('#card-new-reported');
                            check(!reports.hidden && reports.textContent.includes('sql.invalid\\ERP') &&
                                  reports.textContent.includes('sample_sql'), 'the employee sees even an incomplete connection description');
                            await click(q('#card-new-sql'));
                            check(!q('#source-list details') && q('#card-save').disabled && !q('#card-new-manual').hidden &&
                                  q('#card-new-status').textContent.includes('вручную'), 'a named instance must not silently use a guessed SQL port');
                        """
                    run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario.replace('RAW_OR_CACHED', branch))
                self.assertEqual(calls, [] if cached else [('infobase_info', cluster, ib)] * 2)
                saved = profiles.load_profile(state)
                if named_instance:
                    self.assertEqual(saved, original)
                    continue
                self.assertEqual(saved['revision'], original['revision'] + 1)
                source, = effective_profile(saved)['sources']
                self.assertEqual((source['type'], source['host'], source['base_ids']), ('sql', 'sql.invalid', [base_id]))
                self.assertEqual(source['settings']['databases'], {base_id:'sample_sql'})
                self.assertEqual(source['settings']['port'], 5432)

    def test_explicit_search_selects_only_the_requested_scope(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            base = dict(id='base', name='Test ERP', mode='server', connection='Srvr=lab.invalid:1541;Ref=erp_copy_training2')
            selection = profile_setup.inspect(state, connection_id='new')['selection']
            plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=dict(
                schema_version=1, name='Test ERP', bases=[base], sources=[]))))
            profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
            calls = []

            def ras(endpoint, *, cluster, **options):
                calls.append((endpoint, cluster))
                if cluster is None:
                    identifiers = ['alpha', 'beta'] if endpoint.startswith('multi') else ['alpha']
                    if endpoint == 'empty.invalid:1545':
                        identifiers = []
                    return dict(clusters=[dict(name=key, cluster=key) for key in identifiers])
                if endpoint == 'denied.invalid:1545':
                    raise ValueError('Нет доступа к списку баз')
                return dict(bases=[dict(base, id='found', name='Найденная база')])

            scenario = """
                await click(q('#catalogue-list button'));
                await click(q('#card-advanced'));
                q('#ras-panel').open = true;
                const known = q('#ras-known');
                check(!q('#ras-known-field').hidden && known.options.length === 2, 'missing suggested address');
                known.selectedIndex = 1;
                known.dispatchEvent(new Event('change'));
                check(q('#ras-endpoint').value === 'lab.invalid:1545', 'expected RAS port, not application port');
                await click(q('#read-clusters'));
                check(!q('#ras-results').hidden && q('#ras-cluster-field').hidden, 'one cluster requires another click');
                check(!q('#ras-candidates button').disabled, 'saved base without selecting it');
                const rasFilter = q('#ras-filter');
                rasFilter.value = q('#ras-candidates .connection-address').textContent;
                rasFilter.dispatchEvent(new Event('input'));
                check(q('#ras-candidates').children.length === 1, 'pasting the displayed RAS address must find the same base');
                rasFilter.value = 'нет-такой-базы';
                rasFilter.dispatchEvent(new Event('input'));
                const reset = q('#ras-filter-clear');
                check(q('#ras-candidates').hidden && reset && !reset.hidden, 'direct recovery from an empty RAS search');
                await click(reset);
                check(!rasFilter.value && document.activeElement === rasFilter && q('#ras-candidates').children.length === 1,
                      'clearing RAS search keeps its cluster and restores focus');
                const endpoint = value => {
                    const address = q('#ras-endpoint');
                    address.value = value;
                    address.dispatchEvent(new Event('input'));
                    check(q('#ras-results').hidden && q('#ras-cluster-choice').hidden, 'stale results after address change');
                };
                endpoint('multi.invalid:1545');
                await click(q('#read-clusters'));
                const clusters = q('#ras-cluster');
                check(clusters.value === '' && q('#ras-results').hidden, 'auto-selected one of multiple clusters');
                clusters.value = 'beta';
                clusters.dispatchEvent(new Event('change'));
                await ready();
                check(!q('#ras-results').hidden && !q('#read-ras-bases').hidden, 'chosen cluster did not load');
                endpoint('denied.invalid:1545');
                await click(q('#read-clusters'));
                check(q('#ras-status').textContent.includes('Нет доступа') && !q('#read-ras-bases').hidden, 'missing local denial/retry');
                endpoint('empty.invalid:1545');
                await click(q('#read-clusters'));
                check(q('#ras-cluster-choice').hidden && q('#cluster-status').textContent.includes('не вернул'), 'missing empty cluster state');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'), \
                 patch.object(gui.profiles, 'discover_ras', side_effect=ras):
                run_portal_scenario(self, root, gui.create_server(state), scenario)
            self.assertEqual(calls, [
                ('lab.invalid:1545', None), ('lab.invalid:1545', 'alpha'),
                ('multi.invalid:1545', None), ('multi.invalid:1545', 'beta'),
                ('denied.invalid:1545', None), ('denied.invalid:1545', 'alpha'),
                ('empty.invalid:1545', None),
            ])
