"""A selected RAS scope supplies configuration candidates, not data access."""
import json
import unittest
from pathlib import Path
from copy import deepcopy
from unittest.mock import patch

from src.techexpert import discovery,rac
from src.techexpert.inputs import InputError

C='11111111-1111-1111-1111-111111111111'
IB='22222222-2222-2222-2222-222222222222'
NODE='33333333-3333-3333-3333-333333333333'
OTHER='44444444-4444-4444-4444-444444444444'


class RasDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.calls=[];self.denied=set();self.access_denied=set();self.real=rac.RacClient
        self.texts=dict(clusters='cluster : '+C+'\nname : Cluster\nhost : app.invalid\nport : 1541\n\ncluster : '+OTHER+'\nhost : other.invalid\nport : 2541\n',
            infobases='infobase : '+IB+'\nname : orders\ndescr : not SQL metadata\n',
            servers='server : '+NODE+'\nagent-host : node.invalid\nagent-port : 1540\n',
            infobase_info='infobase : '+IB+'\nname : orders\ndbms : PostgreSQL\ndb-server : db.invalid\ndb-name : orders_sql\ndb-pwd : private-secret\n')
        def client(*args,**kwargs):
            value=self.real(*args,**kwargs)
            def execute(operation,cluster=None,**options):
                self.calls.append((operation,cluster,options));self.assertLessEqual(options.get('timeout_seconds',23),23)
                if operation in self.access_denied:raise rac.InfobaseAccessDenied('RAS access denied')
                if operation in self.denied:raise InputError('private inaccessible response')
                return self.texts[operation]
            value.execute=execute;return value
        self.patcher=patch.object(rac,'RacClient',side_effect=client);self.patcher.start();self.addCleanup(self.patcher.stop)

    def test_common_resources_are_returned_once_and_only_for_the_selected_cluster(self):
        result=discovery.inspect_ras('management.invalid:1545',cluster=C)
        self.assertEqual(len(result['bases']),1);base=result['bases'][0]
        self.assertEqual(base['mode'],'server');self.assertEqual(discovery.connection_parameters(base['connection']),dict(srvr='app.invalid:1541',ref='orders'))
        self.assertEqual(len(result['resources']['clusters']),1);self.assertEqual(len(result['resources']['nodes']),1)
        self.assertEqual(result['resources']['nodes'][0]['name'],'node.invalid')
        self.assertEqual(result['registrations'][base['id']][0]['infobase_id'],IB)
        self.assertNotIn('other.invalid',str(result['resources']))
        self.assertEqual({op for op,_,_ in self.calls},{'clusters','infobases','servers'})
        self.assertTrue(all(cluster in (None,C) for _,cluster,_ in self.calls));self.assertFalse(result['sql_connected'])

    def test_unavailable_node_list_does_not_discard_available_infobases_or_mean_no_nodes(self):
        self.denied.add('servers');result=discovery.inspect_ras('management.invalid:1545',cluster=C)
        self.assertEqual(len(result['bases']),1);self.assertEqual(result['availability']['nodes'],'unavailable')
        self.assertIsNone(result['node_observations']);self.assertEqual(result['resources']['nodes'],[])

    def test_unknown_application_host_is_not_guessed_from_the_ras_endpoint(self):
        self.denied.add('clusters');result=discovery.inspect_ras('management.invalid:1545',cluster=C)
        base=result['bases'][0];self.assertEqual(base['connection'],'RAS=management.invalid:1545;Cluster='+C+';IB='+IB)
        self.assertEqual(result['availability']['cluster_properties'],'unavailable')
        self.assertFalse(result['registrations'][base['id']][0]['cluster_host'])
        from src.techexpert.profile_resources import compose_profile
        proposed=compose_profile(None,dict(schema_version=1,name='RAS',bases=result['bases'],sources=[]),base_registrations=result['registrations'],discovery_resources=result['resources'])['profile']
        bound=next(c for c in proposed['clusters'] if c['id']==proposed['bases'][0]['cluster_id'])
        self.assertEqual(len(bound['node_ids']),1)

    def test_exact_address_reads_one_cluster_and_returns_only_the_matching_registration(self):
        for index in range(120):
            self.texts['infobases'] += f'\ninfobase : 00000000-0000-0000-0000-{index:012d}\nname : unrelated-{index}\n'
        chosen = discovery.match_ras_registration('management.invalid:1545', 'Srvr="APP.invalid:1541";Ref="orders";')
        self.assertEqual(chosen['status'], 'matched')
        self.assertEqual((chosen['base']['name'], chosen['registrations'][0]['infobase_id']), ('orders', IB))
        self.assertNotIn('unrelated-', str(chosen))
        self.assertNotIn('infobase_info', [op for op, _, _ in self.calls])
        self.assertTrue(all(cluster in (None, C) for _, cluster, _ in self.calls))
        self.calls.clear()
        changed = discovery.match_ras_registration('management.invalid:1545', 'Srvr=app.invalid:2541;Ref=orders;')
        self.assertEqual(changed['status'], 'cluster_choice_required')
        self.assertEqual([op for op, _, _ in self.calls], ['clusters'])
        self.texts['infobases'] += f'\ninfobase : {OTHER}\nname : orders\n'
        ambiguous = discovery.match_ras_registration('management.invalid:1545', 'Srvr=app.invalid;Ref=orders;')
        self.assertEqual(ambiguous['status'], 'registration_choice_required')
        self.calls.clear()
        with self.assertRaises(InputError):
            discovery.match_ras_registration('management.invalid:1545','Srvr=app.invalid;Ref=orders;Usr=someone')
        self.assertEqual(self.calls, [])

    def test_journal_directory_uses_only_the_current_registration_without_opening_a_server(self):
        from src.techexpert.profile_files import select_journal_folder
        from src.techexpert.profile_resources import prepare_editor_profile

        found = discovery.inspect_ras('management.invalid:1545', cluster=C)
        base_id = found['bases'][0]['id']
        view = dict(schema_version=1, name='Ordinary', bases=found['bases'], sources=[])
        graph = prepare_editor_profile(None, dict(view=view, base_registrations=found['registrations'],
                                                  discovery_resources=found['resources']))['profile']
        original = deepcopy(graph)
        start = len(self.calls)
        root = r'\\app.invalid\test$\srvinfo'
        registry = root + r'\reg_1541'
        base = registry + '\\' + IB
        target = base + r'\1Cv8Log'
        with patch('os.scandir', side_effect=AssertionError('a suggestion opened a directory')):
            for selection in (root, registry, base):
                result = select_journal_folder(selection, graph, base_id)
                self.assertEqual((result['status'], result['path']), ('suggested', target))
            self.assertEqual(select_journal_folder(target, graph, base_id)['path'], target)
            share = select_journal_folder(r'\\app.invalid\srvinfo', graph, base_id)
            self.assertEqual(share['path'], r'\\app.invalid\srvinfo\reg_1541' + '\\' + IB + r'\1Cv8Log')
            self.assertEqual(select_journal_folder('/archive/srvinfo', graph, base_id)['path'],
                             '/archive/srvinfo/reg_1541/'+IB+'/1Cv8Log')
            for selection, profile, bid in (
                (root, None, None), (root, graph, 'absent'), (root.replace('app.invalid','another.invalid'), graph, base_id),
                (registry.replace('1541','2541'), graph, base_id), (target.replace(IB,OTHER), graph, base_id),
                (r'C:\work\..\srvinfo', graph, base_id),
            ):
                result = select_journal_folder(selection, profile, bid)
                self.assertEqual(result['status'], 'choose_folder')
                self.assertNotIn('path',result)
            for path in (r'\\files.invalid\for-employee\1Cv8Log', r'C:\measurements\one-database'):
                self.assertEqual(select_journal_folder(path, None, None)['path'],path)
            changed = deepcopy(graph)
            link = next(row for row in changed['connections'] if row['kind']=='rac')
            link['credential_ref'] = 'another-operator'
            self.assertEqual(select_journal_folder(root, changed, base_id)['status'], 'choose_folder')
        self.assertEqual(self.calls[start:],[])
        self.assertEqual(graph,original)

    def test_journal_preserves_ras_identity_for_equivalent_spelling_of_the_application_address(self):
        from src.techexpert.profile_files import select_journal_folder
        from src.techexpert.profile_resources import prepare_editor_profile

        self.texts['infobases']=self.texts['infobases'].replace('name : orders','name : Учебная база')
        found=discovery.inspect_ras('management.invalid:1545',cluster=C)
        base_id=found['bases'][0]['id']
        flat=dict(schema_version=1,name='Учебная база',bases=found['bases'],sources=[])
        graph=prepare_editor_profile(None,dict(view=flat,base_registrations=found['registrations'],
                                               discovery_resources=found['resources']))['profile']
        root=r'\\app.invalid\logs\srvinfo'
        with patch('os.scandir',side_effect=AssertionError('path suggestion performed I/O')):
            self.assertEqual(select_journal_folder(root,graph,base_id)['status'],'suggested')
            changed=deepcopy(graph)
            changed['bases'][0]['connection_parameters']['ref']='Другая база'
            self.assertEqual(select_journal_folder(root,changed,base_id)['status'],'choose_folder')

    def test_terminal_setup_retries_only_the_journal_path_and_saves_the_scoped_selection(self):
        import io
        import tempfile
        from src.techexpert.setup_profile import SetupProfile
        from src.techexpert.terminal_setup import TerminalSetup

        found = discovery.inspect_ras('management.invalid:1545',cluster=C)
        directory = r'\\app.invalid\test$\srvinfo'
        with tempfile.TemporaryDirectory() as work:
            setup = SetupProfile(Path(work))
            setup.add_bases(found['bases'],found)
            calls = len(self.calls)
            steps = ['2','1',directory.replace('app.invalid','another.invalid'),directory,'','']
            transcript = io.StringIO()
            terminal = TerminalSetup(setup,io.StringIO('\n'.join(steps)+'\n'),transcript)
            terminal.edit_source()
            self.assertIn('Узел выбранной папки',transcript.getvalue())
            self.assertIn('подставлен по регистрации RAS',transcript.getvalue())
            self.assertEqual(transcript.getvalue().count('Тип источника'),1)
            self.assertEqual(setup.save()['status'],'saved')
            source, = SetupProfile(Path(work)).view['sources']
            self.assertEqual((source['type'],source['path'],source['base_ids']),
                             ('jr',directory+r'\reg_1541'+'\\'+IB+r'\1Cv8Log',[found['bases'][0]['id']]))
            self.assertEqual(self.calls[calls:],[])

    def test_cluster_enumeration_does_not_read_other_cluster_or_infobase_properties(self):
        result=discovery.inspect_ras('management.invalid:1545')
        self.assertEqual(len(result['clusters']),2);self.assertEqual(result['bases'],[])
        self.assertEqual([op for op,_,_ in self.calls],['clusters'])

    def test_info_reads_only_the_selected_uuid_and_never_returns_access_secrets(self):
        result=discovery.inspect_ras('management.invalid:1545',cluster=C,infobase=IB)
        self.assertEqual([op for op,_,_ in self.calls],['infobase_info'])
        self.assertEqual(self.calls[0][2]['infobase'],IB)
        self.assertEqual(result['properties']['db-name'],'orders_sql');self.assertNotIn('private-secret',str(result))
        self.assertFalse(result['sql_connected'])

    def test_namespace_changes_do_not_reuse_one_candidate_id(self):
        local=discovery.inspect_ras('localhost:1545',cluster=C)
        container=discovery.inspect_ras('localhost:1545',cluster=C,docker_container='other-namespace')
        self.assertNotEqual(local['bases'][0]['id'],container['bases'][0]['id'])

    def test_selected_info_suggests_sql_only_for_its_current_scoped_registration(self):
        from src.techexpert.profile_resources import compose_profile,effective_profile
        found=discovery.inspect_ras('management.invalid:1545',cluster=C)
        flat=dict(schema_version=1,name='RAS',bases=found['bases'],sources=[])
        initial=compose_profile(None,flat,base_registrations=found['registrations'],discovery_resources=found['resources'])['profile']
        info=discovery.inspect_ras('management.invalid:1545',cluster=C,infobase=IB)
        result=compose_profile(initial,effective_profile(initial),base_registrations=info['registrations'],discovery_resources=info['resources'])
        suggestion=result['source_suggestions'][0]
        self.assertEqual(suggestion['host'],'db.invalid');self.assertEqual(suggestion['settings']['databases'],{found['bases'][0]['id']:'orders_sql'})
        self.assertFalse(suggestion['connected']);self.assertEqual(result['profile']['sources'],[])
        self.assertEqual(result['profile']['bases'][0]['connection_method'],'direct')
        rid=next(c['id'] for c in result['profile']['connections'] if c['kind']=='rac')
        changed=compose_profile(result['profile'],effective_profile(result['profile']),connection_edits={rid:dict(address='new.invalid:1545')})
        self.assertEqual(changed['source_suggestions'],[])

    def test_composite_db_server_does_not_guess_a_port_or_host(self):
        from src.techexpert.profile_resources import compose_profile,effective_profile
        self.texts['infobase_info']=self.texts['infobase_info'].replace('db.invalid','db.invalid port=6543')
        info=discovery.inspect_ras('management.invalid:1545',cluster=C,infobase=IB)
        flat=dict(schema_version=1,name='RAS',bases=info['bases'],sources=[])
        result=compose_profile(None,flat,base_registrations=info['registrations'],discovery_resources=info['resources'])
        self.assertEqual(result['source_suggestions'],[])

    def test_suggestion_does_not_replace_existing_sql_configuration(self):
        from src.techexpert.profile_resources import compose_profile,effective_profile
        info=discovery.inspect_ras('management.invalid:1545',cluster=C,infobase=IB)
        bid=info['bases'][0]['id']
        flat=dict(schema_version=1,name='RAS',bases=info['bases'],sources=[dict(id='sql',type='sql',host='user-selected.invalid',path='',base_ids=[bid],settings=dict(engine='postgresql',databases={bid:'user_sql'},credential_ref='existing-private-ref'))])
        result=compose_profile(None,flat,base_registrations=info['registrations'],discovery_resources=info['resources'])
        sql=effective_profile(result['profile'])['sources'][0]
        self.assertEqual(sql['host'],'user-selected.invalid');self.assertEqual(sql['settings']['databases'],{bid:'user_sql'})
        self.assertEqual(sql['settings']['credential_ref'],'existing-private-ref');self.assertEqual(result['source_suggestions'][0]['host'],'db.invalid')

    def test_new_locator_uses_its_selected_docker_rac_scope(self):
        from src.techexpert.profile_resources import compose_profile
        info=discovery.inspect_ras('localhost:1545',cluster=C,infobase=IB,docker_container='selected-rac-container')
        flat=dict(schema_version=1,name='RAS',bases=info['bases'],sources=[])
        result=compose_profile(None,flat,base_registrations=info['registrations'],discovery_resources=info['resources'])
        base=result['profile']['bases'][0];cluster=next(c for c in result['profile']['clusters'] if c['id']==base['cluster_id'])
        connection=next(c for c in result['profile']['connections'] if c['id']==cluster['ras_connection_id'])
        self.assertEqual(connection['settings']['docker_container'],'selected-rac-container')
        self.assertEqual(base['mode_origin']['origin'],'ras_selected_infobase_info')
        self.assertEqual(result['source_suggestions'][0]['namespace'],'selected-rac-container')

    def windows_catalogue(self):
        self.texts['servers'] = (f'server : {NODE}\nagent-host : app.invalid\nagent-port : 1540\ncluster-port : 1541\n'
                                 f'\nserver : {OTHER}\nagent-host : other.invalid\nagent-port : 2540\ncluster-port : 1541\n')
        self.texts['processes'] = (f'process : {NODE}\nhost : app.invalid\nport : 1560\npid : 9001\n'
                                   'started-at : 2026-11-26T01:00:00\nrunning : yes\n'
                                   f'\nprocess : {OTHER}\nhost : other.invalid\nport : 2560\npid : 9002\n'
                                   'started-at : 2026-11-26T01:00:00\nrunning : yes\n')
        platform = patch('src.techexpert.windows_cluster.require_platform', return_value='app.invalid')
        platform.start()
        self.addCleanup(platform.stop)

    def windows_properties(self):
        return discovery.inspect_ras('app.invalid:1545', cluster=C, infobase=IB, properties_via='windows-com')

    def windows_response(self, argv, **kwargs):
        self.assertEqual(argv[-2], '-Command')
        self.assertNotIn('orders_sql', argv[-1])
        self.assertEqual(json.loads(kwargs['input_data']),
                         dict(host='app.invalid', name='orders', cluster_port=1541, agent_port=1540,
                              ports=[1560], connector_build='8.3.27.2074'))
        self.assertLessEqual(kwargs['timeout'], 23)
        properties = {'dbms':'MSSQLServer', 'db-server':'db.invalid', 'db-name':'orders_sql'}
        return 0, json.dumps(dict(status='observed', worker_port=1560, properties=properties)).encode(), b''

    def test_match_properties_are_opt_in_and_scoped_to_one_registration(self):
        from src.techexpert import profiles
        from src.techexpert.profile_resources import compose_profile
        options = dict(endpoint='app.invalid:1545', match_connection='Srvr=app.invalid;Ref=orders;')
        self.texts['infobases'] += f'\ninfobase : {OTHER}\nname : another-base\n'
        match = profiles.discover_ras(**options)
        self.assertNotIn('properties', match)
        self.assertNotIn('infobase_info', [op for op, _, _ in self.calls])
        found = profiles.discover_ras(**options, properties_via='ras')
        self.assertEqual(found['properties']['db-name'], 'orders_sql')
        self.assertFalse(found['sql_connected'])
        self.assertNotIn('private-secret', str(found))
        self.assertNotIn('another-base', str(found))
        self.assertEqual([o['infobase'] for op, _, o in self.calls if op == 'infobase_info'], [IB])
        self.windows_catalogue()
        self.calls.clear()
        with patch('src.techexpert.windows_cluster.run_bounded', side_effect=self.windows_response) as com:
            found = profiles.discover_ras(**options, properties_via='windows-com')
        com.assert_called_once()
        self.assertNotIn('infobase_info', [op for op, _, _ in self.calls])
        self.assertEqual([row['kind'] for row in found['registrations']], ['ras', 'windows_com_info'])
        self.assertFalse(found['sql_connected'])
        self.assertNotIn('another-base', str(found))
        bid = found['base']['id']
        source, = compose_profile(None, dict(schema_version=1, name='RAS', bases=[found['base']], sources=[]),
                                 base_registrations={bid: found['registrations']},
                                 discovery_resources=found['resources'])['source_suggestions']
        self.assertEqual(source['settings']['databases'], {bid:'orders_sql'})

    def test_ambiguous_match_or_renamed_registration_does_not_supply_sql(self):
        from src.techexpert import profiles
        from src.techexpert.profile_resources import compose_profile
        options = dict(endpoint='app.invalid:1545', match_connection='Srvr=app.invalid;Ref=orders;')
        self.windows_catalogue()
        with self.assertRaises(InputError):
            profiles.discover_ras(**options, cluster=C, properties_via='windows-com')
        self.assertEqual(self.calls, [])
        self.texts['infobase_info'] = self.texts['infobase_info'].replace('name : orders\n','name : renamed\n')
        with self.assertRaisesRegex(InputError, 'изменилась'):
            profiles.discover_ras(**options, properties_via='ras')
        match = profiles.discover_ras(**options)
        bid = match['base']['id']
        info = discovery.inspect_ras('app.invalid:1545', cluster=C, infobase=IB)
        proposed = compose_profile(None, dict(schema_version=1, name='RAS', bases=[match['base']], sources=[]),
                                   base_registrations={bid: match['registrations'] + info['registrations'][bid]},
                                   discovery_resources=match['resources'])
        self.assertEqual(proposed['source_suggestions'], [])
        self.texts['infobases'] += f'\ninfobase : {OTHER}\nname : orders\n'
        with patch('src.techexpert.windows_cluster.run_bounded') as com:
            result = profiles.discover_ras(**options, properties_via='windows-com')
        self.assertEqual(result['status'], 'registration_choice_required')
        self.assertNotIn('properties', result)
        com.assert_not_called()

    def test_automatic_properties_only_fall_back_on_exact_access_denial(self):
        from src.techexpert import profiles

        options = dict(endpoint='app.invalid:1545', match_connection='Srvr=app.invalid;Ref=orders;',
                       properties_via='auto')
        with patch('src.techexpert.windows_cluster.run_bounded') as com:
            ras_result = profiles.discover_ras(**options)
            com.assert_not_called()
        self.assertEqual(ras_result['registrations'][-1]['kind'], 'ras_info')

        self.denied.add('infobase_info')
        with patch('src.techexpert.windows_cluster.run_bounded') as com:
            with self.assertRaisesRegex(InputError, 'private inaccessible response'):
                profiles.discover_ras(**options)
            com.assert_not_called()

        self.denied.clear()
        self.access_denied.add('infobase_info')
        with patch('src.techexpert.windows_cluster.require_platform', side_effect=InputError('unsupported')):
            with self.assertRaises(rac.InfobaseAccessDenied):
                profiles.discover_ras(**options)

        self.windows_catalogue()
        self.calls.clear()
        with patch('src.techexpert.windows_cluster.run_bounded', side_effect=self.windows_response) as com:
            windows_result = profiles.discover_ras(**options)
            com.assert_called_once()
        info, = [scope for operation, _, scope in self.calls if operation == 'infobase_info']
        self.assertEqual(info['infobase'], IB)
        self.assertEqual(windows_result['registrations'][-1]['kind'], 'windows_com_info')
        self.assertEqual(windows_result['registrations'][-1]['infobase_id'], IB)
        self.assertFalse(windows_result['sql_connected'])

    def test_windows_properties_keep_scoped_evidence_and_suggest_sql_for_selected_base(self):
        from src.techexpert.profile_resources import compose_profile, effective_profile
        from src.techexpert.registrations import validate_registration

        self.windows_catalogue()
        self.texts['infobases'] += f'\ninfobase : {OTHER}\nname : other-orders\n'
        found = discovery.inspect_ras('app.invalid:1545', cluster=C)
        original = compose_profile(None, dict(schema_version=1,name='RAS',bases=found['bases'],sources=[]),
                                   base_registrations=found['registrations'], discovery_resources=found['resources'])['profile']
        self.calls.clear()
        with patch('src.techexpert.windows_cluster.run_bounded', side_effect=self.windows_response):
            properties = self.windows_properties()
        self.assertEqual([call[0] for call in self.calls], ['clusters','infobases','servers','processes'] * 2)
        self.assertNotIn('other-orders', str(properties))
        bid = properties['bases'][0]['id']
        record, = properties['registrations'][bid]
        self.assertEqual(record['kind'], 'windows_com_info')
        self.assertEqual(record['windows_observation']['worker_port'], 1560)
        self.assertEqual(record['windows_observation']['worker_id'], NODE)
        self.assertEqual(record['properties']['infobase'], IB)
        result = compose_profile(original, effective_profile(original), base_registrations=properties['registrations'])
        suggestion, = result['source_suggestions']
        self.assertEqual(suggestion['basis'], 'reported_windows_com_info')
        self.assertEqual(suggestion['base_ids'], [bid])
        self.assertEqual(suggestion['settings']['databases'], {bid:'orders_sql'})
        self.assertEqual(suggestion['port_basis'], 'default_requires_confirmation')
        self.assertFalse(suggestion['connected'])
        self.assertEqual(result['profile']['sources'], [])
        self.texts['infobase_info'] = (f'infobase : {OTHER}\nname : other-orders\n'
                                      'dbms : MSSQLServer\ndb-server : db.invalid\ndb-name : other_sql\n')
        other = discovery.inspect_ras('app.invalid:1545', cluster=C, infobase=OTHER)
        joined = compose_profile(result['profile'], effective_profile(result['profile']),
                                 base_registrations=other['registrations'])
        combined, = joined['source_suggestions']
        self.assertEqual(combined['basis'], 'reported_cluster_properties')
        self.assertEqual(combined['settings']['databases'], {bid:'orders_sql', other['bases'][0]['id']:'other_sql'})
        rid = next(c['id'] for c in result['profile']['connections'] if c['kind']=='rac')
        updated = compose_profile(result['profile'], effective_profile(result['profile']),
                                  connection_edits={rid:dict(address='new.invalid:1545')})
        self.assertEqual(updated['source_suggestions'], [])
        tampered = deepcopy(record)
        tampered['properties']['db-name'] = 'changed'
        with self.assertRaisesRegex(InputError, 'differs from its selected observation'):
            validate_registration(tampered)

    def test_windows_properties_refuse_ambiguous_name_before_starting_com(self):
        self.windows_catalogue()
        self.texts['infobases'] += f'\ninfobase : {OTHER}\nname : Orders\n'
        with patch('src.techexpert.windows_cluster.run_bounded') as com:
            with self.assertRaisesRegex(InputError, 'неоднозначное имя'):
                self.windows_properties()
        com.assert_not_called()

    def test_windows_properties_refuse_replaced_worker_after_read(self):
        self.windows_catalogue()

        def read(argv, **kwargs):
            self.texts['processes'] = self.texts['processes'].replace('pid : 9001', 'pid : 9003')
            return self.windows_response(argv, **kwargs)

        with patch('src.techexpert.windows_cluster.run_bounded', side_effect=read):
            with self.assertRaisesRegex(InputError, 'рабочий процесс изменились'):
                self.windows_properties()

    def test_public_incident_preview_masks_retained_ras_metadata_after_override(self):
        import tempfile
        from src.techexpert.profile_resources import compose_profile,effective_profile
        from src.techexpert.profiles import save_profile
        from src.techexpert.investigations import create
        from src.techexpert.incident_drafts import prepare
        info=discovery.inspect_ras('management.invalid:1545',cluster=C,infobase=IB)
        flat=dict(schema_version=1,name='RAS',bases=info['bases'],sources=[])
        original=compose_profile(None,flat,base_registrations=info['registrations'],discovery_resources=info['resources'])['profile']
        view=effective_profile(original);view['bases'][0]['connection']='Srvr=replacement.invalid;Ref=new'
        changed=compose_profile(original,view)['profile'];record=changed['bases'][0]['registrations'][0]
        private=[record['snapshot_sha256'],record['ras_connection_sha256'],record['infobase_id'],record['cluster_id'],'orders_sql','db.invalid']
        with tempfile.TemporaryDirectory() as tmp:
            save_profile(tmp,changed,expected_revision=0);doc=create(tmp,dict(task='Check '+' '.join(private)))
            public=prepare(tmp,doc['investigation_id'])
            for value in private:self.assertNotIn(value,public['body'])


    def test_discovered_shared_resources_reach_proposed_profile_without_io(self):
        from src.techexpert.profile_resources import compose_profile
        found=discovery.inspect_ras('management.invalid:1545',cluster=C)
        flat=dict(schema_version=1,name='RAS',bases=found['bases'],sources=[])
        with patch('subprocess.Popen',side_effect=AssertionError('Composition started a process')):
            profile=compose_profile(None,flat,base_registrations=found['registrations'],discovery_resources=found['resources'])['profile']
        base=profile['bases'][0];self.assertEqual(base['reported_identity'],IB)
        cluster=next(c for c in profile['clusters'] if c['id']==base['cluster_id'])
        self.assertEqual(cluster['reported_identity'],C);self.assertEqual(len(cluster['node_ids']),1)
        self.assertEqual(base['mode_origin'],dict(basis='reported',origin='ras_cluster_list'))

    def test_repeated_discovery_preserves_user_aliases_and_connection_credentials(self):
        from src.techexpert.profile_resources import compose_profile,effective_profile
        found=discovery.inspect_ras('management.invalid:1545',cluster=C);flat=dict(schema_version=1,name='RAS',bases=found['bases'],sources=[])
        original=compose_profile(None,flat,base_registrations=found['registrations'],discovery_resources=found['resources'])['profile']
        original['nodes'][0]['name']='UserAlias';next(c for c in original['connections'] if c['kind']=='rac')['credential_ref']='existing-reference'
        before=deepcopy(original)
        result=compose_profile(original,effective_profile(original),base_registrations=found['registrations'],discovery_resources=found['resources'])['profile']
        self.assertEqual(result['nodes'][0]['name'],'UserAlias')
        self.assertEqual(next(c for c in result['connections'] if c['kind']=='rac')['credential_ref'],'existing-reference')
        self.assertEqual(original,before)

    def test_changed_ras_endpoint_does_not_restore_an_old_registration_identity(self):
        from src.techexpert.profile_resources import compose_profile,effective_profile
        found=discovery.inspect_ras('management.invalid:1545',cluster=C);flat=dict(schema_version=1,name='RAS',bases=found['bases'],sources=[])
        original=compose_profile(None,flat,base_registrations=found['registrations'],discovery_resources=found['resources'])['profile']
        rid=next(c['id'] for c in original['connections'] if c['kind']=='rac')
        result=compose_profile(original,effective_profile(original),connection_edits={rid:dict(address='replacement.invalid:1545')})['profile']
        self.assertEqual(result['bases'][0]['reported_identity'],'')
        self.assertEqual(next(c for c in result['clusters'] if c['id']==result['bases'][0]['cluster_id'])['reported_identity'],'')

    def test_a_ras_reference_cannot_promote_a_file_registration_to_server_identity(self):
        from src.techexpert.profile_resources import compose_profile
        found=discovery.inspect_ras('management.invalid:1545',cluster=C)
        flat=dict(schema_version=1,name='File',bases=[dict(id='file',name='orders',mode='file',connection='D:/file')],sources=[])
        refs={'file':next(iter(found['registrations'].values()))}
        result=compose_profile(None,flat,base_registrations=refs,discovery_resources=found['resources'])['profile']
        self.assertEqual(result['bases'][0]['mode'],'file');self.assertEqual(result['bases'][0]['reported_identity'],'');self.assertIsNone(result['bases'][0]['cluster_id'])
