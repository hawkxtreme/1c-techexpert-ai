import importlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class RacTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.rac'), 'read-only RAC adapter is missing')
        self.api=importlib.import_module('src.techexpert.rac')

    def test_saved_rac_rows_keep_scoped_links_without_revealing_native_values(self):
        from src.techexpert import context_disclosure, context_policy, investigations

        cluster = '11111111-1111-1111-1111-111111111111'
        base = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
        connection = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
        session = (f'session : aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\n'
                   f'infobase : {base.upper()}\nconnection : {connection}\n'
                   'host : private-node\nuser-name : private-user\n'
                   'db-proc-info : private-text\n')
        properties = (f'infobase : {base}\nname : private-ib\n'
                      'dbms : MSSQLServer\ndb-server : private-sql\ndb-name : private-db\n'
                      'db-pwd : private-pwd\n')
        denied = 'Недостаточно прав пользователя на информационную базу private-ib'
        replies = [(0, b'8.3.27.2074', b''), (0, (session + '\n' + session).encode(), b''),
                   (0, b'', b''), (0, properties.encode(), b''), (1, b'', denied.encode())]
        operations = [('A-sessions', 'sessions'), ('A-empty', 'connections'),
                      ('A-properties', 'infobase_info'), ('A-denied', 'infobase_info')]
        client = self.api.RacClient('private-ras.invalid:1545', executable='private-rac')
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            with patch.object(self.api, 'run_bounded', side_effect=replies):
                attachments = [
                    dict(id=label, kind='artifact', target_id=self.api.collect_rac(
                        state, client, operation, cluster=cluster, infobase=base)['artifact_id'])
                    for label, operation in operations
                ]
            initial = investigations.create(state, dict(task='Check active RAC scope'))
            iid = initial['investigation_id']
            doc = investigations.revise(state, iid, dict(attachments=attachments), expected_revision=1)
            revision = doc['revision']
            policy = (state, iid, revision, ['rac'], 4096)
            preview = context_policy.plan(*policy)
            context_policy.save(*policy, preview['plan_sha256'])

            def view(label, **paging):
                reply = context_disclosure.read(state, dict(investigation_id=iid, revision=revision,
                    attachment=label, kind='rac-snapshot', **paging))
                self.assertEqual(reply['status'], 'succeeded', reply)
                for marker in ('private-', cluster, base, base.upper(), connection):
                    self.assertNotIn(marker, str(reply))
                return reply['data']

            page = view('A-sessions', limit=1)
            self.assertEqual(page['next_offset'], 1)
            following = view('A-sessions', limit=1, offset=page['next_offset'])
            first, = page['records']
            second, = following['records']
            self.assertEqual(first['evidence'], dict(source='s1', row=1))
            self.assertEqual(second['evidence'], dict(source='s1', row=2))
            self.assertEqual(first['aliases'], second['aliases'])
            self.assertEqual(first['aliases']['infobase'], page['scope']['infobase'])
            self.assertTrue(first['aliases']['user'].startswith('rac_user-'))
            self.assertEqual(page['capture']['client_version'], '8.3.27.2074')
            self.assertEqual(page['temporal_scope'], 'current_snapshot_only')
            self.assertFalse(page['historical_identity_established'])

            empty = view('A-empty')
            self.assertEqual(empty['records'], [])
            self.assertEqual(empty['matched_count'], 0)
            props, = view('A-properties')['records']
            self.assertEqual(props['database_engine'], 'sqlserver')
            self.assertEqual(props['aliases']['infobase'], first['aliases']['infobase'])
            self.assertIn('database_host', props['aliases'])
            unavailable = view('A-denied')
            self.assertIsNone(unavailable['records'])
            self.assertIsNone(unavailable['matched_count'])
            self.assertEqual(unavailable['reason'], 'infobase_admin_required')

    def test_parse_scoped_rows_preserves_colons_quotes_and_unknown_values(self):
        text='infobase : 123\nname : "Test: IB"\ndescr : "quoted \\"value\\""\n\ninfobase : 456\nname : Other\n'
        rows=self.api.parse_rows(text)
        self.assertEqual(rows[0]['name'],'Test: IB')
        self.assertEqual(rows[1]['infobase'],'456')
        with self.assertRaises(ValueError):self.api.parse_rows('name : A\nname : B\n')
        with self.assertRaises(ValueError):self.api.parse_rows('unparsed error\n')

    def test_last_row_cannot_bypass_response_row_limit(self):
        with self.assertRaisesRegex(ValueError,'row budget'):self.api.parse_rows('host : x\n\n'*10001)

    def test_connection_namespace_is_retained_for_local_and_docker_clients(self):
        self.assertEqual(self.api.RacClient('localhost:1545').scope['transport'],'local_process')
        client=self.api.RacClient('localhost:1545',docker_container='test-rac')
        self.assertEqual(client.scope['docker_container'],'test-rac')
        self.assertEqual(client.scope['transport'],'docker_exec')

    def test_observation_records_version_from_the_same_executable_without_an_endpoint(self):
        client = self.api.RacClient('ras.invalid:1545', docker_container='lab')
        text = b'cluster : 01234567-1234-1234-1234-0123456789ab\n'
        with patch.object(self.api, 'run_bounded', side_effect=[(0, b'\xef\xbb\xbf8.3.27.1989\n', b''), (0, text, b'')]) as run:
            with tempfile.TemporaryDirectory() as temp:
                report = self.api.collect_rac(Path(temp), client, 'clusters')
        probe, observation = run.call_args_list
        self.assertEqual(probe.args[0], client.prefix + ['--version'])
        self.assertEqual(probe.kwargs['max_bytes'], 1024)
        self.assertEqual(observation.args[0], client.command('clusters'))
        self.assertLessEqual(probe.kwargs['timeout'], 3)
        self.assertLessEqual(observation.kwargs['timeout'], 23)
        scope = report['result']['connection_scope']
        self.assertEqual(scope['client_version'], '8.3.27.1989')
        self.assertEqual(scope['client_version_status'], 'observed')
        self.assertEqual(scope['client_version_source'], 'rac --version')

    def test_unrecognized_version_leaves_readable_observation_available(self):
        client = self.api.RacClient('ras.invalid:1545')
        with patch.object(self.api, 'run_bounded', side_effect=[(0, b'not a version', b''), (0, b'', b'')]):
            with tempfile.TemporaryDirectory() as temp:
                report = self.api.collect_rac(Path(temp), client, 'clusters')
        self.assertEqual(report['result']['status'], 'observed')
        self.assertEqual(report['result']['rows'], [])
        self.assertIsNone(report['result']['connection_scope']['client_version'])
        self.assertEqual(report['result']['connection_scope']['client_version_status'], 'unavailable')

    def test_cancelling_version_probe_never_starts_a_ras_read_or_keeps_its_raw_banner(self):
        from src.techexpert.processes import CommandStopped

        client = self.api.RacClient('ras.invalid:1545')
        cancelled = CommandStopped('cancelled', stdout=b'version process private output', process_started=True)
        with patch.object(self.api, 'run_bounded', side_effect=cancelled) as run:
            with tempfile.TemporaryDirectory() as temp:
                report = self.api.collect_rac(Path(temp), client, 'clusters')
                evidence = Path(temp) / 'artifacts' / report['artifact_id'] / 'sources' / 's1.bin'
                self.assertEqual(evidence.read_bytes(), b'')
        self.assertEqual(run.call_count, 1)
        self.assertEqual(report['result']['status'], 'cancelled')
        self.assertEqual(report['result']['reason'], 'command_cancelled')

    def test_windows_local_rac_accepts_utf8_and_oem_output(self):
        text = 'name : Локальный кластер\n'
        client = self.api.RacClient('localhost:1545')
        container = self.api.RacClient('localhost:1545', docker_container='test-rac')
        with (
            patch.object(self.api, '_WINDOWS_OEM_ENCODING', 'cp866'),
            patch.object(self.api, 'run_bounded', return_value=(0, text.encode('cp866'), b'')) as run,
        ):
            self.assertEqual(client.execute('clusters'), text)
            with self.assertRaisesRegex(ValueError, 'RAC output is not UTF-8'):
                container.execute('clusters')

            run.return_value = (0, text.encode('utf-8-sig'), b'')
            self.assertEqual(client.execute('clusters'), text)

    def test_infobase_permission_denial_has_a_safe_actionable_message(self):
        client = self.api.RacClient('localhost:1545')
        error = 'Недостаточно прав пользователя на информационную базу private-name'
        with (
            patch.object(self.api, '_WINDOWS_OEM_ENCODING', 'cp866'),
            patch.object(self.api, 'run_bounded', return_value=(1, b'', error.encode('cp866'))),
        ):
            with self.assertRaisesRegex(ValueError, 'нужна учётная запись администратора ИБ') as raised:
                client.execute('infobase_info', cluster='11111111-1111-1111-1111-111111111111',
                               infobase='22222222-2222-2222-2222-222222222222')
            self.assertNotIn('private-name', str(raised.exception))
            with tempfile.TemporaryDirectory() as temp:
                report = self.api.collect_rac(Path(temp), client, 'infobase_info',
                    cluster='11111111-1111-1111-1111-111111111111', infobase='22222222-2222-2222-2222-222222222222')
            self.assertEqual(report['result']['status'], 'unavailable')
            self.assertEqual(report['result']['reason'], 'infobase_admin_required')
            self.assertIsNone(report['result']['rows'])
            self.assertNotIn('private-name', str(report))

    def test_catalogue_cannot_execute_mutations_or_inject_options(self):
        client=self.api.RacClient('localhost:2545',docker_container='lab')
        cluster='01234567-1234-1234-1234-0123456789ab'
        command=client.command('infobases',cluster=cluster)
        self.assertEqual(command[-1],'localhost:2545')
        self.assertIn('--cluster='+cluster,command)
        self.assertIn('timeout',command)
        for operation in ('drop','terminate','create','update','sessions --terminate'):
            with self.assertRaises(ValueError):client.command(operation,cluster=cluster)
        with self.assertRaises(ValueError):client.command('sessions')
        with self.assertRaises(ValueError):client.command('sessions',cluster='--cluster-pwd=secret')
        for endpoint in ('-h','localhost:0','localhost:65536','localhost;whoami','https://user:pwd@host'):
            with self.assertRaises(ValueError):self.api.RacClient(endpoint)

    def test_collect_keeps_raw_evidence_and_does_not_promote_current_snapshot_to_history(self):
        class FakeClient(self.api.RacClient):
            def execute(self,operation,cluster=None):
                self.command(operation,cluster=cluster)
                return 'cluster : 01234567-1234-1234-1234-0123456789ab\nhost : localhost\nport : 2541\n'
        with tempfile.TemporaryDirectory() as temp:
            report=self.api.collect_rac(Path(temp),FakeClient('localhost:2545'),'clusters')
            self.assertEqual(report['result']['temporal_scope'],'current_snapshot_only')
            self.assertEqual(report['result']['rows'][0]['host'],'localhost')
            self.assertFalse(report['result']['historical_identity_established'])
            from src.techexpert.artifacts import load_artifact
            self.assertEqual(load_artifact(Path(temp),report['artifact_id']),report)

    def test_cancel_and_connection_failure_are_explicit_unavailable_observations(self):
        from src.techexpert.processes import CommandStopped
        from src.techexpert.inputs import InputError
        class Cancelled(self.api.RacClient):
            def execute(self,operation,cluster=None,**kwargs):raise CommandStopped('cancelled',stdout=b'cluster : ',returncode=-9,process_started=True)
        class Denied(self.api.RacClient):
            def execute(self,operation,cluster=None):raise InputError('connection failed')
        with tempfile.TemporaryDirectory() as temp:
            cancelled=self.api.collect_rac(temp,Cancelled('localhost:1545'),'clusters',should_stop=lambda:'cancelled')
            self.assertEqual(cancelled['result']['status'],'cancelled');self.assertIsNone(cancelled['result']['rows'])
            denied=self.api.collect_rac(temp,Denied('localhost:1545'),'clusters')
            self.assertEqual(denied['result']['status'],'unavailable');self.assertIsNone(denied['result']['rows'])


if __name__=='__main__':unittest.main()
