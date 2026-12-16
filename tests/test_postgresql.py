import importlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class PostgreSQLTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.postgresql'), 'PostgreSQL adapter is missing')
        self.api=importlib.import_module('src.techexpert.postgresql')

    def test_prepared_checks_budget_for_cold_start_without_changing_existing_requests(self):
        from unittest.mock import patch
        from src.techexpert import capabilities, setup_profile
        from src.techexpert.inputs import InputError

        arguments = dict(database='test', host='127.0.0.1', query='capabilities')
        request = dict(schema_version=1, operation='postgresql.observe', arguments=arguments,
                       operation_key='preceding-check', executor_id='test')
        self.assertEqual(capabilities.normalize_request(request)['budget']['timeout_seconds'], 25)

        with patch.object(setup_profile, '_invoke', return_value={'status': 'failed'}) as invoke:
            setup_profile._observe(None, 'postgresql.observe', arguments, executor_id='test')
        _, mode, prepared = invoke.call_args.args
        self.assertEqual(mode, 'run')
        self.assertEqual(capabilities.normalize_request(prepared)['budget']['timeout_seconds'], 60)
        with self.assertRaisesRegex(InputError, 'timeout exceeds catalogue'):
            capabilities.normalize_request(dict(prepared, budget={'timeout_seconds': 61}))

    def test_selected_port_is_passed_for_default_host_and_docker_socket(self):
        for container in (None,'test-postgresql'):
            with self.subTest(container=container):
                client=self.api.PsqlClient(database='ib',port=25432,docker_container=container)
                self.assertIn('--port=25432',client.options)
                self.assertEqual(client.scope['port'],25432)

    def test_named_container_namespace_is_not_mistaken_for_a_host_local_socket(self):
        client=self.api.PsqlClient(database='ib',docker_container='db-node-a')
        self.assertEqual(client.scope['docker_container'],'db-node-a')
        self.assertEqual(client.scope['transport'],'docker_exec')

    def test_catalogue_limits_and_transaction_are_fixed(self):
        for operation in ('capabilities','activity','locks','database_stats','statements'):
            query=self.api.query(operation)
            self.assertIn('BEGIN READ ONLY',query)
            self.assertIn('statement_timeout',query)
            self.assertIn('SET LOCAL search_path=pg_catalog',query)
            self.assertIn('ROLLBACK',query)
            self.assertNotIn('EXPLAIN ANALYZE',query.upper())
        for sql in ('select 1','drop','activity; drop database prod','kill','reset'):
            with self.assertRaises(ValueError):self.api.query(sql)

    def test_unavailable_history_is_not_replaced_with_zero(self):
        class FakeClient:
            scope=dict(database='ib',host='node',user='observer')
            def execute(self,operation):
                return 0,json.dumps(dict(captured_at='2026-11-16T00:00:00Z',database='ib',rows=[dict(calls=7,stats_reset=None)])).encode(),b''
        with tempfile.TemporaryDirectory() as temp:
            report=self.api.observe(Path(temp),FakeClient(),'statements')
            self.assertEqual(report['result']['temporal_scope'],'cumulative_not_event_history')
            self.assertIsNone(report['result']['historical_window_coverage'])
            self.assertTrue(report['result']['requires_ai_interpretation'])

    def test_statement_capture_retains_both_markers_and_digests_server_coordinates(self):
        profile = self.api.COUNTER_PROFILE
        start = '2026-12-09T10:00:00+00:00'
        end = '2026-12-09T10:00:01+00:00'
        cluster = '7992198156417450091'
        address = '192.0.2.74'
        before = dict(recorded_at=start,stats_reset='2026-12-09T09:00:00+00:00',dealloc=12)
        after = dict(before,recorded_at=end)
        capture = dict(counter_scope=dict(profile=profile,server_address=address,server_port=5432,
                                          cluster_identifier=cluster),
                       database='ib',captured_at=start,rows=[dict(query='SELECT 234',toplevel=True,calls=16)])

        class FakeClient:
            scope=dict(database='ib',host='node',user='observer')

            def execute(self, operation):
                return 0,('\0'.join(json.dumps(value,indent=2) for value in (before,capture,after))+'\0').encode(),b''

        with tempfile.TemporaryDirectory() as temp:
            report = self.api.observe(Path(temp),FakeClient(),'statements')
            value = report['result']
            self.assertEqual(value['status'],'observed')
            self.assertEqual(value['counter_scope']['marks'],[before,after])
            self.assertEqual(value['rows'][0]['stats_reset'],before['stats_reset'])
            self.assertEqual(value['rows'][0]['query'],'SELECT ?')
            for path in Path(temp).rglob('*'):
                if path.is_file():
                    self.assertNotIn(cluster.encode(),path.read_bytes())
                    self.assertNotIn(address.encode(),path.read_bytes())

    def test_single_database_row_does_not_indicate_limit_truncation(self):
        class FakeClient:
            scope=dict(database='ib',host='node',user='observer')

            def execute(self, operation):
                return 0,b'{"database":"ib","rows":[{"xact_commit":12}]}',b''

        with tempfile.TemporaryDirectory() as temp:
            report = self.api.observe(Path(temp),FakeClient(),'database_stats')
            self.assertEqual(report['result']['status'],'observed')
            self.assertFalse(report['result']['rows_may_be_truncated'])

    def test_failure_and_invalid_connection_never_become_empty_success(self):
        for database in ('prod; select 1','postgres://user:pass@host/db','host=x','-h'):
            with self.assertRaises(ValueError):self.api.PsqlClient(database=database)
        class Denied:
            scope=dict(database='ib',host='node',user='observer')
            def execute(self,operation):return 1,b'',b'permission denied'
        with tempfile.TemporaryDirectory() as temp:
            report=self.api.observe(Path(temp),Denied(),'activity')
            self.assertEqual(report['result']['status'],'unavailable')
            self.assertIsNone(report['result']['rows'])

    def test_cancel_retains_byte_counts_without_preserving_untyped_output(self):
        from src.techexpert.processes import CommandStopped
        class Cancelled:
            scope=dict(database='ib',host='node',user='observer')
            def execute(self,operation,**kwargs):raise CommandStopped('cancelled',stdout=b'{"rows":[',returncode=-9,process_started=True)
        with tempfile.TemporaryDirectory() as temp:
            report=self.api.observe(Path(temp),Cancelled(),'activity',should_stop=lambda:'cancelled')
            self.assertEqual(report['result']['status'],'cancelled')
            self.assertIsNone(report['result']['rows'])
            from src.techexpert.artifacts import artifact_evidence
            self.assertEqual(json.loads(artifact_evidence(temp, report['artifact_id'], 's1')['text']),
                             dict(status='command_cancelled', stdout_bytes=9, stderr_bytes=0))

    def test_operator_credential_is_removed_from_rows_and_diagnostics_before_persistence(self):
        secret='synthetic-credential-"-marker'
        class Echo:
            scope=dict(database='ib',host='node',user='observer')
            def execute(self,operation):
                return 0,json.dumps(dict(database='ib',rows=[dict(query='literal '+secret)])).encode(),('notice '+secret).encode()
        with tempfile.TemporaryDirectory() as temp,patch.dict('os.environ',{'PGPASSWORD':secret}):
            report=self.api.observe(Path(temp),Echo(),'activity')
            self.assertIsNone(report['result']['rows'][0]['query'])
            self.assertTrue(report['result']['operator_credential_redacted'])
            from src.techexpert.artifacts import artifact_evidence
            for source in report['sources']:
                text=artifact_evidence(temp,report['artifact_id'],source['id'])['text']
                self.assertNotIn(secret,text);self.assertNotIn(json.dumps(secret)[1:-1],text)

    def test_other_role_secrets_and_sql_literals_are_projected_before_persistence(self):
        fixture = 'private-other-role-credential'
        tag = '$custom$'
        queries = [
            f"CREATE ROLE observer LOGIN PASSWORD '{fixture}'",
            f"SELECT count(*) FROM private_table WHERE payload = '{fixture}' AND id = 194270123456789 /* {fixture} */",
            f"SELECT {tag}{fixture}{tag}, E'{fixture}\\n'",
            f"SELECT 'unterminated {fixture}",
        ]

        class Database:
            scope = dict(database='ib', host='node', user='observer')

            def execute(self, operation):
                return 0, json.dumps(dict(database='ib', rows=[dict(query_id=i, query=q) for i, q in enumerate(queries)])).encode(), b''

        with tempfile.TemporaryDirectory() as temp:
            report = self.api.observe(temp, Database(), 'statements')
            self.assertEqual(report['result']['query_text_projection'], 'sql-shape-v1')
            rows = report['result']['rows']
            self.assertEqual([row['query_id'] for row in rows], list(range(4)))
            self.assertIsNone(rows[0]['query'])
            self.assertEqual(rows[1]['query'], 'SELECT id1 ( * ) FROM id2 WHERE id3 = ? AND id4 = ?')
            self.assertEqual(rows[2]['query'], 'SELECT ? , ?')
            self.assertEqual(rows[3]['query'], 'SELECT ?')
            for path in Path(temp).rglob('*'):
                if path.is_file():
                    data = path.read_bytes()
                    self.assertNotIn(fixture.encode(), data)
                    self.assertNotIn(b'private_table', data)
                    self.assertNotIn(b'194270123456789', data)

    def test_legacy_artifact_keeps_verified_bytes_and_projects_standard_display(self):
        from src.techexpert.artifacts import artifact_evidence, display_report, load_artifact, save_artifact
        from src.techexpert.operations import _protect_sql_presentation

        secret = 'synthetic-historical-content'
        raw = f"SELECT '{secret}'"
        with tempfile.TemporaryDirectory() as temp:
            report = save_artifact(temp, 'postgresql', {}, [('previous-driver.txt', raw.encode())],
                                   dict(status='observed', rows=[dict(queryid=42, query=raw)]))
            original = load_artifact(temp, report['artifact_id'])
            shown = display_report(original)
            self.assertEqual(shown['result']['rows'][0], dict(queryid=42, query='SELECT ?'))
            self.assertTrue(shown['result']['legacy_sql_evidence_requires_review'])
            with self.assertRaisesRegex(ValueError, 'Review the historical SQL evidence'):
                artifact_evidence(temp, report['artifact_id'], 's1')
            request = dict(operation='artifact.evidence', arguments=dict(artifact_id=report['artifact_id']))
            cached = dict(status='succeeded', data=dict(text=raw), limitations=[])
            _protect_sql_presentation(temp, dict(request=request, versions={}), cached)
            self.assertEqual(cached['stop_reason'], 'legacy_sql_output_requires_review')
            self.assertIsNone(cached['data'])
            self.assertEqual(load_artifact(temp, report['artifact_id']), original)

    def test_malformed_response_records_byte_count_but_never_becomes_empty_success(self):
        class Malformed:
            scope=dict(database='ib',host='node',user='observer')
            def execute(self,operation):return 0,b'{"rows":[1]}',b''
        with tempfile.TemporaryDirectory() as temp:
            report=self.api.observe(temp,Malformed(),'activity')
            self.assertEqual(report['result']['status'],'unavailable')
            self.assertIsNone(report['result']['rows'])
            from src.techexpert.artifacts import artifact_evidence
            self.assertEqual(json.loads(artifact_evidence(temp, report['artifact_id'], 's1')['text']),
                             dict(status='invalid_or_unsupported_response', stdout_bytes=12, stderr_bytes=0))


if __name__=='__main__':unittest.main()
