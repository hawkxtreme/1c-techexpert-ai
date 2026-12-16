import json
from pathlib import Path
import tempfile
import unittest

from src.techexpert import artifacts, context_disclosure, context_policy, investigations


PRIVATE = 'private-sql-snapshot-marker'
CAPTURED = '2026-11-25T10:11:12.1234567Z'
LEFT = '2026-11-25T10:00:00.0000000+00:00'
RIGHT = '2026-11-25T11:00:00.0000000+00:00'
WINDOW = dict(start='2026-11-25T10:30:00+00:00', end='2026-11-25T10:35:00+00:00')
SESSION = 16984


class SQLSnapshotTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name)
        doc = investigations.create(self.state, dict(task='Compare saved SQL observations for one operation'))
        self.investigation = doc['investigation_id']
        self.attachments = []

    def store(self, engine, operation, label, rows, *, host=None, **facts):
        scope = dict(host=host or PRIVATE + '.invalid', database=PRIVATE, transport='local_process',
                     port=1433 if engine == 'sqlserver' else 5432, user=PRIVATE, client_executable=PRIVATE)
        result = dict(operation=operation, status='observed', rows=rows, connection_scope=scope,
                      database=scope['database'], started_at='2026-11-25T10:11:12+00:00',
                      finished_at='2026-11-25T10:11:13+00:00', **facts)
        if engine == 'sqlserver' and 'metadata' not in result:
            result['metadata'] = dict(product_major_version=16, product_version='16.0.4003.1',
                                      view_server_performance_state=True, captured_at_utc=CAPTURED,
                                      server_name=PRIVATE, machine_name=PRIVATE, login_name=PRIVATE)
        saved = artifacts.save_artifact(self.state, engine, dict(query=operation, **scope),
            [(PRIVATE + '.json', json.dumps(result).encode())], result)
        self.attachments.append(dict(id=label, kind='artifact', target_id=saved['artifact_id']))

    def allow(self):
        doc = investigations.revise(self.state, self.investigation, dict(attachments=self.attachments),
                                     expected_revision=1)
        self.revision = doc['revision']
        args = (self.state, self.investigation, self.revision, ['sql'], 4096)
        plan = context_policy.plan(*args)
        context_policy.save(*args, plan['plan_sha256'])

    def view(self, label, **paging):
        result = context_disclosure.read(self.state, dict(investigation_id=self.investigation,
            revision=self.revision, attachment=label, kind='sql-snapshot', **paging))
        self.assertEqual(result['status'], 'succeeded', result)
        self.assertNotIn(PRIVATE, json.dumps(result))
        self.assertEqual(result['disclosure']['cleanup'], 'typed_fields_and_scoped_aliases')
        return result['data']

    def test_query_store_releases_whole_interval_and_aliases_without_query_or_host(self):
        row = dict(query_id=419871, plan_id=638192, runtime_stats_interval_id=349817,
                   replica_group_id=659871, execution_type=0, interval_start=LEFT, interval_end=RIGHT,
                   first_execution_end_time=LEFT, last_execution_end_time=RIGHT,
                   count_executions=7, avg_duration_us=18007.25, avg_cpu_time_us=821.5,
                   query_text='SELECT ' + PRIVATE, note=PRIVATE)
        self.store('sqlserver', 'query_store', 'A-history', [row, dict(row, execution_type=3)],
                   window=WINDOW, rows_may_be_truncated=False)
        self.allow()

        first = self.view('A-history', limit=1)
        self.assertEqual(first['capture']['recorded_at'], CAPTURED)
        self.assertEqual(first['capabilities']['adapter'], 'sqlserver-2022-monitor-v1')
        self.assertTrue(first['capabilities']['server_read'])
        self.assertIsNone(first['capabilities']['database_read'])
        self.assertEqual(first['temporal_scope'], 'query_store_interval_aggregates')
        self.assertEqual(first['requested_window'], WINDOW)
        self.assertFalse(first['individual_history_established'])
        self.assertIsNone(first['historical_window_coverage'])
        self.assertEqual(first['next_offset'], 1)
        record, = first['records']
        self.assertEqual(record['evidence'], dict(source='s1', row=1))
        self.assertEqual(record['execution_type'], 'regular')
        self.assertEqual(record['interval']['interval_start'], LEFT)
        self.assertEqual(record['interval']['interval_end'], RIGHT)
        self.assertEqual(record['measurements']['avg_duration_us'], 18007.25)
        self.assertTrue(record['aliases']['query_id'].startswith('sqlserver_query-'))
        self.assertTrue(record['aliases']['plan_id'].startswith('sqlserver_plan-'))
        after = self.view('A-history', offset=first['next_offset'])
        second, = after['records']
        self.assertEqual(second['evidence']['row'], 2)
        self.assertEqual(second['execution_type'], 'aborted')
        self.assertEqual(second['aliases'], record['aliases'])

    def test_current_sql_session_aliases_relate_visible_rows_within_one_recorded_target(self):
        requests = [dict(session_id=SESSION, blocking_session_id=SESSION + 1, request_id=0,
                         wait_type='LCK_M_X', status='suspended', wait_time_ms=95, batch_text=PRIVATE,
                         login_name=PRIVATE, host_name=PRIVATE, program_name=PRIVATE)]
        self.store('sqlserver', 'requests', 'A-requests', requests)
        self.store('sqlserver', 'blockers', 'A-blockers', [dict(session_id=SESSION + 1, waiting_tasks=1)])
        self.store('sqlserver', 'requests', 'A-unrelated', requests, host='other-target.invalid')
        self.allow()

        view = self.view('A-requests')
        first, = view['records']
        blocker, = self.view('A-blockers')['records']
        other, = self.view('A-unrelated')['records']
        self.assertEqual(view['temporal_scope'], 'current_snapshot_only')
        self.assertEqual(first['aliases']['blocking_session'], blocker['aliases']['session'])
        self.assertNotEqual(first['aliases']['session'], other['aliases']['session'])
        self.assertEqual(first['wait_type'], 'LCK_M_X')
        self.assertEqual(first['request_state'], 'suspended')
        self.assertEqual(first['measurements']['wait_time_ms'], 95)
        self.assertTrue(first['aliases']['session'].startswith('sqlserver_session-'))

    def test_postgresql_distinguishes_cumulative_counters_and_prepared_transaction_blockers(self):
        rows = [dict(queryid=-73729012, userid=29839, calls=25, total_exec_time=10.14,
                     mean_exec_time=.4056, query=PRIVATE, rows=100, stats_reset=LEFT, toplevel=False)]
        self.store('postgresql', 'statements', 'A-statements', rows, captured_at=RIGHT)
        self.store('postgresql', 'locks', 'A-locks', [dict(pid=SESSION, wait_event_type='Lock', query=PRIVATE,
                                                          wait_event=PRIVATE, blocking_pids=[SESSION + 1, 0])])
        self.store('postgresql', 'activity', 'A-activity', [dict(pid=SESSION + 1, state='active',
                                                                 query=PRIVATE, full_visibility_expected=False)])
        self.store('postgresql', 'activity', 'A-empty', [])
        self.allow()

        flow = self.view('A-statements')
        row, = flow['records']
        self.assertEqual(flow['temporal_scope'], 'cumulative_not_event_history')
        self.assertEqual(flow['capture']['recorded_at'], RIGHT)
        self.assertIsNone(flow['historical_window_coverage'])
        self.assertEqual(row['stats_reset'], LEFT)
        self.assertIs(row['top_level'], False)
        self.assertEqual(row['measurements']['calls'], 25)
        self.assertEqual(row['total_exec_ms'], 10.14)
        self.assertTrue(row['aliases']['query'].startswith('postgresql_query-'))

        blocked, = self.view('A-locks')['records']
        active, = self.view('A-activity')['records']
        self.assertEqual(blocked['blocking_backends'], [active['aliases']['backend'], 'prepared_transaction'])
        self.assertEqual(blocked['blocker_count'], 2)
        self.assertEqual(blocked['wait_type'], 'Lock')
        self.assertIs(active['full_visibility_expected'], False)
        empty = self.view('A-empty')
        self.assertEqual(empty['records'], [])
        self.assertEqual(empty['matched_count'], 0)
