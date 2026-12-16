from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest

from src.techexpert import artifacts, context_disclosure, context_policy, investigations, kernel, update_state
from src.techexpert.context_postgresql_interval import VIEW, READER_CAPABILITY
from src.techexpert.postgresql import COUNTER_PROFILE


ORIGIN = datetime(2026, 12, 9, 8, tzinfo=timezone.utc)
HOST, DATABASE = 'private-host.test', 'private-database'
DB_OID, ROLE_OID, QUERY_ID = 359194337, 781247631, -5736251476205677821


def stamp(seconds):
    return (ORIGIN + timedelta(seconds=seconds)).isoformat()


def statement(calls, time, **facts):
    return dict(dict(dbid=DB_OID, userid=ROLE_OID, queryid=QUERY_ID, toplevel=True,
                     calls=calls, total_exec_time=time, rows=calls, shared_blks_hit=calls*2,
                     query='SELECT private-note FROM private-table', mean_exec_time=331.7), **facts)


def stats(commits, **facts):
    return dict(dict(datid=DB_OID, datname=DATABASE, xact_commit=commits, xact_rollback=1,
                     numbackends=15, deadlocks=0, stats_reset=None), **facts)


class PostgreSQLIntervalTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name)
        self.iid = investigations.create(self.state, dict(task='Разобрать изменение нагрузки'))['investigation_id']
        self.revision = 1

    def artifact(self, seconds, rows, *, operation='statements', scope=None, marks=None, truncated=False,
                 legacy=False, available=True):
        connection = dict(host=HOST, database=DATABASE, transport='local_process',port=5432,user='private-role')
        metadata = dict(profile=COUNTER_PROFILE,query_started_at=stamp(seconds-1),server_started_at=stamp(-600),
                        server_version_num=160016,database_oid=DB_OID,observer_oid=ROLE_OID,full_visibility=True,
                        in_recovery=False,endpoint_fingerprint='c'*64,cluster_fingerprint=None,track_counts='on',
                        extension_version='1.10',query_id_mode='auto',track='top',track_utility='on')
        if operation=='statements':
            metadata['marks'] = marks if marks is not None else self.marks(seconds)
        metadata.update(scope or {})
        result = dict(status='observed' if available else 'unavailable',operation=operation,connection_scope=connection,
                      database=DATABASE,captured_at=stamp(seconds),rows=rows if available else None,
                      rows_may_be_truncated=truncated)
        if not legacy:
            result['counter_scope'] = metadata
        return artifacts.save_artifact(self.state,'postgresql',dict(connection,operation=operation),
            [('postgresql-response.json' if available else 'postgresql-diagnostic.json',json.dumps(result).encode())],
            result)['artifact_id']

    @staticmethod
    def marks(seconds, *, reset=-300, evicted=0, end_evictions=None):
        return [dict(recorded_at=stamp(seconds+shift),stats_reset=stamp(reset),dealloc=count)
                for shift,count in ((-2,evicted),(1,evicted if end_evictions is None else end_evictions))]

    def attach(self, earlier, later):
        items = [dict(id=label,kind='artifact',target_id=identifier)
                 for label,identifier in (('A-first',earlier),('A-later',later))]
        self.revision = investigations.revise(self.state,self.iid,dict(attachments=items),
                                             expected_revision=self.revision)['revision']

    def policy(self, categories):
        values = (self.state,self.iid,self.revision,categories,4096)
        plan = context_policy.plan(*values)
        context_policy.save(*values,plan['plan_sha256'])

    def selection(self, **filters):
        return dict(dict(kind=VIEW,attachment='A-later',anchor_attachment='A-first'),**filters)

    def view(self, **filters):
        result = context_disclosure.read(self.state,dict(self.selection(**filters),
                                         investigation_id=self.iid,revision=self.revision))
        self.assertEqual(result['status'],'succeeded',result)
        text = json.dumps(result)
        for secret in (HOST,DATABASE,'private-role','private-note',str(QUERY_ID),str(DB_OID),str(ROLE_OID),'c'*64):
            self.assertNotIn(secret,text)
        return result

    def test_comparison_respects_full_statement_key_calculates_interval_mean_and_pages(self):
        self.attach(self.artifact(15,[statement(10,40.5), statement(12,48,toplevel=False),
                                      statement(1,1,queryid=33)]),
                    self.artifact(75,[statement(15,55.5,dbid=str(DB_OID),userid=str(ROLE_OID)),
                                      statement(13,50,toplevel=False), statement(2,2,queryid=44),
                                      statement(1,1,queryid=None)],truncated=True,
                                  scope=dict(database_oid=str(DB_OID),observer_oid=str(ROLE_OID))))
        self.policy(['sql'])
        first = self.view(limit=1)
        result = first['data']
        self.assertEqual(first['disclosure']['anchor']['attachment'],'A-first')
        self.assertEqual(result['status'],'partial')
        self.assertEqual(result['window'],dict(start=stamp(15),end=stamp(75)))
        self.assertEqual(result['coverage'],dict(before_only=1,after_only=1,before_without_key=0,
                                                after_without_key=1,rejected={},comparable_pairs=2))
        self.assertFalse(result['individual_history_established'])
        self.assertEqual(result['next_offset'],1)
        nested, = result['records']
        top, = self.view(offset=1,limit=1)['data']['records']
        self.assertFalse(nested['top_level'])
        self.assertTrue(top['top_level'])
        self.assertEqual(top['delta']['calls'],5)
        self.assertEqual(top['delta']['total_exec_ms'],15)
        self.assertEqual(top['delta']['mean_exec_ms'],3)
        self.assertIsNone(top['delta']['temp_blks_read'])
        self.assertEqual(top['reset_check'],'global_markers_only')
        single = context_disclosure.read(self.state,dict(kind='sql-snapshot',attachment='A-later',
                                         investigation_id=self.iid,revision=self.revision))
        self.assertEqual(top['after']['aliases'],single['data']['records'][0]['aliases'])
        self.assertEqual(top['before']['aliases']['role'],top['after']['aliases']['role'])
        self.assertTrue(top['after']['aliases']['role'].startswith('postgresql_role_oid-'))

    def test_restart_changed_database_global_reset_unavailable_and_legacy_stop_differences(self):
        variants = [
            (dict(scope=dict(server_started_at=stamp(30))), 'server_lifetime_changed'),
            (dict(scope=dict(database_oid=999)), 'database_scope_changed'),
            (dict(scope=dict(full_visibility=False)), 'observer_scope_changed'),
            (dict(marks=self.marks(75,reset=25)), 'statistics_reset_between_captures'),
            (dict(marks=self.marks(75,end_evictions=1)), 'reset_or_eviction_during_capture'),
            (dict(available=False), 'counter_observation_unavailable'),
            (dict(legacy=True), 'counter_scope_unavailable_in_retained_format'),
        ]
        earlier = self.artifact(15,[statement(1,1)])
        for options,reason in variants:
            with self.subTest(reason=reason):
                self.attach(earlier,self.artifact(75,[statement(10,22)],**options))
                self.policy(['sql'])
                result = self.view()['data']
                self.assertEqual(result['reason'],reason,result)
                self.assertIsNone(result['records'])

    def test_row_epoch_and_evictions_leave_only_evidenced_matches(self):
        scope = dict(server_version_num=170000,extension_version='1.11')
        previous = [
            statement(10,30,stats_since=stamp(-40)),
            statement(10,30,queryid=1,stats_since=stamp(-40)),
            statement(10,30,queryid=2),
            statement(10,30,queryid=3,stats_since=stamp(-40)),
            statement(10,30,queryid=4,stats_since=stamp(-40)),
            statement(10,30,queryid=4,stats_since=stamp(-40)),
        ]
        after = [
            statement(13,36,stats_since=stamp(-40)),
            statement(20,40,queryid=1,stats_since=stamp(25)),
            statement(20,40,queryid=2),
            statement(5,15,queryid=3,stats_since=stamp(-40)),
            statement(11,31,queryid=4,stats_since=stamp(-40)),
        ]
        self.attach(self.artifact(15,previous,scope=scope),
                    self.artifact(75,after,scope=scope,marks=self.marks(75,evicted=3)))
        self.policy(['sql'])
        value = self.view()['data']
        self.assertEqual(value['evictions_between'],3)
        self.assertEqual(value['coverage']['comparable_pairs'],1)
        self.assertEqual(value['coverage']['rejected'],dict(row_epoch_changed=1,eviction_or_row_reset_unresolved=1,
                                                           counter_decreased=1,duplicate_counter_key=1))
        self.assertEqual(value['records'][0]['reset_check'],'row_epoch_checked')
        self.assertEqual(value['records'][0]['delta']['calls'],3)
        self.assertTrue(all(row['delta'] is None for row in value['records'][1:]))

    def test_database_stats_compare_counters_without_subtracting_a_gauge(self):
        self.attach(self.artifact(20,[stats(33,numbackends=22)],operation='database_stats'),
                    self.artifact(75,[stats(44,numbackends=2)],operation='database_stats'))
        self.policy(['sql'])
        value = self.view()['data']
        record, = value['records']
        self.assertEqual(value['status'],'comparable')
        self.assertIsNone(value['reset_marker'])
        self.assertEqual(record['delta']['xact_commit'],11)
        self.assertNotIn('numbackends',record['delta'])

    def test_empty_and_overlapping_statement_observations_have_distinct_statuses(self):
        earlier = self.artifact(10,[])
        for at,expected in ((11,'unavailable'),(35,'no_comparable_pairs')):
            with self.subTest(expected=expected):
                self.attach(earlier,self.artifact(at,[]))
                self.policy(['sql'])
                result = self.view()['data']
                self.assertEqual(result['status'],expected)
                if expected=='unavailable':
                    self.assertEqual(result['reason'],'captures_out_of_order_or_overlap')
                    self.assertIsNone(result['records'])
                else:
                    self.assertEqual(result['records'],[])

    def test_context_program_requires_selected_pair_and_verifies_both_on_replay(self):
        early = self.artifact(10,[statement(2,20)])
        self.attach(early,self.artifact(70,[statement(5,29)]))
        selection = self.selection()
        full = dict(selection,investigation_id=self.iid,revision=self.revision)
        self.assertEqual(context_disclosure.read(self.state,full)['stop_reason'],'context_policy_required')
        self.policy(['sql'])
        controller = kernel.invoke(self.state,'context-read',dict(selection=context_disclosure.compact(full)))
        self.assertEqual(controller['exit_code'],0)
        program = 'return api("context.read", selected)["data"]["records"][0]["delta"]["calls"]'
        request = dict(schema_version=1,operation_key='pg-pair',executor_id='tests',operation='code.context',
                       arguments=dict(program=program,bindings=dict(selected=selection),scope=dict(views=[selection])),
                       context=dict(investigation_id=self.iid,expected_revision=self.revision))
        path = self.state/'request.json'

        def run(value):
            path.write_text(json.dumps(value),encoding='utf-8')
            call = kernel.invoke(self.state,'run',dict(request=str(path)))
            stream = io.StringIO()
            kernel.emit(call,stream)
            return json.loads(stream.getvalue())

        wrong_scope = dict(request,operation_key='missing-companion',arguments=dict(request['arguments'],
                           scope=dict(views=[dict(kind=VIEW,attachment='A-later')])))
        self.assertNotEqual(run(wrong_scope)['status'],'succeeded')
        first = run(request)
        self.assertEqual(first['status'],'succeeded',first)
        self.assertEqual(first['data']['value'],3)
        self.assertTrue(run(request)['replayed'])
        schemas = update_state.inspect_state(self.state)['schemata']
        self.assertIn(READER_CAPABILITY,schemas['context-program'])
        self.assertIn(READER_CAPABILITY,schemas['context-disclosure'])
        (artifacts.artifact_folder(self.state,early)/'sources/s1.bin').write_bytes(b'changed')
        rejected = run(request)
        self.assertNotEqual(rejected['status'],'succeeded')
        self.assertIsNone(rejected.get('data'))
