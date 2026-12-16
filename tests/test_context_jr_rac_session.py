"""Verify RAC/JR candidates with reused session numbers and protected evidence."""
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import artifacts, context_disclosure, context_policy, investigations, kernel, native_jr, rac, update_state
from src.techexpert.context_rac_snapshot import JR_SESSION_READER as READER_CAPABILITY, JR_SESSION_VIEW as VIEW
from test_native_jr import HEADER


CLUSTER = '11111111-1111-1111-1111-111111111111'
BASE = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
LOCAL_START = '2026-11-16T12:01:00'
VERSION = native_jr.WINDOWS_SERVER_PLATFORM
DICTIONARY = HEADER + b',\r\n'.join((
    b'{2,"private-host",1}', b'{2,"other-private-host",2}',
    b'{3,"1CV8C",1}', b'{3,"BackgroundJob",2}',
    b'{4,"_$Session$_.Start",1}', b'{4,"_$Session$_.Finish",2}',
    b'{4,"_$Session$_.ConfigExtensionApplyError",3}', b'{4,"_$Transaction$_.Rollback",4}',
))


def event(clock, kind, connection, *, host=1, app=1, session=17):
    return (
        f'{{20261116{clock},N,{{0,0}},0,{host},{app},{connection},{kind},I,'
        f'"private-comment",0,{{"U"}},"",0,0,0,{session},0,{{0}}}}'
    ).encode()


def reused_session():
    return [
        event('120000', 1, 44),
        event('120005', 4, 44),
        event('120020', 2, 0),
        event('120100', 1, 55),
        event('120101', 3, 55),
        event('120102', 4, 99),
        event('120103', 4, 55),
        event('120104', 2, 0, host=2),
        event('120105', 2, 0),
        event('120106', 4, 55),
        event('120110', 1, 66),
        event('120111', 4, 66, session=18),
    ]


class JournalRacSessionTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.temp = Path(work.name)
        self.state = self.temp / 'state'
        self.iid = investigations.create(self.state, dict(task='Открытие карточки'))['investigation_id']

    def attach(self, records, *, host='PRIVATE-HOST', start=LOCAL_START, conflict=False):
        source = self.temp / 'jr'
        source.mkdir()
        (source / '1Cv8.lgf').write_bytes(DICTIONARY)
        self.jr_data = HEADER + b',\r\n'.join(records)
        (source / '20261116000000.lgp').write_bytes(self.jr_data)
        self.jr = native_jr.read_journal(self.state, source, platform_version=VERSION)
        row = (f'session : aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa\ninfobase : {BASE}\n'
               f'host : {host}\nstarted-at : {start}\napp-id : 1CV8C\n'
               'user-name : private-account\nsession-id : 17\n')
        client = rac.RacClient('private-ras.invalid:1545', executable='private-rac')
        responses = [(0, VERSION.encode(), b''), (0, row.encode(), b'')]
        with patch.object(rac, 'run_bounded', side_effect=responses):
            self.rac = rac.collect_rac(self.state, client, 'sessions', cluster=CLUSTER, infobase=BASE)
        changes = dict(attachments=[dict(id='A-jr', kind='artifact', target_id=self.jr['artifact_id']),
                                    dict(id='A-ras', kind='artifact', target_id=self.rac['artifact_id'])])
        if conflict:
            changes['source_bindings'] = [
                dict(id='S-jr', attachment='A-jr', reported=dict(database_mode='file')),
                dict(id='S-ras', attachment='A-ras', reported=dict(database_mode='server')),
            ]
        doc = investigations.revise(self.state, self.iid, changes, expected_revision=1)
        self.revision = doc['revision']

    def policy(self, *categories):
        scope = self.state, self.iid, self.revision, list(categories), 16384
        reviewed = context_policy.plan(*scope)
        context_policy.save(*scope, reviewed['plan_sha256'])

    def selection(self, **filters):
        return dict(dict(kind=VIEW, attachment='A-jr', anchor_attachment='A-ras', record='s1:1'), **filters)

    def invoke(self, **filters):
        return context_disclosure.read(
            self.state, dict(self.selection(**filters), investigation_id=self.iid, revision=self.revision))

    def test_isolates_the_epoch_and_keeps_raw_values_local(self):
        self.attach(reused_session())
        self.policy('rac', 'jr')
        result = self.invoke(limit=2)
        self.assertEqual(result['status'], 'succeeded', result)
        data = result['data']
        self.assertEqual(data['status'], 'candidate')
        self.assertEqual(data['same_number_records'], 11)
        self.assertEqual(data['matching_start_count'], 1)
        self.assertEqual(data['matched_count'], 4)
        self.assertEqual(data['next_offset'], 2)
        self.assertEqual(data['coverage']['other_connections_in_epoch'], 1)
        self.assertEqual(data['epoch']['boundary_kind'], 'finish')
        self.assertEqual(data['anchor']['evidence']['id'], 's1:1')
        self.assertEqual(data['clock_alignment'], 'not_verified')
        self.assertFalse(data['historical_identity_established'])
        self.assertFalse(data['operation_link_established'])
        self.assertFalse(data['can_establish_absence'])
        earlier = data['records']
        later = self.invoke(offset=data['next_offset'], limit=2)['data']
        self.assertIsNone(later['next_offset'])
        rows = earlier + later['records']
        self.assertEqual([row['record_kind'] for row in rows],
                         ['session_start', 'extension_apply_error', 'transaction_rollback', 'session_finish'])
        self.assertTrue(all(row['timestamp'] is None for row in rows))
        for row in rows:
            proof = row['evidence']
            self.assertEqual(sha256(self.jr_data[proof['byte_start']:proof['byte_end']]).hexdigest(), proof['sha256'])
        visible = json.dumps(result, ensure_ascii=False).lower()
        for private in ('private-host', 'private-comment', 'private-account', 'private-ras', BASE):
            self.assertNotIn(private, visible)

    def test_keeps_ambiguity_when_the_same_start_recurs(self):
        self.attach(reused_session() + [event('120100', 1, 77)])
        self.policy('rac', 'jr')
        data = self.invoke()['data']
        self.assertEqual(data['status'], 'multiple_starts')
        self.assertEqual(data['matching_start_count'], 2)
        self.assertIsNone(data['epoch'])
        self.assertEqual(data['records'], [])

    def test_next_start_closes_candidate_without_inventing_a_finish(self):
        self.attach([event('120100', 1, 55), event('120101', 4, 55),
                     event('120102', 1, 88, host=2), event('120103', 4, 55)])
        self.policy('rac', 'jr')
        data = self.invoke()['data']
        self.assertEqual(data['epoch']['boundary_kind'], 'next_start')
        self.assertEqual(data['matched_count'], 2)
        self.assertEqual(data['epoch']['boundary']['record_kind'], 'session_start')

    def test_keeps_no_start_and_a_source_conflict_distinct(self):
        self.attach(reused_session(), conflict=True)
        self.policy('rac', 'jr')
        with patch.object(native_jr, '_parse_saved', side_effect=AssertionError('conflicting source opened')):
            data = self.invoke(within_seconds=1)['data']
        self.assertNotIn('adjacent_start_count', data)
        self.assertEqual(data['status'], 'source_scope_conflict')
        self.assertIsNone(data['matched_count'])
        self.assertIn('different_database_mode', data['source_relation']['reasons'])

    def test_mismatching_host_with_reused_number_is_not_a_candidate(self):
        self.attach(reused_session(), host='wrong-host')
        self.policy('rac', 'jr')
        data = self.invoke()['data']
        self.assertEqual(data['status'], 'start_not_observed')
        self.assertEqual(data['records'], [])
        self.assertFalse(data['can_establish_absence'])

    def test_adjacent_seconds_only_report_scoped_counts_when_exact_start_is_missing(self):
        from src.techexpert import context_rac_snapshot
        from src.techexpert.inputs import InputError

        self.attach([event('120059', 1, 55), event('120101', 1, 77),
                     event('120101', 1, 88, host=2), event('120101', 1, 89, app=2),
                     event('120101', 1, 90, session=18), event('120102', 4, 77)])
        self.policy('jr', 'rac')
        self.assertNotIn('adjacent_start_count', self.invoke()['data'])
        with self.assertRaises(InputError):
            self.invoke(within_seconds=2)
        selection = dict(self.selection(within_seconds=1), investigation_id=self.iid, revision=self.revision)
        stream = io.StringIO()
        run = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(selection)))
        kernel.emit(run, stream)
        result = json.loads(stream.getvalue())['data']
        self.assertEqual(result['status'], 'start_not_observed')
        self.assertEqual(result['adjacent_start_count'], dict(one_second_before=1, one_second_after=1))
        self.assertEqual(result['records'], [])
        self.assertEqual(result['matched_count'], 0)
        self.assertIsNone(result['epoch'])
        self.assertFalse(result['historical_identity_established'])
        self.assertFalse(result['operation_link_established'])
        self.assertNotIn('private-comment', stream.getvalue())
        observed = update_state.inspect_state(self.state)['schemata']['context-disclosure']
        self.assertIn(context_rac_snapshot.JR_ADJACENT_START_READER, observed)

    def test_code_mode_requires_an_explicit_adjacent_check_scope(self):
        from src.techexpert import capabilities, context_program, context_rac_snapshot, operation_state
        from src.techexpert.code_values import CodeError

        selection = self.selection()
        choice = {key: value for key, value in selection.items() if key != 'record'}
        context = dict(investigation_id=self.iid, expected_revision=1)
        request = dict(schema_version=1, operation_key='session-adjacent', executor_id='test', operation='code.context',
            arguments=dict(program='return api("context.read", selected)["data"]',
                           bindings=dict(selected=selection), scope=dict(views=[choice])),
            context=context)
        plan = dict(request=capabilities.normalize_request(request), context=context)
        with self.assertRaises(CodeError):
            context_program.call_request(plan, 'context.read', dict(selection, within_seconds=1))
        self.assertEqual(operation_state.plan_schema(plan['request']), READER_CAPABILITY)
        choice['within_seconds'] = 1
        plan['request'] = capabilities.normalize_request(request)
        self.assertEqual(operation_state.plan_schema(plan['request']), context_rac_snapshot.JR_ADJACENT_START_READER)
        call = context_program.call_request(plan, 'context.read', selection)
        self.assertEqual(call['within_seconds'], 1)

    def test_code_mode_pins_both_sources_and_rechecks_policy_and_integrity(self):
        self.attach(reused_session())
        selection = self.selection()
        for category in ('jr', 'rac'):
            self.policy(category)
            self.assertEqual(self.invoke()['stop_reason'], 'context_category_not_allowed')
        self.policy('jr', 'rac')
        read_request = dict(selection, investigation_id=self.iid, revision=self.revision)
        disclosure = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(read_request)))
        self.assertEqual(disclosure['exit_code'], 0)
        choice = {key: value for key, value in selection.items() if key != 'record'}
        request = dict(schema_version=1, operation_key='session-candidate', executor_id='test', operation='code.context',
            arguments=dict(program='return api("context.read", selected)["data"]["matched_count"]',
                           bindings=dict(selected=selection), scope=dict(views=[choice])),
            context=dict(investigation_id=self.iid, expected_revision=self.revision))
        path = self.temp / 'request.json'
        path.write_text(json.dumps(request), encoding='utf-8')

        def run():
            output = io.StringIO()
            kernel.emit(kernel.invoke(self.state, 'run', dict(request=str(path))), output)
            return json.loads(output.getvalue())

        first = run()
        self.assertEqual(first['status'], 'succeeded', first)
        self.assertEqual(first['data']['value'], 4)
        self.assertTrue(run()['replayed'])
        schemas = update_state.inspect_state(self.state)['schemata']
        self.assertIn(READER_CAPABILITY, schemas['context-program'])
        self.assertIn(READER_CAPABILITY, schemas['context-disclosure'])
        source, = self.rac['sources']
        path_rac = artifacts.source_path(artifacts.artifact_folder(self.state, self.rac['artifact_id']), source, kind='rac')
        original = path_rac.read_bytes()
        path_rac.write_bytes(b'changed')
        self.assertNotEqual(run()['status'], 'succeeded')
        path_rac.write_bytes(original)
        self.policy('rac')
        denied = run()
        self.assertNotEqual(denied['status'], 'succeeded')
        self.assertIsNone(denied.get('data'))
