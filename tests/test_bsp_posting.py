"""Regression coverage for selected native posting-day intake and its privacy boundary."""
from base64 import b64decode
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import (artifacts, bsp_posting as bsp, bsp_posting_session as session,
                            capabilities, context_intake, discovery, investigations, mcp_tools,
                            operation_state as fs, profiles, profile_resources)
from src.techexpert.inputs import InputError


CLUSTER = '11111111-1111-1111-1111-111111111111'
BASE = '22222222-2222-2222-2222-222222222222'
SESSION = '33333333-3333-3333-3333-333333333333'
WINDOW = ('2026-11-21', '2026-12-12')


def registration():
    replies = dict(clusters=f'cluster : {CLUSTER}\nname : Test\nhost : server.invalid\nport : 1541\n',
                   infobases=f'infobase : {BASE}\nname : orders\n', servers='')
    with patch('src.techexpert.rac.RacClient.execute', side_effect=lambda op, *a, **k: replies[op]):
        found = discovery.inspect_ras('management.invalid:1545', cluster=CLUSTER)
    selected = dict(schema_version=1, name='test', bases=found['bases'], sources=[])
    return profile_resources.compose_profile(None, selected, base_registrations=found['registrations'],
                                             discovery_resources=found['resources'])['profile']


def packet():
    row = dict(key='a' * 64, session=17, logged='2026-11-30T01:00:11', local_logged='2026-11-30T04:00:11',
               start_ms=63931597200000, end_ms=63931597210001, seconds=10.001, failed=False)
    return dict(format=bsp.FORMAT, build=bsp.CONNECTOR_BUILD, session=42, selected_day='2026-11-30',
                status='observed', keys=[dict(hash=row['key'], document='customer_order', action='post')], rows=[row])


def encoded(value):
    return json.dumps(value, separators=(',', ':')).encode('ascii')


class PostingDayTests(unittest.TestCase):
    def joined_sources(self, *, zone='+03:00', wrong_root=False, exclude=False, sample=None, stamps=None):
        from src.techexpert import native_jr

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        state, folder = root / 'state', root / 'journal'
        folder.mkdir()
        header = f'1CV8LOG(ver 2.0)\n{SESSION}\n'
        dictionary = ['{1,"private-account",1}', '{2,"private-host",1}', '{3,"BackgroundJob",1}', '{4,"private-event",1}']
        (folder / '1Cv8.lgf').write_text(header + ',\n'.join(dictionary), encoding='utf-8')
        if stamps is None:
            stamps = [(0, 17), (1, 21), (3, 17), (8, 17), (10, 17), (11, 17)]
        values = [f'{{202611300400{second:02d},N,0,1,1,1,2,1,I,"private-comment",0,{{"U"}},0,0,0,0,{sid},0,0}}'
                  for second, sid in stamps]
        (folder / '20261130000000.lgp').write_text(header + ',\n'.join(values), encoding='utf-8')
        g = registration()
        settings = dict(platform_version=native_jr.WINDOWS_SERVER_PLATFORM)
        if zone:
            settings['utc_offset'] = zone
        g['sources'].append(dict(id='journal', type='jr', path=str(root / 'other' if wrong_root else folder),
                                 base_ids=[g['bases'][0]['id']], node_id=None, cluster_id=None, database_ids=[],
                                 connection_id=None, dbms_instance_id=None, settings=settings, status='not_checked'))
        profiles.save_profile(state, g, expected_revision=0)
        options = dict(task='Медленно проводится заказ')
        if exclude:
            options['episode'] = dict(start='2026-12-11T00:00:00+03:00',end='2026-12-12T00:00:00+03:00')
        doc = investigations.create(state, options)
        iid = doc['investigation_id']
        binding = dict(investigation_id=iid, expected_revision=1, report_sha256=fs.digest(doc),
                       profile_sha256=doc['profile_sha256'])
        with patch.object(session, 'capture') as capture:
            capture.return_value = (encoded(sample or packet()), dict(numeric_session=42, cluster=CLUSTER, infobase=BASE,
                                    scope_verified=True, new_session_verified=True, server_session_after_close='absent'))
            args = dict(profile_bsp=dict(base='b1', through_day='2026-11-30', days=1,
                        registration_sha256=bsp.registration_digest(bsp.targets(doc['profile_snapshot'])[0])))
            posting, _ = bsp.execute('apdex.import', args, state, state, binding, stop=None)
        journal = native_jr.read_journal(state, folder, platform_version=native_jr.WINDOWS_SERVER_PLATFORM, utc_offset=zone)
        updated = investigations.revise(state, iid, dict(attachments=[
            dict(id='A-bsp',kind='artifact',target_id=posting['artifact_id']),
            dict(id='A-journal',kind='artifact',target_id=journal['artifact_id'])]),expected_revision=1)
        selection = dict(investigation_id=iid, revision=updated['revision'], attachment='A-journal',
                         anchor_attachment='A-bsp', kind='jr-posting-session', record='s1:r1')
        return state, selection, journal

    def permit(self, state, selection, categories):
        from src.techexpert import context_policy
        args = state, selection['investigation_id'], selection['revision'], categories, 8192
        context_policy.save(*args, context_policy.plan(*args)['plan_sha256'])

    def test_posting_examples_give_durations_without_confirming_performance_goals(self):
        from src.techexpert import apdex, operations

        state, selection, _ = self.joined_sources()
        operation = 'Заказ клиента, команда «Провести»'

        def run(action, key, revision, **options):
            result = operations.run(state, dict(schema_version=1, operation=action, operation_key=key,
                executor_id='posting-sample-test', arguments=dict(investigation_id=selection['investigation_id'],
                    revision=revision, operation=operation, **options)))
            self.assertEqual(result['status'], 'succeeded', result)
            return result['data']['result']

        rev = selection['revision']
        prepared = run('apdex.prepare', 'posting-preview', rev,
                       measurement_attachments=['A-bsp'], target_seconds=20)
        measurements = prepared['measurements']
        self.assertEqual(measurements['status'], 'examples_only')
        self.assertEqual(measurements['sampled_by'], apdex.BSP_POSTING_EXAMPLES)
        self.assertEqual(measurements['duration_seconds']['known'], 1)
        self.assertIsNone(measurements['score_at_target'])
        self.assertIsNone(measurements['apdex'])
        self.assertIn('obtain_normalized_measurements', prepared['next_actions'])

        window = dict(start='2026-11-30T00:00:00Z', end='2026-12-01T00:00:00Z')
        checks = dict(measure='Учебная мера', control='Повторить проведение', minimum_observations=1,
                      after=dict(attachments=['A-bsp']),
                      observation=dict(attachments=['A-bsp'], window=window, threshold_seconds=5))
        fix = run('fix.verify', 'posting-apdex', rev, goal=dict(kind='apdex', value=.85, target_seconds=20), **checks)
        self.assertEqual(fix['goal']['status'], 'unknown')
        self.assertEqual(fix['effect']['basis'], apdex.BSP_POSTING_EXAMPLES)
        self.assertIsNone(fix['after']['value'])
        self.assertEqual(fix['recurrence']['status'], 'observed')
        self.assertEqual(fix['recurrence']['breaches'], 1)
        for seconds, expected in ((20, 'unknown'), (5, 'not_reached')):
            fix = run('fix.verify', f'posting-duration-{seconds}', rev,
                      goal=dict(kind='duration', value=seconds), **checks)
            self.assertEqual(fix['goal']['status'], expected)
            self.assertIsNone(fix['after']['value'])
            self.assertEqual(fix['after']['statistics']['median'], 10.001)

        path = state.parent / 'complete-window.json'
        path.write_text(json.dumps([dict(id='control', operation=operation, started_at='2026-12-01T01:00:00Z',
                                         duration_seconds=4, success=True)]), encoding='utf-8')
        complete = artifacts.import_apdex(state, path, 20)
        doc = investigations.load(state, selection['investigation_id'])
        following = investigations.revise(state, selection['investigation_id'], dict(attachments=doc['attachments'] + [
            dict(id='A-complete', kind='artifact', target_id=complete['artifact_id']),
        ]), expected_revision=rev)
        clean = run('apdex.prepare', 'posting-outside-window', following['revision'], target_seconds=20,
                    measurement_attachments=['A-bsp', 'A-complete'],
                    baseline_window=dict(start='2026-12-01T00:00:00Z', end='2026-12-02T00:00:00Z'))
        self.assertEqual(clean['measurements']['score_at_target'], 1)
        self.assertNotIn('sampled_by', clean['measurements'])

    def test_empty_day_preserves_current_version_without_disclosing_the_configuration_name(self):
        value = packet()
        value.update(selected_day=None, rows=[], configuration_at_read=dict(
            name='ConfidentialConfiguration', version='2.5.27.70', observed_at='2026-12-14T14:47:00.000Z',
            registered_extension_count=30))
        rows, native = bsp.normalize_packet(encoded(value), WINDOW, 42)
        self.assertEqual(rows, [])
        self.assertIsNone(native['selected_day'])
        expected = dict(version='2.5.27.70', observed_at='2026-12-14T14:47:00.000Z',
                        observed_at_basis='collector_clock_utc', registered_extension_count=30)
        self.assertEqual(native['configuration_at_read'], expected)
        public = context_intake.public_posting_day(native)
        self.assertEqual(public['configuration_at_read'], expected)
        self.assertNotIn('ConfidentialConfiguration', json.dumps(public))
        value['configuration_at_read']['version'] = 'private text from the source'
        rows, native = bsp.normalize_packet(encoded(value), WINDOW, 42)
        self.assertEqual(rows, [])
        self.assertNotIn('configuration_at_read', native)

    def test_native_configuration_summary_is_declared_in_saved_state(self):
        from src.techexpert import update_state

        value = packet()
        value['configuration_at_read'] = dict(name='ERP', version='2.5.27.70',
            observed_at='2026-12-14T14:47:00.000Z', registered_extension_count=None)
        rows, native = bsp.normalize_packet(encoded(value), WINDOW, 42)
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            artifacts.save_artifact(state, 'apdex', {}, [('bsp-day.json', encoded(rows))],
                                    dict(target_seconds=None, native_posting_day=native))
            scanned = update_state.inspect_state(state)['schemata']
            self.assertIn(bsp.CONFIGURATION_OBSERVATION_READER, scanned['context-intake'])

    def test_journal_posting_session_separates_candidate_from_identity_and_requires_both_categories(self):
        from src.techexpert import context_disclosure as disclosure, kernel, update_state
        state, req, journal = self.joined_sources()
        for categories in (['jr'], ['apdex']):
            self.permit(state, req, categories)
            self.assertEqual(disclosure.read(state, req)['stop_reason'], 'context_category_not_allowed')
        self.permit(state, req, ['jr','apdex'])
        for changes in (dict(anchor_attachment='A-journal'),dict(record='s1:e1'),dict(under_minutes=21)):
            with self.assertRaises(InputError):
                disclosure.validate_request(dict(req, **changes))
        r = disclosure.read(state, req)
        self.assertEqual(r['status'], 'succeeded', r)
        data = r['data']
        self.assertEqual((data['status'],data['same_number_records'],data['overlapping_records']),
                         ('time_and_number_candidates',5,4))
        self.assertEqual((len(data['examples']), data['scanned_records']), (3,6))
        self.assertFalse(data['exact_correlation_allowed'] or data['can_establish_absence'])
        for private in ['private-', BASE, CLUSTER, SESSION, 'native_session_number', 'server.invalid']:
            self.assertNotIn(private, json.dumps(r))
        call = kernel.invoke(state,'context-read',dict(selection=disclosure.compact(req)))
        self.assertEqual(call['exit_code'], 0, call)
        self.assertIn(32,update_state.inspect_state(state)['schemata']['context-disclosure'])
        source = artifacts.source_path(artifacts.artifact_folder(state, journal['artifact_id']), journal['sources'][1])
        source.write_bytes(b'changed')
        self.assertEqual(disclosure.read(state, req)['stop_reason'], 'context_evidence_unavailable')

    def test_journal_posting_session_keeps_unknown_offset_and_rejects_foreign_path_and_date(self):
        from src.techexpert import context_disclosure as disclosure
        state, req, _ = self.joined_sources(zone=None)
        self.permit(state, req, ['jr','apdex'])
        data = disclosure.read(state, req)['data']
        self.assertEqual((data['status'], data['same_number_records'], data['overlapping_records'], data['examples']),
                         ('journal_offset_unknown',5,None,[]))
        for options in (dict(wrong_root=True), dict(exclude=True)):
            state, req, _ = self.joined_sources(**options)
            self.permit(state, req, ['jr','apdex'])
            self.assertEqual(disclosure.read(state, req)['stop_reason'], 'context_evidence_unavailable')

    def test_journal_posting_session_replay_confirms_both_pins_and_policy(self):
        self.check_posting_replay(self.joined_sources, 32)

    def test_posting_sample_replay_requires_both_pins_and_current_permissions(self):
        self.check_posting_replay(self.posting_sample, 34)

    def check_posting_replay(self, sources, reader):
        import io
        from src.techexpert import kernel, update_state

        state, req, _ = sources(zone='+00:00')
        self.permit(state, req, ['jr','apdex'])
        grant = {key:req[key] for key in ('attachment','anchor_attachment','kind')}
        selection = dict(grant,record=req['record']) if 'record' in req else grant
        args = dict(program='return api("context.read", ' + json.dumps(selection) + ')["data"]["status"]',
                    scope=dict(views=[grant]))
        path = state.parent / 'cross-check.json'
        path.write_text(json.dumps(dict(schema_version=1,executor_id='test',operation_key='joined-read',
                           operation='code.context',arguments=args,context=dict(investigation_id=req['investigation_id'],
                           expected_revision=req['revision']))),encoding='utf-8')

        def run():
            stream = io.StringIO()
            kernel.emit(kernel.invoke(state,'run',dict(request=str(path))),stream)
            return json.loads(stream.getvalue())

        first = run()
        self.assertEqual(first['status'],'succeeded',first)
        self.assertEqual(first['data']['value'],'number_only')
        self.assertIn('кандидата', str(first['limitations']))
        replay = run()
        self.assertTrue(replay['replayed'])
        self.assertIn('кандидата', str(replay['limitations']))
        self.assertIn(reader,update_state.inspect_state(state)['schemata']['context-program'])
        self.permit(state, req, ['jr'])
        self.assertIsNone(run().get('data'))

    def posting_sample(self, **options):
        state, selection, journal = self.joined_sources(**options)
        selection.pop('record')
        selection['kind'] = 'jr-posting-sample'
        return state, selection, journal

    def test_sample_counts_shared_journal_records_once_and_keeps_both_postings(self):
        from src.techexpert import context_disclosure as disclosure, kernel, native_jr, update_state
        sample = packet()
        first = sample['rows'][0]
        start = first['start_ms']
        # The second window [3.5, 8) overlaps the second stamped 03 but excludes 08.
        sample['rows'].extend([dict(first, start_ms=start+3500, end_ms=start+8000, seconds=4.5),
                               dict(first, session=78), dict(first, session=21)])
        state, req, _ = self.posting_sample(sample=sample)
        self.permit(state, req, ['jr','apdex'])
        with patch.object(native_jr, '_parse_saved', wraps=native_jr._parse_saved) as parser:
            result = disclosure.read(state, req)
        self.assertEqual(parser.call_count, 1)
        self.assertEqual(result['status'], 'succeeded', result)
        data = result['data']
        self.assertEqual(data['status'], 'time_and_number_candidates')
        self.assertEqual((data['scanned_records'], data['same_number_records'], data['overlapping_records'],
                          data['shared_candidate_records']), (6, 6, 5, 1))
        self.assertEqual((data['selected_postings'], data['postings_with_same_number'],
                          data['comparable_postings'], data['postings_with_candidates']), (4, 3, 4, 3))
        self.assertEqual([x['record'] for x in data['examples']], ['s1:r1', 's1:r4', 's1:r2'])
        self.assertEqual(data['examples'][2]['journal_example']['evidence']['id'], 's2:r3')
        self.assertFalse(data['exact_correlation_allowed'] or data['can_establish_absence'] or data['origin_verified'])
        self.assertEqual(data['clock_alignment'], 'unverified')
        self.assertEqual(result['disclosure']['anchor']['attachment'], 'A-bsp')
        self.assertNotIn('record', result['disclosure']['anchor'])
        for private in ['private-', BASE, CLUSTER, SESSION, 'native_session_number', 'server.invalid', 'start_ms']:
            self.assertNotIn(private, json.dumps(result))
        call = kernel.invoke(state,'context-read',dict(selection=disclosure.compact(req)))
        self.assertEqual(call['exit_code'], 0, call)
        self.assertIn(34, update_state.inspect_state(state)['schemata']['context-disclosure'])

    def test_sample_requires_two_permissions_on_same_revision_and_hides_unknown_time(self):
        from src.techexpert import context_disclosure as disclosure, native_jr
        state, req, journal = self.posting_sample(zone=None)
        with patch.object(native_jr, '_parse_saved', side_effect=AssertionError('premature access')):
            for categories in (['jr'], ['apdex']):
                self.permit(state, req, categories)
                self.assertEqual(disclosure.read(state, req)['stop_reason'], 'context_category_not_allowed')
        for change in (dict(anchor_attachment='A-journal'), dict(record='s1:r1'), dict(under_minutes=21),
                       dict(offset=1), dict(within_seconds=2)):
            with self.assertRaises(InputError):
                disclosure.validate_request(dict(req, **change))
        self.permit(state, req, ['jr','apdex'])
        data = disclosure.read(state, req)['data']
        self.assertEqual((data['status'],data['same_number_records'],data['comparable_postings']),
                         ('journal_offset_unknown',5,0))
        for key in ('overlapping_records','postings_with_candidates','shared_candidate_records'):
            self.assertIsNone(data[key])
        self.assertIsNone(data['examples'][0]['journal_example'])
        self.assertEqual(disclosure.read(state, dict(req,anchor_attachment='A-unknown'))['stop_reason'],
                         'context_evidence_unavailable')
        path = artifacts.source_path(artifacts.artifact_folder(state, journal['artifact_id']), journal['sources'][1])
        path.write_bytes(b'changed')
        self.assertEqual(disclosure.read(state, req)['stop_reason'], 'context_evidence_unavailable')

    def test_sample_mcp_withholds_both_representations_on_revocation(self):
        import io
        from src.techexpert import kernel
        state, req, _ = self.posting_sample(zone=None)
        self.permit(state, req, ['jr','apdex'])
        action, arguments, _ = mcp_tools.prepare('techexpert_context_read', req, 'context')
        call = kernel.invoke(state, action, arguments, wire_version='2025-11-25')
        self.assertEqual(call['exit_code'], 0, call)
        stream = io.StringIO()
        kernel.emit(call, stream)
        payload = json.loads(stream.getvalue())['structuredContent']
        self.assertEqual(payload['data']['status'], 'journal_offset_unknown')
        self.assertIn('смещение', payload['data']['next_check'])
        self.assertIn('не сравнивалось', str(payload['limitations']))
        self.permit(state, req, ['apdex'])
        denied = io.StringIO()
        kernel.emit(call, denied)
        response = json.loads(denied.getvalue())
        self.assertTrue(response['isError'])
        self.assertEqual(response['structuredContent']['stop_reason'], 'context_policy_changed')
        self.assertIsNone(response['structuredContent']['data'])
        self.assertNotIn('journal_offset_unknown', denied.getvalue())
        self.assertNotIn('postings_with_candidates', denied.getvalue())

    def test_sample_rejects_mismatched_base_or_changed_posting_source(self):
        from src.techexpert import context_disclosure as disclosure
        state, req, _ = self.posting_sample(wrong_root=True)
        self.permit(state, req, ['jr','apdex'])
        self.assertEqual(disclosure.read(state, req)['stop_reason'], 'context_evidence_unavailable')
        state, req, _ = self.posting_sample()
        self.permit(state, req, ['jr','apdex'])
        aid = disclosure.read(state,req)['disclosure']['anchor']['source_id']
        source = artifacts.load_artifact(state,aid)['sources'][0]
        artifacts.source_path(artifacts.artifact_folder(state,aid), source,kind='apdex').write_bytes(b'[]')
        self.assertEqual(disclosure.read(state, req)['stop_reason'], 'context_evidence_unavailable')

    def test_sample_distinguishes_empty_import_no_keys_and_outside_saved_episode(self):
        from src.techexpert import context_disclosure as disclosure
        empty = dict(packet(), selected_day=None, rows=[])
        for options, status in [(dict(exclude=True), 'outside_window'), (dict(sample=empty), 'empty_import'),
                                (dict(sample=dict(empty, keys=[])), 'no_matching_keys')]:
            state, req, _ = self.posting_sample(**options)
            self.permit(state, req, ['jr','apdex'])
            data = disclosure.read(state, req)['data']
            self.assertEqual((data['status'], data['selected_postings'], data['examples']), (status,0,[]))
            self.assertIsNone(data['postings_with_candidates'])
            self.assertFalse(data['can_establish_absence'])

    def test_sample_distinguishes_disjoint_ranges_unknown_numbers_and_a_gap(self):
        from src.techexpert import context_disclosure as disclosure
        row = packet()['rows'][0]
        sample = dict(packet(), rows=[dict(row, session=99), dict(row, session=102)])
        for observed, disjoint, missing in [
                ([0, 8, 98], True, False), ([103, 200], True, False), ([0, 0], False, True),
                ([97, 103], False, False), ([100], False, False), ([], False, False)]:
            with self.subTest(observed=observed):
                state, req, _ = self.posting_sample(sample=sample, stamps=list(enumerate(observed)), zone=None)
                self.permit(state, req, ['jr','apdex'])
                data = disclosure.read(state, req)['data']
                self.assertEqual(data['status'], 'number_not_observed')
                self.assertEqual('не пересекаются' in data['next_check'], disjoint)
                self.assertEqual('нет пригодных' in data['next_check'], missing)
                self.assertEqual('нет записей' in data['next_check'], not observed)
                self.assertFalse(data['origin_verified'] or data['can_establish_absence'])
                self.assertNotIn('numbered', data)
                self.assertNotIn('disjoint', data)
                self.assertNotRegex(data['next_check'], r'\d')
                self.assertIsNone(data['postings_with_candidates'])

    def test_sample_handles_zero_length_no_number_and_number_only(self):
        from src.techexpert import context_disclosure as disclosure
        row = packet()['rows'][0]
        zero = dict(row, end_ms=row['start_ms'], seconds=0)
        for options, status, count in [(dict(sample=dict(packet(),rows=[zero])), 'time_unresolved', None),
                                       (dict(sample=dict(packet(),rows=[dict(row,session=78)])), 'number_not_observed', 0),
                                       (dict(zone='+00:00'), 'number_only', 0)]:
            state, req, _ = self.posting_sample(**options)
            self.permit(state, req, ['jr','apdex'])
            data = disclosure.read(state, req)['data']
            self.assertEqual((data['status'], data['overlapping_records']), (status,count))
            self.assertFalse(data['can_establish_absence'])

    def test_only_protected_fixed_input(self):
        selector = dict(base='b1', through_day='2026-12-11')
        request = dict(schema_version=1, operation='apdex.import', operation_key='first', executor_id='desktop',
                       arguments=dict(profile_bsp=selector), context=dict(investigation_id='a' * 32, expected_revision=1))
        value = context_intake.prepare(request)
        self.assertEqual(value['arguments']['profile_bsp']['days'], 21)
        self.assertEqual(value['budget']['timeout_seconds'], bsp.TIMEOUT)
        self.assertEqual(context_intake.reader_capability(value), 20)
        self.assertIn('profile_bsp', str(mcp_tools.intake_schema()))
        self.assertEqual(bsp.day_window('2026-12-11', 21), WINDOW)
        self.assertEqual(bsp.day_window('2024-02-29', 1), ('2024-02-29', '2024-03-01'))
        with self.assertRaises(InputError):
            capabilities.normalize_request(request)
        for option in [dict(days=0), dict(days=32), dict(through_day='2026-02-29'), dict(base='b0'),
                       dict(server='another.invalid'), dict(password='new'), dict(query='untrusted')]:
            with self.subTest(option=option), self.assertRaises(InputError):
                context_intake.prepare(dict(request, arguments=dict(profile_bsp=dict(selector, **option))))
        with self.assertRaises(InputError):
            context_intake.prepare(dict(request, arguments=dict(profile_bsp=selector, measurements='elsewhere')))

    def test_record_validation_and_cutoff(self):
        example = packet()
        rows, summary = bsp.normalize_packet(encoded(example), WINDOW, 42)
        self.assertEqual(rows[0]['operation'], 'Заказ клиента, команда «Провести»')
        self.assertEqual(summary['sample_count'], 1)
        self.assertEqual(summary['raw_sha256'], rows[0]['native_capture_sha256'])
        row = example['rows'][0]
        for edit in [dict(start_ms=True), dict(end_ms=row['start_ms'] + 1200000, seconds=1200),
                     dict(end_ms=row['start_ms'] + 1200000, seconds=1199.9999),
                     dict(logged='2026-12-01T00:00:00'), dict(local_logged='invalid'), dict(seconds=1),
                     dict(key='b' * 64), dict(failed=1), dict(session=False)]:
            with self.subTest(edit=edit), self.assertRaises(bsp.CaptureError):
                bsp.normalize_packet(encoded(dict(example, rows=[dict(row, **edit)])), WINDOW, 42)
        for update in [dict(session=43), dict(selected_day=None), dict(rows=[]), dict(rows=[row, row]),
                       dict(keys=example['keys'] * 2), dict(keys=[]), dict(build='8.3.27.0'),
                       dict(rows=[dict(row, session=i + 1) for i in range(12)])]:
            with self.subTest(update=update), self.assertRaises(bsp.CaptureError):
                bsp.normalize_packet(encoded(dict(example, **update)), WINDOW, 42)

    def test_empty_day_and_no_keys_are_separate(self):
        for available in (True, False):
            example = packet()
            example.update(selected_day=None, rows=[])
            if not available:
                example['keys'] = []
            rows, summary = bsp.normalize_packet(encoded(example), WINDOW, 42)
            self.assertEqual((rows, summary['key_count']), ([], int(available)))
        with self.assertRaisesRegex(bsp.CaptureError, 'bsp_read_unavailable'):
            bsp.normalize_packet(encoded(dict(format=bsp.FORMAT, status='unavailable', reason='private')), WINDOW, 42)

    def test_binding_excludes_unrelated_address_identity_and_ras(self):
        graph = registration()
        self.assertEqual(bsp.targets(graph)[0]['infobase'], BASE)
        for field in ('connection', 'infobase_id', 'cluster_id', 'ras_connection_sha256'):
            updated = deepcopy(graph)
            updated['bases'][0]['registrations'][0][field] = {
                'connection': 'Srvr=elsewhere.invalid;Ref=orders', 'ras_connection_sha256': '1' * 64
            }.get(field, SESSION)
            with self.subTest(field=field):
                self.assertIsNone(bsp._registration(updated['bases'][0], 'Srvr=server.invalid;Ref=orders',
                                                   updated['clusters'][0], next(c for c in updated['connections']
                                                                                if c['kind'] == 'rac')))

    def test_empty_history_feedback_belongs_to_the_latest_verified_read_of_the_same_base(self):
        from src.techexpert import artifacts, portal_observation

        with tempfile.TemporaryDirectory() as tmp, patch.object(session, 'capture') as capture:
            state = Path(tmp) / 'state'
            profile = profiles.save_profile(state, registration(), expected_revision=0)
            target, = bsp.targets(profile)
            selected = dict(profile_revision=1, reference=None, base_id=profile['bases'][0]['id'])
            doc = investigations.create(state, dict(task='Медленно проводится заказ'))
            bound = dict(investigation_id=doc['investigation_id'], expected_revision=1,
                         report_sha256=fs.digest(doc), profile_sha256=doc['profile_sha256'])
            request = dict(profile_bsp=dict(base='b1', through_day='2026-12-11',
                                            registration_sha256=bsp.registration_digest(target)))
            receipt = dict(numeric_session=42, cluster=CLUSTER, infobase=BASE, scope_verified=True,
                           new_session_verified=True, server_session_after_close='absent')
            capture.return_value = (encoded(dict(packet(), selected_day=None, rows=[])), receipt)
            bsp.execute('apdex.import', request, state, state, bound, stop=None)
            page = portal_observation.for_saved_base(state, selected)
            self.assertEqual(page['rows'], [])
            self.assertIn('21.11.2026 — 11.12.2026', page['empty_posting_search'])
            self.assertIn('нет проведений короче 20 минут', page['empty_posting_search'])
            saved, _ = artifacts.saved_rows(state, {'apdex': bsp.posting_attempt})
            self.assertIsNone(bsp.latest_empty_read(state, dict(target, endpoint='different.invalid:1545'), saved['apdex']))
            capture.assert_called_once()

            capture.return_value = (encoded(packet()), receipt)
            bsp.execute('apdex.import', request, state, state, bound, stop=None)
            page = portal_observation.for_saved_base(state, selected)
            self.assertNotIn('empty_posting_search', page)
            self.assertEqual(capture.call_count, 2)

    def test_import_pins_exact_inputs_and_limits_metadata(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(session, 'capture') as capture:
            state = Path(tmp) / 'state'
            output = Path(tmp) / 'step'
            profiles.save_profile(state, registration(), expected_revision=0)
            doc = investigations.create(state, dict(task='Медленно проводится заказ'))
            binding = dict(investigation_id=doc['investigation_id'], expected_revision=1,
                           report_sha256=fs.digest(doc), profile_sha256=doc['profile_sha256'])
            catalogue, _ = bsp.execute('source.check', {'profile_bsp': {}}, state, output, binding, stop=None)
            self.assertEqual(catalogue, dict(bsp_bases=[dict(base='b1', status='registration_saved')]))
            args = dict(profile_bsp=dict(base='b1', through_day='2026-12-11'))
            with self.assertRaises(bsp.CaptureError):
                bsp.execute('apdex.import', args, state, output, dict(binding, profile_sha256='0' * 64), stop=None)
            with self.assertRaises(bsp.CaptureError):
                bsp.execute('apdex.import', dict(profile_bsp=dict(args['profile_bsp'], base='b2')),
                            state, output, binding, stop=None)
            other = '0' * 64
            for operation in ('source.check', 'apdex.import'):
                with self.assertRaises(bsp.CaptureError):
                    bsp.execute(operation, dict(profile_bsp=dict(args['profile_bsp'], registration_sha256=other)),
                                state, output, binding, stop=None)
            capture.assert_not_called()
            args['profile_bsp']['registration_sha256'] = bsp.registration_digest(bsp.targets(doc['profile_snapshot'])[0])
            collection = dict(numeric_session=42, cluster=CLUSTER, infobase=BASE,
                              scope_verified=True, new_session_verified=True, server_session_after_close='absent')
            capture.return_value = (encoded(packet()), collection)
            report, _ = bsp.execute('apdex.import', args, state, output, binding, stop=None)
            self.assertEqual(capture.call_args.args[0]['infobase'], BASE)
            self.assertEqual(capture.call_args.args[1], WINDOW)
            saved = artifacts.load_artifact(output, report['artifact_id'])
            self.assertEqual((saved['result']['total'], saved['result']['target_seconds']), (1, None))
            request = json.loads((artifacts.artifact_folder(output, report['artifact_id']) / 'request.json').read_bytes())
            self.assertEqual(b64decode(request['native_reply_base64']), encoded(packet()))
            evidence = dict(row_index=1, source_sha256=saved['sources'][0]['sha256'])
            episode = bsp.saved_episode_key(output, saved, evidence)
            scoped = bsp.saved_episode_scope(output, saved, evidence, investigation=doc)
            self.assertEqual(scoped['episode_key'], episode)
            self.assertEqual(scoped['base_scope']['label'], 'orders · server.invalid:1541')
            self.assertEqual(len(scoped['base_scope']['key']), 64)
            other = dict(doc, profile_sha256='0' * 64)
            self.assertNotIn('base_scope', bsp.saved_episode_scope(output, saved, evidence, investigation=other))
            with self.assertRaises(bsp.CaptureError):
                bsp.saved_episode_scope(output, saved, evidence, investigation=dict(doc, profile_snapshot=None))
            with self.assertRaises(bsp.CaptureError):
                bsp.saved_episode_key(output, saved, dict(evidence, row_index=2))
            with self.assertRaises(bsp.CaptureError):
                bsp.saved_episode_key(output, saved, dict(evidence, source_sha256='0' * 64))
            capture.return_value = (encoded(dict(packet(), session=43)), dict(collection, numeric_session=43))
            later, _ = bsp.execute('apdex.import', args, state, output, binding, stop=None)
            material = dict(row_index=1, source_sha256=later['sources'][0]['sha256'])
            self.assertEqual(episode, bsp.saved_episode_key(output, later, material))
            capture.return_value = (encoded(packet()), dict(collection, infobase=SESSION))
            with self.assertRaisesRegex(bsp.CaptureError, 'bsp_scoped_session_unverified'):
                bsp.execute('apdex.import', args, state, output, binding, stop=None)
            handoff = context_intake.metadata('apdex.import', saved)
            self.assertEqual(handoff['native_posting_day']['sample_count'], 1)
            for private in ('raw_sha256', 'session', BASE, 'invalid', 'a' * 64):
                self.assertNotIn(private, str(handoff))

    def test_copy_from_base_card_uses_one_registration_and_keeps_ras_connection(self):
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, portal_observation

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            before = profiles.save_profile(state, registration(), expected_revision=0)
            target, = bsp.targets(before)
            fingerprint = bsp.registration_digest(target)
            request = dict(profile_revision=1, base_id=before['bases'][0]['id'], days=21, reference=None)
            with self.assertRaises(profiles.ProfileRevisionConflict):
                portal_observation.posting_request(state, dict(request, profile_revision=2))
            with self.assertRaises(InputError):
                portal_observation.posting_request(state, dict(request, base_id='unrelated'))
            scenario = r"""
                await click(q('#catalogue-list button.catalogue-title'));
                const copy = q('#posting-copy'), field = q('#posting-prompt'), period = q('#posting-period');
                check(!q('#card-base-overview').hidden && !q('#posting-tools').hidden && period.value==='21',
                      'the registered base opens on its own overview with a ready date choice');
                let text='';
                Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{text=t;}}});
                await click(copy);
                check(text.includes('registration_sha256=HASH') && text.includes('days=21') &&
                      !text.includes('invalid') && !text.includes('orders') && !text.includes('http') &&
                      field.hidden && q('#card-save').disabled, 'only a scoped prompt is copied');
                period.value='7'; period.dispatchEvent(new Event('change'));
                check(q('#posting-status').hidden && !field.value, 'discard an obsolete date range');
                Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{throw Error('denied');}}});
                await click(copy);
                check(!field.hidden && field.value.includes('days=7') && field.selectionStart===0 &&
                      field.selectionEnd===field.value.length && document.activeElement===field,
                      'provide selected text if the clipboard is unavailable');
                await click(q('#source-status-nav [data-source-pane=rac]'));
                check(q('#card-new-manual').textContent.includes('management.invalid:1545'),
                      'offer the selected endpoint from the registration');
                await click(q('#card-new-manual'));
                check(!q('#card-save').disabled, 'adding the connection is still a draft');
                await click(q('#card-save'));
                check(q('#card-save').disabled, 'save the selected RAS without retyping the endpoint');
            """.replace('HASH', fingerprint)
            with patch.object(session, 'capture') as capture, patch.object(session.RacClient, 'execute') as rac:
                run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario)
                capture.assert_not_called()
                rac.assert_not_called()
            updated = profiles.load_profile(state)
            self.assertEqual(updated['revision'], before['revision'] + 1)
            self.assertEqual(updated['sources'][0]['connection_id'], before['clusters'][0]['ras_connection_id'])
            self.assertEqual(updated['connections'], before['connections'])

    def test_queries_require_ras_confirmation_and_close(self):
        target = bsp.targets(registration())[0]
        row = f'session : {SESSION}\ninfobase : {BASE}\nsession-id : 42\napp-id : COMConnection\n'
        other_session = row.replace(SESSION, '44444444-4444-4444-4444-444444444444')
        for before, first, last, expected in (
                ('', row, '', 'absent'), (other_session, row, other_session, 'absent'),
                (row, row, '', 'bsp_scoped_session_unverified'), ('', row, row, 'bsp_session_close_unverified'),
                ('', row.replace(BASE, CLUSTER), '', 'bsp_scoped_session_unverified'),
                ('', row.replace('COMConnection', 'Designer'), '', 'bsp_scoped_session_unverified')):
            with (self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp,
                  patch.object(session, '_installed_rac', return_value='rac'),
                  patch.object(session.RacClient, 'execute', side_effect=[before, first, last, last, last]) as rac,
                  patch.object(session.time, 'sleep'), patch.object(session, 'run_bounded') as run):
                def connector(argv, **kwargs):
                    folder = Path(json.loads(kwargs['input_data'])['folder'])
                    fs.write(folder / 'session-number.json', 42)
                    kwargs['should_stop']()
                    allowed = (folder / 'admitted.json').exists()
                    self.assertEqual(allowed, first == row and before != row)
                    return 0, encoded(packet()), b''
                run.side_effect = connector
                if expected == 'absent':
                    _, confirmation = session.capture(target, WINDOW, Path(tmp) / 'work', stop=None)
                    self.assertEqual(confirmation['server_session_after_close'], expected)
                else:
                    with self.assertRaisesRegex(bsp.CaptureError, expected):
                        session.capture(target, WINDOW, Path(tmp) / 'work', stop=None)
                for call in rac.call_args_list:
                    self.assertEqual(call.args, ('sessions', CLUSTER))
                    self.assertEqual(call.kwargs['infobase'], BASE)
