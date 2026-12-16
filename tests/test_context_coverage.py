import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import context_disclosure, context_policy, investigations, kernel
from src.techexpert import native_jr, storage


ROOT = Path(__file__).resolve().parents[1]
PRIVATE = 'synthetic-private-coverage'
WINDOW = dict(start='2026-11-16T07:05:42Z', end='2026-11-16T07:05:44Z')


class ContextCoverageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root / 'state'
        self.original = self.root / (PRIVATE + '.log')
        self.original.write_text(
            '05:42.000000-10,CALL,1,UserName=' + PRIVATE + ',SessionID=1\n'
            '05:43.000000-20,EXCP,1,Context=' + PRIVATE + '\n'
            '05:44.000000-30,CALL,1,UserName=' + PRIVATE + '\n', encoding='utf-8')
        second = self.root / 'other.log'
        shutil.copyfile(self.original, second)
        source = dict(format='1c-tj-text-v1', platform_version='8.3.27.1989',
                      encoding='utf-8', placement='folders', timestamp_format='minute',
                      rotation_hours=1, file_hour='2026-11-16T10:00:00+03:00')
        case = storage.investigate(self.write('case.json', dict(schema=2, origin='provided',
            sources=[dict(source, path=str(self.original), collection=dict(events=['CALL'], filters=PRIVATE)),
                     dict(source, path=str(second)), dict(source, path=str(self.root / 'missing.log'))])), self.state)
        self.case_id = case['case_id']
        folder = ROOT / 'tests/fixtures/native-jr'
        known = native_jr.read_journal(self.state, folder, platform_version='8.3.27.1989', utc_offset='+03:00')
        unknown = native_jr.read_journal(self.state, folder, platform_version='8.3.27.1989')
        first = investigations.create(self.state, dict(task=PRIVATE))
        self.iid = first['investigation_id']
        self.revision = investigations.revise(self.state, self.iid, dict(attachments=[
            dict(id='A-tj', kind='case', target_id=self.case_id),
            dict(id='A-jr', kind='artifact', target_id=known['artifact_id']),
            dict(id='A-unknown', kind='artifact', target_id=unknown['artifact_id']),
        ]), expected_revision=1)['revision']

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value, ensure_ascii=False), encoding='utf-8')
        return path

    def approve(self, *categories):
        identity = (self.state, self.iid, self.revision, categories, 4096)
        preview = context_policy.plan(*identity)
        context_policy.save(*identity, preview['plan_sha256'])

    def occurrence(self, start, end):
        data = dict(source='external_monitoring', message=PRIVATE,
                    started_at=start, ended_at=end, evidence=[])
        self.revision = investigations.revise(self.state, self.iid, dict(occurrence=data),
                                              expected_revision=self.revision)['revision']

    def view(self, kind='tj-coverage', attachment='A-tj', **args):
        result = context_disclosure.read(self.state, dict(investigation_id=self.iid,
            revision=self.revision, kind=kind, attachment=attachment, **args))
        self.assertNotIn(PRIVATE, json.dumps(result))
        return result

    def _lock_log(self, events):
        raw = self.root / 'locks.log'
        raw.write_text(''.join(f'05:{second:02d}.000000-{duration},{event},1,SessionID=987654,'
                               f'Context={PRIVATE} TDEADLOCK,WaitConnections=876543\n'
                               for second, duration, event in events), encoding='utf-8')
        source = dict(format='1c-tj-text-v1', platform_version='8.3.27.2074', encoding='utf-8',
                      placement='folders', timestamp_format='minute', rotation_hours=1,
                      file_hour='2026-11-16T10:00:00+03:00', path=str(raw))
        case = storage.investigate(self.write('locks.json', dict(schema=2, origin='provided', sources=[source])), self.state)
        self.revision = investigations.revise(self.state, self.iid, dict(attachments=[
            dict(id='A-lock', kind='case', target_id=case['case_id'])]), expected_revision=self.revision)['revision']
        raw.unlink()
        with patch.object(storage, 'load_case', side_effect=AssertionError('scan before policy')):
            denied = self.view('tj-events', 'A-lock')
        self.assertEqual(denied['stop_reason'], 'context_policy_required')
        self.assertNotIn('TDEADLOCK', json.dumps(denied))
        self.approve('tj')

    def test_lock_hints_follow_only_the_disclosed_page_and_verified_window(self):
        self._lock_log([(42, 1, 'TLOCK'), (43, 2, 'TTIMEOUT'), (44, 3, 'TDEADLOCK')])
        cases = [('TLOCK', 'ожидание'), ('TTIMEOUT', 'истечение'), ('TDEADLOCK', 'взаимоблокировке')]
        for index, (name, word) in enumerate(cases):
            result = self.view('tj-events', 'A-lock', offset=index, limit=1)
            row, = result['data']['records']
            self.assertEqual((row['event'], row['evidence']['id']), (name, f's1:{index+1}'))
            self.assertNotIn('876543', json.dumps(result))
            notes = ' '.join(result['limitations'])
            self.assertIn(name, notes)
            self.assertIn(word, notes)
            for other, _ in cases:
                if other != name:
                    self.assertNotIn(other, notes)
        result = self.view('tj-coverage', 'A-lock', window=WINDOW)
        self.assertIn('TLOCK', ' '.join(result['limitations']))
        self.assertIn('TTIMEOUT', ' '.join(result['limitations']))
        self.assertNotIn('TDEADLOCK', ' '.join(result['limitations']))
        self.assertFalse(result['data']['can_establish_absence'])

    def test_duration_exclusions_and_unrelated_text_do_not_create_lock_hints(self):
        self._lock_log([(42, 1, 'CALL'), (43, 1_200_000_000, 'TDEADLOCK'), (44, 7, 'TLOCK')])
        page = self.view('tj-event-durations', 'A-lock', window=WINDOW, under_minutes=20)
        self.assertEqual(page['data']['excluded_by_duration'], 1)
        self.assertNotIn('TDEADLOCK', ' '.join(page['limitations']))
        self.assertNotIn('TLOCK', ' '.join(page['limitations']))
        self.assertNotIn('TDEADLOCK', ' '.join(self.view('tj-events', 'A-lock', event='CALL')['limitations']))
        page = self.view('tj-event-durations', 'A-lock', under_minutes=20)
        self.assertIn('TLOCK', ' '.join(page['limitations']))
        self.assertNotIn('TDEADLOCK', ' '.join(page['limitations']))

    def test_lock_hint_waits_until_its_record_fits_the_approved_bytes(self):
        self._lock_log([(42, 1, 'CALL')] * 19 + [(43, 2, 'TTIMEOUT')])
        first = self.view('tj-events', 'A-lock', limit=20)
        self.assertTrue(first['truncated'])
        self.assertNotIn('TTIMEOUT', ' '.join(first['limitations']))
        last = self.view('tj-events', 'A-lock', offset=19)
        self.assertIn('TTIMEOUT', ' '.join(last['limitations']))
        self.assertEqual(last['data']['records'][0]['evidence']['id'], 's1:20')

    def test_single_lock_record_does_not_identify_a_blocker_or_a_cycle(self):
        self._lock_log([(42, 1, 'TLOCK')])
        coverage = self.view('tj-coverage', 'A-lock', window=WINDOW)
        source, = coverage['data']['sources']
        self.assertEqual(source['observed_event_counts'], {'TLOCK': 1})
        self.assertNotIn('876543', json.dumps(coverage))
        self.assertIn('владельца', ' '.join(coverage['limitations']))
        self.assertNotIn('TDEADLOCK', ' '.join(coverage['limitations']))

    def test_ranked_tj_uses_only_the_selected_session_within_one_source(self):
        from src.techexpert import tj_event_durations, update_state
        from src.techexpert.inputs import InputError

        raw, next_file = self.root / 'one-task.log', self.root / 'other-task.log'
        raw.write_text(
            '05:42.000000-110,DBMSSQL,1,SessionID=927854\n'
            '05:42.100000-200,DBMSSQL,1,SessionID=732151\n'
            '05:43.000000-950,DBMSSQL,1,SessionID=927854,SessionID=732151\n'
            '05:43.100000-800,DBMSSQL,1,Context=' + PRIVATE + '\n'
            '05:43.200000-1200000000,DBMSSQL,1,t:sessionID=927854\n'
            '05:43.300000-115,DBMSSQL,1,t:sessionID=927854\n',
            encoding='utf-8')
        next_file.write_text('05:43.100000-999,DBMSSQL,1,SessionID=927854\n', encoding='utf-8')
        settings = dict(format='1c-tj-text-v1', platform_version='8.3.27.2074', encoding='utf-8',
                        placement='folders', timestamp_format='minute', rotation_hours=1, file_hour='2026-11-16T10:00:00+03:00')
        case = storage.investigate(self.write('multi-session.json', dict(schema=2, origin='provided',
            sources=[dict(settings, path=str(raw)), dict(settings, path=str(next_file))])), self.state)
        self.revision = investigations.revise(self.state, self.iid, dict(attachments=[
            dict(id='A-task', kind='case', target_id=case['case_id'])]), expected_revision=self.revision)['revision']
        self.approve('tj')
        first, = self.view('tj-events', 'A-task', source='s1', window=WINDOW, limit=1)['data']['records']
        alias = first['aliases']['session']
        selection = dict(kind='tj-event-durations', attachment='A-task', investigation_id=self.iid,
                         revision=self.revision, window=WINDOW, source='s1', session_alias=alias, event='DBMSSQL')
        call = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(selection)))
        self.assertEqual(call['exit_code'], 0)
        stream = io.StringIO()
        kernel.emit(call, stream)
        result = json.loads(stream.getvalue())
        data = result['data']
        self.assertEqual([row['duration_us'] for row in data['records']], [115, 110])
        self.assertEqual([row['evidence']['id'] for row in data['records']], ['s1:6', 's1:1'])
        self.assertEqual((data['matched_count'], data['excluded_by_duration']), (2, 1))
        self.assertEqual(data['session_filter'], dict(alias=alias, source='s1', other_session_records=1, unknown_session_records=2))
        self.assertNotIn('927854', json.dumps(result))
        self.assertNotIn('732151', json.dumps(result))
        self.assertIn(tj_event_durations.SESSION_FILTER_READER,
                      update_state.inspect_state(self.state)['schemata']['context-disclosure'])
        for options in (dict(session_alias=alias), dict(session_alias='927854', source='s1')):
            with self.subTest(options=options), self.assertRaises(InputError):
                context_disclosure.validate_selection(dict(kind='tj-event-durations', attachment='A-task',
                    investigation_id=self.iid, revision=self.revision, **options))

    def test_ranked_tj_filters_before_selecting_pages_and_keeps_source_coordinates(self):
        def create_source(name, events):
            raw = self.root / (name + '.log')
            raw.write_text(''.join(f'05:{second:02d}.000000-{duration},{event},1,Context={PRIVATE}\n'
                                   for second, duration, event in events), encoding='utf-8')
            return dict(format='1c-tj-text-v1', platform_version='8.3.27.2074', encoding='utf-8',
                        placement='folders', timestamp_format='minute', rotation_hours=1,
                        file_hour='2026-11-16T10:00:00+03:00', path=str(raw))

        events = [(42, 1_200_000_000, 'CALL')] * 45 + [
            (42, 0, 'CALL'), (43, 1_199_999_999, 'CALL'), (44, 1_199_999_999, 'CALL')]
        second = [(43, 1_199_999_999, 'CALL'), (43, 100, 'EXCP'), (43, 1_200_000_001, 'CALL')]
        sources = [create_source('one', events), create_source('two', second)]
        case = storage.investigate(self.write('duration-case.json', dict(schema=2, origin='provided', sources=sources)), self.state)
        self.revision = investigations.revise(self.state, self.iid, dict(attachments=[
            dict(id='A-rank', kind='case', target_id=case['case_id'])]), expected_revision=self.revision)['revision']
        self.occurrence(WINDOW['start'], WINDOW['end'])
        self.approve('tj')
        def page(**selection):
            return self.view('tj-event-durations', 'A-rank', under_minutes=20, **selection)['data']

        first = page(event='CALL', limit=1)
        default_page = self.view('tj-event-durations', 'A-rank', event='CALL', limit=1)['data']
        self.assertEqual(default_page, first)
        self.assertEqual((first['matched_count'], first['excluded_by_duration'], first['next_offset']), (3, 46, 1))
        self.assertEqual(first['records'][0]['duration_us'], 1_199_999_999)
        self.assertEqual(first['records'][0]['evidence']['id'], 's1:47')
        self.assertEqual(first['scope'], 'saved_occurrence')
        self.assertTrue(first['bytes_verified'])
        self.assertFalse(first['can_establish_absence'])
        second_page = page(event='CALL', offset=1)
        self.assertEqual([(r['evidence']['id'], r['duration_us']) for r in second_page['records']],
                         [('s2:1', 1_199_999_999), ('s1:46', 0)])
        single = page(source='s2', event='EXCP')
        self.assertEqual((single['matched_count'], single['records'][0]['duration_us']), (1, 100))
        self.assertEqual(single['coverage']['parsed_valid_records'], 3)
        closed = page(window={'start': WINDOW['end'], 'end':'2026-11-16T07:05:45Z'})
        self.assertEqual([r['evidence']['id'] for r in closed['records']], ['s1:48'])
        source = storage.case_source_path(self.state, case['case_id'], 's2')
        with source.open('ab') as changed:
            changed.write(b'X')
        rejected = self.view('tj-event-durations', 'A-rank', under_minutes=20, limit=1)
        self.assertEqual(rejected['stop_reason'], 'context_evidence_unavailable')

    def test_saved_occurrence_bounds_then_explicit_fallback(self):
        self.approve('tj')
        self.occurrence(WINDOW['start'], WINDOW['start'])
        point_revision = self.revision
        self.assertEqual(self.view()['stop_reason'], 'context_window_required')
        explicit = self.view(window=WINDOW, event='SDBL')['data']
        self.assertEqual(explicit['window_basis'], 'explicit_window')
        self.assertEqual(explicit['sources'][0]['requested_event']['status'], 'not_collected_declared')
        self.occurrence(WINDOW['start'], WINDOW['end'])
        report = self.view()['data']
        first = report['sources'][0]
        self.assertEqual(report['window_basis'], 'saved_occurrence')
        self.assertEqual(report['occurrence_status'], 'reported_not_verified')
        self.assertEqual(first['records_in_window'], 2)
        self.assertEqual(first['observed_event_counts'], {'CALL': 1, 'EXCP': 1})
        self.assertEqual(first['observed_field_counts']['SessionID'], 1)
        self.assertFalse(report['can_establish_absence'])
        self.assertEqual(report['source_identity'], 'not_established')
        no_match = self.view(window=dict(start=WINDOW['end'], end='2026-11-16T07:05:45Z'))['data']
        self.assertEqual(no_match['sources'][0]['records_in_window'], 1)
        self.revision = point_revision
        self.assertEqual(self.view()['stop_reason'], 'context_window_required')

    def test_span_intersection_with_a_gap_is_distinct_from_recorded_data(self):
        self.approve('tj')
        data = self.view(window=dict(start='2026-11-16T07:05:42.250Z', end='2026-11-16T07:05:43Z'))['data']
        first = data['sources'][0]
        self.assertTrue(first['span_intersects_window'])
        self.assertEqual(first['records_in_window'], 0)
        self.assertEqual(first['assessment'], 'no_recorded_timestamps_in_window')
        self.assertEqual(data['continuity'], 'unknown')
        self.assertFalse(data['can_establish_absence'])
        self.assertEqual(self.view(limit=1, offset=1, window=WINDOW)['data']['next_offset'], 2)

    def test_lost_snapshot_does_not_discard_good_files_or_fall_back_to_original(self):
        self.approve('tj')
        storage.case_source_path(self.state, self.case_id, 's2').unlink()
        self.original.unlink()
        report = self.view(window=WINDOW)['data']
        rows = {row['source']: row for row in report['sources']}
        self.assertEqual(rows['s1']['records_in_window'], 2)
        self.assertTrue(rows['s1']['snapshot_verified'])
        self.assertEqual(rows['s2']['availability'], 'not_found')
        self.assertEqual(rows['s3']['availability'], 'not_found')
        self.assertFalse(rows['s2']['snapshot_verified'])
        self.assertEqual(rows['s3']['availability_basis'], 'capture_attempt')
        for problem, expected in ((PermissionError(PRIVATE), 'access_denied'),
                                  (OSError(PRIVATE), 'read_error')):
            with self.subTest(expected=expected):
                with patch('src.techexpert.context_coverage._tj_source', side_effect=problem):
                    report = self.view(window=WINDOW)['data']
                self.assertEqual(report['sources'][0]['availability'], expected)

    def test_journal_counts_use_only_saved_time_and_hide_records(self):
        self.approve('jr')
        self.occurrence(WINDOW['start'], WINDOW['end'])
        known = self.view('jr-coverage', 'A-jr')['data']
        unknown = self.view('jr-coverage', 'A-unknown')['data']
        self.assertEqual(known['journal']['records_in_window'], 4)
        self.assertNotIn('_$Job$_.Start', json.dumps(known))
        self.assertNotIn('records', known)
        self.assertEqual(unknown['journal']['assessment'], 'time_zone_unknown')
        self.assertIsNone(unknown['journal']['records_in_window'])
        self.assertFalse(unknown['can_establish_absence'])

    def test_journal_near_tj_requires_both_categories_and_keeps_half_open_evidence(self):
        anchor = dict(anchor_attachment='A-tj', record='s1:2', within_seconds=1)
        self.approve('jr')
        with patch.object(storage, 'load_case', side_effect=AssertionError('read before policy')):
            denied = self.view('jr-near-tj', 'A-jr', **anchor)
        self.assertEqual(denied['stop_reason'], 'context_category_not_allowed')
        self.approve('tj', 'jr')
        result = self.view('jr-near-tj', 'A-jr', limit=1, **anchor)
        self.assertEqual(result['status'], 'succeeded', result)
        data = result['data']
        self.assertEqual(data['anchor']['evidence']['id'],'s1:2')
        self.assertEqual(data['anchor']['timestamp_utc'],'2026-11-16T07:05:43+00:00')
        self.assertEqual(data['window']['end'],'2026-11-16T07:05:44+00:00')
        self.assertEqual(data['matched_count'],4)
        self.assertEqual(data['next_offset'],1)
        self.assertEqual(data['records'][0]['recorded_delta_seconds'],-1)
        self.assertEqual(data['records'][0]['evidence']['id'],'s2:r1')
        self.assertEqual(result['disclosure']['anchor']['source_id'],self.case_id)
        self.assertFalse(data['source_relation']['exact_correlation_allowed'])
        self.assertEqual(data['clock_alignment'],'not_verified')
        self.assertNotIn('_$Job$_.Start',json.dumps(result))
        following = self.view('jr-near-tj','A-jr',offset=1,**anchor)['data']
        self.assertEqual(len(following['records']),3)
        self.assertIsNone(following['next_offset'])
        unknown = self.view('jr-near-tj','A-unknown',**anchor)['data']
        self.assertEqual(unknown['coverage']['status'],'time_zone_unknown')
        self.assertIsNone(unknown['coverage']['records_in_window'])
        self.assertFalse(unknown['can_establish_absence'])

    def test_journal_candidate_retains_conflicting_passports_and_records(self):
        revision = investigations.revise(self.state,self.iid,dict(source_bindings=[
            dict(id='S-tj',attachment='A-tj',record_source='s1',reported=dict(infobase_identity=PRIVATE+'1')),
            dict(id='S-jr',attachment='A-jr',reported=dict(infobase_identity=PRIVATE+'2'))],
            source_links=[dict(id='L-pair',left='S-tj',right='S-jr',claim='same_infobase',reported=True)]),
            expected_revision=self.revision)
        self.revision = revision['revision']
        self.approve('tj','jr')
        result = self.view('jr-near-tj','A-jr',anchor_attachment='A-tj',record='s1:2',within_seconds=2,limit=1)
        data = result['data']
        self.assertEqual(data['matched_count'],5)
        self.assertEqual(data['source_relation']['status'],'conflict')
        self.assertIn('different_infobase_claims',data['source_relation']['reasons'])
        self.assertEqual(data['source_relation']['saved_links'][0]['id'],'L-pair')
        self.assertEqual(data['source_relation']['tj_passport'],'S-tj')
        self.assertEqual(data['source_relation']['jr_passport'],'S-jr')
        self.assertFalse(data['source_relation']['exact_correlation_allowed'])
        self.assertEqual(investigations.load(self.state,self.iid,revision=self.revision),revision)

    def test_journal_candidate_program_pins_both_attachments_and_reader(self):
        from src.techexpert.update_state import inspect_state

        self.approve('tj','jr')
        selection = dict(kind='jr-near-tj',attachment='A-jr',anchor_attachment='A-tj',
                         record='s1:2',within_seconds=1,limit=1)
        full = dict(selection,investigation_id=self.iid,revision=self.revision)
        self.assertEqual(kernel.invoke(self.state,'context-read',dict(selection=context_disclosure.compact(full)))['exit_code'],0)
        scope = [{key: selection[key] for key in ('kind','attachment','anchor_attachment')}]
        program = 'return api("context.read", selected)["data"]["records"][0]["evidence"]["id"]'
        request = dict(schema_version=1,operation_key='near-journal',executor_id='tests',operation='code.context',
                       arguments=dict(program=program,bindings=dict(selected=selection),scope=dict(views=scope)),
                       context=dict(investigation_id=self.iid,expected_revision=self.revision))

        def run(value):
            path = self.write('near-program.json',value)
            call = kernel.invoke(self.state,'run',dict(request=str(path)))
            stream = io.StringIO()
            kernel.emit(call,stream)
            return json.loads(stream.getvalue())

        without_anchor = dict(request,operation_key='wrong-near-journal',arguments=dict(request['arguments'],
                              scope=dict(views=[dict(kind='jr-near-tj',attachment='A-jr')])))
        self.assertNotEqual(run(without_anchor)['status'],'succeeded')
        initial = run(request)
        self.assertEqual(initial['status'],'succeeded',initial)
        self.assertEqual(initial['data']['value'],'s2:r1')
        self.assertTrue(run(request)['replayed'])
        schemas = inspect_state(self.state)['schemata']
        self.assertIn(6,schemas['context-disclosure'])
        self.assertIn(6,schemas['context-program'])
        storage.case_source_path(self.state,self.case_id,'s1').write_bytes(b'damaged')
        denied = run(request)
        self.assertNotEqual(denied['status'],'succeeded')
        self.assertIsNone(denied.get('data'))

    def test_protected_coverage_of_unsupported_attachment_is_metadata_only(self):
        from src.techexpert import artifacts
        candidate = artifacts.save_artifact(self.state, 'sample', {}, [], {})
        self.revision = investigations.revise(self.state, self.iid, dict(attachments=[
            dict(id='A-candidate', kind='artifact', target_id=candidate['artifact_id'])]),
            expected_revision=self.revision)['revision']
        self.approve('jr')
        with patch.object(native_jr, '_parse_saved', side_effect=AssertionError('read unsupported sources')):
            report = self.view('jr-coverage', 'A-candidate', window=WINDOW)['data']
        self.assertEqual(report['status'], 'unsupported_format')
        self.assertIsNone(report.get('journal'))

    def test_only_reviewed_views_can_scan_and_program_replay_checks_good_bytes(self):
        from src.techexpert.update_state import inspect_state

        with patch.object(storage, 'load_case', side_effect=AssertionError('scan before policy')):
            self.assertEqual(self.view(window=WINDOW)['stop_reason'], 'context_policy_required')
        self.approve('tj')
        self.occurrence(WINDOW['start'], WINDOW['end'])
        storage.case_source_path(self.state, self.case_id, 's2').unlink()
        program = '''coverage = api("context.read", {"attachment": "A-tj", "kind": "tj-coverage"})["data"]
return {"found": coverage["sources"][0]["records_in_window"], "missing": coverage["sources"][1]["availability"]}
'''
        request = self.write('program.json', dict(schema_version=1, operation_key='coverage-resume',
            executor_id='tests', operation='code.context', arguments=dict(program=program,
                scope=dict(views=[dict(attachment='A-tj', kind='tj-coverage')])),
            context=dict(investigation_id=self.iid, expected_revision=self.revision)))

        def run():
            call = kernel.invoke(self.state, 'run', dict(request=str(request)))
            stream = io.StringIO()
            kernel.emit(call, stream)
            return json.loads(stream.getvalue())

        first = run()
        self.assertEqual(first['status'], 'succeeded', first)
        self.assertEqual(first['data']['value'], dict(found=2, missing='not_found'))
        self.assertTrue(run()['replayed'])
        self.assertEqual(inspect_state(self.state)['schemata']['context-program'], [3])
        storage.case_source_path(self.state, self.case_id, 's1').write_bytes(b'changed')
        denied = run()
        self.assertIsNone(denied.get('data'))
        self.assertNotEqual(denied['status'], 'succeeded')

    def test_saved_cli_coverage_requires_a_compatible_reader(self):
        from src.techexpert.update_state import STATE_CONTRACT, inspect_state, supports

        self.approve('tj')
        selection = dict(investigation_id=self.iid, revision=self.revision, kind='tj-coverage',
                         attachment='A-tj', window=WINDOW)
        arguments = dict(selection=context_disclosure.compact(selection))
        call = kernel.invoke(self.state, 'context-read', arguments)
        self.assertEqual(call['exit_code'], 0)
        observed = inspect_state(self.state)
        self.assertEqual(observed['activity'], 'idle_observed')
        self.assertEqual(observed['schemata']['context-disclosure'], [1, 3])
        metadata = dict(version='0.56.0', state_contract=STATE_CONTRACT, knowledge_schema=2)
        self.assertFalse(supports(metadata, observed['schemata'], context_disclosure_schemas=[1, 2]))
        self.assertTrue(supports(metadata, observed['schemata'], context_disclosure_schemas=[1, 2, 3]))
