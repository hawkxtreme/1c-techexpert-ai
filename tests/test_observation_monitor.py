"""Review and inspect one exact event from a configured TJ file."""

from datetime import datetime
from hashlib import sha256
import json
import os
from threading import Event
import time
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.techexpert import investigations, observation_capture, observation_monitor, observation_runner, operation_state as fs, profiles, update_state
from src.techexpert import capabilities, mcp_observation, observation_companions, observation_settings
from src.techexpert.inputs import InputError


class MonitorSnapshotTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.state = root / 'state'
        self.file = root / 'selected.log'
        profiles.save_profile(self.state, dict(schema_version=1, name='Test',
            bases=[dict(id='selected', name='Source', mode='unknown', connection=''),
                   dict(id='other', name='Other', mode='unknown', connection='')],
            sources=[dict(id='tj', type='tj', path=str(self.file), host='', base_ids=['selected'],
                          settings=dict(platform_version='8.3.27.1989', utc_offset='+03:00', timestamp_format='iso'))]))
        report = investigations.create(self.state, dict(task='Проверить известный эпизод'))
        self.case_id = report['investigation_id']
        plan = dict(operations=['Открытие карточки'], sources=['tj'], metrics=[],
                    start='2026-11-30T10:00:00+03:00', end='2026-11-30T10:02:00+03:00',
                    duration_seconds=120, max_bytes=16384, responsible='Оператор',
                    rollback='Завершить чтение', verification='Сопоставить с журналом', status='proposed')
        self.case = investigations.revise(self.state, self.case_id, dict(observation_plan=plan), expected_revision=1)
        self.request = dict(investigation_id=self.case_id, expected_revision=2, before_seconds=5, after_seconds=15, step_seconds=1,
                            trigger=dict(source_id='tj', base_id='selected', event='EXCP', property={'name':'SessionID','equals':'27'}))

    def test_preview_is_passive_and_snapshot_uses_exact_bound_event_and_bytes(self):
        with patch('src.techexpert.tj_capture.read_prefix', side_effect=AssertionError('input accessed')):
            reviewed = observation_monitor.preview(self.state, self.request)
        self.assertFalse(self.file.exists())
        self.assertFalse(reviewed['connected'])
        self.assertEqual(reviewed['plan']['window']['end'],'2026-11-30T10:02:00+03:00')
        good = b'2026-11-30T10:01:00.000001-100,EXCP,1,SessionID=27,Text="synthetic"\n'
        outside = b'2026-11-30T10:02:00.000000-100,EXCP,1,SessionID=27\n'
        repeated = b'2026-11-30T10:01:11.000000-100,EXCP,1,SessionID=27,SessionID=28\n'
        incomplete = b'2026-11-30T10:01:12.000000-100,EXCP,1,SessionID=27'
        self.file.write_bytes(outside + good + repeated + incomplete)
        sample = observation_monitor.snapshot(self.state, reviewed['plan'], expected_sha256=reviewed['plan_sha256'])
        self.assertEqual(sample['status'], 'matched')
        self.assertEqual(sample['acquisition']['byte_end'], self.file.stat().st_size)
        self.assertEqual(len(sample['observations']),1)
        event = sample['observations'][0]
        self.assertEqual(event['timestamp_utc'], '2026-11-30T07:01:00.000001+00:00')
        self.assertEqual(event['sha256'], sha256(good).hexdigest())
        self.assertEqual(event['byte_start'], len(outside))
        self.assertEqual(sample['runtime_database_identity'], 'not_verified')
        self.assertEqual(investigations.load(self.state, self.case_id), self.case)

    def test_hourly_server_file_uses_saved_offset_and_a_selected_member(self):
        root = self.file.parent / 'server-tj'
        member = Path('rphost_113') / '26113010.log'
        target = root / member
        target.parent.mkdir(parents=True)
        target.write_bytes(b'01:00.000003-650,EXCP,1,SessionID=27'+bytes([10]))
        current = profiles.load_profile(self.state)
        source = current['sources'][0]
        source.update(path=str(root), settings=dict(platform_version='8.3.27.2074',
                      utc_offset='+03:00', timestamp_format='minute', placement='folders'))
        profiles.save_profile(self.state, current, expected_revision=current['revision'])
        case = investigations.create(self.state, dict(task='Проверить часовой ТЖ'))
        saved = investigations.revise(self.state, case['investigation_id'],
                                       dict(observation_plan=self.case['observation_plan']), expected_revision=1)
        request = dict(self.request, investigation_id=saved['investigation_id'],
                       trigger=dict(self.request['trigger'], member=str(member)))
        reviewed = observation_monitor.preview(self.state, request)
        sample = observation_monitor.snapshot(self.state, reviewed['plan'], expected_sha256=reviewed['plan_sha256'])
        self.assertEqual(reviewed['plan']['reader']['file_hour'], '2026-11-30T10:00:00+03:00')
        self.assertEqual(sample['observations'][0]['timestamp_utc'], '2026-11-30T07:01:00.000003+00:00')

    def test_windows_2074_json_snapshot_uses_the_saved_representation(self):
        from src.techexpert import native_tj, update_state

        raw = (b'{"ts":"2026-11-30T10:01:00.000003","duration":"650",'
               b'"name":"EXCP","depth":"1","SessionID":"27"}\r\n')
        self.file.write_bytes(raw)
        current = profiles.load_profile(self.state)
        current['sources'][0]['settings'] = dict(platform_version=native_tj.WINDOWS_SERVER_VERSION,
                                                utc_offset='+03:00', format=native_tj.JSON_FORMAT)
        profiles.save_profile(self.state, current, expected_revision=current['revision'])
        case = investigations.create(self.state, dict(task='Проверить ТЖ в JSON'))
        saved = investigations.revise(self.state, case['investigation_id'],
                                       dict(observation_plan=self.case['observation_plan']), expected_revision=1)
        request = dict(self.request, investigation_id=saved['investigation_id'])
        preview = observation_monitor.preview(self.state, request)
        sample = observation_monitor.snapshot(self.state, preview['plan'], expected_sha256=preview['plan_sha256'])
        event, = sample['observations']
        self.assertEqual(event['sha256'], sha256(raw).hexdigest())
        self.assertEqual(event['timestamp_utc'], '2026-11-30T07:01:00.000003+00:00')
        self.assertEqual(update_state.inspect_state(self.state)['schemata']['profile-source-types'], [4])

    def test_incremental_cursor_restores_partial_frame_and_marks_replacement(self):
        plan = observation_monitor.preview(self.state, self.request)['plan']
        target = dict(path=plan['path'], reader=plan['reader'])
        row = b'2026-11-30T10:01:00.000001-100,EXCP,1,SessionID=27'+bytes([10])
        self.file.write_bytes(row[:-1])
        cursor, partial = observation_capture.sample(plan, target, None, 16384)
        self.assertEqual(partial['records'], [])
        self.assertEqual(partial['pending_frame_bytes'], len(row)-1)
        self.assertEqual(cursor['position']['offset'], len(row)-1)
        checkpoint = self.file.with_suffix('.json')
        fs.write(checkpoint, cursor)
        with self.file.open('ab') as stream:
            stream.write(row[-1:])
        resumed, matched = observation_capture.sample(plan, target, fs.read(checkpoint), 16384)
        self.assertEqual(matched['charged_bytes'], 1)
        self.assertEqual([r['record_sha256'] for r in matched['records']], [sha256(row).hexdigest()])
        self.assertEqual(matched['records'][0]['byte_start'], 0)
        os.replace(self.file, self.file.with_suffix('.old'))
        self.file.write_bytes(row)
        new, reset = observation_capture.sample(plan, target, resumed, 16384)
        self.assertIn('new_file_identity', reset['limitations'])
        self.assertEqual(new['epoch'], 2)

    def test_hourly_successor_stays_in_explicit_process_series(self):
        root = self.file.parent
        first = root / 'rphost_113_26113010.log'
        same = root / 'rphost_113_26113011.log'
        other = root / 'rphost_999_26113011.log'
        future = root / 'rphost_113_26113012.log'
        for filename in (first, same, other, future):
            filename.write_bytes(b'')
        target = dict(path=str(first), reader=dict(format='native-tj-text-v1', placement='folders',
            encoding='utf-8',platform_version='8.3.27.2074',timestamp_format='minute',
            file_hour='2026-11-30T10:00:00+03:00',rotation_hours=1))
        plan = dict(follow_hourly=True,window=dict(start='2026-11-30T10:55:00+03:00',end='2026-11-30T12:05:00+03:00'))
        observed = observation_capture.next_hour(plan,target,datetime.fromisoformat('2026-11-30T11:00:02+03:00'))
        self.assertEqual(Path(observed['path']),same)
        self.assertEqual(observed['reader']['file_hour'],'2026-11-30T11:00:00+03:00')

    def test_saved_result_owns_its_case_and_outlives_source(self):
        plan = observation_monitor.preview(self.state,self.request)['plan']
        run_id = fs.digest(plan)
        directory = fs.private(observation_runner.folder(self.state,run_id))
        fs.private(directory/'journal')
        fs.write(directory/'plan.json',plan)
        observation_runner._bind_case(self.state,directory,plan)
        with fs.writer(directory):
            with self.assertRaisesRegex(InputError,'остановка'):
                observation_runner.require_case_idle(self.state,self.case_id)
            self.assertEqual(update_state.inspect_state(self.state)['schemata']['observation-runs'],[1])
        observation_runner.require_case_idle(self.state,self.case_id)
        saved = observation_runner._commit(directory,(None,None),dict(observation_runner._initial(),stage='expired'))
        current = observation_runner.latest(self.state,self.case_id)
        self.assertEqual(current['status'],'expired')
        self.assertEqual(current['result_reference']['page_sha256'],saved[1])
        self.assertEqual(observation_runner.result(self.state,run_id)['event_counts'],dict(before=0,event=0,after=0))
        self.assertEqual(observation_runner.latest(self.state,'f'*32)['status'],'not_started')

    def test_mcp_does_not_add_os_budget_to_sql_companion(self):
        sql = dict(source_id='db', base_id='selected', rounds=1, step_seconds=1)
        collector = dict(source_id='host', base_id='selected', rounds=1, step_seconds=1,
                         approval_sha256='a' * 64, duration_seconds=5)
        payload = dict(action='preview', request=dict(self.request, companions=[sql, collector]))
        self.assertEqual(mcp_observation.normalize(payload, capabilities), payload)

    def test_repeated_sql_round_uses_one_key_across_admission_contention(self):
        directory = self.state / ('8'*64)
        (directory/'companions').mkdir(parents=True)
        job = dict(index=1, source_id='db', base_id='selected', kind='sql')
        template = dict(operation='sqlserver.observe',
                        arguments=dict(host='test', database='sample', port=1433, query='waits'))
        context = dict(investigation_id=self.case_id, expected_revision=2)
        reached = []
        def invoke(state, action, arguments, *, limits, request_document, cancel_event):
            reached.append(capabilities.normalize_request(request_document))
            return dict(status='invalid_input', message=fs.WRITER_ACTIVE) if len(reached)==1 else dict(status='succeeded')
        def emit(value, output):
            output.write(json.dumps(value))
        with patch('src.techexpert.kernel.invoke', side_effect=invoke), patch('src.techexpert.kernel.emit', side_effect=emit):
            args = (self.state,directory,job,2,1,template,Event(),time.monotonic()+4,context)
            result = observation_companions._capture(*args)
            replay = observation_companions._capture(*args)
        self.assertEqual(result['admission_attempts'], 2)
        self.assertEqual(result['status'], 'succeeded')
        self.assertEqual(result, replay)
        self.assertEqual(reached[0], reached[1])

    def test_cli_saves_relative_window_once_without_starting_collection(self):
        from src.techexpert import cli

        form = dict(operation='Открытие карточки', sources=['tj'], responsible='Оператор',
                    verification='Проверить время готовности', max_bytes=16384,
                    collection_budget=dict(max_runs=1, max_seconds=15, min_gap_seconds=0),
                    measurement=dict(start_condition='Нажатие на строку', end_condition='Доступна карточка'))
        request = dict(investigation_id=self.case_id, expected_revision=2, expected_profile_revision=1, form=form)
        path = self.file.parent / 'window.json'
        path.write_text(json.dumps(request), encoding='utf-8')
        original = path.read_bytes()
        args = ['--state-dir', str(self.state), 'observation-monitor', 'save-settings', str(path), '--next-minutes', '15']
        before = time.time()
        with patch.object(cli, 'emit') as emit:
            self.assertEqual(cli.main(args), 0)
            plan = emit.call_args.args[0]['plan']
            self.assertEqual(cli.main(args), 2)
        start = datetime.fromisoformat(plan['start']).timestamp()
        end = datetime.fromisoformat(plan['end']).timestamp()
        self.assertGreaterEqual(start, int(before))
        self.assertLessEqual(start, time.time())
        self.assertEqual(end - start, 900)
        self.assertEqual(plan['collection_state'], 'not_started')
        self.assertFalse((self.state / 'observation-runs').exists())
        self.assertEqual(path.read_bytes(), original)

    def test_saved_retention_is_exact_and_keeps_required_case_revisions(self):
        settings = dict(operation='Проверить замер', window_start='2026-11-30T10:00:00+03:00',
            window_end='2026-11-30T10:02:00+03:00', sources=['tj'], responsible='Оператор',
            verification='Сопоставить с исходным журналом', max_bytes=16384,
            collection_budget=dict(max_runs=1,max_seconds=15,min_gap_seconds=0),
            measurement=dict(start_condition='Ошибка',end_condition='Записан следующий кадр'), retention_days=7)
        for invalid in (-1, True, 2.5, 36501):
            with self.subTest(invalid=invalid), self.assertRaises(InputError):
                observation_settings.prepare(self.case,dict(settings,retention_days=invalid))
        saved = observation_settings.save(self.state,self.case_id,settings,expected_revision=2,expected_profile=1)
        request = dict(self.request,expected_revision=saved['revision'])
        reviewed = observation_monitor.preview(self.state,request)
        plan, key = reviewed['plan'],reviewed['plan_sha256']
        self.assertEqual(plan['retention_days'],7)
        self.assertEqual(plan['schema_version'],2)
        self.assertIn(4,update_state.inspect_state(self.state)['schemata']['investigation-progress'])
        directory = fs.private(observation_runner.folder(self.state,key))
        fs.private(directory/'journal')
        fs.write(directory/'plan.json',plan)
        observation_runner._bind_case(self.state,directory,plan)
        observation_runner._commit(directory,(None,None),dict(observation_runner._initial(),stage='expired'))
        view = observation_runner.status(self.state,key)
        boundary = datetime.fromisoformat(view['retention']['retain_until'])
        selected = datetime.fromisoformat(view['retention']['starting_at'])
        self.assertEqual((boundary-selected).days,7)
        with patch('src.techexpert.observation_runner._now',return_value=selected):
            with self.assertRaisesRegex(InputError,'хранения'):
                observation_runner.require_case_idle(self.state,self.case_id,protect_retained=True)
        with patch('src.techexpert.observation_runner._now',return_value=boundary):
            observation_runner.require_case_idle(self.state,self.case_id,protect_retained=True)
        self.assertEqual(observation_runner.status(self.state,key),view)

    def test_base_scope_and_window_budget_are_checked_before_opening_a_file(self):
        for bad in [dict(self.request, before_seconds=110),
                    dict(self.request, expected_revision=1),
                    dict(self.request, trigger=dict(self.request['trigger'], base_id='other')),
                    dict(self.request, trigger=dict(self.request['trigger'], member='../other.log'))]:
            with self.subTest(bad=bad), self.assertRaises(InputError):
                observation_monitor.preview(self.state, bad)
