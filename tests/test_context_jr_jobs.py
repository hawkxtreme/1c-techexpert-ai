"""Reconstruct only supported job boundaries from verified native journal rows."""
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import artifacts, context_disclosure, context_policy, investigations, jr_access_update, jr_application_timing, kernel, native_jr, update_state


PRIVATE='private-job-and-account-marker'
WINDOW=dict(start='2026-11-19T12:00:00Z',end='2026-11-19T12:02:00Z')
UUID='12345678-1234-4321-8123-123456789012'
EVENTS=('Session.Start','Session.Finish','Job.Start','Job.Finish')


class ContextJRJobsTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.state=self.root/'state'
        self.attachment='A-jr'

    def journal(self, parts, *, utc_offset='+00:00', extra_dictionary=(), metadata_index=0,
                comments=None, connections=None, data_value=PRIVATE, platform_version=native_jr.PLATFORM, episode=None):
        folder=self.root/'jr'
        folder.mkdir(exist_ok=True)
        header=f'1CV8LOG(ver 2.0)\n{UUID}\n'
        dictionary=[f'{{1,"{PRIVATE}",1}}','{2,"LocalMachine",1}','{3,"BackgroundJob",1}']
        for index,event in enumerate(EVENTS,1):
            group,_,action=event.partition('.')
            dictionary.append(f'{{4,"_${group}$_.{action}",{index}}}')
        dictionary.extend(extra_dictionary)
        (folder/'1Cv8.lgf').write_text(header+',\n'.join(dictionary)+',\n',encoding='utf-8')
        for number, rows in enumerate(parts,1):
            records=[]
            for minute,second,kind in rows:
                data=f'{{"S","{data_value}"}}' if kind>2 else '{"U"}'
                comment = (comments or {}).get((minute, second), '').replace('"', '""')
                connection = (connections or {}).get((minute, second), 17)
                records.append(f'{{2026111912{minute:02d}{second:02d},N,0,1,1,1,2,{kind},I,"{comment}",'
                               f'{metadata_index},{data},0,0,0,0,{connection},0,0}}')
            (folder/f'2026111912{number:02d}00.lgp').write_text(header+',\n'.join(records)+',\n',encoding='utf-8',newline='\n')
        self.artifact=native_jr.read_journal(self.state,folder,platform_version=platform_version,utc_offset=utc_offset)
        task = dict(task='Проверить запуск по журналу регистрации')
        if episode is not None:
            task['episode'] = episode
        created = investigations.create(self.state, task)
        self.iid=created['investigation_id']
        self.revision=investigations.revise(self.state,self.iid,dict(attachments=[
            dict(id=self.attachment,kind='artifact',target_id=self.artifact['artifact_id'])]),expected_revision=1)['revision']

    def allow(self,*categories):
        options=(self.state,self.iid,self.revision,categories,4096)
        saved=context_policy.plan(*options)
        context_policy.save(*options,saved['plan_sha256'])

    def view(self, *, kind='jr-job-runs', **args):
        result=context_disclosure.read(self.state,dict(investigation_id=self.iid,revision=self.revision,
            kind=kind,attachment=self.attachment,**args))
        self.assertNotIn(PRIVATE,json.dumps(result))
        return result


    def test_job_intervals_rank_saved_markers_before_paging_without_inventing_a_zone(self):
        # The longest interval is second in the file. The 20 minute boundary is excluded.
        self.journal([[(0,1,3),(0,7,4),(0,8,2),
                       (1,0,1),(1,1,3),(20,38,4),(20,39,2),
                       (21,0,1),(21,1,3),(41,1,4),(41,2,2),
                       (42,0,1),(42,1,3),(42,1,4),(42,2,2)]],utc_offset=None)
        kind='jr-job-intervals'
        self.allow('tj')
        self.assertEqual(self.view(kind=kind)['stop_reason'],'context_category_not_allowed')
        self.allow('jr')
        result=self.view(kind=kind,limit=1)
        self.assertEqual(result['status'],'succeeded',result)
        data=result['data']
        self.assertEqual(data['coverage']['time_basis'],'local_time_only')
        self.assertEqual((data['matched_count'],data['under_minutes'],data['excluded_by_duration'],
                          data['same_tick_pairs'],data['next_offset']),(2,20,1,1,1))
        self.assertFalse(data['job_execution_time_established'])
        self.assertFalse(data['queue_time_established'])
        self.assertFalse(data['can_establish_absence'])
        first,=data['records']
        self.assertEqual(first['status'],'paired_markers')
        self.assertEqual(first['recorded_wall_seconds'],1177)
        self.assertEqual(first['interval_seconds'],1177)
        self.assertIsNone(first['start']['timestamp'])
        second,=self.view(kind=kind,offset=1)['data']['records']
        self.assertEqual(second['status'],'observed_marker_pair')
        self.assertEqual(second['interval_seconds'],6)
        self.assertIsNone(second['recorded_wall_seconds'])
        self.assertIsNone(second['session_start'])
        self.assertEqual(self.view(kind=kind,under_minutes=1)['data']['records'],[second])
        self.assertEqual(self.view(kind=kind,under_minutes=1)['data']['excluded_by_duration'],2)
        request = dict(investigation_id=self.iid, revision=self.revision, attachment=self.attachment, kind=kind)
        call = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(request)))
        self.assertEqual(call['exit_code'], 0)
        self.assertIn(36,update_state.inspect_state(self.state)['schemata']['context-disclosure'])

    def test_job_intervals_cannot_broaden_an_unknown_episode_or_bypass_a_selected_window(self):
        rows=[(0,0,1),(0,1,3),(0,7,4),(0,8,2),(4,0,1),(4,1,3),(4,22,4),(4,23,2)]
        kind='jr-job-intervals'
        self.journal([rows],utc_offset=None,episode=WINDOW)
        self.allow('jr')
        result=self.view(kind=kind)['data']
        self.assertEqual(result['status'],'time_zone_unknown')
        self.assertIsNone(result['matched_count'])
        self.assertIsNone(result['excluded_by_duration'])
        self.assertEqual(result['records'],[])
        self.journal([rows],episode=WINDOW)
        self.allow('jr')
        data=self.view(kind=kind)['data']
        self.assertEqual(data['matched_count'],1)
        self.assertEqual(data['records'][0]['interval_seconds'],6)
        outside=dict(start='2026-11-19T12:04:03Z',end='2026-11-19T12:04:05Z')
        selected=self.view(kind=kind,window=outside)['data']
        self.assertEqual(selected['records'][0]['interval_seconds'],21)
        self.assertTrue(selected['relevant_boundaries_can_fall_outside_window'])
        self.journal([rows],episode={'start':'2026-11-19T12:00:00'})
        self.allow('jr')
        self.assertEqual(self.view(kind=kind)['stop_reason'],'context_window_required')

    def test_job_intervals_withhold_ambiguous_or_repeated_markers_and_equal_rank_is_stable(self):
        kind='jr-job-intervals'
        self.journal([[(0,0,1),(0,1,3),(0,2,1),(0,3,4),(0,4,2),
                       (1,0,1),(1,1,3),(1,7,4),(1,8,2),
                       (2,0,1),(2,1,3),(2,7,4),(2,8,2)]])
        self.allow('jr')
        pages=[self.view(kind=kind,limit=1,offset=n)['data'] for n in (0,1)]
        self.assertEqual([x['matched_count'] for x in pages],[2,2])
        self.assertEqual([x['records'][0]['start']['recorded_local_time'] for x in pages],
                         ['2026-11-19T12:01:01','2026-11-19T12:02:01'])
        self.assertIsNone(pages[-1]['next_offset'])
        duplicated=[(0,0,1),(0,1,3),(0,7,4),(0,8,2)]
        self.journal([duplicated,duplicated])
        self.allow('jr')
        data=self.view(kind=kind)['data']
        self.assertEqual(data['matched_count'],0)
        self.assertEqual(data['records'],[])
        self.assertFalse(data['can_establish_absence'])

    def test_job_interval_scope_preserves_the_ceiling_and_requires_its_reader(self):
        from src.techexpert import context_program, operation_state
        from src.techexpert.code_values import CodeError

        self.journal([[(0,1,3),(0,7,4),(0,8,2)]])
        view = dict(kind='jr-job-intervals', attachment=self.attachment)
        scope = dict(views=[dict(view, under_minutes=5)])
        request = dict(operation='code.context', arguments=dict(scope=scope))
        plan = dict(request=request, context=dict(investigation_id=self.iid, expected_revision=self.revision))
        self.assertEqual(operation_state.plan_schema(request),36)
        context_program.normalize(request['arguments'])
        self.assertEqual(context_program.call_request(plan,'context.read',view)['under_minutes'],5)
        with self.assertRaises(CodeError):
            context_program.call_request(plan,'context.read',dict(view,under_minutes=6))

    def test_job_intervals_require_valid_ceiling_and_keep_legacy_marker_selection_explicit(self):
        self.journal([[(0,1,3),(0,7,4),(0,8,2)]])
        self.allow('jr')
        for options in (dict(under_minutes=True),dict(under_minutes=0),dict(record='s2:r1'),dict(event='untrusted')):
            with self.subTest(options=options):
                with self.assertRaises(ValueError):
                    self.view(kind='jr-job-intervals',**options)
        self.assertEqual(self.view(kind='jr-job-marker-pairs')['stop_reason'],'context_window_required')
        self.assertEqual(self.view(kind='jr-job-runs')['stop_reason'],'context_window_required')
        self.assertEqual(self.view(kind='jr-job-marker-pairs',record='s2:r1')['data']['matched_count'],1)

    def test_window_finds_recorded_pairs_with_separate_epochs_and_byte_evidence(self):
        first=[(0,0,1),(0,1,3),(0,7,4),(0,8,2)]
        second=[(1,0,1),(1,1,3),(1,9,4),(1,10,2)]
        self.journal([first+second])
        self.allow('tj')
        self.assertEqual(self.view(window=WINDOW)['stop_reason'],'context_category_not_allowed')
        self.allow('jr')
        result=self.view(window=WINDOW)
        self.assertEqual(result['status'],'succeeded',result)
        page=result['data']
        self.assertEqual(page['matched_count'],2)
        rows=page['records']
        if page['next_offset'] is not None:
            self.assertTrue(page['byte_limit_reached'])
            continuation=self.view(window=WINDOW,offset=page['next_offset'])['data']
            rows=rows+continuation['records']
        a,b=rows
        self.assertEqual([row['status'] for row in (a,b)],['paired_markers']*2)
        self.assertEqual([row['recorded_wall_seconds'] for row in (a,b)],[6,8])
        self.assertNotEqual(a['session_instance'],b['session_instance'])
        self.assertEqual(a['job_label'],b['job_label'])
        for field,ordinal in (('session_start',1),('start',2),('finish',3),('session_finish',4)):
            proof=a[field]['evidence']
            self.assertEqual(proof['id'],f's2:r{ordinal}')
            self.assertGreater(proof['byte_end'],proof['byte_start'])
            self.assertEqual(proof['source_sha256'],self.artifact['sources'][1]['sha256'])
        self.assertEqual(a['execution_outcome'],'unknown')
        self.assertFalse(result['data']['can_establish_absence'])
        between=self.view(window=dict(start='2026-11-19T12:00:03Z',end='2026-11-19T12:00:04Z'))['data']
        self.assertEqual(between['records'],[a])
        self.assertEqual(self.view(record='s2:r3')['data']['records'],[a])
        held=artifacts.artifact_folder(self.state,self.artifact['artifact_id'])/'sources'/'s2.bin'
        held.write_bytes(b'changed evidence')
        self.assertEqual(self.view(record='s2:r3')['stop_reason'],'context_evidence_unavailable')

    def test_access_update_window_projects_thread_metrics_and_masks_the_run_marker(self):
        controller = '\n'.join((
            'Завершен сеанс управляющего потока обновления доступа.',
            'Начало сеанса: 19.11.2026 12:00:00',
            'Время работы: 24,017 сек',
            'Время ожиданий свободного потока: 5,682 сек',
            'Количество выданных заданий: 48',
            'Время выдачи заданий: 8,111 сек',
            'Время обработки результатов заданий: 9,396 сек',
            PRIVATE,
        ))
        worker = '\n'.join((
            'Завершен сеанс исполняющего потока обновления доступа.',
            'Начало сеанса: 19.11.2026 12:00:02',
            'Начало сеанса управляющего потока: 19.11.2026 12:00:00',
            'Время работы: 22,033 сек',
            'Время ожидания новых заданий: 12,423 сек',
            'Количество выполненных заданий: 48',
            'Время выполнения заданий: 7,501 сек',
            'Количество повторов заданий из-за ошибок: 1',
        ))
        duplicate = worker + '\nВремя работы: 3,002 сек'
        run_id = '11223344-5566-7788-9911-aabbccddeeff'
        self.journal([[(0, 0, 3), (0, 24, 5), (0, 25, 5), (0, 26, 5)]],
                     extra_dictionary=(f'{{4,"{jr_access_update.EVENT}",5}}',),
                     comments={(0, 24): controller, (0, 25): worker, (0, 26): duplicate},
                     data_value=run_id+' (Идентификатор основного сеанса)',
                     platform_version=native_jr.WINDOWS_SERVER_PLATFORM,
                     episode=dict(start='2026-11-19T12:00:00', end='2026-11-19T12:02:00', utc_offset='+00:00'))
        self.allow('jr')

        response = self.view(kind=jr_access_update.VIEW, limit=2)
        data = response['data']
        self.assertEqual(data['window_basis'], 'saved_episode')
        self.assertEqual(data['matched_count'], 3)
        beyond = self.view(kind=jr_access_update.VIEW, window=WINDOW, offset=3)
        self.assertEqual(beyond['data']['records'], [])
        self.assertEqual(beyond['data']['matched_count'], 3)
        self.assertEqual(beyond['limitations'], response['limitations'])
        self.assertFalse(any('совпадений' in note for note in response['limitations']))
        self.assertEqual(data['next_offset'], 2)
        self.assertEqual(data['coverage']['records_in_window'], 4)
        control, executor = data['records']
        self.assertEqual(control['metrics']['reported_duration_ms'], 24017)
        self.assertEqual(control['metrics']['reported_phase_durations_ms']['process_job_results'], 9396)
        self.assertEqual(control['metrics']['reported_counts']['issued_jobs'], 48)
        self.assertEqual(executor['metrics']['reported_phase_durations_ms']['wait_for_new_jobs'], 12423)
        self.assertEqual(executor['metrics']['reported_counts']['job_retries'], 1)
        self.assertEqual(executor['metrics']['reported_controller_session_start_local'], '2026-11-19T12:00:00')
        self.assertEqual(control['metrics']['run_marker'], executor['metrics']['run_marker'])
        self.assertTrue(control['metrics']['run_marker'].startswith('jr_access_run-'))
        self.assertEqual(control['record']['evidence']['id'], 's2:r2')
        self.assertNotIn(run_id, json.dumps(response))
        self.assertNotIn('private-job-and-account-marker', json.dumps(response))

        last, = self.view(kind=jr_access_update.VIEW, window=WINDOW, offset=2)['data']['records']
        self.assertEqual(last['metrics'], {'status': 'unrecognized_access_update_metrics'})
        request = dict(investigation_id=self.iid, revision=self.revision, attachment=self.attachment,
                       kind=jr_access_update.VIEW, window=WINDOW)
        call = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(request)))
        self.assertEqual(call['exit_code'], 0)
        self.assertIn(jr_access_update.READER_CAPABILITY,
                      update_state.inspect_state(self.state)['schemata']['context-disclosure'])

    def test_exact_access_measurement_preserves_reported_time_without_a_zone_and_revokes_the_pin(self):
        from src.techexpert import portal_jr_measurements as journal, portal_observation
        from src.techexpert.inputs import InputError

        comment = '\n'.join(('Завершен сеанс обновления доступа.', 'Начало сеанса: 19.11.2026 12:00:00',
                             'Время работы: 533,349 сек', 'Время выполнения заданий: 502,010 сек',
                             'Количество выполненных заданий: 30', PRIVATE))
        self.journal([[(0, 0, 3), (9, 0, 5), (9, 1, 5)]], utc_offset=None,
                     platform_version=native_jr.WINDOWS_SERVER_PLATFORM,
                     extra_dictionary=(f'{{4,"{jr_access_update.EVENT}",5}}',), comments={(9, 0): comment})
        args = dict(kind=jr_access_update.RECORD_VIEW, record='s2:r2')
        self.allow('tj')
        self.assertEqual(self.view(**args)['stop_reason'], 'context_category_not_allowed')
        self.allow('jr')
        data = self.view(**args)['data']
        proof = data['record']['evidence']
        self.assertEqual(proof['id'], 's2:r2')
        self.assertGreater(proof['byte_end'], proof['byte_start'])
        self.assertEqual(proof['source_sha256'], self.artifact['sources'][1]['sha256'])
        part = (self.root / 'jr' / '20261119120100.lgp').read_bytes()
        from hashlib import sha256
        self.assertEqual(proof['sha256'], sha256(part[proof['byte_start']:proof['byte_end']]).hexdigest())
        self.assertIsNone(data['record']['timestamp'])
        self.assertEqual(data['metrics']['reported_duration_ms'], 533349)
        self.assertEqual(self.view(kind=jr_access_update.VIEW, window=WINDOW)['data']['coverage']['status'], 'time_zone_unknown')
        self.assertEqual(self.view(kind=args['kind'], record='s2:r1')['data']['metrics']['status'], 'unsupported_event')
        self.assertEqual(self.view(kind=args['kind'], record='s2:r3')['data']['metrics']['status'], 'unrecognized_access_update_metrics')
        selection = dict(args, investigation_id=self.iid, revision=self.revision, attachment=self.attachment)
        with self.assertRaises(InputError):
            context_disclosure.validate_request(dict(selection, window=WINDOW))
        call = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(selection)))
        self.assertEqual(call['exit_code'], 0)
        params = (self.state, self.iid, self.revision, call['call_id'])
        with self.assertRaises(InputError):
            journal.save(*params)
        with self.assertRaises(InputError):
            journal.save(self.state, self.iid, 1, call['call_id'], expected_kind=None)
        with patch.object(native_jr, '_parse_saved', side_effect=AssertionError('reparsed journal')):
            saved = journal.save(*params, expected_kind=None)
            self.assertEqual(saved, journal.save(*params, expected_kind=None))
            row, = portal_observation.saved_measurements(self.state, None)['rows']
            self.assertEqual(row['kind'], journal.ACCESS_KIND)
            self.assertEqual(portal_observation.saved_measurements(self.state, None, duration_mode='20')['rows'], [row])
            ref = row['reference']
            self.assertEqual(journal.recorded_duration(self.state, ref['measurement_id'],
                                                       expected_kind=journal.ACCESS_KIND), 533349)
            self.assertEqual(ref, saved['reference'])
            with self.assertRaises(InputError):
                journal.read(self.state, ref)
            detail = journal.read(self.state, ref, expected_kind=journal.ACCESS_KIND)
            self.assertEqual(detail, dict(title=journal.ACCESS_TITLE, duration_ms=533349, start_local='2026-11-19T12:00:00',
                                          thread_role='single_session', phase_durations_ms={'execute_jobs': 502010},
                                          counts={'completed_jobs': 30}))
            self.assertNotIn(PRIVATE, json.dumps([row, detail]))
            self.assertNotIn(call['call_id'], json.dumps([row, detail]))
            request = dict(kind=journal.ACCESS_KIND, reference=ref)
            prompt = portal_observation.saved_measurement_request(self.state, request)['text']
            for key, value in selection.items():
                self.assertIn(str(value), prompt, key)
            for private_value in (PRIVATE, call['call_id'], '533349', comment):
                self.assertNotIn(private_value, prompt)
            self.assertIn(jr_access_update.RECORD_READER_CAPABILITY,
                          update_state.inspect_state(self.state)['schemata']['context-disclosure'])
            self.allow('tj')
            self.assertEqual(portal_observation.saved_measurements(self.state, None)['rows'], [])
            with self.assertRaises(InputError):
                journal.read(self.state, ref, expected_kind=journal.ACCESS_KIND)
            with self.assertRaises(InputError):
                portal_observation.saved_measurement_request(self.state, request)
            with self.assertRaises(InputError):
                journal.save(*params, expected_kind=None)

    def test_ranked_durations_find_and_page_recognized_events_beyond_import_prefix(self):
        from src.techexpert import jr_recorded_durations

        stage = 'Общее время: 3,368 сек.\nДата начала: 19.11.2026 12:00:00\nДата окончания: 19.11.2026 12:00:03'
        access = '\n'.join(('Завершен сеанс обновления доступа.', 'Начало сеанса: 19.11.2026 12:00:00',
                            'Время работы: 533,349 сек', 'Время выполнения заданий: 502,010 сек',
                            'Количество выполненных заданий: 30', PRIVATE))
        unrelated = [(0, second, 1) for second in range(20)]
        records = unrelated + [(0, 20, 5), (0, 21, 6), (0, 22, 6), (0, 23, 5)]
        with patch.object(native_jr, 'MAX_EVENTS', 12):
            self.journal([records], utc_offset=None, platform_version=native_jr.WINDOWS_SERVER_PLATFORM,
                         extra_dictionary=(f'{{4,"Закрытие месяца.Расчет этапа.{PRIVATE}",5}}',
                                           f'{{4,"{jr_access_update.EVENT}",6}}'),
                         comments={(0,20):stage, (0,21):access, (0,22):'unknown '+PRIVATE, (0,23):stage})
        self.assertIn('record_count_limit', [x['code'] for x in self.artifact['result']['issues']])
        self.allow('tj')
        kind = jr_recorded_durations.VIEW
        self.assertEqual(self.view(kind=kind)['stop_reason'], 'context_category_not_allowed')
        self.allow('jr')
        first = self.view(kind=kind, limit=1)['data']
        self.assertEqual((first['matched_count'], first['unrecognized_records'], first['next_offset']), (3,1,1))
        self.assertEqual(first['scope'], 'selected_attachment')
        self.assertTrue(first['bytes_verified'])
        self.assertFalse(first['coverage']['source_utc_offset_known'])
        self.assertFalse(first['coverage']['scan_limit_reached'])
        self.assertFalse(first['can_establish_absence'])
        top, = first['records']
        self.assertEqual((top['operation'], top['reported_duration_ms'], top['evidence']['id']),
                         ('access_update_session',533349,'s2:r22'))
        self.assertEqual(top['evidence']['source_sha256'], self.artifact['sources'][1]['sha256'])
        second = self.view(kind=kind, offset=1, limit=3)['data']
        self.assertEqual([(r['operation'], r['reported_duration_ms'], r['evidence']['id']) for r in second['records']],
                         [('month_close_stage',3368,'s2:r21'), ('month_close_stage',3368,'s2:r24')])
        self.assertIsNone(second['next_offset'])
        past = self.view(kind=kind, offset=4)['data']
        self.assertEqual((past['matched_count'], past['records']), (3,[]))
        with patch.object(native_jr, 'MAX_QUERY_ENTRIES', 22):
            partial = self.view(kind=kind, limit=1)
        self.assertTrue(partial['data']['coverage']['scan_limit_reached'])
        self.assertEqual(partial['data']['matched_count'], 2)
        self.assertIn('Исчерпан бюджет чтения', partial['limitations'][0])
        by_time = self.view(kind=kind, window=WINDOW)['data']
        self.assertEqual((by_time['status'],by_time['matched_count'],by_time['records']),('time_zone_unknown',None,[]))
        request = dict(investigation_id=self.iid, revision=self.revision, attachment=self.attachment, kind=kind, limit=1)
        call = kernel.invoke(self.state,'context-read',dict(selection=context_disclosure.compact(request)))
        self.assertEqual(call['exit_code'],0)
        self.assertEqual(context_disclosure.reader_capability(request), jr_recorded_durations.READER_CAPABILITY)
        self.assertIn(jr_recorded_durations.DURATION_FILTER_READER, update_state.inspect_state(self.state)['schemata']['context-disclosure'])
        request['under_minutes'] = 1
        filtered = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(request)))
        self.assertEqual(filtered['exit_code'], 0)
        self.assertIn(jr_recorded_durations.DURATION_FILTER_READER,
                      update_state.inspect_state(self.state)['schemata']['context-disclosure'])
        bounded = self.view(kind=kind, under_minutes=1)['data']
        self.assertEqual((bounded['matched_count'], bounded['unrecognized_records'], bounded['excluded_by_duration']), (2,1,1))
        by_time = self.view(kind=kind, under_minutes=20, window=WINDOW)['data']
        self.assertEqual((by_time['status'], by_time['matched_count'], by_time['excluded_by_duration']),
                         ('time_zone_unknown', None, None))
        source = artifacts.artifact_folder(self.state, self.artifact['artifact_id'])/'sources'/'s2.bin'
        source.write_bytes(b'changed source')
        self.assertEqual(self.view(kind=kind)['stop_reason'],'context_evidence_unavailable')
        self.assertEqual(self.view(kind=kind, under_minutes=20)['stop_reason'], 'context_evidence_unavailable')

    def test_duration_ceiling_precedes_selection_limit_and_pagination(self):
        from src.techexpert import jr_recorded_durations

        def stage(duration, finished):
            return (f'Общее время: {duration} сек.\nДата начала: 19.11.2026 12:00:00\n'
                    f'Дата окончания: 19.11.2026 {finished}')

        entries = [(0, n, 5) for n in range(18)]
        comments = {(0, n): stage('20 мин. 0,001', '12:20:00') for n in range(15)}
        comments.update({(0, 15): stage('20 мин. 0,000', '12:20:00'),
                         (0, 16): stage('19 мин. 59,999', '12:19:59'),
                         (0, 17): stage('17,209', '12:00:17')})
        with patch.object(native_jr, 'MAX_EVENTS', 12):
            self.journal([entries], utc_offset=None, platform_version=native_jr.WINDOWS_SERVER_PLATFORM,
                         extra_dictionary=('{4,"Закрытие месяца.Расчет этапа.Учебный",5}',), comments=comments)
            self.allow('jr')
            query = dict(kind=jr_recorded_durations.VIEW, under_minutes=20, limit=1)
            page = self.view(**query)['data']
            default_page = self.view(kind=jr_recorded_durations.VIEW, limit=1)['data']
            self.assertEqual(default_page, page)
            self.assertEqual((page['under_minutes'], page['matched_count'], page['excluded_by_duration']), (20, 2, 16))
            self.assertEqual(page['coverage']['parsed_valid_records'], 18)
            self.assertFalse(page['coverage']['scan_limit_reached'])
            self.assertEqual([r['reported_duration_ms'] for r in page['records']], [1_199_999])
            self.assertEqual(page['next_offset'], 1)
            later = self.view(**query, offset=page['next_offset'])['data']
            self.assertEqual([r['reported_duration_ms'] for r in later['records']], [17_209])
            self.assertIsNone(later['next_offset'])
            self.assertFalse(later['can_establish_absence'])

    def test_short_duration_search_distinguishes_checked_rows_from_measured_operations(self):
        from src.techexpert import jr_recorded_durations

        self.journal([[(0, 0, 1), (0, 1, 2)]])
        self.allow('jr')
        data = self.view(kind=jr_recorded_durations.VIEW, under_minutes=20)['data']
        self.assertEqual(data['coverage']['read_scope'], 'retained_import_prefix')
        self.assertIsNone(data['coverage']['examined_entries'])
        self.assertEqual(data['coverage']['parsed_valid_records'], 2)
        self.assertEqual((data['matched_count'], data['excluded_by_duration'], data['records']), (0, 0, []))
        self.assertTrue(data['bytes_verified'])
        self.assertFalse(data['can_establish_absence'])

    def test_ranked_durations_respect_saved_window_and_do_not_widen_a_local_episode(self):
        from src.techexpert import jr_recorded_durations

        stage = 'Общее время: 1,000 сек.\nДата начала: 19.11.2026 12:00:00\nДата окончания: 19.11.2026 12:00:01'
        records = [[(0,0,5),(0,1,5),(2,0,5)]]
        for offset in ('+00:00', None):
            with self.subTest(offset=offset):
                episode = dict(start='2026-11-19T12:00:00',end='2026-11-19T12:02:00')
                if offset:
                    episode['utc_offset'] = offset
                self.journal(records, episode=episode, extra_dictionary=('{4,"Закрытие месяца.Расчет этапа.Тест",5}',),
                             comments={(0,0):stage,(0,1):stage,(2,0):stage})
                self.allow('jr')
                result = self.view(kind=jr_recorded_durations.VIEW)
                if offset:
                    self.assertEqual(result['data']['scope'],'saved_episode')
                    self.assertEqual(result['data']['matched_count'],2)
                    self.assertEqual(result['data']['supported_operations'], ['month_close_stage'])
                else:
                    self.assertEqual(result['stop_reason'],'context_window_required')
                explicit = self.view(kind=jr_recorded_durations.VIEW,
                                     window=dict(start='2026-11-19T12:02:00Z',end='2026-11-19T12:02:01Z'))
                self.assertEqual(explicit['data']['scope'],'explicit_window')
                self.assertEqual([r['evidence']['id'] for r in explicit['data']['records']],['s2:r3'])

    def test_exact_access_measurement_requires_supported_server_reader(self):
        self.journal([[(0, 0, 5)]], extra_dictionary=(f'{{4,"{jr_access_update.EVENT}",5}}',))
        self.allow('jr')
        self.assertEqual(self.view(kind=jr_access_update.RECORD_VIEW, record='s2:r1')['data']['metrics'],
                         {'status': 'unsupported_profile'})

    def test_access_update_empty_results_explain_window_coverage(self):
        for utc_offset, expected_coverage, message in (
                (None, 'time_zone_unknown', 'Смещение времени ЖР относительно UTC неизвестно'),
                ('+00:00', 'observed_timestamps_in_window', 'Среди проверенных записей ЖР')):
            with self.subTest(utc_offset=utc_offset):
                # The unrelated event is in the window. The access update takes place later.
                self.journal([[(0, 0, 1), (3, 0, 5)]], utc_offset=utc_offset,
                             platform_version=native_jr.WINDOWS_SERVER_PLATFORM,
                             extra_dictionary=(f'{{4,"{jr_access_update.EVENT}",5}}',))
                self.allow('jr')
                result = self.view(kind=jr_access_update.VIEW, window=WINDOW)
                self.assertEqual(result['status'], 'succeeded')
                self.assertEqual(result['data']['coverage']['status'], expected_coverage)
                self.assertEqual(result['data']['matched_count'], 0)
                self.assertFalse(result['data']['can_establish_absence'])
                self.assertIn(message, result['limitations'][0])

    def test_explicit_marker_view_preserves_observed_interval_without_session_start(self):
        self.journal([[(0,1,3),(0,7,4),(0,8,2)]])
        self.allow('tj')
        selected=dict(kind='jr-job-marker-pairs',record='s2:r1')
        self.assertEqual(self.view(**selected)['stop_reason'],'context_category_not_allowed')
        self.allow('jr')
        old,=self.view(record='s2:r1')['data']['records']
        self.assertEqual(old['status'],'session_boundary_missing')
        self.assertIsNone(old['finish'])
        result=self.view(**selected)['data']
        pair,=result['records']
        self.assertEqual(pair['status'],'observed_marker_pair')
        self.assertEqual(pair['recorded_marker_interval_seconds'],6)
        for field in ('session_start','session_instance','recorded_wall_seconds'):
            self.assertIsNone(pair[field])
        for field,record in (('start','s2:r1'),('finish','s2:r2'),('session_finish','s2:r3')):
            proof=pair[field]['evidence']
            self.assertEqual(proof['id'],record)
            self.assertEqual(proof['source_sha256'],self.artifact['sources'][1]['sha256'])
        self.assertEqual(pair['execution_outcome'],'unknown')
        self.assertFalse(result['job_execution_time_established'])
        self.assertFalse(result['can_establish_absence'])
        same=self.view(kind='jr-job-marker-pairs',record='s2:r2')['data']['records']
        self.assertEqual(same,[pair])
        window=dict(start='2026-11-19T12:00:03Z',end='2026-11-19T12:00:04Z')
        self.assertEqual(self.view(kind='jr-job-marker-pairs',window=window)['data']['records'],[pair])
        request=dict(investigation_id=self.iid,revision=self.revision,attachment=self.attachment,**selected)
        call=kernel.invoke(self.state,'context-read',dict(selection=context_disclosure.compact(request)))
        self.assertEqual(call['exit_code'],0)
        observed=update_state.inspect_state(self.state)
        self.assertEqual(observed['schemata']['context-disclosure'],[1,16])
        metadata=dict(version='0.94.0',state_contract=update_state.STATE_CONTRACT,knowledge_schema=2)
        self.assertFalse(update_state.supports(metadata,observed['schemata'],context_disclosure_schemas=[1,10]))
        self.assertTrue(update_state.supports(metadata,observed['schemata'],context_disclosure_schemas=[1,10,16]))

    def test_window_finds_job_markers_after_the_import_prefix(self):
        early = [(0, 0, 1), (0, 1, 2)]
        later = [(1, 0, 1), (1, 1, 3), (1, 10, 4), (1, 11, 2)]
        with patch.object(native_jr, 'MAX_EVENTS', 9):
            self.journal([early + later])
        self.allow('jr')
        data = self.view(window=WINDOW)['data']
        row, = data['records']
        self.assertEqual(row['status'], 'paired_markers')
        self.assertEqual(row['recorded_wall_seconds'], 9)
        self.assertEqual(row['start']['evidence']['id'], 's2:r4')
        self.assertFalse(data['coverage']['selection_scan']['limit_reached'])
        self.assertEqual(data['coverage']['record_count_limit'], 9)
        self.assertFalse(data['job_execution_time_established'])

    def test_observed_job_pair_survives_a_later_record_count_limit(self):
        with patch.object(native_jr, 'MAX_EVENTS', 10):
            self.journal([[(0,1,3),(0,7,4),(0,8,2),(1,0,3)]])
        self.allow('jr')
        result = self.view(kind='jr-job-marker-pairs', record='s2:r1')['data']
        pair, = result['records']
        self.assertEqual(pair['status'], 'observed_marker_pair')
        self.assertEqual(pair['recorded_marker_interval_seconds'], 6)
        self.assertEqual(result['coverage']['record_count_limit'], 10)
        self.assertEqual(result['coverage']['parse_status'], 'parsed')
        self.assertFalse(result['coverage']['selection_scan']['limit_reached'])
        self.assertFalse(result['can_establish_absence'])

    def test_selected_stage_timing_discloses_only_typed_values_and_retains_proof(self):
        comment = ('Общее время: 46 мин. 7,368 сек.\r\n'
                   'Дата начала: 17.11.2026 15:41:16\r\n'
                   'Дата окончания: 17.11.2026 16:27:23\r\n'
                   f'Организации: "{PRIVATE}"')
        event = f'Закрытие месяца.Расчет этапа.{PRIVATE}'
        self.journal([[(0,1,5)]], extra_dictionary=(f'{{4,"{event}",5}}',),
                     utc_offset=None, comments={(0,1):comment})
        selected = dict(kind='jr-application-timing', record='s2:r1')
        self.allow('tj')
        self.assertEqual(self.view(**selected)['stop_reason'], 'context_category_not_allowed')
        self.allow('jr')
        reply = self.view(**selected)
        self.assertEqual(reply['status'], 'succeeded', reply)
        view = reply['data']
        self.assertEqual(view['timing'], dict(
            status='reported_stage_timing', reported_duration_ms=2767368,
            reported_start_local='2026-11-17T15:41:16', reported_finish_local='2026-11-17T16:27:23',
            reported_clock_check='consistent_at_second_precision'))
        self.assertEqual(view['clock_alignment'], 'not_verified')
        proof = view['record']['evidence']
        self.assertEqual(proof['id'], 's2:r1')
        self.assertGreater(proof['byte_end'], proof['byte_start'])
        self.assertIsNone(view['record']['timestamp'])
        request = dict(investigation_id=self.iid, revision=self.revision, attachment=self.attachment, **selected)
        call = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(request)))
        self.assertEqual(call['exit_code'], 0)
        self.assertEqual(update_state.inspect_state(self.state)['schemata']['context-disclosure'], [1,17])
        (artifacts.artifact_folder(self.state,self.artifact['artifact_id'])/'sources'/'s2.bin').write_bytes(b'changed')
        self.assertEqual(self.view(**selected)['stop_reason'], 'context_evidence_unavailable')

    def test_job_stage_timing_matches_order_and_connection_and_preserves_distinct_clocks(self):
        comment = ('Общее время: 0 мин. 3,368 сек.\n'
                   'Дата начала: 19.11.2026 12:00:01\n'
                   'Дата окончания: 19.11.2026 12:00:04\n'
                   f'Организации: {PRIVATE}')
        self.journal([[(0,1,3),(0,5,5),(0,6,5),(0,7,5),(0,8,4),(0,9,2),(0,10,5)]],
                     extra_dictionary=(f'{{4,"Закрытие месяца.Расчет этапа.{PRIVATE}",5}}',),
                     utc_offset=None, connections={(0,6):19},
                     comments={(0,5):comment, (0,6):comment, (0,10):comment,
                               (0,7):comment.replace('12:00:01','12:00:00').replace('12:00:04','12:00:03')})
        kind = jr_application_timing.JOB_VIEW
        self.allow('tj')
        self.assertEqual(self.view(kind=kind, record='s2:r2')['stop_reason'],'context_category_not_allowed')
        self.allow('jr')

        reply = self.view(kind=kind, record='s2:r2')
        self.assertEqual(reply['status'],'succeeded',reply)
        observed = reply['data']
        self.assertEqual(observed['timing']['reported_duration_ms'],3368)
        self.assertEqual(observed['clock_alignment'],'not_verified')
        self.assertIsNone(observed['record']['timestamp'])
        self.assertEqual(observed['record']['evidence']['source_sha256'],self.artifact['sources'][1]['sha256'])
        linked = observed['job_link']
        self.assertEqual(linked['status'],'linked_in_retained_journal')
        job = linked['job']
        self.assertIsNone(job['session_start'])
        self.assertEqual(job['status'],'observed_marker_pair')
        self.assertEqual(job['recorded_marker_interval_seconds'],7)
        self.assertEqual(job['start']['evidence']['id'],'s2:r1')
        self.assertEqual(job['finish']['evidence']['id'],'s2:r5')
        self.assertEqual(linked['local_placement'],dict(status='within_recorded_local_boundaries',
            seconds_from_job_marker_to_reported_start=0,seconds_from_reported_finish_to_job_marker=4))
        for field in ('job_execution_time_established','queue_time_established','can_establish_absence'):
            self.assertFalse(observed[field])
        for record in ('s2:r3','s2:r7'):
            unlinked = self.view(kind=kind, record=record)['data']
            self.assertEqual(unlinked['job_link'],dict(status='job_markers_unverified',job=None,local_placement=None))
            self.assertEqual(unlinked['timing']['reported_duration_ms'],3368)
        disagree = self.view(kind=kind, record='s2:r4')['data']['job_link']
        self.assertEqual(disagree['status'],'linked_in_retained_journal')
        self.assertEqual(disagree['local_placement'],dict(status='reported_time_inconsistent_with_journal',
            seconds_from_job_marker_to_reported_start=None,seconds_from_reported_finish_to_job_marker=None))
        self.assertEqual(self.view(kind=kind, record='s2:r1')['data']['job_link']['status'],'unsupported_event')

        request=dict(investigation_id=self.iid,revision=self.revision,attachment=self.attachment,
                     kind=kind,record='s2:r2')
        call=kernel.invoke(self.state,'context-read',dict(selection=context_disclosure.compact(request)))
        self.assertEqual(call['exit_code'],0)
        self.assertIn(jr_application_timing.JOB_READER_CAPABILITY,
                      update_state.inspect_state(self.state)['schemata']['context-disclosure'])
        (artifacts.artifact_folder(self.state,self.artifact['artifact_id'])/'sources'/'s2.bin').write_bytes(b'changed')
        self.assertEqual(self.view(kind=kind,record='s2:r2')['stop_reason'],'context_evidence_unavailable')

    def test_desktop_pins_only_the_reviewed_jr_stage_and_honours_revocation(self):
        from src.techexpert import portal_jr_measurements as stages, portal_observation
        from src.techexpert.inputs import InputError

        comment = ('Общее время: 3,368 сек.\nДата начала: 19.11.2026 12:00:01\n'
                   'Дата окончания: 19.11.2026 12:00:04\nОрганизация: ' + PRIVATE)
        self.journal([[(0,1,3),(0,5,5),(0,8,4),(0,9,2)]],
                     extra_dictionary=(f'{{4,"Закрытие месяца.Расчет этапа.{PRIVATE}",5}}',),
                     utc_offset=None, comments={(0,5):comment})
        self.allow('jr')
        selection = dict(investigation_id=self.iid, revision=self.revision, attachment=self.attachment,
                         kind=jr_application_timing.JOB_VIEW, record='s2:r2')
        call = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(selection)))
        self.assertEqual(call['exit_code'], 0)
        self.assertEqual(portal_observation.saved_measurements(self.state, None)['rows'], [])
        other = investigations.create(self.state, dict(task='Другое обращение'))
        with self.assertRaises(InputError):
            stages.save(self.state, other['investigation_id'], self.revision, call['call_id'])
        with self.assertRaises(InputError):
            stages.save(self.state, self.iid, 1, call['call_id'])
        with patch.object(native_jr, '_parse_saved', side_effect=AssertionError('reparsed journal')):
            saved = stages.save(self.state, self.iid, self.revision, call['call_id'])
            self.assertEqual(saved, stages.save(self.state, self.iid, self.revision, call['call_id']))
            listing = portal_observation.saved_measurements(self.state, None)
            self.assertEqual(len(listing['rows']), 1)
            row, = listing['rows']
            self.assertEqual(row['duration_ms'], 3368)
            self.assertEqual(stages.recorded_duration(self.state, saved['reference']['measurement_id'],
                                                      expected_kind=stages.KIND), 3368)
            self.assertEqual(portal_observation.saved_measurements(self.state, None, duration_mode='20')['rows'], [row])
            self.assertEqual(row['reference'], saved['reference'])
            detail = stages.read(self.state, row['reference'])
            self.assertEqual(detail['marker_interval_seconds'], 7)
            self.assertEqual(detail['start_local'], '2026-11-19T12:00:01')
            self.assertNotIn(PRIVATE, json.dumps([row, detail]))
            self.assertNotIn(call['call_id'], json.dumps([row, detail]))
            self.assertIn(stages.READER_CAPABILITY, update_state.inspect_state(self.state)['schemata']['context-disclosure'])
            with patch('src.techexpert.investigation_retention.require_available', side_effect=InputError('retired')):
                self.assertEqual(portal_observation.saved_measurements(self.state, None)['rows'], [])
                with self.assertRaises(InputError):
                    stages.read(self.state, row['reference'])
            self.allow('tj')
            self.assertEqual(portal_observation.saved_measurements(self.state, None)['rows'], [])
            with self.assertRaises(InputError):
                stages.read(self.state, row['reference'])
            with self.assertRaises(InputError):
                stages.recorded_duration(self.state, row['reference']['measurement_id'], expected_kind=stages.KIND)
            with self.assertRaises(InputError):
                stages.save(self.state, self.iid, self.revision, call['call_id'])

    def test_desktop_stage_duration_survives_missing_markers_and_clock_disagreement(self):
        from src.techexpert import portal_jr_measurements as stages
        comment = ('Общее время: 3,368 сек.\nДата начала: 19.11.2026 12:00:01\n'
                   'Дата окончания: 19.11.2026 12:00:04')
        self.journal([[(0,5,5),(0,6,5)]], utc_offset=None,
                     extra_dictionary=(f'{{4,"Закрытие месяца.Расчет этапа.{PRIVATE}",5}}',),
                     comments={(0,5):comment,(0,6):comment.replace('12:00:04','12:00:40')})
        self.allow('jr')
        for record, expected in [('s2:r1','job_markers_unverified'),('s2:r2','inconsistent_reported_time')]:
            selection = dict(investigation_id=self.iid, revision=self.revision, attachment=self.attachment,
                             kind=jr_application_timing.JOB_VIEW, record=record)
            call = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(selection)))
            saved = stages.save(self.state, self.iid, self.revision, call['call_id'])
            detail = stages.read(self.state, saved['reference'])
            self.assertEqual((detail['duration_ms'], detail['marker_interval_seconds']), (3368, None))
            self.assertEqual(detail['marker_status'], expected)

    def test_job_stage_timing_does_not_match_ambiguous_marker_pairs(self):
        stage = 'Общее время: 0 мин. 1,000 сек.\nДата начала: 19.11.2026 12:00:03\nДата окончания: 19.11.2026 12:00:04'
        self.journal([[(0,1,3),(0,2,3),(0,5,5),(0,8,4),(0,9,2)]],
                     extra_dictionary=('{4,"Закрытие месяца.Расчет этапа.Лабораторный этап",5}',),
                     comments={(0,5):stage})
        self.allow('jr')
        data = self.view(kind=jr_application_timing.JOB_VIEW,record='s2:r3')['data']
        self.assertEqual(data['timing']['reported_duration_ms'],1000)
        self.assertEqual(data['job_link']['status'],'job_markers_unverified')
        self.assertIsNone(data['job_link']['job'])

    def test_only_supported_stage_and_valid_clock_fields_produce_reported_timing(self):
        event = 'Закрытие месяца.Расчет этапа.Лабораторный этап'
        comment = ('Общее время: 0 мин. 0,000 сек.\n'
                   'Дата начала: 19.11.2026 12:00:00\n'
                   'Дата окончания: 19.11.2026 12:00:00')
        seconds_only = ('Общее время: 17,209 сек.\n'
                        'Дата начала: 01.12.2026 15:29:57\n'
                        'Дата окончания: 01.12.2026 15:30:14')
        abbreviated_fraction = (seconds_only.replace('17,209', '20,76')
                                .replace('15:29:57', '15:31:09').replace('15:30:14', '15:31:30'))
        self.journal([[(0,0,3),(0,1,5),(0,2,5),(0,3,5),(0,4,5),(0,5,5),(0,6,5)]],
                     extra_dictionary=(f'{{4,"{event}",5}}',),
                     comments={(0,0):comment, (0,1):comment, (0,2):comment.replace('19.11.', '31.11.'),
                               (0,3):comment.replace('0,000', '5,000'), (0,4):seconds_only,
                               (0,5):abbreviated_fraction, (0,6):seconds_only.replace('17,209', '17,2091')})
        self.allow('jr')
        def timing(row):
            return self.view(kind='jr-application-timing', record=f's2:r{row}')['data']['timing']

        self.assertEqual(timing(1)['status'], 'unsupported_event')
        self.assertIsNone(timing(1)['reported_duration_ms'])
        self.assertEqual(timing(2)['reported_duration_ms'], 0)
        self.assertEqual(timing(2)['reported_clock_check'], 'consistent_at_second_precision')
        self.assertEqual(timing(3)['status'], 'unrecognized_stage_timing')
        self.assertIsNone(timing(3)['reported_duration_ms'])
        self.assertEqual(timing(4)['reported_duration_ms'], 5000)
        self.assertEqual(timing(4)['reported_clock_check'], 'inconsistent_at_second_precision')
        self.assertEqual(timing(5)['reported_duration_ms'], 17209)
        self.assertEqual(timing(5)['reported_clock_check'], 'consistent_at_second_precision')
        self.assertEqual(timing(6)['reported_duration_ms'], 20760)
        self.assertEqual(timing(6)['reported_clock_check'], 'consistent_at_second_precision')
        self.assertEqual(timing(7)['status'], 'unrecognized_stage_timing')

    def test_marker_view_refuses_ambiguous_missing_or_split_boundaries(self):
        for parts in (
            [[(0,1,3),(0,2,3),(0,7,4),(0,8,2)]],
            [[(0,1,3),(0,7,4)]],
            [[(0,1,3)],[(0,7,4),(0,8,2)]],
            [[(0,7,3),(0,1,4),(0,8,2)]],
        ):
            with self.subTest(parts=parts):
                self.journal(parts)
                self.allow('jr')
                result=self.view(kind='jr-job-marker-pairs',record='s2:r1')['data']
                self.assertEqual(result['records'],[])
                self.assertEqual(result['matched_count'],0)
                self.assertFalse(result['can_establish_absence'])

    def test_reused_numeric_session_does_not_join_across_missing_boundary(self):
        self.journal([[(0,0,1),(0,1,3),(0,2,1),(0,3,4),(0,4,2)]])
        self.allow('jr')
        first,last=self.view(window=WINDOW)['data']['records']
        self.assertEqual(first['status'],'session_boundary_missing')
        self.assertEqual(last['status'],'unpaired_marker')
        self.assertIsNone(first['finish'])
        self.assertIsNone(last['start'])
        self.assertTrue(all(run['recorded_wall_seconds'] is None for run in (first,last)))

    def test_only_unreferenced_metadata_conflicts_preserve_recorded_pairs(self):
        part = [(0,0,1),(0,1,3),(0,7,4),(0,8,2)]
        conflicting_metadata = (f'{{5,{UUID},"metadata-a",1}}', f'{{5,{UUID},"metadata-b",1}}')
        for metadata_index, expected_status, elapsed in (
            (0, 'paired_markers', 6),
            (1, 'journal_parse_partial', None),
        ):
            with self.subTest(metadata_index=metadata_index):
                self.journal([part], extra_dictionary=conflicting_metadata, metadata_index=metadata_index)
                self.allow('jr')
                data = self.view(record='s2:r2')['data']
                self.assertEqual(data['coverage']['parse_status'], 'partial')
                self.assertFalse(data['can_establish_absence'])
                self.assertFalse(data['job_execution_time_established'])
                run = data['records'][0]
                self.assertEqual(run['status'], expected_status)
                self.assertEqual(run['recorded_wall_seconds'], elapsed)

    def test_pairs_across_parts_preserve_candidates_without_confirming_continuity(self):
        self.journal([[(0,0,1),(0,1,3)],[(0,7,4),(0,8,2)]])
        self.allow('jr')
        row,=self.view(window=WINDOW)['data']['records']
        self.assertEqual(row['status'],'different_parts')
        self.assertEqual(row['start']['evidence']['id'],'s2:r2')
        self.assertEqual(row['finish']['evidence']['id'],'s3:r1')
        self.assertIsNone(row['recorded_wall_seconds'])

    def test_unknown_offset_keeps_record_selection_and_blocks_time_matching(self):
        self.journal([[(0,0,1),(0,1,3),(0,7,4),(0,8,2)]],utc_offset=None)
        self.allow('jr')
        data=self.view(window=WINDOW)['data']
        self.assertIsNone(data['matched_count'])
        self.assertEqual(data['coverage']['untimed_candidates'],1)
        row,=self.view(record='s2:r2')['data']['records']
        self.assertEqual(row['status'],'paired_markers')
        self.assertEqual(row['start']['recorded_local_time'],'2026-11-19T12:00:01')
        self.assertIsNone(row['start']['timestamp'])

    def test_repeated_parts_cannot_supply_independent_intervals(self):
        part=[(0,0,1),(0,1,3),(0,7,4),(0,8,2)]
        self.journal([part,part])
        self.allow('jr')
        for record in ('s2:r2','s3:r2'):
            with self.subTest(record=record):
                result=self.view(record=record)['data']
                row,=result['records']
                self.assertEqual(row['status'],'duplicate_part_bytes')
                self.assertIsNone(row['recorded_wall_seconds'])
