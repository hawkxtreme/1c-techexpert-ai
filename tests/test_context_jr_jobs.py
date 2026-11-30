"""Reconstruct only supported job boundaries from verified native journal rows."""
from pathlib import Path
import json
import tempfile
import unittest

from src.techexpert import artifacts, context_disclosure, context_policy, investigations, kernel, native_jr, update_state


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

    def journal(self, parts, *, utc_offset='+00:00', extra_dictionary=(), metadata_index=0, comments=None):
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
                data=f'{{"S","{PRIVATE}"}}' if kind>2 else '{"U"}'
                comment = (comments or {}).get((minute, second), '').replace('"', '""')
                records.append(f'{{2026111912{minute:02d}{second:02d},N,0,1,1,1,2,{kind},I,"{comment}",{metadata_index},{data},0,0,0,0,17,0,0}}')
            (folder/f'2026111912{number:02d}00.lgp').write_text(header+',\n'.join(records)+',\n',encoding='utf-8',newline='\n')
        self.artifact=native_jr.read_journal(self.state,folder,platform_version='8.3.27.1989',utc_offset=utc_offset)
        created=investigations.create(self.state,dict(task='Проверить запуск по журналу регистрации'))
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

    def test_only_supported_stage_and_valid_clock_fields_produce_reported_timing(self):
        event = 'Закрытие месяца.Расчет этапа.Лабораторный этап'
        comment = ('Общее время: 0 мин. 0,000 сек.\n'
                   'Дата начала: 19.11.2026 12:00:00\n'
                   'Дата окончания: 19.11.2026 12:00:00')
        self.journal([[(0,0,3),(0,1,5),(0,2,5),(0,3,5)]], extra_dictionary=(f'{{4,"{event}",5}}',),
                     comments={(0,0):comment, (0,1):comment, (0,2):comment.replace('19.11.', '31.11.'),
                               (0,3):comment.replace('0,000', '5,000')})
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
