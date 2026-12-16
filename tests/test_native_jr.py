import hashlib
import importlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import json
import subprocess
import sys

JOURNAL='aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
HEADER=('\ufeff1CV8LOG(ver 2.0)\r\n'+JOURNAL+'\r\n\r\n').encode()
DICTIONARY=HEADER+b'{2,"host-a",1},\r\n{3,"BackgroundJob",1},\r\n{4,"_$Job$_.Start",1},\r\n{4,"_$Job$_.Finish",2}'

def event(timestamp='20261116120000',kind='1',comment='""'):
    return ('{'+timestamp+',N,{0,0},0,1,1,2,'+kind+',I,'+comment+',0,{"U"},"",0,0,0,2,0,{0}}').encode()

class NativeJRTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.native_jr'),'native sequential JR reader is missing')
        self.api=importlib.import_module('src.techexpert.native_jr')

    def test_captured_sanitized_native_fixture_matches_its_passport(self):
        root=Path(__file__).parent/'fixtures/native-jr'
        passport=json.loads((root/'passport.json').read_text(encoding='utf-8'))
        sources=[]
        for name,metadata in passport['members'].items():
            data=(root/name).read_bytes()
            self.assertEqual(hashlib.sha256(data).hexdigest(),metadata['sha256'])
            sources.append((name,data))
        result=self.api.parse_snapshot(sources)
        self.assertEqual(result['event_count'],passport['expected']['event_count'])
        self.assertEqual([r['event'] for r in result['records']],passport['expected']['event_names'])
        self.assertFalse(result['issues'])
        self.assertTrue(all(r['computer']=='host-a' for r in result['records']))
        self.assertIsNone(result['complete_incident_coverage'])

    def test_nested_multiline_quoted_braces_and_byte_evidence(self):
        raw=event(comment='"Строка {x},\r\nи ""кавычки"""')
        data=HEADER+raw+b',\r\n'+event('20261116120003','2')
        result=self.api.parse_snapshot([('1Cv8.lgf',DICTIONARY),('20261116000000.lgp',data)],utc_offset='+03:00')
        self.assertEqual(result['event_count'],2)
        first=result['records'][0]
        self.assertEqual(first['event'],'_$Job$_.Start')
        self.assertEqual(first['comment'],'Строка {x},\r\nи "кавычки"')
        self.assertEqual(first['timestamp'],'2026-11-16T12:00:00+03:00')
        self.assertEqual(data[first['byte_start']:first['byte_end']],raw)
        self.assertEqual(first['sha256'],hashlib.sha256(raw).hexdigest())
        self.assertIsNone(result['database_identity'])
        self.assertIsNone(result['complete_incident_coverage'])

    def test_incomplete_tail_keeps_events_and_unknown_timezone_stays_unknown(self):
        data=HEADER+event()+b',\r\n{20261116120003,N,{0,'
        result=self.api.parse_snapshot([('1Cv8.lgf',DICTIONARY),('20261116000000.lgp',data)])
        self.assertEqual(result['event_count'],1)
        self.assertIsNone(result['records'][0]['timestamp'])
        self.assertEqual(result['records'][0]['local_time'],'2026-11-16T12:00:00')
        self.assertEqual(result['status'],'partial')
        self.assertIn('incomplete_record',{issue['code'] for issue in result['issues']})

    def test_mismatched_journal_dictionary_conflict_and_bad_record_are_not_silent(self):
        dictionary=DICTIONARY+b',\n{4,"different-event",1}'
        result=self.api.parse_snapshot([('1Cv8.lgf',dictionary),('20261116000000.lgp',HEADER+event()+b',\n{bad}')])
        self.assertIsNone(result['records'][0]['event'])
        self.assertIn('ambiguous_dictionary',{issue['code'] for issue in result['issues']})
        self.assertIn('invalid_event_record',{issue['code'] for issue in result['issues']})
        bad=HEADER.replace(JOURNAL.encode(),b'ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee')+event()
        with self.assertRaises(ValueError):self.api.parse_snapshot([('1Cv8.lgf',DICTIONARY),('20261116000000.lgp',bad)])

    def test_selected_rows_keep_full_prefix_counts_diagnostics_and_byte_coordinates(self):
        parts = [('1Cv8.lgf', DICTIONARY),
                 ('part1.lgp', HEADER + b',\n'.join([event(), b'{bad}', event('20261116120004', '99')])),
                 ('part2.lgp', HEADER + event('20261116120007', '2') + b',\n{unfinished')]
        for limit in (None, 7, 5):
            with self.subTest(limit=limit):
                complete = self.api.parse_snapshot(parts, record_limit=limit)
                with patch.object(self.api, '_scan_entries', wraps=self.api._scan_entries) as scanned:
                    filtered = self.api.parse_snapshot(parts, record_limit=limit,
                                                      select=lambda row: row['event'] == '_$Job$_.Finish')
                self.assertEqual(filtered, dict(complete, records=[
                    row for row in complete['records'] if row['event'] == '_$Job$_.Finish']))
                self.assertTrue(all(call.kwargs.get('visit') for call in scanned.call_args_list if call.args[1] != 's1'))
                if limit is None:
                    self.assertEqual(filtered['event_count'], 3)
                    self.assertEqual([row['id'] for row in filtered['records']], ['s3:r1'])
                    self.assertEqual([issue['code'] for issue in filtered['issues']],
                                     ['incomplete_record', 'invalid_event_record', 'unresolved_dictionary_references'])
                    self.assertEqual(filtered['observed_local_range'], ['2026-11-16T12:00:00', '2026-11-16T12:00:07'])

    def test_private_snapshot_resumes_after_original_changes_and_detects_corruption(self):
        from src.techexpert.artifacts import artifact_folder
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);jr=root/'input';jr.mkdir();state=root/'state'
            (jr/'1Cv8.lgf').write_bytes(DICTIONARY)
            (jr/'20261116000000.lgp').write_bytes(HEADER+event()+b',\n'+event('20261116120003','2'))
            report=self.api.read_journal(state,jr,platform_version='8.3.27.1989')
            self.assertEqual(report['result']['event_count'],2)
            self.assertEqual(report['result']['consistency'],'unknown')
            aid=report['artifact_id'];(jr/'20261116000000.lgp').write_bytes(b'changed')
            records=self.api.list_events(state,aid,event='_$Job$_.Finish')
            self.assertEqual(records['total_matched'],1)
            self.assertEqual(records['records'][0]['local_time'],'2026-11-16T12:00:03')
            evidence=self.api.read_record(state,aid,records['records'][0]['id'])
            self.assertTrue(evidence['integrity_verified'])
            source=artifact_folder(state,aid)/'sources/s2.bin';source.write_bytes(b'corrupt')
            with self.assertRaises(ValueError):self.api.list_events(state,aid)

    def test_windows_server_sequential_profile_is_pinned_to_the_declared_build(self):
        from src.techexpert import update_state

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            journal = root / 'input'
            journal.mkdir()
            (journal / '1Cv8.lgf').write_bytes(DICTIONARY)
            (journal / '20261116000000.lgp').write_bytes(HEADER + event())
            state = root / 'state'
            with self.assertRaisesRegex(ValueError, 'sequential JR profile requires platform'):
                self.api.read_journal(state, journal, platform_version='8.3.27.2075')
            self.assertFalse(state.exists())
            report = self.api.read_journal(state, journal, platform_version='8.3.27.2074', utc_offset='+03:00')
            self.assertEqual(report['result']['profile'], self.api.WINDOWS_SERVER_PROFILE)
            self.assertEqual(report['result']['declared_writer_version'], '8.3.27.2074')
            page = self.api.list_events(state, report['artifact_id'], event='_$Job$_.Start')
            self.assertEqual(page['total_matched'], 1)
            record = self.api.read_record(state, report['artifact_id'], page['records'][0]['id'])
            self.assertTrue(record['integrity_verified'])

            formats = update_state.inspect_state(state)['schemata']
            readers = [self.api.WINDOWS_SERVER_READER]
            self.assertEqual(formats['native-journal-profiles'], readers)
            metadata = dict(version='0.94.0', knowledge_schema=2, state_contract=update_state.STATE_CONTRACT)
            self.assertFalse(update_state.supports(metadata, formats))
            self.assertTrue(update_state.supports(metadata, formats, native_journal_schemas=readers))

    def test_snapshot_retains_the_prefix_and_pins_the_record_limit_on_replay(self):
        from src.techexpert import update_state

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            journal = root / 'journal'
            journal.mkdir()
            state = root / 'state'
            first = HEADER + event() + b',\n' + event('20261116120003', '2')
            skipped = event('20261116120100')
            next_part = HEADER + event('20261117120000')
            (journal / '1Cv8.lgf').write_bytes(DICTIONARY)
            (journal / '20261116000000.lgp').write_bytes(first + b',\n' + skipped)
            (journal / '20261117000000.lgp').write_bytes(next_part)
            with patch.object(self.api, 'MAX_EVENTS', 6):
                report = self.api.read_journal(state, journal, platform_version='8.3.27.2074')
                different = next_part.replace(JOURNAL.encode(), b'ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee')
                with self.assertRaisesRegex(ValueError, 'JR journal UUID mismatch'):
                    self.api.parse_snapshot([
                        ('20261116000000.lgp', first + b',\n' + skipped),
                        ('20261117000000.lgp', different),
                        ('1Cv8.lgf', DICTIONARY),
                    ], platform_version='8.3.27.2074')
            result = report['result']
            self.assertEqual(result['status'], 'partial')
            self.assertEqual(result['event_count'], 2)
            self.assertEqual(result['record_count_limit'], 6)
            self.assertEqual(result['issues'], [
                dict(code='record_count_limit', source='s2', byte_start=len(first) + 2,
                     byte_end=len(first) + 2 + len(skipped)),
                dict(code='record_count_limit', source='s3', byte_start=len(HEADER),
                     byte_end=len(next_part)),
            ])
            read = self.api.list_events(state, report['artifact_id'])
            self.assertEqual(read['record_count_limit'], 6)
            self.assertEqual([row['id'] for row in read['records']], ['s2:r1', 's2:r2'])
            proof = self.api.read_record(state, report['artifact_id'], 's2:r2')
            self.assertEqual(proof['text'].encode(), event('20261116120003', '2'))
            targeted = self.api.read_record(state, report['artifact_id'], 's2:r3')
            self.assertEqual(targeted['text'].encode(), skipped)
            self.assertEqual(targeted['record']['byte_start'], len(first) + 2)
            with self.assertRaisesRegex(ValueError, 'unknown JR record identifier'):
                self.api.read_record(state, report['artifact_id'], 's2:r4')
            observed = update_state.inspect_state(state)['schemata']
            readers = observed['native-journal-profiles']
            self.assertEqual(readers, [self.api.WINDOWS_SERVER_READER, self.api.RECORD_LIMIT_READER])
            metadata = dict(version='0.94.0', knowledge_schema=2, state_contract=update_state.STATE_CONTRACT)
            self.assertFalse(update_state.supports(metadata, observed, native_journal_schemas=[2]))
            self.assertTrue(update_state.supports(metadata, observed, native_journal_schemas=readers))

    def test_second_snapshot_read_cannot_become_unverified_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);jr=root/'input';jr.mkdir();state=root/'state'
            (jr/'1Cv8.lgf').write_bytes(DICTIONARY);(jr/'20261116000000.lgp').write_bytes(HEADER+event())
            report=self.api.read_journal(state,jr,platform_version='8.3.27.1989')
            original=self.api.read_snapshot
            def changed(path,*args):
                return HEADER+event('20261116123456') if Path(path).name=='s2.bin' else original(path,*args)
            with patch.object(self.api,'read_snapshot',side_effect=changed):
                with self.assertRaisesRegex(ValueError,'integrity'):self.api.list_events(state,report['artifact_id'])

    def test_cli_import_and_record_use_saved_native_evidence(self):
        repo=Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);jr=root/'input';jr.mkdir();state=root/'state'
            (jr/'1Cv8.lgf').write_bytes(DICTIONARY);(jr/'20261116000000.lgp').write_bytes(HEADER+event())
            command=[sys.executable,'-X','utf8',str(repo/'techexpert.py'),'--state-dir',str(state)]
            imported=subprocess.run(command+['jr-import',str(jr),'--platform-version','8.3.27.1989','--utc-offset=+03:00'],capture_output=True,timeout=10)
            self.assertEqual(imported.returncode,0,imported.stderr.decode('utf-8',errors='replace'))
            aid=json.loads(imported.stdout)['artifact_id']
            listed=subprocess.run(command+['jr-events',aid,'--start','2026-11-16T09:00:00Z','--end','2026-11-16T09:00:01Z'],capture_output=True,timeout=10)
            self.assertEqual(listed.returncode,0,listed.stderr.decode('utf-8',errors='replace'))
            record=json.loads(listed.stdout)['records'][0]
            proof=subprocess.run(command+['jr-record',aid,record['id']],capture_output=True,timeout=10)
            self.assertEqual(proof.returncode,0,proof.stderr.decode('utf-8',errors='replace'))
            self.assertEqual(json.loads(proof.stdout)['text'].encode(),event())

    def test_window_preserves_evidence_ids_and_keeps_parse_limits_separate(self):
        window = dict(start='2026-11-16T12:00:00+03:00',end='2026-11-16T10:00:03+01:00')
        expected = dict(start='2026-11-16T09:00:00+00:00',end='2026-11-16T09:00:03+00:00')
        included = event('20261116120000')
        row = [event('20261116120003','2'), included, event('20261116120002','2'), event('20261116115959')]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            jr = root/'input'
            jr.mkdir()
            (jr/'1Cv8.lgf').write_bytes(DICTIONARY)
            (jr/'20261116000000.lgp').write_bytes(HEADER+b',\n'.join(row)+b',\n{bad')
            state = root/'state'
            report = self.api.read_journal(state,jr,platform_version='8.3.27.1989',utc_offset='+03:00')
            aid = report['artifact_id']
            jr.rename(root/'original-not-at-selected-path')

            checked = self.api.list_events(state,aid,window=window,event='_$Job$_.Start')
            self.assertEqual(checked['window'],expected)
            self.assertEqual(checked['coverage']['records_in_window'],2)
            self.assertEqual(checked['coverage']['parse_status'],'partial')
            self.assertEqual(checked['coverage']['observed_utc_range'],[
                '2026-11-16T08:59:59+00:00','2026-11-16T09:00:03+00:00'])
            self.assertEqual(checked['coverage']['status'],'observed_timestamps_in_window')
            self.assertFalse(checked['coverage']['can_establish_absence'])
            self.assertIsNone(checked['complete_incident_coverage'])
            self.assertEqual(checked['total_matched'],1)
            self.assertEqual([entry['id'] for entry in checked['records']],['s2:r2'])
            self.assertEqual(self.api.read_record(state,aid,'s2:r2')['text'],included.decode('utf-8'))

            page = self.api.list_events(state,aid,window=window,offset=1,limit=1)
            self.assertEqual(page['total_matched'],2)
            self.assertEqual([entry['id'] for entry in page['records']],['s2:r3'])

    def test_window_queries_records_beyond_the_saved_import_prefix(self):
        later = event('20261116150000')
        window = dict(start='2026-11-16T12:00:00Z', end='2026-11-16T12:00:01Z')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'journal'
            source.mkdir()
            state = root / 'state'
            early = [event('20261116100000', '2'), event('20261116120000', '2')]
            (source/'1Cv8.lgf').write_bytes(DICTIONARY)
            (source/'20261116000000.lgp').write_bytes(HEADER+b',\n'.join([*early, later]))
            with patch.object(self.api, 'MAX_EVENTS', 6):
                report = self.api.read_journal(state, source, platform_version='8.3.27.2074', utc_offset='+03:00')
            aid = report['artifact_id']
            self.assertEqual(report['result']['event_count'], 2)
            source.rename(root/'original-moved')
            selected = self.api.list_events(state, aid, window=window, event='_$Job$_.Start')
            record, = selected['records']
            self.assertEqual(record['id'], 's2:r3')
            self.assertEqual(selected['coverage']['records_in_window'], 1)
            self.assertEqual(selected['coverage']['observed_utc_range'],[
                '2026-11-16T07:00:00+00:00','2026-11-16T12:00:00+00:00'])
            self.assertFalse(selected['coverage']['can_establish_absence'])
            self.assertEqual(selected['record_count_limit'], 6)
            self.assertFalse(selected['selection_scan']['limit_reached'])
            proof = self.api.read_record(state, aid, record['id'])
            self.assertEqual(proof['text'].encode(), later)
            self.assertEqual(proof['record']['sha256'], record['sha256'])
            with patch.object(self.api, 'MAX_QUERY_ENTRIES', 2):
                bounded = self.api.list_events(state, aid, window=window)
            self.assertTrue(bounded['coverage']['selection_scan']['limit_reached'])
            self.assertEqual(bounded['coverage']['parse_status'], 'partial')
            self.assertFalse(bounded['coverage']['can_establish_absence'])

    def test_time_and_event_query_skips_unrelated_rows_before_the_match(self):
        window = dict(start='2026-11-16T09:00:00Z', end='2026-11-16T09:01:00Z')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, state = root/'journal', root/'state'
            source.mkdir()
            later = event('20261116120012', '2')
            earlier = [event(f'202611161200{i:02}') for i in range(12)]
            (source/'1Cv8.lgf').write_bytes(DICTIONARY)
            (source/'20261116000000.lgp').write_bytes(HEADER+b',\n'.join([*earlier, later]))
            with patch.object(self.api, 'MAX_EVENTS', 6):
                report = self.api.read_journal(state, source, platform_version='8.3.27.2074', utc_offset='+03:00')
                result = self.api.list_events(state, report['artifact_id'], window=window, event='_$Job$_.Finish')
            record, = result['records']
            self.assertEqual(record['id'], 's2:r13')
            self.assertEqual(record['sha256'], hashlib.sha256(later).hexdigest())
            self.assertEqual(result['coverage']['records_in_window'], 13)
            self.assertEqual(result['selection_scan']['retained_records'], 1)
            self.assertFalse(result['selection_scan']['limit_reached'])

    def test_empty_window_and_unknown_offset_have_different_observations(self):
        distant = dict(start='2026-11-17T09:00:00Z',end='2026-11-17T09:00:01Z')
        straddling = dict(start='2026-11-16T09:00:01Z',end='2026-11-16T09:00:02Z')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            jr = root/'input'
            jr.mkdir()
            (jr/'1Cv8.lgf').write_bytes(DICTIONARY)
            (jr/'x.lgp').write_bytes(HEADER+event()+b',\n'+event('20261116120003','2'))
            state = root/'state'
            known = self.api.read_journal(state,jr,platform_version='8.3.27.1989',utc_offset='+03:00')['artifact_id']
            outside = self.api.list_events(state,known,window=distant)['coverage']
            gap = self.api.list_events(state,known,window=straddling)['coverage']
            for details in (outside,gap):
                self.assertEqual(details['status'],'no_recorded_timestamps_in_window')
                self.assertEqual(details['records_in_window'],0)
                self.assertFalse(details['can_establish_absence'])
            self.assertFalse(outside['span_intersects_window'])
            self.assertTrue(gap['span_intersects_window'])

            unknown = self.api.read_journal(state,jr,platform_version='8.3.27.1989')['artifact_id']
            page = self.api.list_events(state,unknown,window=distant)
            self.assertEqual(page['records'],[])
            self.assertEqual(page['coverage']['status'],'time_zone_unknown')
            self.assertIsNone(page['coverage']['records_in_window'])
            self.assertIsNone(page['coverage']['span_intersects_window'])
            self.assertEqual(page['coverage']['parsed_records'],2)

    def test_window_requires_two_ordered_explicit_instants_before_snapshot_read(self):
        start = '2026-11-16T09:00:00Z'
        for window in (dict(start=start),dict(start=start,end=start),
                       dict(start='2026-11-16T09:00:00',end=start),
                       dict(start='2026-11-16T08:59:00-00:00',end=start)):
            with self.subTest(window=window), patch.object(self.api,'_saved',side_effect=AssertionError('snapshot read')):
                with self.assertRaises(ValueError):
                    self.api.list_events(Path('.'),'0'*32,window=window)

    def test_unsupported_versions_lgd_links_and_record_budgets_fail_closed(self):
        with self.assertRaisesRegex(ValueError,'record exceeds'):
            self.api.parse_snapshot([('1Cv8.lgf',DICTIONARY),('x.lgp',HEADER+b'{'+b' '*262145+b'}')])
        with self.assertRaises(ValueError):self.api.parse_snapshot([('1Cv8.lgf',DICTIONARY),('x.lgp',HEADER+b'{'+b'a'*262145+b'}')])
        with self.assertRaises(ValueError):self.api.parse_snapshot([('1Cv8.lgf',HEADER+b'{'*40+b'}'*40)])
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            with self.assertRaises(ValueError):self.api.read_journal(root/'state',root,platform_version='8.3.26')
            (root/'1Cv8.lgd').write_bytes(b'SQLite format 3\x00')
            with self.assertRaisesRegex(ValueError,'LGD'):self.api.read_journal(root/'state',root,platform_version='8.3.27.1989')

if __name__=='__main__':unittest.main()
