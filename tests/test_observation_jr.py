"""Calibration-free native registration journal observation."""

from datetime import datetime
from hashlib import sha256
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import investigations, observation_jr, observation_monitor, operation_state, profiles
from src.techexpert.inputs import InputError
from test_native_jr import DICTIONARY, HEADER, event


class JournalObservationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / 'state'
        self.part = self.root / '20261116000000.lgp'
        self.dictionary = self.root / '1Cv8.lgf'
        profiles.save_profile(self.state, dict(schema_version=1, name='Journal', bases=[
            dict(id='ib', name='Journal base', mode='unknown', connection='')], sources=[
            dict(id='jr', type='jr', path=str(self.root), host='', base_ids=['ib'],
                 settings=dict(platform_version='8.3.27.2074', utc_offset='+03:00'))]))
        case_id = investigations.create(self.state, dict(task='Проверить событие ЖР'))['investigation_id']
        plan = dict(operations=['Событие ЖР'], sources=['jr'], metrics=[], status='proposed',
                    responsible='Оператор', rollback='Завершить сбор', verification='Сопоставить события',
                    start='2026-11-16T11:59:45+03:00', end='2026-11-16T12:00:45+03:00',
                    duration_seconds=60, max_bytes=32 * 1024**2)
        investigations.revise(self.state, case_id, dict(observation_plan=plan), expected_revision=1)
        self.request = dict(investigation_id=case_id, expected_revision=2, before_seconds=10, after_seconds=10,
                            step_seconds=1, trigger=dict(source_id='jr', base_id='ib', member=self.part.name,
                            event='_$Job$_.Start', property=dict(name='session', equals='2')))

    def preview(self):
        return observation_monitor.preview(self.state, self.request)

    def test_passive_scope_and_verified_dictionary(self):
        with patch('src.techexpert.tj_capture.read_appended', side_effect=AssertionError('connected during preview')):
            reviewed = self.preview()
        self.assertFalse(reviewed['connected'])
        self.assertEqual(reviewed['plan']['max_bytes'], 32 * 1024**2)
        self.dictionary.write_bytes(DICTIONARY)
        raw = event(comment='"a short example"')
        self.part.write_bytes(HEADER + raw)
        sample = observation_monitor.snapshot(self.state, reviewed['plan'], expected_sha256=reviewed['plan_sha256'])
        self.assertEqual(len(sample['observations']), 1)
        row = sample['observations'][0]
        self.assertEqual(row['sha256'], sha256(raw).hexdigest())
        self.assertEqual(row['dictionary_sha256'], sha256(DICTIONARY).hexdigest())
        self.assertEqual((row['precision_seconds'], row['byte_start']), (1, len(HEADER)))
        for invalid in (dict(member='../20261116000000.lgp'), dict(property=dict(name='comment', equals='x'))):
            with self.subTest(invalid=invalid), self.assertRaises(InputError):
                observation_monitor.preview(self.state, dict(self.request, trigger=dict(self.request['trigger'], **invalid)))

    def test_resumes_after_separator_and_inside_utf8_quoted_text(self):
        plan = self.preview()['plan']
        target = dict(path=plan['path'], reader=plan['reader'])
        self.dictionary.write_bytes(DICTIONARY)
        raw = event(kind='1', comment='"строка,{{x}}'+chr(13)+chr(10)+'текст ""пример"""')
        marker = 'т'.encode()
        split = raw.index(marker) + 1
        self.part.write_bytes(HEADER + event(kind='2') + bytes((44, 13, 10)))
        cursor, first = observation_jr.sample(plan, target, None, 16384)
        self.assertEqual(len(first['records']), 1)
        self.assertFalse(cursor['need_separator'])
        with self.part.open('ab') as stream:
            stream.write(raw[:split])
        cursor, partial = observation_jr.sample(plan, target, cursor, 16384)
        self.assertEqual(partial['records'], [])
        self.assertEqual(partial['pending_frame_bytes'], split)
        checkpoint = self.root / 'checkpoint.json'
        operation_state.write(checkpoint, cursor)
        with self.part.open('ab') as stream:
            stream.write(raw[split:])
        cursor, resumed = observation_jr.sample(plan, target, operation_state.read(checkpoint), 16384)
        self.assertEqual(len(resumed['records']), 1)
        self.assertEqual(resumed['records'][0]['record_sha256'], sha256(raw).hexdigest())
        self.assertTrue(resumed['records'][0]['matched'])
        self.assertEqual(resumed['records'][0]['byte_start'], len(HEADER) + len(event(kind='2')) + 3)
        _, repeated = observation_jr.sample(plan, target, cursor, 16384)
        self.assertEqual(repeated['records'], [])

    def test_dictionary_mismatch_and_hidden_gap_block_false_event(self):
        plan = self.preview()['plan']
        target = dict(path=plan['path'], reader=plan['reader'])
        self.part.write_bytes(HEADER + event())
        self.dictionary.write_bytes(DICTIONARY.replace(b'aaaaaaaa-bbbb', b'00000000-bbbb'))
        _, sample = observation_jr.sample(plan, target, None, 16384)
        self.assertEqual(sample['records'], [])
        self.assertIn('jr_dictionary_identity_unverified', sample['limitations'])

    def test_live_directory_metadata_churn_does_not_stop_rotation_search(self):
        plan = dict(self.preview()['plan'], follow_parts=True)
        target = dict(path=plan['path'], reader=plan['reader'])
        successor = self.part.with_name('20261116120000.lgp')
        successor.touch()
        original = os.scandir
        def active_writer(directory):
            self.part.with_name('unrelated-sidecar.lgx').touch()
            return original(directory)
        with patch('src.techexpert.observation_capture.os.scandir', side_effect=active_writer):
            following = observation_jr.next_part(plan, target, datetime.fromisoformat('2026-11-16T12:00:01+03:00'))
        self.assertEqual(Path(following['path']), successor)

    def test_rotation_stays_inside_selected_folder_and_window(self):
        plan = dict(self.preview()['plan'], follow_parts=True)
        target = dict(path=plan['path'], reader=plan['reader'])
        newest = self.part.with_name('20261116120000.lgp')
        newest.touch()
        self.part.with_name('20261116120001.lgx').touch()
        self.part.with_name('20261117000000.lgp').touch()
        observed = observation_jr.next_part(plan, target, datetime.fromisoformat('2026-11-16T12:00:01+03:00'))
        self.assertEqual(Path(observed['path']), newest)
        self.assertIsNone(observation_jr.next_part(plan, observed, datetime.fromisoformat('2026-11-17T12:00:00+03:00')))
