"""Client timings, counters and phase evidence are deliberately distinct."""
import importlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from src.techexpert.inputs import InputError


def document(origin='testpilot'):
    return dict(schema_version=1,origin=origin,driver_version='1.9.2' if origin=='testpilot' else None,
        started_at='2026-11-18T09:00:00+03:00',finished_at='2026-11-18T09:00:04+03:00',
        session=dict(id='cefc6571',platform_build='8.3.27.1989',client_type='thin',database_mode='file'),
        before=dict(at='2026-11-18T09:00:01+03:00',form_name=None,caption=None,counters={'Вызовы':13,'Длительность':.0375}),
        after=dict(at='2026-11-18T09:00:03+03:00',form_name='Документ.Sales.ФормаСписка',caption='Sales',
                   counters={'Вызовы':23,'Длительность':.0437}),
        action=dict(label='Open sales list',started_at='2026-11-18T09:00:02+03:00',
                    status='returned_ok' if origin=='testpilot' else 'reported',
                    returned_ns=135_000_000 if origin=='testpilot' else None,
                    ready_criterion='Документ.Sales.ФормаСписка' if origin=='testpilot' else 'Operator saw the form',
                    ready=dict(at='2026-11-18T09:00:02.228+03:00',elapsed_ns=228_000_000 if origin=='testpilot' else None,
                               form_name='Документ.Sales.ФормаСписка')),
        issues=[])


def form_episode():
    trace=document()
    trace['schema_version']=2
    trace['action'].update(label='Write the selected document',ready=None)
    trace['form_observation']=dict(
        baseline=dict(at='2026-11-18T09:00:01+03:00',status='observed',settings_sha256='a'*64,items=[
            dict(slot='f1',form_name='Документ.Sales.Форма.Документ'),
            dict(slot='f2',form_name='Документ.Sales.Форма.Список')]),
        selection=['f1','f2'],
        ready=[
            dict(slot='f1',at='2026-11-18T09:00:02.400+03:00',elapsed_ns=400_000_000,predicate='expected_state'),
            dict(slot='f2',at='2026-11-18T09:00:02.900+03:00',elapsed_ns=900_000_000,predicate='readable'),
        ])
    return trace


class ClientEpisodeTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.client_episode'),'Client evidence import is missing')
        self.api=importlib.import_module('src.techexpert.client_episode')

    def test_reports_tool_return_ready_and_counter_delta_as_different_observations(self):
        report=self.api.summarize(document(),basis='approved_live_capture')
        self.assertEqual(report['status'],'observed')
        self.assertEqual(report['timestamps']['started_at'],'2026-11-18T06:00:00+00:00')
        self.assertEqual(report['durations_seconds'],dict(tool_response=.135,observed_ready=.228,reported_wall_clock=None,
            application_write=None,refresh=None))
        counters={r['counter']:r for r in report['cumulative_indicators']}
        self.assertEqual(counters['Вызовы']['delta'],10)
        self.assertIsNone(counters['Длительность']['unit'])
        self.assertIsNone(report['cause'])
        self.assertTrue(report['requires_ai_interpretation'])

    def test_incomplete_action_preserves_counter_snapshots_without_claiming_readiness(self):
        trace=document()
        trace['action'].update(status='outcome_unknown',returned_ns=None,ready=None)
        trace['after']=None
        report=self.api.summarize(trace,basis='approved_live_capture')
        self.assertEqual(report['status'],'partial')
        self.assertIsNone(report['durations_seconds']['observed_ready'])
        self.assertEqual(report['cumulative_indicators'][0]['status'],'missing_snapshot_or_counter')

    def test_decreased_indicators_and_missing_keys_are_not_counted_as_zero(self):
        trace=document()
        trace['after']['counters']={'Вызовы':1,'Отправлено':100}
        report=self.api.summarize(trace,basis='provided_trace')
        counters={r['counter']:r for r in report['cumulative_indicators']}
        self.assertIsNone(counters['Вызовы']['delta'])
        self.assertEqual(counters['Вызовы']['status'],'decreased_or_reset')
        self.assertIsNone(counters['Отправлено']['delta'])

    def test_manual_markers_are_reported_and_supported_without_testpilot(self):
        result=self.api.summarize(document('manual'),basis='provided_trace')
        self.assertIsNone(result['durations_seconds']['observed_ready'])
        self.assertAlmostEqual(result['durations_seconds']['reported_wall_clock'],.228)
        self.assertEqual(result['ready_basis'],'operator_reported_marker')
        self.assertEqual(result['session_identity_basis'],'provided_trace')

    def test_rejects_fabricated_or_misaligned_readiness_and_unsupported_data(self):
        for change in (
            lambda d:d['action']['ready'].update(form_name='OtherForm'),
            lambda d:d['action']['ready'].update(elapsed_ns=10_000_000),
            lambda d:d['action']['ready'].update(at='2026-11-18T08:59:00Z'),
            lambda d:d['action'].update(status='outcome_unknown',returned_ns=None),
            lambda d:d['after']['counters'].update(unavailable=float('inf')),
            lambda d:d['after']['counters'].update(unavailable=True),
            lambda d:d['before'].update(at='2026-11-18T09:00:01-00:00'),
            lambda d:d['session'].update(password='unapproved-field'),
            lambda d:d.update(driver_version='not-tested'),
        ):
            doc=document();change(doc)
            with self.subTest(doc=doc),self.assertRaises(InputError):self.api.summarize(doc,basis='provided_trace')

    def test_saved_list_works_with_legacy_manual_episodes_without_an_observation_index(self):
        from src.techexpert import portal_client_measurements, portal_observation

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            source = root / 'selected-client-episode.json'
            manual = document('manual')
            source.write_text(json.dumps(manual), encoding='utf-8')
            report = self.api.import_episode(state, source)
            passive = document()
            passive['action'] = None
            source.write_text(json.dumps(passive), encoding='utf-8')
            self.api.import_episode(state, source)
            source.unlink()

            listing = portal_observation.saved_measurements(state, None)
            self.assertEqual(listing['unavailable'], 0)
            self.assertIsNone(listing['before'])
            row, = listing['rows']
            self.assertEqual(row['reference']['artifact_id'], report['artifact_id'])
            self.assertEqual(row['timing'], {'basis':'reported_wall_clock', 'seconds':.228})
            self.assertIsNone(row['ready_seconds'])
            details = portal_client_measurements.read(state, row['reference'])
            self.assertEqual(details['origin'], 'manual')
            self.assertEqual(details['status'], 'observed')
            self.assertEqual(details['durations_seconds']['reported_wall_clock'], .228)
            self.assertIsNone(details['durations_seconds']['tool_response'])
            self.assertEqual(details['forms'], [])

    def test_saved_list_keeps_failed_navigation_and_excludes_passive_checks(self):
        from unittest.mock import patch

        from src.techexpert import portal_client_measurements, portal_observation, testpilot_capture

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            options = dict(endpoint=dict(port=62353, pid=170471, lifetime='134131874954012300'),
                           python=str(root / 'python.exe'), database_mode='file',
                           platform_build='8.3.27.2074')
            navigation = dict(link='e1cib/list/Документ.SC01Order',
                              ready_form='Документ.SC01Order.Форма.ФормаСписка')
            missing = (None, 'endpoint_unavailable_or_changed', False, False)
            with patch.object(testpilot_capture, '_capture', return_value=missing):
                testpilot_capture.observe(state, **options)
                attempted = testpilot_capture.observe(state, navigation=navigation, **options)
            with patch.object(testpilot_capture, '_capture', return_value=(None, 'cancelled', True, True)):
                interrupted = testpilot_capture.observe(state, navigation=navigation, **options)

            listing = portal_observation.saved_measurements(state, None)
            self.assertEqual(listing['unavailable'], 0)
            rows = {row['reference']['artifact_id']: row for row in listing['rows']}
            self.assertEqual(set(rows), {attempted['artifact_id'], interrupted['artifact_id']})
            failed = rows[attempted['artifact_id']]
            self.assertEqual(failed['title'], 'Открытие списка · Документ.SC01Order')
            self.assertEqual(failed['status'], 'unavailable')
            details = portal_client_measurements.read(state, failed['reference'])
            self.assertFalse(details['action_recorded'])
            self.assertIn('TestClient', details['reason'])
            self.assertTrue(all(value is None for value in details['durations_seconds'].values()))
            self.assertEqual(details['forms'], [])
            stopped = portal_client_measurements.read(state, rows[interrupted['artifact_id']]['reference'])
            self.assertEqual(stopped['status'], 'cancelled')
            self.assertIn('могло выполниться', stopped['reason'])

    def test_saved_testpilot_navigation_is_searchable_without_changing_original_labels(self):
        from src.techexpert import portal_client_measurements, portal_observation

        metadata = 'Справочник.Номенклатура'
        list_form = metadata + '.Форма.ФормаСписка'
        card_form = metadata + '.Форма.ФормаЭлемента'
        link = 'e1cib/list/' + metadata
        row = 'Open current row in ' + list_form + ', table Товары'
        samples = [
            ('testpilot', link, None, list_form, 'list', 'Открытие списка · Номенклатура'),
            ('testpilot', row, list_form, card_form, 'card', 'Открытие карточки · Номенклатура'),
            ('testpilot', row, list_form, list_form, None, None),
            ('testpilot', row, None, card_form, None, None),
            ('testpilot', link, None, 'Документ.Заказ.ФормаСписка', None, None),
            ('testpilot', 'Сохранить документ', None, card_form, None, None),
            ('manual', link, None, list_form, None, None),
        ]
        for origin, original, before, ready, kind, title in samples:
            with self.subTest(origin=origin, original=original, before=before, ready=ready), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                trace = document(origin)
                trace['before']['form_name'] = before
                trace['after']['form_name'] = ready
                trace['action'].update(label=original, ready_criterion=ready)
                trace['action']['ready']['form_name'] = ready
                source = root / 'selected.json'
                source.write_text(json.dumps(trace, ensure_ascii=False), encoding='utf-8')
                self.api.import_episode(root / 'state', source)
                listing = portal_observation.saved_measurements(root / 'state', None)
                record, = listing['rows']
                detail = portal_client_measurements.read(root / 'state', record['reference'])
                self.assertEqual(listing['unavailable'], 0)
                for view in (record, detail):
                    self.assertEqual(view['title'], original)
                    self.assertEqual(view.get('display_title'), title)
                    self.assertEqual(view.get('navigation_kind'), kind)
                self.assertEqual(record['ready_seconds'], detail['durations_seconds']['observed_ready'])

    def test_import_binds_original_bytes_to_private_artifact(self):
        from src.techexpert.artifacts import load_artifact,artifact_folder
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);source=root/'episode.json'
            raw=json.dumps(document('manual'),ensure_ascii=False).encode('utf-8')
            source.write_bytes(raw)
            report=self.api.import_episode(root/'state',source)
            self.assertEqual(report['kind'],'client_ui')
            source.unlink()
            self.assertEqual(load_artifact(root/'state',report['artifact_id']),report)
            folder=artifact_folder(root/'state',report['artifact_id'])
            self.assertEqual((folder/'sources/s1.bin').read_bytes(),raw)
            self.assertEqual(report['result']['session_identity_basis'],'provided_trace')

    def test_form_probes_measure_selected_readiness_without_assigning_refresh_time(self):
        trace=form_episode()
        report=self.api.summarize(trace,basis='provided_trace')
        self.assertEqual(report['profile'],'client-episode-v2')
        self.assertEqual(report['status'],'observed')
        self.assertEqual(report['durations_seconds']['selected_forms_ready'],.9)
        self.assertEqual(report['durations_seconds']['tool_response'],.135)
        self.assertIsNone(report['durations_seconds']['refresh'])
        self.assertIsNone(report['durations_seconds']['application_write'])
        self.assertEqual(report['form_observation']['missing'],[])
        self.assertEqual(report['form_observation']['ready'][0]['predicate'],'expected_state')
        trace['form_observation']['ready'].pop()
        report=self.api.summarize(trace,basis='provided_trace')
        self.assertEqual(report['status'],'partial')
        self.assertEqual(report['form_observation']['missing'],['f2'])
        self.assertIsNone(report['durations_seconds']['selected_forms_ready'])

    def test_saved_list_uses_all_selected_forms_and_keeps_incomplete_readiness_unknown(self):
        from src.techexpert import portal_observation

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trace = form_episode()
            path = root / 'forms.json'
            path.write_text(json.dumps(trace), encoding='utf-8')
            complete = self.api.import_episode(root / 'state', path)
            trace['form_observation']['ready'].pop()
            path.write_text(json.dumps(trace), encoding='utf-8')
            partial = self.api.import_episode(root / 'state', path)
            rows = {r['reference']['artifact_id']: r for r in portal_observation.saved_measurements(root / 'state', None)['rows']}
            self.assertEqual(rows[complete['artifact_id']]['timing'], {'basis': 'selected_forms_ready', 'seconds': .9})
            self.assertIsNone(rows[partial['artifact_id']]['timing'])
            self.assertEqual(rows[partial['artifact_id']]['status'], 'partial')

    def test_form_probes_require_the_same_selected_slots_and_post_response_sequence(self):
        for change in (
            lambda data: data['baseline'].update(at='2026-11-18T09:00:03+03:00'),
            lambda data: data['selection'].append('f3'),
            lambda data: data['ready'][1].update(slot='f1'),
            lambda data: data['ready'][0].update(elapsed_ns=1),
            lambda data: data['ready'][1].update(at=data['baseline']['at']),
            lambda data: data['ready'][0].update(predicate='refresh_cause'),
        ):
            trace=form_episode()
            change(trace['form_observation'])
            with self.subTest(change=change),self.assertRaises(InputError):
                self.api.summarize(trace,basis='provided_trace')


if __name__=='__main__':unittest.main()
