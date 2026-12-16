"""Case snapshots keep sources and credentials scoped to each exact named connection."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.techexpert import investigation_profiles, investigations, profile_catalogue, profile_setup, profiles, update_state
from src.techexpert.inputs import InputError
from src.techexpert.profile_resources import effective_profile


class InvestigationProfileTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name) / 'state'
        self.default = profiles.save_profile(self.state, self.profile('default', 'legacy'))
        self.case = investigations.create(self.state, {'task': 'Проверить обмен'})
        self.identifier = self.case['investigation_id']
        self.first = self.save_named('sender', 'orders_a')
        self.second = self.save_named('receiver', 'orders_b')

    @staticmethod
    def profile(host, database):
        return dict(schema_version=1, name='ERP', bases=[
            dict(id='erp', name='ERP', mode='server', connection=f'Srvr={host};Ref=erp'),
        ], sources=[
            dict(id='sql', type='sql', host='same-sql-server', path='', base_ids=['erp'],
                 settings=dict(engine='sqlserver', port=1433, databases={'erp': database},
                               credential_ref=f'env:TEST_{database.upper()}')),
        ])

    def save_named(self, host, database, *, connection_id='new', name='ERP'):
        selected = profile_setup.inspect(self.state, connection_id=connection_id)
        preview = profile_setup.preview(self.state, dict(selection=selected['selection'],
                                        edit=dict(view=dict(self.profile(host, database), name=name))))
        saved = profile_setup.apply(self.state, preview['plan'], expected_sha256=preview['plan_sha256'])
        return {key: saved[key] for key in ('space_id', 'connection_id', 'executor', 'profile_revision',
                                          'profile_sha256')}

    def review(self, references=None, revision=None):
        return investigation_profiles.preview(self.state, dict(investigation_id=self.identifier,
            expected_revision=self.case['revision'] if revision is None else revision,
            references=[self.first, self.second] if references is None else references))

    def apply(self, review):
        return investigation_profiles.apply(self.state, review['plan'], expected_sha256=review['plan_sha256'])

    def test_named_bind_keeps_same_ids_independent_and_replays_after_other_case_updates(self):
        review = self.review()
        self.assertEqual(review['base_count'], 2)
        self.assertEqual(investigations.load(self.state, self.identifier), self.case)
        outcome = self.apply(review)
        report = investigations.load(self.state, self.identifier)
        self.assertEqual(report['schema_version'], 3)
        self.assertEqual(report['revision'], 2)
        self.assertNotEqual(report['profile_snapshot'], self.default)
        self.assertEqual(report['profile_connections']['members'], outcome['connections'])
        view = effective_profile(report['profile_snapshot'])
        for member, source, original_database in zip(outcome['connections'], view['sources'], ('orders_a', 'orders_b')):
            self.assertEqual(source['id'], member['sources']['sql'])
            self.assertEqual(source['base_ids'], [member['bases']['erp']])
            self.assertEqual(source['settings']['databases'], {member['bases']['erp']: original_database})
            self.assertEqual(source['settings']['credential_ref'], f'env:TEST_{original_database.upper()}')
        self.assertEqual(len({source['id'] for source in view['sources']}), 2)
        self.assertEqual(profiles.load_profile(self.state), self.default)
        self.assertEqual(investigations.load(self.state, self.identifier, revision=1), self.case)
        fresh = self.save_named('sender', 'orders_a', connection_id=self.first['connection_id'], name='ERP revised')
        self.assertGreater(fresh['profile_revision'], self.first['profile_revision'])
        self.assertEqual(profile_catalogue.resolve(self.state, self.first)['name'], 'ERP')
        advanced = investigations.revise(self.state, self.identifier, {'episode': {'description': 'Уточнение эпизода'}},
                                         expected_revision=2)
        self.assertEqual(advanced['profile_connections'], report['profile_connections'])
        self.assertEqual(self.apply(review), dict(outcome, replayed=True))
        self.assertEqual(investigations.source_context(self.state, self.identifier)['named_connections'],
                         outcome['connections'])
        self.assertEqual(update_state.inspect_state(self.state)['schemata']['investigations'], [2, 3])

    def test_adding_a_connection_keeps_an_existing_profile_and_its_measurement_sources(self):
        plan = dict(operations=['Запись заказа'], sources=['sql'], metrics=[],
                    duration_seconds=10, max_bytes=8192, responsible='Оператор',
                    rollback='Остановить', verification='Сверить ожидания', status='proposed',
                    chart_thresholds=[dict(source_id='sql', base_id='erp', metric='sql_wait_seconds', limit=2)])
        before = investigations.revise(self.state, self.identifier, {'observation_plan': plan}, expected_revision=1)
        catalogue = profile_catalogue.listing(self.state)
        checked = investigation_profiles.preview(self.state, dict(investigation_id=self.identifier,
            expected_revision=before['revision'], references=[self.second], keep_current_profile=True))
        self.assertEqual(checked['base_count'], 2)
        self.assertEqual(profile_catalogue.listing(self.state), catalogue)
        self.assertEqual(investigations.load(self.state, self.identifier), before)

        with patch.object(investigations, '_revise', side_effect=OSError('interrupted after catalogue save')):
            with self.assertRaisesRegex(OSError, 'interrupted'):
                self.apply(checked)
        self.assertEqual(investigations.load(self.state, self.identifier), before)
        outcome = self.apply(checked)
        saved = investigations.load(self.state, self.identifier)
        retained, new = outcome['connections']
        self.assertEqual(new['reference'], self.second)
        self.assertEqual(len(profile_catalogue.listing(self.state)['connections']), 3)
        view = effective_profile(saved['profile_snapshot'])
        self.assertEqual([row['settings']['databases'] for row in view['sources']], [
            {retained['bases']['erp']: 'legacy'}, {new['bases']['erp']: 'orders_b'}])
        self.assertEqual(saved['observation_plan']['sources'], [retained['sources']['sql']])
        self.assertEqual(saved['observation_plan']['chart_thresholds'], [
            dict(source_id=retained['sources']['sql'], base_id=retained['bases']['erp'], metric='sql_wait_seconds', limit=2)])
        self.assertEqual(investigations.load(self.state, self.identifier, revision=before['revision']), before)
        self.assertEqual(self.apply(checked), dict(outcome, replayed=True))
        self.assertEqual(profiles.load_profile(self.state), self.default)

    def test_duplicate_foreign_stale_and_changed_plans_leave_the_case_untouched(self):
        for wrong in ([self.first, self.first], [dict(self.first, executor='foreign')], [dict(self.first, space_id='0'*32)]):
            with self.assertRaises(InputError):
                self.review(wrong)
        with self.assertRaises(profiles.ProfileRevisionConflict):
            self.review(revision=2)
        review = self.review()
        with self.assertRaises(InputError):
            investigation_profiles.apply(self.state, review['plan'], expected_sha256='0'*64)
        self.assertEqual(investigations.load(self.state, self.identifier), self.case)
        self.assertEqual(profiles.load_profile(self.state), self.default)
