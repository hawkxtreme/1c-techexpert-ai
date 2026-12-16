import importlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from urllib.parse import urlsplit


class KnowledgeTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.knowledge'), 'versioned knowledge catalogue is missing')
        self.api=importlib.import_module('src.techexpert.knowledge')

    def test_bundled_catalogue_is_ready_offline_and_links_have_provenance(self):
        library=self.api.load_library()
        self.assertGreaterEqual(len(library['cards']),12)
        self.assertTrue(library['revision'])
        ids={c['id'] for c in library['cards']}
        for card in library['cards']:
            self.assertLessEqual(set(card['related']),ids)
            self.assertIn(card['status'],('draft','reviewed','validated_in_lab','deprecated'))
            self.assertTrue(card['applicability'])
        result=self.api.search('очередь дисков')
        self.assertIn('KB-OS-DISK',[m['id'] for m in result['matches']])
        self.assertTrue(all(m['sources'] for m in self.api.search('индекс')['matches']))

    def test_case_environment_keeps_reported_versions_distinct_from_applicability(self):
        identifier = 'CASE-PROD-POSTING-COMPOSITE-FILTER'
        result = self.api.search(identifier, environment=dict(configuration_name='ERP',
                                  configuration_version='2.5.11', dbms_engine='postgresql'))
        row = result['matches'][0]
        self.assertEqual(row['id'], identifier)
        self.assertEqual(row['recorded_environment']['configuration_version'], '2.5.12.112')
        self.assertEqual(row['recorded_environment_comparison'],
                         dict(matches=['configuration_name', 'dbms_engine'], differs=['configuration_version']))
        self.assertEqual(row['applicability_check']['status'], 'no_indexed_constraints')
        card = self.api.get_card(identifier, expected_knowledge_digest=result['knowledge_digest'])
        self.assertEqual(card['recorded_environment'], row['recorded_environment'])
        base = self.api.get_card('PLAYBOOK-SLOW-FORM')
        self.assertNotIn('recorded_environment', base)

    def test_multiple_recorded_examples_report_comparisons_without_combining_values(self):
        from src.techexpert import terminal_library

        identifier = 'CASE-CKTP-384-003'
        context = dict(dbms_engine='sqlserver', dbms_version='17.4')
        result = self.api.search(identifier, environment=context, limit=1)
        row = result['matches'][0]
        self.assertEqual(row['id'], identifier)
        self.assertEqual(row['recorded_environment_comparisons'], [
            dict(example=1, matches=['dbms_engine'], differs=['dbms_version']),
            dict(example=2, matches=['dbms_version'], differs=['dbms_engine']),
        ])
        self.assertEqual(row['applicability_check']['status'], 'no_indexed_constraints')
        card = self.api.get_card(identifier, expected_knowledge_digest=result['knowledge_digest'])
        self.assertEqual(card['recorded_environments'], row['recorded_environments'])
        self.assertTrue(row['hypothesis_only'])

        self.assertEqual(terminal_library._matching_environments(card, 'recorded_environment', context), [])
        matching = terminal_library._matching_environments(
            card, 'recorded_environment', dict(dbms_engine='postgresql', dbms_version='17.4'))
        self.assertEqual(matching, [row['recorded_environments'][1]])


    def test_recording_form_search_recognizes_reported_delay_without_confirming_cause(self):
        article = 'KB-CLIENT-REFRESH'
        row = self.api.search(article, environment=dict(platform_version='8.3.27.1989', database_mode='server'))['matches'][0]
        self.assertEqual(row['recorded_environment'], dict(platform_version='8.3.27.2074', database_mode='server'))
        self.assertEqual(row['recorded_environment_comparison'], dict(matches=['database_mode'], differs=['platform_version']))
        self.assertEqual(row['applicability_check']['status'], 'no_indexed_constraints')
        for phrase in ('После записи документа форма висит',
                       'После сохранения накладной форма зависает',
                       'Записать и закрыть крутится',
                       'Готовность списка после записи',
                       'После записи список не обновляется',
                       'После сохранения в списке прежнее значение',
                       'Записал документ, но список не обновился',
                       'После проведения долго обновляется динамический список'):
            with self.subTest(phrase=phrase):
                match = self.api.search(phrase, limit=1)['matches'][0]
                self.assertEqual(match['id'], article)
                self.assertTrue(match['hypothesis_only'])
                self.assertTrue(any(signal['basis'] == 'two_reported_clues' for signal in match['matching']))

        for phrase, first in (('В журнале есть запись, но документ не изменился', 'KB-1C-JR-ROLLBACK'),
                              ('Медленно открывается карточка номенклатуры', 'PLAYBOOK-SLOW-FORM')):
            with self.subTest(phrase=phrase):
                self.assertEqual(self.api.search(phrase, limit=1)['matches'][0]['id'], first)

        negated = self.api.search('После записи документа форма не висит', limit=5)
        self.assertNotEqual(negated['matches'][0]['id'], article)
        self.assertFalse(any(signal['basis'] == 'two_reported_clues'
                             for match in negated['matches'] if match['id'] == article for signal in match['matching']))

    def test_erp_metadata_name_finds_examples_and_keeps_product_and_version_checks_separate(self):
        identifier = 'CASE-PROD-POSTING-COMPOSITE-FILTER'
        for name in ('УправлениеПредприятием', '1С:ERP Управление предприятием 2',
                     '1C:ERP 2 (Enterprise Resource Management)'):
            with self.subTest(name=name):
                result = self.api.search(identifier, environment=dict(configuration_name=name,
                                         configuration_version='2.5.27.70'), limit=1)
                comparison = result['matches'][0]['recorded_environment_comparison']
                self.assertEqual(comparison,
                                 dict(matches=['configuration_name'], differs=['configuration_version']))

        for name in ('1С:ERP. Управление холдингом', '1С:ERP WE'):
            with self.subTest(name=name):
                result = self.api.search(identifier, environment=dict(configuration_name=name), limit=1)
                comparison = result['matches'][0]['recorded_environment_comparison']
                self.assertEqual(comparison, dict(matches=[], differs=['configuration_name']))

        result = self.api.search('УправлениеПредприятием', limit=20)
        indexed = {row['id']: row for row in result['matches']}
        self.assertIn(identifier, indexed)
        self.assertIn(dict(kind='text', term='управлениепредприятием', field='configuration_name', basis='exact'),
                      indexed[identifier]['matching'])

    def test_sc01_search_uses_word_forms_and_explains_retrieval(self):
        from src.techexpert.capabilities import normalize_request

        result = self.api.search('Фоновым заданиям загрузки заказов требуется по 45 минут вместо пяти',
            environment=dict(database_mode='file', platform_version='8.3.27.1989'), excerpt_chars=0)
        candidates = {item['id']: item for item in result['matches']}
        self.assertIn('PLAYBOOK-SLOW-JOB', candidates)
        case = candidates['SC01-ORDER-LOAD']
        self.assertEqual(case['applicability_check']['status'], 'matches_reported_environment')
        self.assertTrue(any(match['basis'] == 'word_form' for match in case['matching']))
        self.assertEqual(case['excerpt'], '')
        self.assertFalse(case['diagnosis_for_current_case_established'])
        self.assertTrue(case['sources'])
        self.assertEqual(self.api.search('SDB')['matches'], [])
        self.assertEqual(self.api.search('SC01-ORDER-LOAD', environment=dict(database_mode='file'))['matches'][0]
                         ['applicability_check']['status'], 'environment_unknown')
        legacy = normalize_request(dict(schema_version=1, operation_key='previous-search', executor_id='test',
                            operation='knowledge.search', arguments=dict(query='очередь')))
        self.assertEqual(legacy['arguments'], dict(query='очередь', limit=5))

    def test_sc01_search_reports_observed_events_and_skips_server_only_cards(self):
        result = self.api.search('Замедление фонового задания PostgreSQL pg_stat_activity',
            events=['SDBL'], environment=dict(database_mode='file'), limit=1)
        self.assertTrue(result['matches'])
        skipped = {item['id']: item for item in result['excluded_matches']}
        self.assertEqual(skipped['KB-PG-VISIBILITY']['applicability_check']['status'], 'outside_recorded_scope')
        self.assertNotIn('excerpt', skipped['KB-PG-VISIBILITY'])
        self.assertTrue(any(m['kind'] == 'event' and m['term'] == 'SDBL' for m in result['matches'][0]['matching']))
        offset = result['next_offset']
        self.assertIsInstance(offset, int)
        second = self.api.search('Замедление фонового задания PostgreSQL pg_stat_activity',
            events=['SDBL'], environment=dict(database_mode='file'), limit=1, offset=offset,
            expected_knowledge_digest=result['knowledge_digest'])
        self.assertNotEqual(result['matches'][0]['id'], second['matches'][0]['id'])
        with self.assertRaisesRegex(ValueError, 'revision'):
            self.api.search('замедление', offset=1, expected_knowledge_digest='0'*64)

    def test_postgresql_cards_cover_verified_releases_with_matching_documentation(self):
        queries = {
            'KB-PG-VISIBILITY': 'PostgreSQL pg_stat_activity видимость запросов NULL',
            'KB-PG-HISTORY': 'PostgreSQL pg_stat_statements stats_reset история',
        }
        environment = dict(database_mode='server', dbms_engine='postgresql')
        for card_id, query in queries.items():
            for version in ('16.15', '16.16'):
                with self.subTest(card=card_id, version=version):
                    result = self.api.search(query, environment=dict(environment, dbms_version=version), limit=10)
                    selected = next(row for row in result['matches'] if row['id'] == card_id)
                    self.assertEqual(selected['applicability_check']['status'], 'matches_reported_environment')
                    self.assertTrue(selected['sources'])
                    for source in selected['sources']:
                        self.assertEqual(source['version'], '16')
                        self.assertTrue(urlsplit(source['url']).path.startswith('/docs/16/'))
            result = self.api.search(query, environment=dict(environment, dbms_version='17.0'), limit=10)
            excluded = next(row for row in result['excluded_matches'] if row['id'] == card_id)
            self.assertEqual(excluded['applicability_check']['status'], 'outside_recorded_scope')

    def test_sqlserver_method_scope_uses_reported_release_or_build(self):
        card_id = 'KB-MSSQL-QUERY-STORE'
        environment = dict(database_mode='server', dbms_engine='sqlserver')
        for version in ('2019', '2022', '15.0.4430.1', '16.0.4325.4'):
            with self.subTest(version=version):
                result = self.api.search(card_id, environment=dict(environment, dbms_version=version), limit=1)
                row = result['matches'][0]
                self.assertEqual(row['id'], card_id)
                self.assertEqual(row['applicability_constraints']['dbms_version'], ['2019', '2022'])
                self.assertEqual(row['applicability_check']['status'], 'matches_reported_environment')

        for version in ('14.0.3456.2', '17.0.1165.4', '16.16'):
            with self.subTest(version=version):
                result = self.api.search(card_id, environment=dict(environment, dbms_version=version), limit=1)
                self.assertFalse(any(row['id'] == card_id for row in result['matches']))
                row = next(row for row in result['excluded_matches'] if row['id'] == card_id)
                self.assertEqual(row['applicability_check']['status'], 'outside_recorded_scope')
                self.assertEqual(row['reasons'][0]['reported'], version)

        result = self.api.search(card_id, environment=dict(environment, dbms_version='unknown'), limit=1)
        self.assertEqual(result['matches'][0]['applicability_check']['unknown_dimensions'], ['dbms_version'])
        result = self.api.search(card_id, environment=dict(database_mode='server', dbms_version='16.0.4325.4'), limit=1)
        self.assertEqual(result['matches'][0]['applicability_check']['unknown_dimensions'],
                         ['dbms_engine', 'dbms_version'])

    def test_sqlserver_case_shows_original_version_without_narrowing_its_guidance(self):
        card_id = 'CASE-REMEDIAL-MSSQL-TEMP-SCOPE'
        environment = dict(database_mode='server', dbms_engine='sqlserver', dbms_version='2019',
                           platform_version='8.3.27.1989')
        result = self.api.search(card_id, environment=environment, limit=1)
        row = result['matches'][0]
        self.assertEqual(row['id'], card_id)
        self.assertEqual(row['recorded_environment']['dbms_version'], '2022')
        self.assertEqual(row['recorded_environment']['platform_version'], '8.3.27.1688')
        self.assertNotIn('dbms_version', row['applicability_constraints'])
        self.assertEqual(row['applicability_check']['status'], 'matches_reported_environment')
        self.assertEqual(row['recorded_environment_comparison']['differs'], ['dbms_version', 'platform_version'])

    def test_tj_event_cards_use_declared_events_and_link_their_claims(self):
        environment = dict(database_mode='file', platform_version='8.3.27.1989')
        result = self.api.search('Границы фонового задания и SDBL', events=['sesn'],
                                 environment=environment, card_type='tj_event', excerpt_chars=0)
        self.assertEqual([row['id'] for row in result['matches']], ['KB-TJ-SESN'])
        selected = result['matches'][0]
        self.assertEqual(selected['event_types'], ['SESN'])
        self.assertIn(dict(kind='event', term='SESN', field='event_types', basis='declared'), selected['matching'])
        self.assertEqual(selected['applicability_check']['status'], 'matches_reported_environment')
        self.assertTrue(selected['hypothesis_only'])
        self.assertFalse(selected['diagnosis_for_current_case_established'])
        card = self.api.get_card(selected['id'], expected_knowledge_digest=result['knowledge_digest'])
        self.assertEqual(card['knowledge_digest'], result['knowledge_digest'])
        self.assertEqual(card['status'], 'draft')
        sources = {item['id']:item for item in card['sources_metadata']}
        supporting = [source for row in card['claims'] if row['status']=='documented' for source in row['sources']]
        self.assertTrue(supporting)
        self.assertTrue(all(sources[source]['storage']=='url_only' and urlsplit(sources[source]['url']).fragment
                            for source in supporting))
        with self.assertRaisesRegex(ValueError, 'revision changed'):
            self.api.get_card(selected['id'], expected_knowledge_digest='0'*64)

    def test_bundled_sources_have_material_provenance(self):
        library = self.api.load_library()
        lab_sources = {
            'sc01-project-order-series': 'examples/sc01/order-load-probe/verification.json',
            'sc01-project-marked-events': 'examples/sc01/events.jsonl',
            'sc01-project-job-passport': 'tests/fixtures/job-lifecycle/passport.json',
            'sc01-project-tj-passport': 'tests/fixtures/native-tj/passport.json',
        }
        synthetic_revision = '17445f96e3e0b1f18c3a88c5b6cefdd5f4c28293'
        project = f'https://github.com/hawkxtreme/1c-techexpert-ai/blob/{synthetic_revision}'
        self.assertLessEqual(lab_sources.keys(), library['sources'].keys())
        for source in library['sources'].values():
            with self.subTest(source=source['id']):
                self.assertTrue(source['title'])
                self.assertIn('date', source)
                self.assertIn('version', source)
                lab_path = lab_sources.get(source['id'])
                self.assertEqual(source['material_type'], 'test_data' if lab_path else 'text')
                if lab_path:
                    self.assertEqual(source['version'], synthetic_revision)
                    self.assertEqual(source['url'], f'{project}/{lab_path}')
                self.assertEqual(source['storage'], 'url_only')
                self.assertTrue(source['rights_checked_at'])
                self.assertTrue(source['rights']['attribution'])
                self.assertEqual(source['rights']['status'], 'link_only')

    def test_material_records_keep_separate_rights_at_the_same_url(self):
        common = dict(title='Synthetic material', publisher='Author', date=None, version=None,
                      url='https://example.test/material', checked_at='2026-11-25', rights_checked_at='2026-11-25',
                      storage='url_only')
        text = dict(common, id='text', material_type='text',
                    rights=dict(status='link_only', basis='Reference only', attribution='Author', allowed_actions=['retain_source_url']))
        code = dict(common, id='code', material_type='code',
                    rights=dict(status='excluded', basis='Code permission unknown', attribution='Author', allowed_actions=[]))
        with tempfile.TemporaryDirectory() as temp:
            index = Path(temp) / 'index.json'
            document = dict(schema_version=2, revision='fixture', sources=[text, code], cards=[])
            index.write_text(json.dumps(document), encoding='utf-8')
            sources = self.api.load_library(index.parent)['sources']
            self.assertEqual(sources['text']['rights']['status'], 'link_only')
            self.assertEqual(sources['code']['rights']['status'], 'excluded')
            text['rights_checked_at'] = '2026-02-30'
            index.write_text(json.dumps(document), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'rights_checked_at'):
                self.api.load_library(index.parent)
            text['rights_checked_at'] = '2026-11-25'
            text['rights']['status'] = 'allowed_with_conditions'
            index.write_text(json.dumps(document), encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'conditions URL'):
                self.api.load_library(index.parent)

    def test_changed_catalogue_revision_includes_metadata_and_invalid_paths_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);(root/'card.md').write_text('original note',encoding='utf-8')
            document=dict(schema_version=1,revision='1',sources=[],cards=[dict(id='C',title='Card',path='../outside.md',
                status='reviewed',type='method',author='A',date='2026-11-16',revision=1,applicability='scope',
                related=[],sources=[],signs=[],steps=[],evidence_basis='authored methodology')])
            (root/'index.json').write_text(json.dumps(document),encoding='utf-8')
            with self.assertRaises(ValueError):self.api.load_library(root)


if __name__=='__main__':unittest.main()
