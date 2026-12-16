import json
import re
import unittest
from pathlib import Path

from src.techexpert import knowledge
from src.techexpert import mcp_observation

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / 'src/techexpert/assets/init.html'


class PortalAcceptance(unittest.TestCase):
    def _restore_edition_before_result_checks(self, index, cards):
        # Only the previous metadata fields and body hashes needed to verify the historical edition.
        saved = json.loads((ROOT / 'tests/fixtures/knowledge-results-2026-12-12-3.json').read_bytes())
        self.assertEqual(len(saved), 26)
        indexed = {card['id']: card for card in index['cards']}
        loaded = {card['id']: card for card in cards}
        hashes = {key: card['content_sha256'] for key, card in loaded.items()}
        for key, previous in saved.items():
            with self.subTest(article=key):
                card = indexed[key]
                self.assertEqual((card['revision'], card['date'], card['status']),
                                 (previous['revision'] + 1, '2026-12-12', 'draft'))
                self.assertNotEqual(hashes[key], previous['content_sha256'])
                check = card['steps'].pop()
                self.assertEqual(loaded[key]['steps'][-1], check)
                self.assertIn(check, loaded[key]['body'])
                hashes[key] = previous.pop('content_sha256')
                card.update(previous)
        index['revision'] = 'employee-operations-2026.12.12.3'
        members = [dict(id=card['id'], content_sha256=hashes[card['id']]) for card in cards]
        self.assertEqual(knowledge.digest(dict(index=index, cards=members)),
                         '84758981849d32d9f8be9bd818a2442007d59bc55f46c090ee10da0204aef861')
        return members

    def _restore_edition_before_remaining_reviews(self, index, cards):
        self.assertEqual(index['revision'], 'employee-operations-2026.12.15.4')
        earlier_reviews = {'KB-APDEX', 'KB-JR-READINESS', 'KB-RAS-IDENTITY'}
        new_claims = {'SC01-ORDER-LOAD', 'SC01-TIME', 'SC01-NATIVE-TJ', 'SC01-LIFECYCLE',
                      'KB-1C-QUERY-BATCH'}
        new_sources = {'sc01-project-order-series', 'sc01-project-marked-events', 'sc01-project-job-passport',
                       'sc01-project-tj-passport', 'linux-cfs-bwc-618', '1c-extension-session-start'}
        revised = [card for card in index['cards']
                   if 'editorial_review' in card and card['id'] not in earlier_reviews]
        self.assertEqual(len(revised), 13)
        for card in revised:
            with self.subTest(article=card['id']):
                review = card.pop('editorial_review')
                self.assertEqual(set(review['claims']), {item['id'] for item in card['claims']})
                if card['id'] in new_claims:
                    card.pop('claims')
                for item in card.get('claims', []):
                    item['sources'] = [source for source in item['sources'] if source not in new_sources]
                    if item['id'] == 'quota' and card['id'] == 'KB-OS-SCOPE':
                        item['text'] = (
                            'Несколько потоков могут потратить квоту CPU раньше окончания периода. Число затронутых '
                            'периодов определяется по приращениям cpu.stat.'
                        )
                card['sources'] = [source for source in card['sources'] if source not in new_sources]
                card['revision'] -= 1
                if card['id'] == 'SC01-NATIVE-TJ':
                    card['evidence_basis'] = (
                        'Локальная проверка охватила 1096 записей из пяти файлов, в том числе 162 многострочные. '
                        'В tests/fixtures/native-tj/passport.json описаны обезличенные фрагменты. Сохранённые '
                        'байты позволяют проверить разбор, но границы снимка ограничивают вывод о событиях вне '
                        'него.'
                    )
        os_scope = next(card for card in cards if card['id'] == 'KB-OS-SCOPE')
        self.assertIn('исчерпанной квоты предка', os_scope['body'])
        index['sources'] = [entry for entry in index['sources'] if entry['id'] not in new_sources]
        index['revision'] = 'employee-operations-2026.12.15.3'
        hashes = {
            'KB-OS-SCOPE': '7eb6c9569f61673e1d447fbc218f38712cbb41f8d866c4b84803cfd97a93692e',
            'KB-SESSION-EXTENSION-STATE': '45780897a3dddfbc23cb40bfc69befa17bb0bb2266d9e7501cba2546fcd8d9b9',
            'SC01-NATIVE-TJ': '757c59cea835cff1cf4ae94d821435d99ca9c6bcfb45ffb8e8efada51d4855fd',
        }
        restored = [dict(card, content_sha256=hashes[card['id']]) if card['id'] in hashes else card
                    for card in cards]
        members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in restored]
        self.assertEqual(knowledge.digest(dict(index=index, cards=members)), 'f953458b831fd894be83eb7bd55b3d67aad007599771712cc580904cfaf80255')
        return restored

    def _restore_edition_before_apdex_abort_rules_and_reviews(self, index, cards):
        self.assertEqual(index['revision'], 'employee-operations-2026.12.15.3')
        current = next(card for card in cards if card['id'] == 'KB-APDEX')
        self.assertIn('которое отменил сам пользователь', current['body'])
        self.assertIn('success=false', current['body'])
        card = next(card for card in index['cards'] if card['id'] == current['id'])
        self.assertEqual((card['revision'], card['status']), (3, 'validated_in_lab'))
        review = card.pop('editorial_review')
        self.assertEqual(review['reviewer'], 'Codex')
        self.assertEqual(set(review['claims']), {'thresholds', 'abort-causes'})
        self.assertEqual({claim['id'] for claim in card.pop('claims')}, set(review['claims']))
        card['steps'][1] = (
            'Посчитайте успешные операции до T включительно и свыше T до 4T включительно. '
            'Быстрый отказ учитывайте среди неудовлетворительных по правилам расчёта проекта.')
        self.assertIn('success', card['steps'].pop(2))
        card['evidence_basis'] = (
            'Спецификация Apdex Alliance от 22.09.2005 задаёт границы, формулу и правила представления малой выборки. '
            'В tests/test_apdex.py отдельно проверяются расчёт проекта, обработка ошибок, повторные идентификаторы и пропуски измерений.')
        card['revision'] = 2
        for key in ('KB-JR-READINESS', 'KB-RAS-IDENTITY'):
            revised = next(item for item in index['cards'] if item['id'] == key)
            self.assertEqual((revised['revision'], revised['status']), (5, 'validated_in_lab'))
            review = revised.pop('editorial_review')
            self.assertEqual(review['reviewer'], 'Codex')
            self.assertEqual(set(review['claims']), {claim['id'] for claim in revised['claims']})
            revised['revision'] = 4
        index['revision'] = 'employee-operations-2026.12.15.2'
        original_body = 'a7ade0aa4d1b4113e839efdf1a3b3c66b86745d401f3e9e0d5d70f12953392db'
        rolled = [dict(item, content_sha256=original_body) if item['id'] == card['id'] else item
                  for item in cards]
        members = [dict(id=item['id'], content_sha256=item['content_sha256']) for item in rolled]
        self.assertEqual(knowledge.digest(dict(index=index, cards=members)),
                         '2f9257bc694118a0beeef87bf67ca5d66881172655373c8c2fa216cb1514a57d')
        return rolled

    def _restore_edition_before_posting_and_lock_environments(self, index, cards):
        self.assertEqual(index['revision'], 'employee-operations-2026.12.15.2')
        historical = (
            ('KB-1C-MANAGED-LOCK', 2, '2026-11-30'),
            ('KB-MSSQL-BLOCKING', 4, '2026-12-13'),
            ('KB-PG-TRANSACTION-ABORT', 2, '2026-11-30'),
            ('KB-DBOPS-PG-FASTTRUNCATE', 1, '2026-11-30'),
            ('KB-DBOPS-PG-TEMPORARY-STATISTICS', 1, '2026-11-30'),
            ('CASE-OBS-POSTING-PAUSE', 2, '2026-12-13'),
            ('KB-MECHANISM-MIXED-WAITS', 1, '2026-12-13'),
            ('KB-VERSION-ERP-PAUSE', 1, '2026-12-13'),
        )
        indexed = {card['id']: card for card in index['cards']}
        for key, revision, date in historical:
            card = indexed[key]
            self.assertEqual((card['revision'], card['status']), (revision + 1, 'draft'))
            self.assertTrue(knowledge.recorded_environments(card))
            card.pop('recorded_environment', None)
            card.pop('recorded_environments', None)
            card.update(revision=revision, date=date)
        indexed['KB-VERSION-ERP-PAUSE']['recorded_environment'] = dict(
            configuration_name='1С:ERP', configuration_version='2.5.6.291',
            dbms_engine='sqlserver', dbms_version='2019')
        body_hashes = {
            'KB-1C-MANAGED-LOCK': '74ba84e091d107199381b1c37110141c2a0fb681db86bf0fd12eed94992acd5a',
            'KB-PG-TRANSACTION-ABORT': '6e91f5396540e6282b75fbbe0df68bc7815d541ee74aaff78239372b8e008a16',
            'KB-DBOPS-PG-TEMPORARY-STATISTICS': 'ad99478c1e9b8f190c21a197025c8ecc6152cacb11dcce7f5a5b0e583e1b8e7b',
        }
        rolled = [dict(card, content_sha256=body_hashes[card['id']]) if card['id'] in body_hashes else card
                  for card in cards]
        index['revision'] = 'employee-operations-2026.12.15.1'
        members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in rolled]
        self.assertEqual(knowledge.digest(dict(index=index, cards=members)),
                         '81df37df4dfeae65e4b75a3ddb7bb92c50fe4517ab8c18d848d8a273c1ccd723')
        return rolled

    def _restore_edition_before_published_environments(self, index, cards):
        self.assertEqual(index['revision'], 'employee-operations-2026.12.15.1')
        enriched = (
            'CASE-1C-ACCOUNTING-29975',
            'CASE-CKTP-105-038',
            'CASE-CKTP-120-002',
            'CASE-CKTP-202-024',
            'CASE-CKTP-202-025',
            'CASE-CKTP-202-032',
            'CASE-CKTP-203-001',
            'CASE-CKTP-302-001',
            'CASE-CKTP-331-003',
            'CASE-CKTP-339-001',
            'CASE-CKTP-355-005',
            'CASE-CKTP-355-006',
            'CASE-CKTP-357-001',
            'CASE-CKTP-364-001',
            'CASE-CKTP-384-003',
            'CASE-CKTP-NEXT-105-002',
            'CASE-CKTP-NEXT-105-035',
            'CASE-CKTP-NEXT-117-007',
            'CASE-CKTP-NEXT-119-001',
            'CASE-CKTP-NEXT-201-001',
            'CASE-CKTP-NEXT-213-001',
            'CASE-CKTP-NEXT-215-001',
            'CASE-CKTP-NEXT-231-007',
        )
        previous_environments = {
            'CASE-CKTP-202-024': dict(configuration_name='1С:ERP', configuration_version='2.5'),
            'CASE-CKTP-202-025': dict(configuration_name='1С:ERP', configuration_version='2.5.5.82',
                                      platform_version='8.3.17.1386'),
            'CASE-CKTP-355-006': dict(configuration_name='1С:ERP Агропромышленный комплекс',
                                      configuration_version='2.5.12.80', platform_version='8.3.21.1624'),
            'CASE-CKTP-384-003': dict(configuration_name='1С:ERP', platform_version='8.3.25.1286'),
        }
        indexed = {card['id']: card for card in index['cards']}
        for key in enriched:
            card = indexed[key]
            self.assertEqual(card['status'], 'draft')
            self.assertTrue(knowledge.recorded_environments(card))
            card.pop('recorded_environment', None)
            card.pop('recorded_environments', None)
            card['revision'] -= 1
            if key in previous_environments:
                card['recorded_environment'] = previous_environments[key]

        conflict_key = 'CASE-CKTP-202-032'
        added_source = 'ms-sqlserver-2019-cu20'
        conflict = indexed[conflict_key]
        self.assertEqual(conflict['sources'].pop(), added_source)
        self.assertEqual(conflict['claims'].pop()['id'], 'sql-version-observation')
        notice = ' Название SQL Server и номер его сборки в публикации расходятся. Обе записи сверены с бюллетенем Microsoft.'
        self.assertTrue(conflict['evidence_basis'].endswith(notice))
        conflict['evidence_basis'] = conflict['evidence_basis'].removesuffix(notice)
        source, = [item for item in index['sources'] if item['id'] == added_source]
        index['sources'].remove(source)
        index['revision'] = 'employee-operations-2026.12.14.5'
        previous_hash = '4dd2d7512ed357ed9322ad555143eb905ff4b6dea89d8cfd03c18e5673e2cec8'
        previous_cards = [dict(card, content_sha256=previous_hash) if card['id'] == conflict_key else card
                          for card in cards]
        members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in previous_cards]
        self.assertEqual(knowledge.digest(dict(index=index, cards=members)),
                         '81d25a5d5916cdfbd1235048897c1b01dc1a5df2176c5eae3e48341a9f24b0b9')
        return previous_cards

    def _restore_edition_before_source_terms(self, index, cards):
        self.assertEqual(index['revision'], 'employee-operations-2026.12.14.5')
        by_id = {source['id']: source for source in index['sources']}
        for key, date, url in (
            ('1c-platform-event-log-guide-en', '2026-12-10', 'https://1c-dn.com/terms/'),
            ('ms-sqlserver-certificate-requirements', '2026-12-12',
             'https://learn.microsoft.com/en-us/legal/termsofuse'),
        ):
            source = by_id[key]
            self.assertEqual(source['rights'].pop('conditions_url'), url)
            self.assertEqual(source['rights_checked_at'], '2026-12-14')
            source['rights_checked_at'] = date
        index['revision'] = 'employee-operations-2026.12.14.4'
        members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in cards]
        self.assertEqual(knowledge.digest(dict(index=index, cards=members)),
                         '54f8e2f408b16dda012ef78e98eccc492445322d892ddde8956f2dc58928a9cf')

    def _restore_edition_before_search_variants(self, index, cards):
        self.assertEqual(index['revision'], 'employee-operations-2026.12.14.4')
        self.assertEqual(set(index.pop('search_phrases')), {'KB-PG-HISTORY'})
        by_id = {card['id']: card for card in index['cards']}
        posting = by_id['PLAYBOOK-SLOW-DOCUMENT-POSTING']
        posting['signs'].pop()
        posting['symptom_pairs'][5][0] = [
            'проведение заказа', 'проведение реализации', 'проведение документа',
            'проводится заказ', 'проводится реализация', 'при проведении',
            'проведение накладной', 'проведение счетов']
        posting.update(revision='5', date='2026-12-13')
        refresh = by_id['KB-CLIENT-REFRESH']
        del refresh['signs'][-3:]
        del refresh['symptom_pairs'][-2:]
        self.assertEqual(refresh['symptom_pairs'][0][1].pop(), 'висит')
        refresh.update(revision=9, date='2026-12-14')
        form = by_id['PLAYBOOK-SLOW-FORM']
        del form['signs'][-2:]
        del form['symptom_pairs'][2][0][-3:]
        form.update(revision=3, date='2026-12-12')
        exchange = by_id['PLAYBOOK-EXCHANGE-TWO-BASES']
        del exchange['signs'][-2:]
        exchange['symptom_pairs'].pop()
        exchange.update(revision=4, date='2026-12-12')
        index['revision'] = 'employee-operations-2026.12.14.1'
        members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in cards]
        self.assertEqual(knowledge.digest(dict(index=index, cards=members)),
                         'f4da7975be641d791683dd06e1ea63d9d199816258dcd6041a81e2b77609038f')

    def _restore_edition_before_startup_license(self, index, cards):
        self.assertEqual(index['revision'], 'employee-operations-2026.12.14.1')
        card, = [c for c in index['cards'] if c['id'] == 'KB-1C-STARTUP-LICENSE']
        self.assertEqual(card['sources'], ['1c-file', '1c-issued-license'])
        index['cards'].remove(card)
        refresh, = [c for c in index['cards'] if c['id'] == 'KB-CLIENT-REFRESH']
        self.assertEqual(refresh['revision'], 9)
        self.assertEqual(refresh['signs'][-3], 'долго висит после записи')
        del refresh['signs'][-3:]
        refresh['symptom_pairs'][0][0].pop()
        del refresh['symptom_pairs'][0][1][-2:]
        refresh.update(revision=8, date='2026-12-12')
        index['revision'] = 'employee-operations-2026.12.13.2'
        return [c for c in cards if c['id'] != card['id']]

    def _restore_edition_before_posting_sample(self, index, cards):
        def edition_digest():
            members = [dict(id=c['id'], content_sha256=c['content_sha256']) for c in cards]
            return knowledge.digest(dict(index=index, cards=members))

        self.assertEqual(index['revision'], 'employee-operations-2026.12.13.2')
        self.assertEqual(edition_digest(), '7147ea2fa3d79ecaeb897e536004e3062a45ea7c063ca5571d0670164b315639')
        key = 'PLAYBOOK-SLOW-DOCUMENT-POSTING'
        posting = next(c for c in index['cards'] if c['id'] == key)
        self.assertEqual(posting['revision'], '5')
        self.assertEqual(posting['technical_links'].pop()['target'], 'KB-JR-READINESS')
        posting['related'].remove('KB-JR-READINESS')
        del posting['signs'][-2:]
        del posting['symptom_pairs'][-3:]
        posting['steps'].pop(2)
        posting['steps'][2] = (
            'Если номера сеансов разошлись, сверьте базу, день, часовой пояс и границы выгрузки. '
            'Сохраните замер отдельно от неподтверждённых записей журнала.')
        posting['evidence_basis'] = (
            'Порядок отбора и открытия проверен на нативных измерениях двух команд проведения с сохранёнными '
            'номерами сеансов. Средства анализа строк кода описаны в документации платформы.')
        posting['revision'] = '4'
        previous_hash = '07a56dff2086250013500b638274899ba84e3bf735aac5f8c2486e29291ca669'
        cards = [dict(c, content_sha256=previous_hash) if c['id'] == key else c for c in cards]
        index['revision'] = 'employee-operations-2026.12.13.1'
        self.assertEqual(edition_digest(), '9eebaff2a985dd6fe98ab22ccef644b65ff59e4b81eb1beb1b50c4d95045fd33')
        return cards

    def test_project_and_agent_use_the_full_editorial_library(self):
        library = knowledge.load_library()
        self.assertEqual(len(library['cards']), 348)
        original = json.loads((ROOT / 'knowledge/index.json').read_bytes())
        self.assertEqual(original['revision'], 'employee-operations-2026.12.16.5')
        metrics_card = 'KB-OS-SAMPLE-COVERAGE'
        metrics, = [card for card in library['cards'] if card['id'] == metrics_card]
        self.assertIn('windows-sampling', metrics['sources'])
        original['revision'] = 'employee-operations-2026.12.16.4'
        original['cards'] = [card for card in original['cards'] if card['id'] != metrics_card]
        prior_release_cards = [card for card in library['cards'] if card['id'] != metrics_card]
        members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in prior_release_cards]
        self.assertEqual(knowledge.digest(dict(index=original, cards=members)),
                         '247a0d99e32acd6a9dc5abc217e6841ba60488bcf16b3aee3c71f21980e28100')
        source_card = 'KB-1C-SOURCE-SNAPSHOT-AFTER-EXPORT'
        source_guide = '1c-dev-guide-8327-configuration-dump'
        fallback, = [card for card in library['cards'] if card['id'] == source_card]
        self.assertIn(source_guide, fallback['sources'])
        original['revision'] = 'employee-operations-2026.12.16.3'
        original['cards'] = [card for card in original['cards'] if card['id'] != source_card]
        original['sources'] = [source for source in original['sources'] if source['id'] != source_guide]
        preceding_cards = [card for card in prior_release_cards if card['id'] != source_card]
        members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in preceding_cards]
        self.assertEqual(knowledge.digest(dict(index=original, cards=members)),
                         '94a1de8556c53aa7fcb8017d339cace7cc23c8bfa9770bfd7ae9cc55535c2214')
        search_card = 'KB-CLIENT-ADVANCED-LIST-SEARCH'
        search_source = '1c-standard-list-search-guide'
        search, = [card for card in library['cards'] if card['id'] == search_card]
        self.assertIn(search_source, search['sources'])
        original['revision'] = 'employee-operations-2026.12.16.2'
        original['cards'] = [card for card in original['cards'] if card['id'] != search_card]
        original['sources'] = [source for source in original['sources'] if source['id'] != search_source]
        existing = [card for card in preceding_cards if card['id'] != search_card]
        members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in existing]
        self.assertEqual(knowledge.digest(dict(index=original, cards=members)),
                         '1ef19746bf26b12f8f197525811b13689be82100a17bbd728deb6eb56ea95228')
        snapshot_card = 'KB-JR-LGD-SNAPSHOT'
        sqlite_reference = 'sqlite-write-ahead-log'
        lgd, = [card for card in library['cards'] if card['id'] == snapshot_card]
        self.assertIn(sqlite_reference, lgd['sources'])
        original['revision'] = 'employee-operations-2026.12.16.1'
        original['cards'] = [card for card in original['cards'] if card['id'] != snapshot_card]
        original['sources'] = [source for source in original['sources'] if source['id'] != sqlite_reference]
        existing = [card for card in existing if card['id'] != snapshot_card]
        members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in existing]
        self.assertEqual(knowledge.digest(dict(index=original, cards=members)),
                         '196c179d327c99d437acc00efce11d4fd46244ca546e66231de3d3256cf9d38c')
        smb_cards = {'KB-TJ-WINDOWS-SMB', 'KB-JR-WINDOWS-SMB'}
        self.assertLessEqual(smb_cards, {card['id'] for card in library['cards']})
        original['revision'] = 'employee-operations-2026.12.15.4'
        original['cards'] = [card for card in original['cards'] if card['id'] not in smb_cards]
        existing = [card for card in existing if card['id'] not in smb_cards]
        members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in existing]
        self.assertEqual(knowledge.digest(dict(index=original, cards=members)),
                         '414aa9069691c29c3df1a649dda0fe1d603552cf444ded53c8429abb37b03932')
        previous_cards = self._restore_edition_before_remaining_reviews(original, existing)
        previous_cards = self._restore_edition_before_apdex_abort_rules_and_reviews(original, previous_cards)
        previous_cards = self._restore_edition_before_posting_and_lock_environments(original, previous_cards)
        previous_cards = self._restore_edition_before_published_environments(original, previous_cards)
        self._restore_edition_before_source_terms(original, previous_cards)
        self._restore_edition_before_search_variants(original, previous_cards)
        previous_cards = self._restore_edition_before_startup_license(original, previous_cards)
        previous_cards = self._restore_edition_before_posting_sample(original, previous_cards)
        additions = {'KB-KEY-POST-CLOSE', 'KB-SYMPTOM-OVERCOUNT', 'KB-CHECK-COVERAGE',
                     'KB-MECHANISM-MIXED-WAITS', 'KB-SQL-WAITERS', 'KB-VERSION-ERP-PAUSE'}
        original['revision'] = 'employee-operations-2026.12.12.4'
        original['cards'] = [c for c in original['cards'] if c['id'] not in additions]
        earlier = [c for c in previous_cards if c['id'] not in additions]
        self.assertEqual(len(earlier), 335)
        for card in original['cards']:
            if 'technical_links' in card:
                del card['technical_links']
                card['related'] = [cid for cid in card['related'] if cid not in additions]
                if card['id'] == 'CASE-OBS-POSTING-PAUSE':
                    card['related'].remove('KB-TJ-TLOCK')
                card['revision'] = type(card['revision'])(int(card['revision']) - 1)
                card['date'] = '2026-12-12' if card['id'] == 'PLAYBOOK-SLOW-DOCUMENT-POSTING' else '2026-11-30'
        members = [dict(id=c['id'], content_sha256=c['content_sha256']) for c in earlier]
        self.assertEqual(knowledge.digest(dict(index=original, cards=members)),
                         'a4a171a5e36bf84ff551132fd6a46b644ceb1a79a3340862fe7eb379cc110b38')
        earlier_members = self._restore_edition_before_result_checks(original, earlier)
        prior = {
            'PLAYBOOK-SLOW-DOCUMENT-POSTING': ('2', 'ccb76d96883e7f600edb35b4c1b5985571cbe79a4eadc08dcf87a50e392c89ef'),
            'KB-CLIENT-REFRESH': (7, '5864b48651677e3d8dff97e19d5fd689044b76227bed5d09a05a21f5e88370e4'),
            'PLAYBOOK-EXCHANGE-TWO-BASES': (3, 'df97453dbe78d45682c10f56d89b46795adf69542f3bd4ce76781beb37a736a6'),
            'PLAYBOOK-SQL-CERTIFICATE-TIME': (1, 'bd2c3bb5352486ff3ba4d27947c4679419e859c34aa414f69b283daf12abf2be'),
        }
        original['revision'] = 'employee-operations-2026.12.12.2'
        for card in original['cards']:
            if card['id'] in prior:
                self.assertEqual(int(card['revision']), int(prior[card['id']][0]) + 1)
                card['revision'] = prior[card['id']][0]
                card['steps'].pop(-2)
        restored = [dict(c, content_sha256=prior[c['id']][1]) if c['id'] in prior else c for c in earlier_members]
        members = [dict(id=c['id'], content_sha256=c['content_sha256']) for c in restored]
        self.assertEqual(knowledge.digest(dict(index=original, cards=members)),
                         'dea324747ded1f7cadea6ef7918d2d0b8fcbc66592065387f80f83d937825735')
        original['revision'] = 'employee-operations-2026.12.12.1'
        original['sources'] = [s for s in original['sources'] if s['id'] != '1c-platform-configurator']
        original['cards'] = [c for c in original['cards'] if c['id'] != 'PLAYBOOK-SLOW-CONFIGURATOR']
        december_cards = [c for c in restored if c['id'] != 'PLAYBOOK-SLOW-CONFIGURATOR']
        members = [dict(id=c['id'], content_sha256=c['content_sha256']) for c in december_cards]
        self.assertEqual(knowledge.digest(dict(index=original,cards=members)),
                         '8bcaf4c17215b3e5af9ef59f5587e821288ee0c09b8fe2d0f17990d7e84b1dda')
        # Reconstruct the preceding edition and verify its original content and metadata.
        previous = {
            'PLAYBOOK-SLOW-DOCUMENT-POSTING': ('1', '2026-12-11', 1),
            'PLAYBOOK-SLOW-FORM': (2, '2026-11-30', 1),
            'KB-CLIENT-REFRESH': (6, '2026-12-11', 3),
            'PLAYBOOK-EXCHANGE-TWO-BASES': (2, '2026-12-11', 1),
            'KB-TJ-INPUT-LATENCY': (1, '2026-11-30', 0),
        }
        original['revision'] = 'employee-operations-2026.12.11.4'
        original['sources'] = [s for s in original['sources'] if s['id'] != 'ms-sqlserver-certificate-requirements']
        original['cards'] = [c for c in original['cards'] if c['id'] not in {'PLAYBOOK-SQL-CERTIFICATE-TIME', 'PLAYBOOK-SLOW-ORDER-IMPORT'}]
        for card in original['cards']:
            if card['id'] in previous:
                card['revision'], card['date'], pair_count = previous[card['id']]
                if pair_count:
                    card['symptom_pairs'] = card['symptom_pairs'][:pair_count]
                else:
                    del card['symptom_pairs']
        prior_cards = [c for c in december_cards if c['id'] not in {'PLAYBOOK-SQL-CERTIFICATE-TIME', 'PLAYBOOK-SLOW-ORDER-IMPORT'}]
        unchanged = [dict(id=c['id'], content_sha256=c['content_sha256']) for c in prior_cards]
        self.assertEqual(knowledge.digest(dict(index=original, cards=unchanged)),
                         '53192f728574d30eeed4dbd942235dd2d08519b2d100d670c2892a1d238c6ee6')
        last_cards = [card for card in prior_cards if card['id'] != 'PLAYBOOK-SLOW-DOCUMENT-POSTING']
        original['revision'] = 'employee-operations-2026.12.11.3'
        original['cards'] = [card for card in original['cards'] if card['id'] != 'PLAYBOOK-SLOW-DOCUMENT-POSTING']
        exchange = next(card for card in original['cards'] if card['id'] == 'PLAYBOOK-EXCHANGE-TWO-BASES')
        exchange['revision'] = 1
        self.assertEqual(exchange['symptom_pairs'][0][1][-2:], ['завис', 'зависла'])
        del exchange['symptom_pairs'][0][1][-2:]
        last_members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in last_cards]
        self.assertEqual(knowledge.digest(dict(index=original,cards=last_members)),
                         'c06d46377c8af26066b7eb960e913a518dd0fa202ace5f826e56abdab9e00048')
        baseline_cards = [card for card in last_cards if card['id'] != 'PLAYBOOK-EXCHANGE-TWO-BASES']
        original['revision'] = 'employee-operations-2026.12.11.2'
        original['cards'] = [card for card in original['cards'] if card['id'] != 'PLAYBOOK-EXCHANGE-TWO-BASES']
        baseline_members = [dict(id=card['id'], content_sha256=card['content_sha256']) for card in baseline_cards]
        self.assertEqual(knowledge.digest(dict(index=original, cards=baseline_members)),
                         '1c4cccfead55e3985fb913c7c23173f9f44fb0cdb2cce138f4e98825997ac42f')
        saved = json.loads((ROOT / 'tests/fixtures/knowledge-client-refresh-rev4.json').read_bytes())
        identifier = saved['card']['id']
        current = next(card for card in original['cards'] if card['id'] == identifier)
        recent = json.loads((ROOT / 'tests/fixtures/knowledge-client-refresh-rev5.json').read_bytes())
        self.assertEqual((identifier, saved['card']['revision'], recent['card']['revision'], current['revision']),
                         ('KB-CLIENT-REFRESH', 4, 5, 6))
        recent_index = dict(original, revision='employee-operations-2026.12.11.1',
                            cards=[recent['card'] if c['id'] == identifier else c for c in original['cards']])
        recent_members = [dict(id=c['id'], content_sha256=recent['content_sha256'] if c['id'] == identifier
                               else c['content_sha256']) for c in baseline_cards]
        self.assertEqual(knowledge.digest(dict(index=recent_index, cards=recent_members)),
                         'aa0c11f3fd7bb524117f4d55b5c64075178a4bf51df5687bfba62973e826acf9')
        original['cards'] = [saved['card'] if card['id'] == identifier else card for card in original['cards']]
        prior_members = [dict(id=card['id'], content_sha256=saved['content_sha256'] if card['id'] == identifier
                              else card['content_sha256']) for card in baseline_cards]
        original['revision'] = 'employee-operations-2026.12.10.2'
        self.assertEqual(knowledge.digest(dict(index=original, cards=prior_members)),
                         '21a8ae919dc9cbddba8947ae50f9f5f5ff5de3cb5286e7081bc5daa6b4652961')
        original['revision'] = 'employee-operations-2026.12.10.1'
        original['cards'] = [card for card in original['cards'] if card['id'] != 'PLAYBOOK-ERP-MONTH-CLOSE']
        previous = [member for member in prior_members if member['id'] != 'PLAYBOOK-ERP-MONTH-CLOSE']
        self.assertEqual(knowledge.digest(dict(index=original, cards=previous)),
                         'b5a242e1cbaf52a458546329be1ac176f85c559e884c89c3b7712f4d79589570')
        original['revision'] = 'research-incidents-2026.12.09.4'
        original['cards'] = [card for card in original['cards'] if card['id'] != 'PLAYBOOK-ERP-ACCESS-UPDATE']
        original['sources'] = [source for source in original['sources'] if source['id'] != '1c-platform-event-log-guide-en']
        members = [card for card in previous if card['id'] != 'PLAYBOOK-ERP-ACCESS-UPDATE']
        self.assertEqual(knowledge.digest(dict(index=original, cards=members)),
                         '416c48eafbd08896241595c049ef8d6f9b16ef02d8d7ac8ba09b4bf888fc3514')
        access = knowledge.search('обновление доступа')['matches'][0]
        self.assertEqual(access['id'], 'PLAYBOOK-ERP-ACCESS-UPDATE')
        self.assertFalse(access['diagnosis_for_current_case_established'])
        result = knowledge.search('номенклатура зависает при открытии карточки')
        self.assertEqual(result['matches'][0]['id'], 'PLAYBOOK-SLOW-FORM')

    def test_exchange_complaint_routes_by_observed_stage(self):
        cases = {
            'не работает обмен между базами': 'PLAYBOOK-EXCHANGE-TWO-BASES',
            'между двумя базами перестал работать обмен': 'PLAYBOOK-EXCHANGE-TWO-BASES',
            'синхронизация двух баз не проходит': 'PLAYBOOK-EXCHANGE-TWO-BASES',
            'изменили заказ, до филиала не дошло': 'KB-EXCHANGE-MISSING-CHANGE',
            'приёмник уже обработал, снова отправляет': 'KB-EXCHANGE-MISSING-ACK',
            'в тесте двух баз проходит половина документов': 'CASE-OBS-TEST-EXCHANGE-READY',
            'обмен проходит, но после записи список не обновляется': 'KB-CLIENT-REFRESH',
        }
        for question, wanted in cases.items():
            with self.subTest(question=question):
                match = knowledge.search(question)['matches'][0]
                self.assertEqual(match['id'], wanted)
                self.assertFalse(match['diagnosis_for_current_case_established'])

    def test_plain_employee_posting_and_exchange_questions_find_a_method(self):
        for question, wanted in [('долго проводится заказ клиента','PLAYBOOK-SLOW-DOCUMENT-POSTING'),
                                 ('медленно проводится реализация товаров','PLAYBOOK-SLOW-DOCUMENT-POSTING'),
                                 ('завис обмен между базами','PLAYBOOK-EXCHANGE-TWO-BASES'),
                                 ('Проведение документа в ERP тормозит','PLAYBOOK-SLOW-DOCUMENT-POSTING'),
                                 ('Обмен не загружает заказы','PLAYBOOK-EXCHANGE-TWO-BASES'),
                                 ('после записи висит','KB-CLIENT-REFRESH'),
                                 ('постгрес не показывает историю запросов','KB-PG-HISTORY')]:
            with self.subTest(question=question):
                top = knowledge.search(question)['matches'][0]
                self.assertEqual(top['id'], wanted)
                self.assertFalse(top['diagnosis_for_current_case_established'])

    def test_employee_queries_keep_a_posting_distinct_from_loading_and_form_readiness(self):
        questions = {
            'Вчера очень долго проводились заказы клиентов. Разберись, почему.': 'PLAYBOOK-SLOW-DOCUMENT-POSTING',
            'Заказ клиента вчера проводился 10 минут': 'PLAYBOOK-SLOW-DOCUMENT-POSTING',
            'Долго проводилась реализация товаров и услуг': 'PLAYBOOK-SLOW-DOCUMENT-POSTING',
            'При проведении заказа клиента 1С висит': 'PLAYBOOK-SLOW-DOCUMENT-POSTING',
            'После проведения долго обновляется динамический список': 'KB-CLIENT-REFRESH',
            'Проведение заказа не тормозит, долго открывается список': 'PLAYBOOK-SLOW-FORM',
            'Долго открывается заказ клиента': 'PLAYBOOK-SLOW-FORM',
            'Очень долго открывается Конфигуратор': 'PLAYBOOK-SLOW-CONFIGURATOR',
            'Зависает при запуске конфигуратора 1С': 'PLAYBOOK-SLOW-CONFIGURATOR',
            'В конфигураторе долго открывается дерево конфигурации': 'PLAYBOOK-SLOW-CONFIGURATOR',
            'Долго грузятся заказы из интернет-магазина': 'PLAYBOOK-SLOW-ORDER-IMPORT',
            'Из УТ в ERP перестали приходить документы': 'PLAYBOOK-EXCHANGE-TWO-BASES',
            'При записи документа зависает список': 'KB-CLIENT-REFRESH',
            'При вводе текста в поле поиска медленно появляются буквы': 'KB-TJ-INPUT-LATENCY',
            'Не удаётся подключиться к SQL из-за сертификата TLS': 'PLAYBOOK-SQL-CERTIFICATE-TIME',
        }
        for question, wanted in questions.items():
            with self.subTest(question=question):
                top = knowledge.search(question, limit=1)['matches'][0]
                self.assertEqual(top['id'], wanted)
                self.assertTrue(top['hypothesis_only'])
                self.assertFalse(top['diagnosis_for_current_case_established'])

        search = knowledge.search('Поиск в списке номенклатуры работает медленно', limit=1)['matches'][0]
        self.assertEqual(search['id'], 'KB-CLIENT-ADVANCED-LIST-SEARCH')
        self.assertEqual(search['status'], 'validated_in_lab')
        self.assertFalse(search['diagnosis_for_current_case_established'])

    def test_complete_article_title_wins_over_symptoms_but_preserves_database_constraints(self):
        titles = {c['id']: c['title'] for c in knowledge.load_library()['cards']}
        for key in ('KB-PG-HISTORY', 'CASE-BUL-RETAIL-CHECK-LOAD', 'KB-WEBAPP-ODATA-RIGHTS',
                    'CASE-RARUS-COST-JOIN-GRAIN', 'CASE-CKTP-357-001', 'CASE-BUL-CORP-DEBT-MANY-DOCS'):
            with self.subTest(card=key):
                query = '  ' + titles[key].upper().replace('Ё','Е') + '  '
                result = knowledge.search(query, limit=1)
                self.assertEqual(result['matches'][0]['id'], key)
                self.assertFalse(result['matches'][0]['diagnosis_for_current_case_established'])
        other = knowledge.search(titles['KB-PG-HISTORY'], environment=dict(database_mode='server', dbms_engine='sqlserver'))
        self.assertNotIn('KB-PG-HISTORY', {c['id'] for c in other['matches']})
        self.assertIn('KB-PG-HISTORY', {c['id'] for c in other['excluded_matches']})

    def test_sql_time_help_is_specific_to_sql_server(self):
        code = 'PLAYBOOK-SQL-CERTIFICATE-TIME'
        self.assertEqual(knowledge.search('tls_certificate_time_invalid')['matches'][0]['id'], code)
        other = knowledge.search(code, environment={'dbms_engine':'postgresql'})
        self.assertNotIn(code, [row['id'] for row in other['matches']])
        self.assertIn(code, [row['id'] for row in other['excluded_matches']])

    def test_month_close_question_finds_a_method_before_specific_incident_examples(self):
        for question in ('почему так долго закрывается месяц', 'подскажите, медленно идёт закрытие месяца'):
            with self.subTest(question=question):
                match = knowledge.search(question)['matches'][0]
                self.assertEqual(match['id'], 'PLAYBOOK-ERP-MONTH-CLOSE')
                self.assertFalse(match['diagnosis_for_current_case_established'])

    def test_portal_knowledge_contains_articles_and_their_references(self):
        import json
        from src.techexpert import portal_library

        library = portal_library.Library(None)
        view = library.open()
        content = library.page(view['url'])
        _, catalogue, _ = portal_library._reader_parts(content)
        data = json.loads(catalogue)
        self.assertTrue(data['employee_portal'])
        self.assertEqual(data['knowledge_digest'], view['digest'])
        self.assertEqual(len(data['articles']), 348)
        self.assertEqual([data[key] for key in ('materials', 'issues', 'projects')], [[], [], []])
        referenced = {source for article in data['articles'] for source in article['sources']}
        self.assertTrue(referenced)
        self.assertLessEqual(referenced, data['sources'].keys())
        by_id = {article['id']: article for article in data['articles']}
        self.assertIn('sqlite-write-ahead-log', by_id['KB-JR-LGD-SNAPSHOT']['sources'])
        exchange = by_id['PLAYBOOK-EXCHANGE-TWO-BASES']
        self.assertIn('обмен', exchange['symptom_pairs'][0][0])
        self.assertIn('не работает', exchange['symptom_pairs'][0][1])
        self.assertEqual(exchange['environment'], {})
        self.assertEqual(exchange['related'], ['KB-EXCHANGE-MISSING-CHANGE', 'KB-EXCHANGE-MISSING-ACK'])
        erp = by_id['CASE-PROD-POSTING-COMPOSITE-FILTER']
        holding = by_id['CASE-PROD-QUEUE-RESULT-MEMORY']
        self.assertEqual(erp['configuration_search_names'], ['УправлениеПредприятием'])
        self.assertEqual(erp['recorded_environment']['configuration_name'], '1С:ERP')
        self.assertEqual(holding['configuration_search_names'], [])

    def test_portal_reopens_current_reader_after_catalogue_changes(self):
        from unittest.mock import patch
        from src.techexpert import portal_library

        library = portal_library.Library(None)
        current = library.open()
        content = library.page(current['url'])
        first, embedded, last = portal_library._reader_parts(content)
        previous_data = json.loads(embedded)
        next_digest = 'a' * 64
        next_revision = 'next-library-revision'
        next_library = dict(knowledge.load_library(), digest=next_digest, revision=next_revision)
        with patch.object(portal_library, 'load_library', return_value=next_library):
            pending = library.open()
            self.assertTrue(pending['reader_unavailable'])
            self.assertNotIn('url', pending)
            self.assertIsNone(library.page(current['url']))
            regenerated = dict(previous_data, knowledge_digest=next_digest, revision=next_revision)
            next_page = portal_library._employee_reader((first, embedded, last), regenerated)
            with patch.object(portal_library, '_bundled_html', return_value=next_page):
                fresh = library.open()
            self.assertEqual(fresh['digest'], next_digest)
            self.assertEqual(fresh['revision'], next_revision)
            self.assertNotIn('reader_unavailable', fresh)
            self.assertIn(next_digest.encode(), library.page(fresh['url']))

    def test_card_source_editor_and_exact_start_are_present(self):
        text = PAGE.read_text(encoding='utf-8')
        for marker in ('#ffdd00', 'source-status-nav', 'openFieldHelp', 'MCP Toolkit',
                       'id="observation-start"', 'Добавить другую базу'):
            self.assertIn(marker, text.lower() if marker == '#ffdd00' else text,
                          msg=f'Missing {marker} in the shipped portal')

    def test_inline_script_selects_existing_markup_ids(self):
        markup, _, script = PAGE.read_text(encoding='utf-8').partition('<script')
        declared = set(re.findall(r'\bid="([^"]+)"', markup))
        selected = set(re.findall(r"\bq\('#([\w-]+)'\)", script))
        self.assertIn('rac-container', selected)
        self.assertEqual(selected - declared, set())

    def test_agent_has_an_explicit_action_to_prepare_a_portal_launch(self):
        self.assertIn('prepare_portal', mcp_observation.ACTIONS)


    def test_prepared_observation_is_bound_to_exact_case_and_revision(self):
        from datetime import datetime, timedelta, timezone
        from tempfile import TemporaryDirectory
        from src.techexpert import investigations, profiles, portal_observation
        from src.techexpert.inputs import InputError

        with TemporaryDirectory() as folder:
            state = Path(folder) / 'state'
            native = Path(folder) / 'events.log'
            native.write_text('', encoding='utf-8')
            profile = {'schema_version':1, 'name':'Проба',
                       'bases':[{'id':'ib','name':'База','mode':'server','connection':'Srvr=localhost;Ref=probe'}],
                       'sources':[{'id':'tj','type':'tj','path':str(native),'host':'','base_ids':['ib'],
                                   'settings':{'platform_version':'8.3.27.1989','utc_offset':'+00:00','timestamp_format':'iso'}}]}
            profiles.save_profile(state, profile)
            case = investigations.create(state, {'task':'Проверка из окна'})
            identifier = case['investigation_id']
            now = datetime.now(timezone.utc)
            plan = {'start':now.isoformat(), 'end':(now+timedelta(seconds=150)).isoformat(),
                    'operations':['Проведение'], 'sources':['tj'], 'metrics':[], 'duration_seconds':150,
                    'max_bytes':16384, 'responsible':'Оператор','rollback':'Остановить',
                    'verification':'Сверить эпизод','status':'proposed'}
            case = investigations.revise(state,identifier,{'observation_plan':plan},expected_revision=case['revision'])
            request = {'investigation_id':identifier,'expected_revision':case['revision'],
                       'trigger':{'source_id':'tj','base_id':'ib','event':'EXCP'},
                       'before_seconds':2,'after_seconds':3,'step_seconds':1}
            self.assertIsNone(portal_observation.settings(state,case)['launch'])
            ready = portal_observation.prepare(state,request)
            self.assertEqual(portal_observation.settings(state,case)['launch']['plan_sha256'],ready['plan_sha256'])
            self.assertFalse((state/'observation-runs').exists())
            with self.assertRaisesRegex(InputError,'План или профиль изменился'):
                portal_observation.start(state,identifier,'0'*64)
            revised = investigations.revise(state,identifier,{'open_questions':['Проверить окно']},expected_revision=case['revision'])
            self.assertIsNone(portal_observation.settings(state,revised)['launch'])
            with self.assertRaisesRegex(InputError,'План или профиль изменился'):
                portal_observation.start(state,identifier,ready['plan_sha256'])

    def test_direct_guides_show_one_article_and_keep_connection_search_separate(self):
        import subprocess
        import tempfile
        import threading
        from unittest.mock import patch
        from portal_browser import local_chromium
        from src.techexpert import gui

        chrome = local_chromium()
        if not chrome:
            self.skipTest('Chromium is required to exercise the sandboxed reader')
        probe = b"""<script>
          window.addEventListener('load', () => setTimeout(() => {
            const direct = new URLSearchParams(location.hash.slice(1)).get('card');
            const visible = id => document.getElementById(id).getClientRects().length > 0;
            const ok = direct ? visible('reader') && !visible('browse') && !visible('back') &&
                document.getElementById('articleCode').textContent === direct
              : visible('search') && visible('browse') && !document.body.classList.contains('measurement-guide');
            document.body.dataset.guideResult = ok ? 'passed' : 'failed';
          }, 60));
        </script>"""
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True)
            page = server.library.page

            def with_probe(route):
                content = page(route)
                if content is not None and route.endswith('index.html'):
                    return content.replace(b'</body>', probe + b'</body>')
                return content

            with server, patch.object(server.library, 'page', side_effect=with_probe):
                url = server.origin + server.library.open()['url']
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    for part in ('card=PLAYBOOK-EXCHANGE-TWO-BASES&from=connections',
                                 'card=PLAYBOOK-SQL-CERTIFICATE-TIME&from=connections',
                                 'card=KB-APDEX&from=measurement', 'mode=articles&q=SQL&from=connections'):
                        with self.subTest(route=part):
                            command = [chrome, '--headless', '--disable-gpu', '--disable-background-networking',
                                       '--no-first-run', '--no-default-browser-check', '--disable-extensions',
                                       '--user-data-dir=' + str(root / 'browser'), '--dump-dom',
                                       '--virtual-time-budget=4000', url + '#' + part]
                            result = subprocess.run(command, capture_output=True, timeout=45, check=True)
                            self.assertIsNotNone(re.search(rb'<body\b[^>]*data-guide-result="passed"', result.stdout))
                finally:
                    server.shutdown()
                    thread.join()

    def test_sandboxed_article_offers_its_exact_agent_code_when_clipboard_is_available_or_denied(self):
        import tempfile
        from unittest.mock import patch
        import subprocess
        import threading
        from html import unescape
        from portal_browser import local_chromium
        from src.techexpert import gui

        chrome = local_chromium()
        if not chrome:
            self.skipTest('Chromium is required to exercise the sandboxed reader')
        inside = r"""<script>
        (async () => {
          try {
            const link = document.querySelector('#results a[data-card]');
            const id = link.dataset.card;
            link.click();
            const copy = document.getElementById('copyArticleCode');
            if (!copy) throw Error('article has no copy-code action');
            let delivered;
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{delivered=text;}}});
            copy.click();
            await new Promise(resolve => setTimeout(resolve, 20));
            if (delivered !== id || !document.getElementById('articleCopyStatus').textContent.includes('скопирован')) {
              throw Error('the employee must receive only the exact card id');
            }
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{throw Error('denied');}}});
            copy.click();
            await new Promise(resolve => setTimeout(resolve, 20));
            if (getSelection().toString() !== id || !document.getElementById('articleCopyStatus').textContent.includes('C')) {
              throw Error('keyboard fallback selects the complete same id');
            }
            document.getElementById('back').click();
            const search = document.getElementById('search');
            const type = value => {
              search.value = value;
              search.dispatchEvent(new Event('input',{bubbles:true}));
            };
            const enter = options => search.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,...options}));
            type('блокировка');
            enter();
            if (!document.getElementById('reader').hidden) throw Error('a symptom must leave the results available');
            const fullTitle='РИБ уже получила пакет, но кассовые чеки проводятся по несколько минут';
            type('  '+fullTitle.toUpperCase()+'  ');
            if (document.querySelector('#results a[data-card]')?.dataset.card!=='CASE-BUL-RETAIL-CHECK-LOAD')
              throw Error('a whole title must outrank generic symptom pairs');
            enter();
            if (document.getElementById('reader').hidden || document.getElementById('articleTitle').textContent!==fullTitle)
              throw Error('Enter on a unique whole title must open that article');
            document.getElementById('back').click();
            type('пожалуйста подскажите почему так долго закрывается месяц');
            if (document.querySelector('#results a[data-card]')?.dataset.card !== 'PLAYBOOK-ERP-MONTH-CLOSE') {
              throw Error('the employee question must first find the stage measurement method');
            }
            type('после записи список не обновляется');
            if (document.querySelector('#results a[data-card]')?.dataset.card !== 'KB-CLIENT-REFRESH') {
              throw Error('list refresh after saving must find the matching investigation method');
            }
            search.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowDown',bubbles:true}));
            if (document.activeElement?.dataset.card !== 'KB-CLIENT-REFRESH') throw Error('down moves to the result');
            enter();
            await new Promise(resolve => setTimeout(resolve, 25));
            const sectionHeadings = [...document.querySelectorAll('#sheet h2')].map(h => h.textContent);
            const firstStep = document.querySelector('#sheet ol li');
            const context = document.querySelector('#sheet section.article-context');
            if (!document.body.classList.contains('single-article') || document.querySelector('#browse .layout').getClientRects().length ||
                !document.getElementById('back').getClientRects().length) throw Error('unique article must use the reading area');
            if (!context?.getClientRects().length || !context.querySelector('dd')?.textContent.includes('8.3.27.2074') ||
                !firstStep?.textContent.includes('уже сохранённый документ') || sectionHeadings[0] !== 'Признаки' ||
                sectionHeadings[1] !== 'Что проверить' || !document.querySelector('.article-first')?.contains(firstStep) ||
                context.querySelector('details') || context.textContent.includes('Нет сведений'))
              throw Error('published context or first check is not directly available');
            const more = document.querySelector('.article-first .article-alternatives');
            if (!more || more.open || !more.querySelector('li')) throw Error('alternative search terms must be available on demand');
            const linked = [...document.querySelectorAll('#sheet a[data-card]')].map(a => a.dataset.card);
            const related = document.querySelector('#sheet .article-related');
            if (related?.open || related && [...related.querySelectorAll('a')].some(a =>
                linked.filter(id => id===a.dataset.card).length > 1)) throw Error('duplicate navigation in the employee article');
            document.getElementById('back').click();
            if (search.value !== 'после записи список не обновляется') throw Error('return preserves the employee question');
            type('блокировка');
            const alternatives = document.querySelectorAll('#results a[data-card]');
            if (alternatives.length < 2) throw Error('expected several matching articles');
            alternatives[0].click();
            await new Promise(resolve => setTimeout(resolve, 25));
            if (!document.body.classList.contains('portal-reading') || document.body.classList.contains('single-article') ||
                document.getElementById('reader').parentElement !== document.querySelector('#browse .layout') ||
                alternatives[0].getAttribute('aria-current') !== 'page') throw Error('multiple matches must remain navigable');
            document.getElementById('back').click();
            type('долго открывается карточка номенклатуры');
            enter();
            if (document.getElementById('reader').hidden || document.getElementById('articleCode').textContent !== 'PLAYBOOK-SLOW-FORM') {
              throw Error('Enter on one symptom match opens its article');
            }
            if (document.querySelector('#sheet .article-context')) throw Error('an article without recorded data has an empty example');
            document.getElementById('back').click();
            type('  ' + id.toLowerCase() + '  ');
            enter({isComposing:true});
            if (!document.getElementById('reader').hidden) throw Error('composition must keep editing the search');
            enter();
            if (document.getElementById('reader').hidden || document.getElementById('articleCode').textContent !== id ||
                document.activeElement.id !== 'articleTitle') throw Error('Enter on a complete article code must open that article');
            document.getElementById('back').click();
            if (search.value.trim() !== id.toLowerCase()) throw Error('returning to the list lost the search');
            const route = async query => {
              const changed = new Promise(resolve => window.addEventListener('hashchange', resolve, {once:true}));
              location.hash = new URLSearchParams({mode:'articles',q:query,from:'connections'}).toString();
              await changed;
              await new Promise(resolve=>setTimeout(resolve,30));
            };
            await route('долго проводится заказ клиента');
            if (document.getElementById('reader').hidden ||
                document.getElementById('articleCode').textContent!=='PLAYBOOK-SLOW-DOCUMENT-POSTING' ||
                document.activeElement?.id!=='articleTitle') throw Error('single lookup must open the article');
            document.getElementById('back').click();
            if (!document.getElementById('reader').hidden || search.value!=='долго проводится заказ клиента' ||
                new URLSearchParams(location.hash.slice(1)).has('from')) throw Error('return looped');
            await route('блокировка');
            if (!document.getElementById('reader').hidden || document.querySelectorAll('#results a[data-card]').length<2 ||
                document.activeElement!==search) throw Error('keep alternatives available from keyboard');
            await route('блокировка несуществующееслово пингвины');
            if (!document.getElementById('reader').hidden || document.activeElement!==search ||
                !document.getElementById('empty').getClientRects().length) throw Error('keep an empty search editable');
            await route('карточка номенклатуры пингвины');
            if (!document.getElementById('reader').hidden || document.getElementById('basisNote').hidden ||
                document.activeElement!==search) throw Error('never open an approximate answer automatically');
            document.body.dataset.articleReferenceResult = 'passed';
          } catch (error) { document.body.dataset.articleReferenceResult = error.message; }
        })();
        </script>"""
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True)
            page = server.library.page

            def with_probe(route):
                content = page(route)
                if content is not None and route.endswith('index.html'):
                    return content.replace(b'</body>', inside.encode() + b'</body>')
                return content

            with server, patch.object(server.library, 'page', side_effect=with_probe):
                url = server.origin + server.library.open()['url']
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    output = subprocess.run(
                        [chrome, '--headless', '--disable-gpu', '--disable-background-networking', '--no-first-run',
                         '--no-default-browser-check', '--disable-extensions', '--user-data-dir=' + str(root / 'browser'),
                         '--dump-dom', '--virtual-time-budget=12000', url],
                        capture_output=True, timeout=45)
                finally:
                    server.shutdown()
                    thread.join()
            self.assertEqual(output.returncode, 0)
            result = re.search(rb'<body\b[^>]*data-article-reference-result="([^"]+)"', output.stdout)
            self.assertIsNotNone(result, 'the reader did not complete the clipboard check')
            self.assertEqual(unescape(result[1].decode('utf-8')), 'passed')

    def test_bundled_article_opens_by_exact_code_and_offers_the_code_to_the_employee(self):
        import tempfile
        from unittest.mock import patch
        from portal_browser import run_portal_scenario
        from src.techexpert import gui

        scenario = r"""
            await click(tab('knowledge'));
            check(!q('#knowledge-bundled').hidden, 'open the bundled search');
            const find = async value => {
                q('#knowledge-query').value = value;
                q('#knowledge-form').requestSubmit();
                await ready();
            };
            await find('номенклатура зависает при открытии карточки');
            check(q('#knowledge-card').hidden && q('#knowledge-results button'), 'a symptom offers a list');
            await find('playbook-slow-form');
            check(!q('#knowledge-card').hidden && q('#knowledge-code').value === 'PLAYBOOK-SLOW-FORM',
                  'the exact code opens the pinned article');
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{throw Error('denied');}}});
            await click(q('#knowledge-copy-code'));
            await new Promise(resolve => setTimeout(resolve, 10));
            const field = q('#knowledge-code');
            check(document.activeElement === field && field.selectionStart === 0 && field.selectionEnd === field.value.length,
                  'keyboard copy selects the complete visible code');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True)
            with patch.object(server.library, 'open', return_value={}):
                run_portal_scenario(self, root, server, scenario)


if __name__ == '__main__':
    unittest.main()
