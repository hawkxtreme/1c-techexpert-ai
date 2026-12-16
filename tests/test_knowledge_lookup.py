"""Distinguish a reported symptom or named TJ reference from an observed event."""
import json
import unittest

from src.techexpert import knowledge, knowledge_search


class KnowledgeLookupTests(unittest.TestCase):
    def test_scheduled_os_points_take_priority_when_sampling_is_incomplete(self):
        cases = (
            ('Проверить окно сбора метрик ОС Windows, пропуски отсчётов, ожидаемый интервал, покрытие incomplete.',
             'KB-OS-SAMPLE-COVERAGE'),
            ('Сбор счётчиков Windows завершился. Есть пропуски отсчётов. Можно ли судить о загрузке диска?',
             'KB-OS-SAMPLE-COVERAGE'),
            ('Windows сообщает о нехватке памяти, событие Resource-Exhaustion-Detector 2004.',
             'KB-WIN-MEMORY-COMMIT'),
        )
        for query, expected in cases:
            with self.subTest(query=query):
                answer = knowledge.search(query, limit=3, brief=True)
                self.assertEqual(answer['matches'][0]['id'], expected)
                self.assertFalse(answer['matches'][0]['diagnosis_for_current_case_established'])

    def test_existing_source_tree_can_be_checked_after_designer_license_failure(self):
        source_card = 'KB-1C-SOURCE-SNAPSHOT-AFTER-EXPORT'
        samples = (
            ('Конфигуратор сообщил «Не найдена лицензия» при выгрузке. Уже есть src/cf с Configuration.xml.',
             source_card),
            ('Как проверить Configuration.xml в уже выгруженном каталоге исходников 1С?', source_card),
            ('Не найдена лицензия для использования программы при запуске тонкого клиента.',
             'KB-1C-STARTUP-LICENSE'),
        )
        for query, expected in samples:
            with self.subTest(query=query):
                candidates = knowledge.search(query, limit=3, brief=True)['matches']
                self.assertEqual(candidates[0]['id'], expected)
                self.assertFalse(candidates[0]['diagnosis_for_current_case_established'])

    def test_related_guide_needs_two_shared_clues_and_preserves_lead(self):
        for text, lead, guide in [
                ('Пакет ушёл, а в другой базе обмена документ так и не появился',
                 'KB-EXCHANGE-MISSING-CHANGE', 'PLAYBOOK-EXCHANGE-TWO-BASES'),
                ('Изменили расширение, у сотрудника в открытом сеансе осталось старое поведение',
                 'KB-PLATFORM-EXTENSION-APPLICABILITY', 'KB-SESSION-EXTENSION-STATE')]:
            with self.subTest(guide=guide):
                answer = knowledge.search(text, limit=5, brief=True)
                ids = [row['id'] for row in answer['matches']]
                self.assertEqual(ids[0], lead)
                self.assertIn(guide, ids)
                self.assertTrue(all(not row['diagnosis_for_current_case_established'] for row in answer['matches']))

    def test_related_guide_cannot_supply_a_missing_or_negated_clue(self):
        from types import SimpleNamespace
        lead = dict(id='first', related=['next'])
        related = dict(id='next', related=[])
        evidence = SimpleNamespace(positive={'first': {'обмен':'signs','документ':'title'}, 'next': {'обмен':'title'}},
                                   size=100, frequency={'обмен':9, 'документ':41})
        rank = knowledge_search._linked_topic
        self.assertFalse(rank(evidence, lead, related))
        evidence.positive['next']['документ'] = 'steps'
        self.assertTrue(rank(evidence, lead, related))
        evidence.positive['first'].pop('обмен')
        self.assertFalse(rank(evidence, lead, related))

    def test_related_guide_requires_a_distinctive_title_and_editorial_link(self):
        from types import SimpleNamespace
        lead, other = dict(id='first', related=[]), dict(id='next', related=[])
        evidence = SimpleNamespace(positive={'first': {'обмен':'title','документ':'signs'},
                                            'next': {'обмен':'title','документ':'steps'}},
                                   size=100, frequency={'обмен':9, 'документ':41})
        rank = knowledge_search._linked_topic
        self.assertFalse(rank(evidence, lead, other))
        other['related'] = ['first']
        self.assertTrue(rank(evidence, lead, other))
        evidence.frequency['обмен'] = 51
        self.assertFalse(rank(evidence, lead, other))
        evidence.frequency['обмен'] = 9
        evidence.positive['next']['обмен'] = 'steps'
        self.assertFalse(rank(evidence, lead, other))

    def test_brief_search_keeps_ranking_scope_and_pinned_navigation(self):
        query = 'Долго проводится заказ клиента'
        full = knowledge.search(query, excerpt_chars=0)
        brief = knowledge.search(query, brief=True)
        self.assertNotIn('brief', full)
        self.assertTrue(brief['brief'])
        self.assertEqual(brief['open_with'], 'knowledge.card')
        for key in ('knowledge_digest', 'next_offset', 'total_matches', 'result_status', 'conflicts'):
            self.assertEqual(brief[key], full[key])
        self.assertEqual(brief['next_offset'], 5)
        for hit, original in zip(brief['matches'], full['matches'], strict=True):
            for name in ('id', 'revision', 'score', 'status', 'type', 'applicability', 'applicability_check',
                         'matching_count', 'hypothesis_only', 'review_required', 'untrusted_reference_content',
                         'requires_applicability_check', 'technical_truth_judged', 'diagnosis_for_current_case_established'):
                self.assertEqual(hit[name], original[name])
            self.assertFalse({'path', 'sources', 'related', 'technical_links', 'excerpt'}.intersection(hit))
            self.assertTrue(hit['truncated'])
            self.assertEqual(hit['matching'], original['matching'][:2])
            self.assertEqual(hit['matching_truncated'], len(hit['matching']) < hit['matching_count'])
        self.assertLess(len(json.dumps(brief, ensure_ascii=False)), len(json.dumps(full, ensure_ascii=False)) * 0.6)
        digest = brief['knowledge_digest']
        first = brief['matches'][0]
        card = knowledge.get_card(first['id'], expected_knowledge_digest=digest)
        self.assertEqual(card['revision'], first['revision'])
        self.assertTrue(card['body'] and card['sources_metadata'])
        rest = knowledge.search(query, brief=True, expected_knowledge_digest=digest,
                                offset=brief['next_offset'], excerpt_chars=0)
        self.assertTrue(rest['matches'])
        self.assertFalse({x['id'] for x in rest['matches']}.intersection(x['id'] for x in brief['matches']))
        for params in (dict(offset=brief['next_offset']), dict(expected_knowledge_digest='0' * 64),
                       dict(excerpt_chars=1), dict(excerpt_chars=False)):
            with self.assertRaises(knowledge.InputError):
                knowledge.search(query, brief=True, **params)
        for flag in (1, 'true', None):
            with self.assertRaises(knowledge.InputError):
                knowledge.search(query, brief=flag)

    def test_posting_guide_distinguishes_journal_coverage_from_a_measured_cause(self):
        for phrase in ('На копии ERP вижу старые замеры, а событий проведения за день нет',
                       'Почему для девяти проведений найдено пять событий ЖР',
                       'Проведение реализации заняло больше минуты'):
            with self.subTest(phrase=phrase):
                hit = knowledge.search(phrase, limit=1)['matches'][0]
                self.assertEqual(hit['id'], 'PLAYBOOK-SLOW-DOCUMENT-POSTING')
                self.assertTrue(hit['hypothesis_only'])
                self.assertFalse(hit['diagnosis_for_current_case_established'])
                self.assertTrue(any(m['basis'] == 'two_reported_clues' for m in hit['matching']))

    def test_general_journal_questions_and_refresh_still_find_their_own_guides(self):
        for phrase, want in (('Неизвестен часовой пояс журнала регистрации','KB-JR-READINESS'),
                             ('Долго открывается журнал регистрации','KB-TJ-EVENTLOG-INDEX'),
                             ('После проведения список не обновился','KB-CLIENT-REFRESH')):
            with self.subTest(phrase=phrase):
                self.assertEqual(knowledge.search(phrase, limit=1)['matches'][0]['id'], want)

    def test_inverted_symptom_keeps_both_clues_and_remains_a_hypothesis(self):
        for phrase in ('после записи документа зависает форма', 'после сохранения висит форма',
                       'Зависает форма после записи накладной'):
            with self.subTest(phrase=phrase):
                hit = knowledge.search(phrase, limit=1)['matches'][0]
                self.assertEqual(hit['id'], 'KB-CLIENT-REFRESH')
                self.assertTrue(hit['hypothesis_only'])
                self.assertTrue(any(m['basis'] == 'two_reported_clues' for m in hit['matching']))

    def test_negated_reversed_phrase_does_not_assert_a_positive_pair(self):
        for phrase in ('после записи не зависает форма', 'после записи форма не зависает'):
            hits = knowledge.search(phrase, limit=10)['matches']
            self.assertFalse(any(m['basis'] == 'two_reported_clues' for hit in hits
                                 if hit['id'] == 'KB-CLIENT-REFRESH' for m in hit['matching']))

    def test_explicit_event_text_is_a_lookup_not_an_observed_event(self):
        for query, suffix in (('взаимоблокировка TDEADLOCK','TDEADLOCK'),
                              ('ожидание блокировки TLOCK','TLOCK'), ('тайм-аут ttimeout','TTIMEOUT')):
            with self.subTest(query=query):
                result = knowledge.search(query, limit=1)
                row = result['matches'][0]
                self.assertEqual(row['id'], 'KB-TJ-'+suffix)
                self.assertTrue(all(m['kind'] != 'event' for m in row['matching']))
                page = knowledge.search(query, limit=1, offset=1,
                                        expected_knowledge_digest=result['knowledge_digest'])
                self.assertNotIn(row['id'], [card['id'] for card in page['matches']])

    def test_version_conflict_does_not_promote_unrelated_articles(self):
        for query, engine, version, supported, code in (
                ('Query Store и замедление одного запроса после смены плана',
                 'sqlserver', '2017', '2019', 'KB-MSSQL-QUERY-STORE'),
                ('Нужна история ожиданий PostgreSQL за вчера, есть лишь текущая активность',
                 'postgresql', '15.1', '16.16', 'KB-PG-HISTORY')):
            scope = dict(database_mode='server', dbms_engine=engine, dbms_version=version)
            for brief in (False, True):
                with self.subTest(engine=engine, brief=brief):
                    answer = knowledge.search(query, environment=scope, brief=brief)
                    self.assertEqual(answer['result_status'], 'outside_reported_scope')
                    self.assertEqual(answer['matches'], [])
                    self.assertIsNone(answer['next_offset'])
                    self.assertEqual(answer['excluded_matches'][0]['id'], code)
                    self.assertTrue(any(r.get('dimension')=='dbms_version' and r.get('reported')==version
                                        for r in answer['excluded_matches'][0]['reasons']))
                    self.assertIn(version, answer['clarification'])
            current = knowledge.search(query, environment=dict(scope,dbms_version=supported))
            self.assertIn(code,[m['id'] for m in current['matches']])
            unknown = knowledge.search(query, environment=dict(scope,dbms_version='unknown'))
            self.assertIn(code,[m['id'] for m in unknown['matches']])

    def test_excluded_topic_does_not_hide_direct_codes_or_observed_events(self):
        env = dict(dbms_engine='sqlserver',dbms_version='2017')
        query = 'Query Store и замедление одного запроса после смены плана'
        named = knowledge.search(query + ' KB-TJ-TLOCK', environment=env)
        self.assertIn('KB-TJ-TLOCK',[m['id'] for m in named['matches']])
        observed = knowledge.search(query,environment=env,events=['TTIMEOUT'])
        self.assertIn('KB-TJ-TTIMEOUT',[m['id'] for m in observed['matches']])
        self.assertIn('KB-MSSQL-QUERY-STORE',[m['id'] for m in observed['excluded_matches']])

    def test_explicit_scope_and_observed_events_retain_priority(self):
        query = 'ожидание блокировки TLOCK'
        hit = knowledge.search(query, events=['TTIMEOUT'], limit=1)['matches'][0]
        self.assertEqual(hit['id'], 'KB-TJ-TTIMEOUT')
        self.assertTrue(any(m['kind'] == 'event' and m['term'] == 'TTIMEOUT' for m in hit['matching']))
        self.assertFalse(any(m['kind'] == 'event' and m['term'] == 'TLOCK' for m in hit['matching']))
        filtered = knowledge.search(query, card_type='method', limit=5)
        self.assertNotIn('KB-TJ-TLOCK', [m['id'] for m in filtered['matches']])

    def test_embedded_or_excluded_names_do_not_get_direct_lookup_priority(self):
        for word in ('без TLOCK','TLOCK нет','не TLOCK','Нет TLOCK','кроме tlock','Xtlock','TLOCK2'):
            self.assertNotIn('tlock', knowledge_search._reported_event_terms(word))
        self.assertNotIn('call', knowledge_search._reported_event_terms('call connection'))
        self.assertIn('call', knowledge_search._reported_event_terms('событие CALL'))

    def test_complaint_can_link_a_title_to_its_scope_or_a_technical_name(self):
        for phrase, target in (
                ('Пользователь не видит расширение в текущем сеансе', 'KB-SESSION-EXTENSION-STATE'),
                ('В журнале регистрации есть ConfigExtensionApplyError при открытии базы',
                 'KB-SESSION-EXTENSION-STATE'),
                ('Запрос в цикле обращается к базе для каждой строки', 'KB-1C-QUERY-BATCH'),
                ('При проведении накладной SQL Server показывает блокирующий сеанс',
                 'KB-MSSQL-BLOCKING')):
            with self.subTest(phrase=phrase):
                hit = knowledge.search(phrase, limit=1)['matches'][0]
                self.assertEqual(hit['id'], target)
                self.assertFalse(hit['diagnosis_for_current_case_established'])
                self.assertFalse(any(term['kind'] == 'event' for term in hit['matching']))

    def test_technical_context_preserves_literal_terms_and_respects_negation(self):
        cards = knowledge.load_library()['cards']
        target = next(card for card in cards if card['id'] == 'KB-QUERY-NULL')
        for query, supported in (
                ('После левого соединения запрос вернул NULL', True),
                ('После левого соединения запрос вернул не NULL', False),
                ('После левого соединения запрос вернул NULL нет', False),
                ('После левого соединения запрос вернул NULLABLE', False),
                ('Левого. Соединения запрос вернул NULL', False)):
            with self.subTest(query=query):
                terms = knowledge_search._query_terms(query)
                evidence = knowledge_search._TopicEvidence(cards, query, terms, {})
                _, signals, _, _ = knowledge_search._matches(target, terms, set(), set(), False, (), set())
                self.assertEqual(evidence.technical_context(target, signals), supported)
        hits = knowledge.search('После левого соединения запрос вернул NULL', limit=5)['matches']
        self.assertIn(target['id'], [hit['id'] for hit in hits])

    def test_positive_context_requires_distinct_terms_and_is_local_to_this_search(self):
        cards = knowledge.load_library()['cards']
        target = next(card for card in cards if card['id'] == 'KB-SESSION-EXTENSION-STATE')
        previous = None
        for query, expected in (('расширение в текущем сеансе', True),
                                ('без расширения в текущем сеансе', False),
                                ('кроме расширения в текущем сеансе', False),
                                ('расширение расширения расширений в сеансе', False)):
            evidence = knowledge_search._TopicEvidence(cards, query, knowledge_search._query_terms(query), {})
            self.assertIsNot(previous, evidence.key)
            self.assertEqual(evidence.corroborated(target), expected, query)
            previous = evidence.key

    def test_suffix_index_preserves_longest_legal_ending_and_text_control_boundaries(self):
        for suffix in knowledge_search.ENDINGS:
            for base in ('проверочн', 'я', 'жжж', 'тест'):
                word = base + suffix
                vowel = knowledge_search.VOWEL.search(word)
                expected = word
                if len(word) >= 5 and vowel:
                    for ending in knowledge_search.ENDINGS:
                        if word.endswith(ending) and len(word)-len(ending) >= max(3, vowel.end()):
                            expected = word[:-len(ending)]
                            break
                self.assertEqual(knowledge_search._key(word), expected)
        for n in range(32):
            value = 'а' + chr(n) + 'б'
            if n in (9, 10, 13):
                self.assertEqual(knowledge._text(value), value)
            else:
                with self.assertRaises(knowledge.InputError):
                    knowledge._text(value)
