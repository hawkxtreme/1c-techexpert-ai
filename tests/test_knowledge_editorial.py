"""Editorial release checks are separate from card search and operator-owned proposals."""
from copy import deepcopy
import json
import unittest

from scripts import check_knowledge_reviews as reviews
from src.techexpert import knowledge


class EditorialReviewTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = knowledge.load_library()
        cls.baseline = json.loads(reviews.BASELINE.read_bytes())

    def test_every_registered_source_is_indexed_and_cited_cards_are_reachable(self):
        from scripts import generate_knowledge_reading as reading
        from src.techexpert.knowledge_reading import search_reading

        data = json.loads((reading.DOCS / 'knowledge-reading.json').read_bytes())
        coverage = reading.check_bibliography(data)
        self.assertEqual(coverage['cards'], len(self.library['cards']))
        self.assertEqual(coverage['direct'], sum(len(row['sources']) for row in self.library['cards']))
        self.assertGreaterEqual(coverage['direct'], 564)
        document = reading.render_reading(data)
        self.assertEqual(document, (reading.DOCS / 'knowledge-reading.md').read_text('utf-8'))
        for code in ('PLAYBOOK-SQL-CERTIFICATE-TIME', 'PLAYBOOK-ERP-MONTH-CLOSE', 'PLAYBOOK-ERP-ACCESS-UPDATE'):
            self.assertIn(f'knowledge-library.html#card={code})', document)
        for query, code in [('Certificate requirements for SQL Server', 'PLAYBOOK-SQL-CERTIFICATE-TIME'),
                            ('Event log', 'PLAYBOOK-ERP-MONTH-CLOSE')]:
            found = search_reading(query, kind='material')
            self.assertTrue(found['reference_only'])
            self.assertTrue(any(code in item['related_cards'] for item in found['matches']))

    def test_bibliography_rejects_missing_or_ambiguous_links_and_keeps_thematic_ones(self):
        from scripts.generate_knowledge_reading import check_card_links

        index = dict(cards=[dict(id='POST',sources=['posted']),dict(id='WAIT',sources=['waits'])],
                     sources=[dict(id='posted',url='https://example.org/a'),dict(id='waits',url='https://example.org/b')])
        posting = dict(url='https://example.org/a',cards=['POST','WAIT'])
        waiting = dict(url='https://example.org/b',cards=['WAIT'])
        valid = dict(materials=[posting,waiting])
        self.assertEqual(check_card_links(valid,index), dict(cards=2,sources=2,urls=2,direct=2,thematic=1))
        for rows in ([posting], [posting,waiting,waiting], [posting,dict(waiting,cards=['OTHER'])],
                     [posting,dict(waiting,cards=['WAIT','WAIT'])], [posting,dict(waiting,cards=[])]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                check_card_links(dict(materials=rows),index)

    def test_historical_exceptions_cannot_silently_expand(self):
        self.assertEqual(knowledge.digest(self.baseline),
                         '1b421da5ff6e9afe86e000cee7e39de29e4f625bba1d5fe8c65fc8f66c53c328')
        self.assertFalse(reviews.audit(self.library, self.baseline)['failed'])
        strict = reviews.audit(self.library, self.baseline, strict=True)
        self.assertEqual((strict['failed'], strict['historical']), (0, 0))
        audited = {row['id'] for row in strict['reviews']}
        self.assertLessEqual(self.baseline.keys(), audited)
        self.assertFalse(strict['technical_truth_judged'])
        self.assertFalse(strict['reviewer_identity_verified'])

    def fixture(self):
        library = deepcopy(self.library)
        card = next(c for c in library['cards'] if c['id'] == 'KB-MECHANISM-MIXED-WAITS')
        card['status'] = 'reviewed'
        # Synthetic declaration only. No public card is edited or reviewed by this test.
        card['date'] = '2020-01-01'
        receipt = dict(basis_sha256=reviews.fingerprints(library)[card['id']], reviewer='Synthetic editor',
                       reviewed_on='2020-01-02', rights_check='Synthetic content only',
                       control='Fixture pair 1', procedure='Compare fixture identifiers',
                       result='Supported in the fixture', limits='Synthetic data only',
                       anonymization=dict(status='checked', basis='No live data in this fixture'),
                       claims=dict(published=dict(outcome='supported', basis='Fixture reference'),
                                   cycle=dict(outcome='hypothesis', basis='No independent observation')))
        card['editorial_review'] = receipt
        return library, card, receipt

    def row(self, library):
        return next(r for r in reviews.audit(library, self.baseline)['reviews']
                    if r['id'] == 'KB-MECHANISM-MIXED-WAITS')

    def test_promoting_or_changing_a_declaration_requires_all_review_fields(self):
        library, card, receipt = self.fixture()
        self.assertFalse(self.row(library)['errors'])
        self.assertFalse(self.row(library)['legacy'])
        del card['editorial_review']
        self.assertIn('missing_or_invalid_review', self.row(library)['errors'])
        for replacement in [dict(reviewer=' '), dict(reviewed_on='2019-01-01'), dict(reviewed_on='9999-12-31'),
                            dict(control=''), dict(result=None), dict(procedure=' '), dict(limits=[]),
                            dict(rights_check=''), dict(anonymization=dict(status='pending', basis='pending')),
                            dict(claims={}), dict(claims={**receipt['claims'],
                                'cycle': dict(outcome='supported', basis='Unwarranted upgrade')})]:
            with self.subTest(replacement=replacement):
                card['editorial_review'] = dict(receipt, **replacement)
                self.assertTrue(self.row(library)['errors'])
        card['editorial_review'] = receipt
        card['status'] = 'validated_in_lab'
        self.assertIn('review_basis_changed', self.row(library)['errors'])

    def test_links_and_dates_do_not_invalidate_evidence_but_changed_inputs_do(self):
        library, card, _ = self.fixture()
        source = library['sources'][card['sources'][0]]
        source.update(link=dict(state='unavailable', checked_at='2026-01-01', reason='Synthetic outage'),
                      checked_at='2026-01-01')
        self.assertFalse(self.row(library)['errors'])
        self.assertGreater(self.row(library)['link_warnings'], 0)
        dep = next(c for c in library['cards'] if c['id'] == card['depends_on'][0])
        for item, field, change in [(source, 'url', 'https://example.invalid/fixture'),
                                    (card, 'content_sha256', 'a'*64), (dep, 'content_sha256', 'b'*64),
                                    (card, 'applicability', 'A different environment')]:
            with self.subTest(field=field):
                old = item[field]
                item[field] = change
                self.assertIn('review_basis_changed', self.row(library)['errors'])
                item[field] = old
        source['lifecycle'] = dict(state='withdrawn', reason='Synthetic withdrawal')
        self.assertIn('technical_review_required', self.row(library)['errors'])
