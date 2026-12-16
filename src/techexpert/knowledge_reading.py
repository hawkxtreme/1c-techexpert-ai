"""Stateless retrieval of public reading references from the bundled bibliography."""

from functools import lru_cache
import re
from urllib.parse import urlsplit

from .inputs import InputError, json_value, read_snapshot
from .knowledge import ROOT, _ids, _member, _text, _url
from .knowledge_search import NONSPECIFIC, _key, _query_terms, _words
from .release_packages import KNOWLEDGE_DOCUMENTS


MEMBER = 'docs/knowledge-reading.json'
ISSUE_NUMBER = re.compile(r'(?<!\w)(?:ef_)?(00[-_]\d{8}|сппр\d{8}|\d{8})(?!\w)', re.IGNORECASE)
# Alternative words an operator may use for the same search signal. An
# expanded term ranks below a direct match and never establishes a diagnosis.
WORD_GROUPS = (
    'взаимоблокировка дедлок deadlock deadlocks',
    'дубли дублей дубликат дублируется дублирование дублирующихся задвоение задвоились двоится',
    'пропал пропала пропали исчез исчезли исчезла отсутствует отсутствуют потеря',
    'тормозит тормозят медленный медленно замедление длительность',
    'бэкап бекап backup дамп резервирование резервный pg_probackup pg_dump',
    'печать распечатать напечатать принтер',
    'сканер сканирование штрихкод штрих-код',
    'подписать подпись подписание эцп кэп',
    'зарплата зарплату заработная',
)
ALTERNATIVES = {}
for group in WORD_GROUPS:
    stems = frozenset(_key(word) for word in _words(group))
    ALTERNATIVES.update((stem, stems) for stem in stems)


def _result(row, kind):
    url = _url(row['url'])
    status = _text(row['status'], 128) if kind == 'material' else 'Запись бюллетеня исправлений'
    metadata = {name: _text(row[name], 512) if row.get(name) else None
                for name in ('link_state', 'product', 'topic', 'code', 'version', 'archive_version')}
    return dict(kind=kind, title=_text(row['title'], 1024), url=url,
                source=_text(row.get('publisher') or urlsplit(url).hostname, 512),
                status=status, related_cards=_ids(row.get('cards', [])), **metadata)


def search_reading(query, *, kind='all', limit=5, root=None):
    if not isinstance(query, str) or not 1 <= len(query.strip()) <= 500:
        raise InputError('reading query must contain 1..500 characters')
    if kind not in ('all', 'material', 'issue') or type(limit) is not int or not 1 <= limit <= 20:
        raise InputError('reading search requires all, material or issue and a limit of 1..20')
    path = _member(ROOT if root is None else root, MEMBER)
    data = json_value(read_snapshot(path, KNOWLEDGE_DOCUMENTS[MEMBER]).decode('utf-8-sig'), reject_duplicates=True)
    revision = _text(data['revision'], 128)
    terms = set(_query_terms(query))
    numbers = {number.casefold().replace('_', '-') for number in ISSUE_NUMBER.findall(query)}
    # Generic "ошибка в базе" alone offers no lead. With a concrete term,
    # speed or disappearance can still help distinguish otherwise equal titles.
    anchors = terms - NONSPECIFIC - numbers
    alternatives = {term: ALTERNATIVES.get(term, frozenset()) - {term} for term in terms}
    stem = lru_cache(maxsize=8192)(_key)
    candidates = []
    frequency = dict.fromkeys(terms, 0)
    for row_kind, field in (('material', 'materials'), ('issue', 'issues')):
        if kind not in ('all', row_kind):
            continue
        for row in data[field]:
            if numbers:
                code = (row.get('code') or '').casefold()
                if code not in numbers and (not ISSUE_NUMBER.fullmatch(code) or code[-8:] not in numbers):
                    continue
            title = _text(row['title'])
            title_terms = {stem(word) for word in _words(title)}
            context_fields = [row.get(name) or '' for name in ('topic', 'product', 'version', 'archive_version', 'code')]
            context = ' '.join(context_fields + row.get('cards', []))
            context_terms = {stem(word) for word in _words(context)}
            notes = {stem(word) for word in _words(row.get('why') or '')}
            present = title_terms | context_terms | notes
            matched = terms & present
            expanded = {term for term in terms - matched if alternatives[term] & present}
            for term in matched | expanded:
                frequency[term] += 1
            direct_anchor = anchors & (title_terms | context_terms)
            anchor_count = len(anchors & (matched | expanded))
            if not numbers and (not anchor_count or (len(anchors) > 2 and anchor_count < 2)
                                or not (direct_anchor or expanded or len(matched) > 1)):
                continue
            weights = {}
            for term in matched | expanded:
                if term in title_terms:
                    weight = 12
                elif alternatives[term] & title_terms:
                    weight = 9
                elif term in context_terms:
                    weight = 6
                elif alternatives[term] & context_terms:
                    weight = 4
                else:
                    weight = 2
                weights[term] = weight
            candidates.append((weights, title, row_kind, row))
    ranked = []
    for weights, title, row_kind, row in candidates:
        # A relatively rare term such as "дубли" is more informative than
        # "отчёт". bit_length gives a bounded logarithmic frequency discount.
        score = sum(weight / frequency[term].bit_length() for term, weight in weights.items())
        ranked.append((-score, -len(weights), row.get('status') != 'Источник карточки',
                       title.casefold(), row['url'], row_kind, row))
    ranked.sort(key=lambda item: item[:-1])
    return dict(catalog_revision=revision, scope='public_reading_references', reference_only=True,
                total_matches=len(ranked), matches=[_result(row, row_kind) for *_, row_kind, row in ranked[:limit]])
