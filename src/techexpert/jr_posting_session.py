"""Compare a verified BSP posting or one bounded sample with a retained registration journal."""
from collections import defaultdict
from datetime import timedelta
from hashlib import sha256

from . import apdex, apdex_recorded, artifacts, bsp_posting, context_coverage, context_fields, native_jr
from .inputs import InputError, json_value
from .profile_resources import effective_profile
from .sample_description import _load, MAX_TOTAL_BYTES


VIEW = 'jr-posting-session'
SAMPLE_VIEW = 'jr-posting-sample'
VIEWS = (VIEW, SAMPLE_VIEW)
READER_CAPABILITY = 32
SAMPLE_READER = 34
MAX_EXAMPLES = 3
LIMITATION = ('Совпадение номера сеанса и времени даёт кандидата для проверки. '
              'Проверьте происхождение записей, время жизни сеанса и часы источников.')
NEXT_CHECK = {
    'no_matching_keys': 'Проверьте, настроены ли в этой конфигурации ключевые операции проведения.',
    'empty_import': 'Проверьте, сохранились ли замеры проведения за выбранный период.',
    'outside_window': 'Сверьте период обращения со временем начала замеров в сохранённой выборке.',
    'scan_limit_reached': 'Проверьте следующую часть журнала. По прочитанному фрагменту вывод делать рано.',
    'number_not_observed': 'Сверьте дату журнала и происхождение истории БСП. В копию базы могли попасть замеры другой базы.',
    'journal_offset_unknown': 'Уточните смещение часов журнала на дату операции. Часовой пояс компьютера для этого не подходит.',
    'time_unresolved': 'Проверьте метки времени и ненулевую длительность команды.',
    'number_only': 'Сверьте часы источников и период жизни сеанса. Номер сеанса мог использоваться повторно.',
    'time_and_number_candidates': 'Откройте пример по указанной записи БСП и проверьте границы сеанса и событие журнала.',
}


def anchor_ref(doc, args):
    item = next((a for a in doc['attachments'] if a['id'] == args['anchor_attachment'] and a['kind'] == 'artifact'), None)
    if not item:
        raise InputError('select a verified native posting attachment in the same revision')
    ref = dict(attachment=item['id'], source_id=item['target_id'], source_report_sha256=item['report_sha256'])
    if args['kind'] == VIEW:
        ref['record'] = args['record']
    return ref


def _posting(state, doc, anchor, aliases):
    attachment = dict(kind='artifact', target_id=anchor['source_id'], report_sha256=anchor['source_report_sha256'])
    pinned = context_coverage._pinned_report(state, attachment)
    if pinned.get('kind') != 'apdex' or not pinned['result'].get('native_posting_day'):
        raise InputError('a generic measurement file cannot establish native session identity')
    detail = apdex_recorded.view(state, doc, attachment, dict(kind=apdex_recorded.RECORD_VIEW, record=anchor['record']), aliases)
    evidence = detail['record']['evidence']
    verified = bsp_posting.saved_episode_scope(state, pinned, evidence, investigation=doc)
    if 'base_scope' not in verified:
        raise InputError('select a posting captured for this exact profile revision')
    source = _load(state, dict(kind='artifact', id=anchor['source_id']), MAX_TOTAL_BYTES, {})
    if source['report'] != pinned:
        raise InputError('posting evidence changed during reading')
    rows = json_value(source['payload'].decode('utf-8-sig'), reject_duplicates=True)
    return rows[evidence['row_index'] - 1], verified['base_scope']['key'], detail['record']


def _check_base(state, doc, journal, scope_key):
    # Attachment digests use canonical JSON. The artifact receipt pins the stored byte serialization.
    digest = sha256(artifacts.encoded(journal, artifacts.MAX_REPORT_BYTES)).hexdigest()
    request = artifacts.read_artifact_request(state, journal['artifact_id'], expected_report_sha256=digest)
    graph = doc['profile_snapshot']
    bases = [b['id'] for b, t in zip(graph['bases'], bsp_posting.targets(graph))
             if t and bsp_posting.measurement_scope(t)['key'] == scope_key]
    selected = [s for s in effective_profile(graph)['sources']
                if s['type'] == 'jr' and s['path'] and s['path'] == request['path']]
    if len(bases) != 1 or len(selected) != 1 or selected[0]['base_ids'] != bases:
        raise InputError('select an unambiguous registration journal bound to the measured base')
    settings = selected[0]['settings']
    if (settings.get('platform_version') != request.get('platform_version')
            or (settings.get('utc_offset') or None) != request.get('utc_offset')
            or request.get('utc_offset') != journal['result'].get('utc_offset')):
        raise InputError('journal platform and offset differ from this saved profile')
    # A configured path matches the profile. It does not prove that the copied records originated there.


def _scan(state, report, rows):
    """Match one-second JR intervals once. Session numbers stay in this local index."""
    if report['kind'] != 'native-jr' or report['result'].get('profile') != native_jr.WINDOWS_SERVER_PROFILE:
        raise InputError('select a supported sequential server registration journal')
    if len(rows) > bsp_posting.PER_KEY * len(bsp_posting.DOCUMENTS) * len(bsp_posting.ACTIONS):
        raise InputError('select one verified posting sample')
    comparable = report['result']['utc_offset'] is not None
    by_session = defaultdict(list)
    results = []
    for row in rows:
        if not 0 <= row['duration_seconds'] < bsp_posting.UNDER_SECONDS:
            raise InputError('select a posting shorter than 20 minutes')
        start = apdex.instant(row['started_at'])
        stop = start + timedelta(milliseconds=row['native_end_ms'] - row['native_start_ms'])
        result = dict(same_number_records=0, overlapping_records=0 if comparable and stop > start else None,
                      unplaced_same_number=0, examples=[])
        results.append(result)
        by_session[str(row['native_session_number'])].append((start, stop, result))

    # Compare decimal magnitudes without retaining journal identifiers or converting unbounded text to int.
    bounds = [(len(number), number) for number in by_session]
    low, high = (min(bounds), max(bounds)) if bounds else (None, None)
    all_below = all_above = True
    numbered = 0
    same_number = overlaps = ambiguous = 0
    precision = timedelta(seconds=1)

    def check(event):
        nonlocal same_number, overlaps, ambiguous, numbered, all_below, all_above
        number = event['session'].lstrip('0')
        if bounds and number and number.isascii() and number.isdecimal():
            numbered += 1
            if all_below or all_above:
                magnitude = len(number), number
                all_below = all_below and magnitude < low
                all_above = all_above and magnitude > high
        matches = by_session.get(number)
        if not matches:
            return False
        same_number += 1
        stamp = native_jr._record_stamp(event) if comparable else None
        hits = 0
        for start, stop, result in matches:
            result['same_number_records'] += 1
            if not comparable:
                continue
            if stamp is None:
                result['unplaced_same_number'] += 1
            elif stop > start and stamp < stop and start - stamp < precision:
                result['overlapping_records'] += 1
                hits += 1
                if len(result['examples']) < MAX_EXAMPLES:
                    result['examples'].append(dict(evidence=context_fields.proof(event), severity=event['severity'],
                                                   stamp_utc=stamp.isoformat(), precision_seconds=1))
        overlaps += int(hits > 0)
        ambiguous += int(hits > 1)
        return False

    # A JR event may intersect several commands. Count that record only once in the totals.
    _, scan = native_jr._parse_saved(state, report, select=check, select_retained=True)
    codes = {i['code'] for i in scan['issues']}
    limited = native_jr.RECORD_LIMIT_ISSUE in codes
    for result in results:
        if result['overlapping_records']:
            status = 'time_and_number_candidates'
        elif limited:
            status = 'scan_limit_reached'
        elif not result['same_number_records']:
            status = 'number_not_observed'
        elif not comparable:
            status = 'journal_offset_unknown'
        elif result['unplaced_same_number'] or result['overlapping_records'] is None:
            status = 'time_unresolved'
        else:
            status = 'number_only'
        result['status'] = status
    common = dict(journal_offset_known=comparable, scanned_records=scan['event_count'],
                  import_records=report['result']['event_count'], observed_local_range=scan['observed_local_range'],
                  scan_limit_reached=limited, parse_issues=bool(codes), verified_bytes=True, clock_alignment='unverified',
                  exact_correlation_allowed=False, can_establish_absence=False)
    timed = any(r['overlapping_records'] is not None for r in results)
    counts = dict(same_number_records=same_number, overlapping_records=overlaps if timed else None,
                  shared_candidate_records=ambiguous if timed else None,
                  ambiguous_dictionary='ambiguous_dictionary' in codes,
                  unresolved_dictionary='unresolved_dictionary_references' in codes)
    # These are local diagnostics only. Single-command responses retain their original contract.
    counts['numbered'] = numbered
    counts['disjoint'] = bool(numbered and (all_below or all_above))
    return common, counts, results


def compare(state, report, row):
    common, _, (result,) = _scan(state, report, [row])
    return dict(common, **result)


def _sample(state, doc, anchor, journal):
    attachment = dict(kind='artifact', target_id=anchor['source_id'], report_sha256=anchor['source_report_sha256'])
    pinned, meta, records, ranked, excluded, unknown = apdex_recorded.selected_sample(
        state, doc, attachment, dict(kind=apdex_recorded.SUMMARY_VIEW))
    native = pinned['result'].get('native_posting_day')
    if not native:
        raise InputError('select a retained native posting sample')
    rows, scope = bsp_posting.verified_sample_scope(state, pinned, doc)
    if rows != [row for row, _, _ in records] or excluded or unknown:
        raise InputError('native sample differs from the selected rows')
    _check_base(state, doc, journal, scope['key'])
    ordered = sorted(ranked, key=lambda x: (-x[0], x[1]))
    selected = [rows[pos - 1] for _, pos in ordered]
    common, counts, matches = _scan(state, journal, selected)
    by_number = sum(bool(m['same_number_records']) for m in matches)
    timed = sum(m['overlapping_records'] is not None for m in matches)
    hits = sum(bool(m['overlapping_records']) for m in matches)
    if not matches:
        status = ('outside_window' if rows else 'empty_import' if native['key_count'] else 'no_matching_keys')
    elif hits:
        status = 'time_and_number_candidates'
    elif common['scan_limit_reached']:
        status = 'scan_limit_reached'
    elif not by_number:
        status = 'number_not_observed'
    elif not common['journal_offset_known']:
        status = 'journal_offset_unknown'
    elif any(m['status'] == 'time_unresolved' for m in matches):
        status = 'time_unresolved'
    else:
        status = 'number_only'
    numbered, disjoint = counts.pop('numbered'), counts.pop('disjoint')
    next_check = NEXT_CHECK[status]
    if status == 'number_not_observed':
        if not common['scanned_records']:
            next_check = 'В прочитанном фрагменте ЖР нет записей. Сверьте выбранные файлы и период.'
        elif not numbered:
            next_check = ('В прочитанных записях ЖР нет пригодных ненулевых номеров сеансов. '
                          'Проверьте формат журнала и наличие записей сеансов за выбранный период.')
        elif disjoint:
            next_check = ('Диапазоны ненулевых номеров сеансов в выборке БСП и прочитанных записях ЖР '
                          'не пересекаются. ' + next_check)
    # Prefer candidates, then the longest command for which only a session number was seen.
    examples = []
    for with_time in (True, False):
        for (elapsed, pos), match in zip(ordered, matches):
            if len(examples) >= MAX_EXAMPLES:
                break
            if not match['same_number_records'] or bool(match['overlapping_records']) != with_time:
                continue
            examples.append(dict(record=f's1:r{pos}', duration_seconds=elapsed, status=match['status'],
                                 journal_example=next(iter(match['examples']), None)))
    return dict(common, **counts, status=status, next_check=next_check,
                same_configured_base=True, origin_verified=False,
                selected_postings=len(matches), postings_with_same_number=by_number, comparable_postings=timed,
                postings_with_candidates=hits if timed else None, examples=examples,
                source_sha256=pinned['sources'][0]['sha256'], scope=meta['scope'],
                effective_start_utc=meta['effective_start_utc'], effective_end_exclusive_utc=meta['effective_end_exclusive_utc'],
                under_minutes=meta['under_minutes'], keys_at_row_cap=native['keys_at_row_cap'])


def view(state, doc, attachment, anchor, args, aliases):
    from .operations import _guard_dependency_paths

    for identifier in (attachment['target_id'], anchor['source_id']):
        _guard_dependency_paths(state, 'artifacts', identifier)
    journal = context_coverage._pinned_report(state, attachment)
    if journal.get('kind') != 'native-jr':
        raise InputError('select a verified registration journal')
    if args['kind'] == SAMPLE_VIEW:
        return _sample(state, doc, anchor, journal)
    row, scope, posting = _posting(state, doc, anchor, aliases)
    _check_base(state, doc, journal, scope)
    return dict(compare(state, journal, row), posting=posting, same_configured_base=True)
