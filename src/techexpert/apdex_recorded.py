"""Policy-filtered readings of individual rows in a retained normalized APDEX sample."""
import re
from . import apdex, context_coverage, sample_description
from .inputs import InputError, json_value
from .jr_recorded_durations import DEFAULT_UNDER_MINUTES
from .profile_journals import _window


RANK_VIEW = 'apdex-recorded-durations'
RECORD_VIEW = 'apdex-measurement'
READER_CAPABILITY = 30
SUMMARY_VIEW = 'apdex-posting-summary'
SUMMARY_READER = 31
VIEWS = (RANK_VIEW, RECORD_VIEW, SUMMARY_VIEW)
DOCUMENTS = {'заказ клиента': 'customer_order', 'реализация товаров и услуг': 'sales_invoice'}
ACTIONS = {'провести': 'post', 'провести и закрыть': 'post_and_close'}


def display_record(record):
    documents = {'customer_order': 'Заказ клиента', 'sales_invoice': 'Реализация товаров и услуг'}
    actions = {'post': 'Провести', 'post_and_close': 'Провести и закрыть'}
    parts = [documents.get(record['document_kind']), actions.get(record['action'])]
    title = ' · '.join(part for part in parts if part) or 'Измерение операции APDEX'
    return dict(title=title, document_kind=record['document_kind'], action=record['action'],
                started_at_utc=record['started_at_utc'], duration_ms=record['duration_seconds'] * 1000,
                reported_success=record['reported_success'], row_index=record['evidence']['row_index'],
                source_sha256=record['evidence']['source_sha256'])


def _classification(row):
    family = action = 'other'
    # Only emit fixed catalogue values. Free-form labels and document identifiers remain private.
    match = re.fullmatch(r'(.+?),\s*команда\s+[«"]([^»"]+)[»"]', row['operation'].strip().casefold())
    if match:
        family = DOCUMENTS.get(match[1].strip(), 'other')
        action = ACTIONS.get(match[2].strip(), 'other')
    return family, action


def _row(source, index, row, stamp, elapsed, aliases):
    family, action = _classification(row)
    return dict(operation_alias=aliases('operation', row['operation']), document_kind=family, action=action,
                started_at_utc=stamp.isoformat(), duration_seconds=elapsed, reported_success=row['success'],
                evidence=dict(id=f's1:r{index}', row_index=index, source_sha256=source['sha256'],
                              scope='whole_verified_json_array_with_row_index'))


def _posting_summary(metadata, result, source, records, eligible, excluded, unknown, aliases):
    """Keep only fixed classes and one verifiable example per class, independent of pagination."""
    from .context_intake import public_posting_day

    groups = {}
    unclassified = 0
    for elapsed, pos in eligible:
        row, stamp, _ = records[pos-1]
        key = _classification(row)
        if 'other' in key:
            unclassified += 1
            continue
        group = groups.setdefault(key, dict(document_kind=key[0], action=key[1], count=0, reported_failures=0))
        group['count'] += 1
        group['reported_failures'] += int(not row['success'])
        # Iterate in file order. Ties point to the earliest retained row.
        if 'slowest' not in group or elapsed > group['slowest']['duration_seconds']:
            group['slowest'] = _row(source, pos, row, stamp, elapsed, aliases)
    native = result.get('native_posting_day')
    if groups:
        status = 'observed'
    elif native is not None and not native['key_count']:
        status = 'no_matching_keys'
    elif not result['total']:
        status = 'empty_import'
    elif not (eligible or excluded or unknown):
        status = 'outside_window'
    elif not eligible:
        status = 'no_eligible_duration'
    else:
        status = 'no_recognized_postings'
    return dict(metadata, status=status, groups=[groups[key] for key in sorted(groups)],
                matched_count=len(eligible) - unclassified, unclassified_count=unclassified,
                unknown_duration=unknown, excluded_by_duration=excluded,
                source_sha256=source['sha256'], operation_filter_applied=result['operation'] is not None,
                native_posting_day=public_posting_day(native) if native is not None else None)


def selected_sample(state, doc, attachment, args):
    """Select the same pinned rows for APDEX summaries and private journal comparisons."""
    from .operations import _guard_dependency_paths

    identifier = attachment['target_id']
    _guard_dependency_paths(state, 'artifacts', identifier)
    pinned = context_coverage._pinned_report(state, attachment)
    if pinned.get('kind') != 'apdex' or pinned['result'].get('profile') != 'apdex-measurements-v1':
        raise InputError('select a retained normalized APDEX sample')
    window, basis = _window(doc, args.get('window'))
    if window is None and (doc.get('occurrence') or doc.get('workflow_stage') == 'awaiting_occurrence'
                           or any(doc['episode'].get(key) for key in ('start', 'end'))):
        raise context_coverage.WindowRequired('select comparable time bounds for the saved episode')
    source = sample_description._load(state, dict(kind='artifact', id=identifier),
                                      sample_description.MAX_TOTAL_BYTES, {})
    if source['report'] != pinned:
        raise InputError('APDEX source changed during loading')
    values = json_value(source['payload'].decode('utf-8-sig'), reject_duplicates=True)
    records, _ = apdex.validated_records(values)
    result = pinned['result']
    # Preserve the selected import scope even though the entire input file was retained for replay.
    summary = args['kind'] == SUMMARY_VIEW
    windows = [result['window'], window or {}]
    if summary and args.get('window'):
        # An explicit focus may narrow the saved episode, never silently move it to another day.
        saved, _ = _window(doc, None)
        if saved:
            windows.append(saved)
    lower = max((apdex.instant(w['start']) for w in windows if w.get('start')), default=None)
    upper = min((apdex.instant(w['end']) for w in windows if w.get('end')), default=None)
    minutes = args.get('under_minutes', DEFAULT_UNDER_MINUTES)
    one = args['kind'] == RECORD_VIEW
    wanted = int(args['record'].split(':r')[1]) if one else None
    ranked = []
    excluded = unknown = 0
    for pos, (row, stamp, elapsed) in enumerate(records, 1):
        if (wanted is not None and pos != wanted or result['operation'] is not None and row['operation'] != result['operation']
                or lower is not None and stamp < lower or upper is not None and stamp >= upper):
            continue
        if elapsed is None:
            unknown += 1
        elif elapsed >= minutes * 60:
            excluded += 1
        else:
            ranked.append((elapsed, pos))
    metadata = dict(under_minutes=minutes, window=window, scope=basis or 'selected_attachment',
                    timing_basis='normalized_reported_elapsed_time', clock_alignment='not_verified', bytes_verified=True)
    if summary:
        metadata['effective_start_utc'] = lower.isoformat() if lower else None
        metadata['effective_end_exclusive_utc'] = upper.isoformat() if upper else None
        metadata['disjoint_windows'] = lower is not None and upper is not None and lower >= upper
    return pinned, metadata, records, ranked, excluded, unknown


def view(state, doc, attachment, args, aliases):
    pinned, metadata, records, ranked, excluded, unknown = selected_sample(state, doc, attachment, args)
    material = pinned['sources'][0]
    if args['kind'] == SUMMARY_VIEW:
        return _posting_summary(metadata, pinned['result'], material, records, ranked, excluded, unknown, aliases)
    if args['kind'] == RECORD_VIEW:
        if not ranked:
            raise InputError('selected APDEX row is outside the saved scope or duration selection')
        elapsed, pos = ranked[0]
        row, stamp, _ = records[pos-1]
        return dict(metadata, record=_row(material, pos, row, stamp, elapsed, aliases))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    offset, limit = args.get('offset', 0), args.get('limit', 8)
    page = []
    for elapsed, pos in ranked[offset:offset+limit]:
        row, stamp, _ = records[pos-1]
        page.append(_row(material, pos, row, stamp, elapsed, aliases))
    following = offset + len(page)
    return dict(metadata, offset=offset, matched_count=len(ranked), records=page,
                excluded_by_duration=excluded, unknown_duration=unknown,
                next_offset=following if following < len(ranked) else None)
