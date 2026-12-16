"""Rank individual recorded TJ durations within the selected evidence and time bounds."""
from collections import Counter
import heapq

from . import context_coverage, context_fields as fields, native_tj
from .analysis import parse_time
from .case_retention import require_available
from .inputs import InputError, MAX_EVENTS, MAX_FILE_BYTES, MAX_TOTAL_BYTES
from .observations import with_evidence

VIEW = 'tj-event-durations'
READER_CAPABILITY = 29
SESSION_FILTER_READER = 38
RANK_LIMIT = 200


def _sources(report, requested):
    catalogue = report['sources']
    if not isinstance(catalogue, list) or len(catalogue) > 32:
        raise InputError('invalid saved TJ source catalogue')
    sources = [row for row in catalogue if row['format'] in native_tj.FORMATS]
    if requested is not None:
        sources = [row for row in sources if row['id'] == requested]
    if not sources:
        raise InputError('select a retained native TJ source')
    identifiers = [fields.identifier(row['id'], fields.SOURCE_ID) for row in sources]
    if None in identifiers or len(set(identifiers)) != len(identifiers):
        raise InputError('invalid saved TJ source identifiers')
    if (any(type(row['size']) is not int or not 0 <= row['size'] <= MAX_FILE_BYTES for row in sources)
            or sum(row['size'] for row in sources) > MAX_TOTAL_BYTES):
        raise InputError('invalid saved TJ source size')
    return sources


def view(state, doc, attachment, args, aliases):
    from .operations import _guard_dependency_paths
    from .profile_journals import _window

    target = attachment['target_id']
    _guard_dependency_paths(state, 'cases', target)
    report = context_coverage._pinned_report(state, attachment)
    sources = _sources(report, args.get('source'))
    window, basis = _window(doc, args.get('window'))
    if window is None and (doc.get('occurrence') or doc.get('workflow_stage') == 'awaiting_occurrence'
                           or any(doc['episode'].get(key) for key in ('start', 'end'))):
        raise context_coverage.WindowRequired('select comparable time bounds for the saved episode')
    bounds = tuple(parse_time(window[key]) for key in ('start', 'end')) if window else None
    under_minutes = args.get('under_minutes')
    cutoff_us = None if under_minutes is None else under_minutes * 60_000_000
    offset = args.get('offset', 0)
    capacity = min(RANK_LIMIT, offset + args.get('limit', 8))
    wanted = args.get('event')
    session = args.get('session_alias')
    other_sessions = unknown_session = 0
    top = []
    matched = excluded = parsed = attempted = unknown = 0
    parse_statuses = Counter()
    for source in sources:
        source_number = int(source['id'][1:])
        budget = source['record_budget']
        if type(budget) is not int or not 0 <= budget <= MAX_EVENTS:
            raise InputError('invalid saved TJ record budget')
        with context_coverage._tj_file(state, target, source) as stream:
            scan = native_tj.iter_tj(stream, source['profile'], max_records=min(budget, MAX_EVENTS - attempted))
            for record in scan:
                parsed += 1
                if wanted is not None and record['event'] != wanted:
                    continue
                if bounds and not bounds[0] <= parse_time(record['timestamp_utc']) < bounds[1]:
                    continue
                if session is not None:
                    observed = fields.tj_identity(record, 'session', aliases)
                    if observed != session:
                        if observed is None:
                            unknown_session += 1
                        else:
                            other_sessions += 1
                        continue
                duration = record.get('duration_us')
                if type(duration) is not int or duration < 0:
                    unknown += 1
                    continue
                if cutoff_us is not None and duration >= cutoff_us:
                    excluded += 1
                    continue
                if fields.number(duration) is None:
                    unknown += 1
                    continue
                matched += 1
                order = (duration, -source_number, -record['byte_start'])
                if len(top) == capacity and order <= top[0][0]:
                    continue
                proof = fields.proof(with_evidence(record, source)['evidence'])
                row = dict(event=fields.enum(record['event'], fields.TJ_NAMES, None) or aliases('event', record['event']),
                           duration_us=duration, timestamp_utc=fields.timestamp(record['timestamp_utc']), evidence=proof)
                if len(top) < capacity:
                    heapq.heappush(top, (order, row))
                else:
                    heapq.heapreplace(top, (order, row))
            attempted += scan.summary['records_seen']
            parse_statuses[scan.summary['status']] += 1

    for source in sources:
        require_available(state, target, source['id'])
    if context_coverage._pinned_report(state, attachment) != report:
        raise InputError('selected TJ case changed during the duration search')
    records = [row for _, row in sorted(top, reverse=True)[offset:]]
    following = offset + len(records)
    result = dict(status='ranked' if matched else 'no_matching_records', window=window, scope=basis or 'selected_attachment',
                under_minutes=under_minutes, offset=offset, records=records, matched_count=matched,
                next_offset=following if following < min(matched, RANK_LIMIT) else None, rank_limit=RANK_LIMIT,
                excluded_by_duration=excluded, unknown_duration=unknown, timing_basis='native_event_duration_us',
                coverage=dict(verified_sources=len(sources), record_attempts=attempted, parsed_valid_records=parsed,
                              source_parse_statuses=dict(parse_statuses)),
                clock_alignment='not_verified', bytes_verified=True, can_establish_absence=False)
    if session is not None:
        result['session_filter'] = dict(alias=session, source=args['source'], other_session_records=other_sessions,
                                        unknown_session_records=unknown_session)
    return result
