"""Rank the application-reported durations supported by the selected registration journal."""
from . import context_coverage, context_fields, jr_access_update, jr_application_timing, native_jr
from .inputs import InputError

VIEW = 'jr-recorded-durations'
READER_CAPABILITY = 27
DURATION_FILTER_READER = 28
DEFAULT_UNDER_MINUTES = 20
UNDER_MINUTES_SCHEMA = {
    'type': 'integer', 'minimum': 1, 'maximum': 100_000_000,
    'description': f'Keep recorded durations strictly shorter than this many minutes (default {DEFAULT_UNDER_MINUTES}).',
}


def _operation(event, server):
    if server and event == jr_access_update.EVENT:
        return 'access_update_session'
    if jr_application_timing.is_stage_event(event):
        return 'month_close_stage'
    return None


def _timing(row, operation, profile, aliases):
    if operation == 'access_update_session':
        metric = jr_access_update.record_metrics(row, profile, aliases)
        if metric['status'] == 'reported_access_update_metrics':
            return metric['reported_duration_ms'], metric['reported_session_start_local']
    else:
        metric = jr_application_timing.project(row, sequential=True)
        if metric['status'] == 'reported_stage_timing':
            return metric['reported_duration_ms'], metric['reported_start_local']
    return None


def view(state, doc, attachment, args, aliases):
    from .operations import _guard_dependency_paths
    from .profile_journals import _window

    artifact = attachment['target_id']
    _guard_dependency_paths(state, 'artifacts', artifact)
    report = context_coverage._pinned_report(state, attachment)
    if report['kind'] != 'native-jr':
        raise InputError('select a native journal for application durations')
    profile = report['result'].get('profile')
    server = profile == native_jr.WINDOWS_SERVER_PROFILE
    window, basis = _window(doc, args.get('window'))
    if window is None and (doc.get('occurrence') or doc.get('workflow_stage') == 'awaiting_occurrence'
                           or any(doc['episode'].get(key) for key in ('start', 'end'))):
        raise context_coverage.WindowRequired('select comparable time bounds for the saved episode')
    offset, limit = args.get('offset', 0), args.get('limit', 8)
    base = dict(profile=profile, window=window, scope=basis or 'selected_attachment', offset=offset,
                matched_count=None, records=[], next_offset=None, timing_basis='application_reported_elapsed_time',
                can_establish_absence=False, clock_alignment='not_verified', bytes_verified=False)
    under_minutes = args.get('under_minutes')
    cutoff_ms = None if under_minutes is None else under_minutes * 60_000
    if under_minutes is not None:
        base.update(under_minutes=under_minutes, excluded_by_duration=None)
    if profile not in native_jr.SEQUENTIAL_PROFILES.values():
        return dict(base, status='unsupported_profile')
    base['supported_operations'] = ['month_close_stage', 'access_update_session'] if server else ['month_close_stage']
    if window and report['result']['utc_offset'] is None:
        return dict(base, status='time_zone_unknown')

    in_window = native_jr._time_selection(window) if window else None

    excluded = unrecognized = 0
    projections = {}

    def candidate(row):
        operation = _operation(row.get('event'), server)
        if operation is not None and (in_window is None or in_window(row)):
            return operation
        return None

    def project(row):
        nonlocal excluded, unrecognized
        operation = candidate(row)
        if operation is None:
            return None
        timing = _timing(row, operation, profile, aliases)
        if timing is None:
            unrecognized += 1
            return None
        duration, started = timing
        if cutoff_ms is not None and duration >= cutoff_ms:
            excluded += 1
            return None
        return duration, operation, started

    def select(row):
        if cutoff_ms is None:
            return candidate(row) is not None
        # Apply the bound before the reader reserves a retained row for this event.
        timing = project(row)
        if timing is None:
            return False
        projections[row['id']] = timing
        return True

    _, result = native_jr._parse_saved(state, report, select=select, select_retained=cutoff_ms is not None)
    if context_coverage._pinned_report(state, attachment) != report:
        raise InputError('selected registration journal changed during measurement search')
    sources = {source['id']: source['sha256'] for source in report['sources']}
    ranked = []
    for row in result['records']:
        timing = projections[row['id']] if cutoff_ms is not None else project(row)
        if timing is not None:
            duration, operation, started = timing
            ranked.append((duration, row, operation, started))
    if cutoff_ms is not None:
        base['excluded_by_duration'] = excluded
    # Retain a repeatable order across parts when equal durations span page boundaries.
    ranked.sort(key=lambda item: (-item[0], int(item[1]['source'][1:]), item[1]['byte_start']))
    records = []
    for duration, row, operation, started in ranked[offset:offset + limit]:
        proof = context_fields.proof(row)
        proof.update(source_sha256=sources[row['source']], sha256=row['sha256'])
        records.append(dict(operation=operation, reported_duration_ms=duration, start_local=started, evidence=proof))
    scan = result.get('selection_scan', {})
    following = offset + len(records)
    coverage = dict(parse_status=result['status'], import_status=report['result']['status'],
                    read_scope='bounded_selected_scan' if scan else 'retained_import_prefix',
                    examined_entries=scan.get('examined_entries'), scan_limit_reached=scan.get('limit_reached'),
                    source_utc_offset_known=result['utc_offset'] is not None)
    if cutoff_ms is not None:
        coverage['parsed_valid_records'] = result['event_count']
    return dict(base, status='examined', bytes_verified=True, records=records, matched_count=len(ranked),
                unrecognized_records=unrecognized, next_offset=following if following < len(ranked) else None,
                coverage=coverage)
