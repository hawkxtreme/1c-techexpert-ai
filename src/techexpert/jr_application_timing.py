"""Typed timing reported by the ERP month-close stage in a native JR record."""
from datetime import datetime, timedelta
import re

from . import context_coverage, context_fields as fields, jr_job_runs, native_jr
from .inputs import InputError

VIEW = 'jr-application-timing'
READER_CAPABILITY = 17
JOB_VIEW = 'jr-job-stage-timing'
JOB_READER_CAPABILITY = 24

_EVENT_PREFIX = 'Закрытие месяца.Расчет этапа.'
_LOCAL_DATE = r'[0-9]{2}\.[0-9]{2}\.[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}'
_HEADER = re.compile(
    r'Общее время: (?:(?P<minutes>[0-9]{1,8}) мин\. )?'
    r'(?P<seconds>[0-5]?[0-9]),(?P<fraction>[0-9]{1,3}) сек\.\r?\n'
    rf'Дата начала: (?P<start>{_LOCAL_DATE})\r?\n'
    rf'Дата окончания: (?P<finish>{_LOCAL_DATE})(?=\r?\n|\Z)'
)


def is_stage_event(event):
    return isinstance(event, str) and event.startswith(_EVENT_PREFIX) and len(event) > len(_EVENT_PREFIX)


def project(record, *, sequential):
    timing = dict(status='unsupported_journal_profile', reported_duration_ms=None,
                  reported_start_local=None, reported_finish_local=None,
                  reported_clock_check='unknown')
    if not sequential:
        return timing
    if not is_stage_event(record.get('event')):
        return dict(timing, status='unsupported_event')
    timing['status'] = 'unrecognized_stage_timing'
    # Only the three timing lines are interpreted. Employer and organization
    # details, free text and additional lines are outside this projection.
    match = _HEADER.match((record.get('comment') or '')[:256])
    if match is None:
        return timing
    try:
        started = datetime.strptime(match['start'], '%d.%m.%Y %H:%M:%S')
        finished = datetime.strptime(match['finish'], '%d.%m.%Y %H:%M:%S')
    except ValueError:
        return timing
    seconds = int(match['minutes'] or '0') * 60 + int(match['seconds'])
    reported_ms = seconds * 1000 + int(match['fraction'].ljust(3, '0'))
    whole_clock_ms = ((finished - started) // timedelta(seconds=1)) * 1000
    consistent = whole_clock_ms >= 0 and abs(whole_clock_ms - reported_ms) < 1000
    return dict(
        status='reported_stage_timing',
        reported_duration_ms=reported_ms,
        reported_start_local=started.isoformat(),
        reported_finish_local=finished.isoformat(),
        reported_clock_check='consistent_at_second_precision' if consistent else 'inconsistent_at_second_precision',
    )


def _local_placement(stage, timing, start, finish):
    placement = dict(status='reported_timing_unavailable', seconds_from_job_marker_to_reported_start=None,
                     seconds_from_reported_finish_to_job_marker=None)
    if timing['status'] != 'reported_stage_timing':
        return placement
    if timing['reported_clock_check'] != 'consistent_at_second_precision':
        return dict(placement, status='inconsistent_reported_time')
    values = (start.get('local_time'), stage.get('local_time'), finish.get('local_time'))
    if not all(values):
        return dict(placement, status='journal_local_time_unavailable')
    job_start, recorded_stage, job_finish = map(datetime.fromisoformat, values)
    phase_start = datetime.fromisoformat(timing['reported_start_local'])
    phase_finish = datetime.fromisoformat(timing['reported_finish_local'])
    if not job_start <= recorded_stage <= job_finish:
        return dict(placement, status='journal_time_outside_markers')
    if not job_start <= phase_start <= phase_finish <= recorded_stage:
        return dict(placement, status='reported_time_inconsistent_with_journal')
    placement.update(status='within_recorded_local_boundaries',
                     seconds_from_job_marker_to_reported_start=(phase_start - job_start).total_seconds(),
                     seconds_from_reported_finish_to_job_marker=(job_finish - phase_finish).total_seconds())
    return placement


def _stage_job(result, record, timing, sources, artifact, aliases):
    scope = jr_job_runs._scope(record, False)
    if scope is None:
        return dict(status='stage_scope_unverified', job=None, local_placement=None)
    same_scope = [row for row in result['records'] if jr_job_runs._event(row, False) is not None
                  and jr_job_runs._scope(row, False) == scope]
    jobs, _ = jr_job_runs._series(dict(result, records=same_scope), sources, include_observed=True)
    matches = []
    for candidate in jobs:
        status, _, _, start, finish, _ = candidate
        if (status in jr_job_runs.PAIR_STATUSES and record['source'] == start['source'] == finish['source']
                and start['byte_start'] < record['byte_start'] < finish['byte_start']
                and record.get('connection') == start['connection']):
            matches.append(candidate)
    if len(matches) != 1:
        return dict(status='ambiguous_job_markers' if matches else 'job_markers_unverified',
                    job=None, local_placement=None)
    candidate, = matches
    _, _, _, start, finish, _ = candidate
    return dict(status='linked_in_retained_journal', job=jr_job_runs._summary(candidate, sources, False, artifact, aliases),
                local_placement=_local_placement(record, timing, start, finish))


def job_view(state, attachment, args, aliases):
    from .operations import _guard_dependency_paths

    artifact = attachment['target_id']
    _guard_dependency_paths(state, 'artifacts', artifact)
    report = context_coverage._pinned_report(state, attachment)
    wanted = args['record']
    _, result = native_jr._parse_saved(state, report, select=lambda row:
        row['id'] == wanted or jr_job_runs._event(row, False) is not None)
    selected = next((row for row in result['records'] if row['id'] == wanted), None)
    if selected is None:
        raise InputError('select a verified native JR application record')
    if context_coverage._pinned_report(state, attachment) != report:
        raise InputError('saved JR changed during application stage inspection')
    sources = {row['id']: row['sha256'] for row in report['sources']}
    sequential = result['profile'] in native_jr.SEQUENTIAL_PROFILES.values()
    timing = project(selected, sequential=sequential)
    record = fields.jr_event(selected, aliases)
    record['evidence'].update(source_sha256=sources[selected['source']], sha256=selected['sha256'])
    if timing['status'] in ('unsupported_journal_profile', 'unsupported_event'):
        link = dict(status=timing['status'], job=None, local_placement=None)
    else:
        link = _stage_job(result, selected, timing, sources, artifact, aliases)
    coverage = dict(profile=result['profile'], parse_status=result['status'], parsed_records=result['event_count'],
                    scan_limit_reached=result.get('selection_scan', {}).get('limit_reached'),
                    original_window_complete=None)
    return dict(record=record, timing=timing, job_link=link, clock_alignment='not_verified', coverage=coverage,
                job_execution_time_established=False, queue_time_established=False, can_establish_absence=False)
