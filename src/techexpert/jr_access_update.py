"""Typed metrics recorded by the ERP access-update threads."""
from datetime import datetime
import re

from . import context_coverage, context_fields, native_jr
from .inputs import InputError

VIEW = 'jr-access-update'
READER_CAPABILITY = 18
RECORD_VIEW = 'jr-access-update-record'
RECORD_READER_CAPABILITY = 26
EVENT = 'Управление доступом.Показатели.Обновление доступа'

_ROLES = {
    'Завершен сеанс управляющего потока обновления доступа.': 'controller',
    'Завершен сеанс исполняющего потока обновления доступа.': 'worker',
    'Завершен сеанс обновления доступа.': 'single_session',
}
_PHASES = {
    'Время ожиданий свободного потока': 'wait_for_available_worker',
    'Время выдачи заданий': 'dispatch_jobs',
    'Время обработки результатов заданий': 'process_job_results',
    'Время ожидания новых заданий': 'wait_for_new_jobs',
    'Время выполнения заданий': 'execute_jobs',
    'Время выполнения заданий с повторами из-за ошибок': 'execute_jobs_with_retries',
    'Время проверки и обновления параметров ограничения': 'check_and_update_restrictions',
    'Время обновления параметров ограничения': 'update_restrictions',
}
_COUNTS = {
    'Количество выданных заданий': 'issued_jobs',
    'Количество выполненных заданий': 'completed_jobs',
    'Количество заданий с повторами из-за ошибок': 'retried_jobs',
    'Количество повторов заданий из-за ошибок': 'job_retries',
    'Количество ожиданий новых заданий': 'waits_for_new_jobs',
    'Количество потоков с превышением времени выполнения': 'workers_over_time_limit',
    'Количество потоков с нештатным завершением': 'workers_abnormally_terminated',
}
_REQUIRED_PHASES = {
    'controller': {'wait_for_available_worker', 'dispatch_jobs', 'process_job_results'},
    'worker': {'wait_for_new_jobs', 'execute_jobs'},
    'single_session': {'execute_jobs'},
}
_REQUIRED_COUNT = {'controller': 'issued_jobs', 'worker': 'completed_jobs', 'single_session': 'completed_jobs'}
_CLOCK = 'Начало сеанса'
_CONTROLLER_CLOCK = 'Начало сеанса управляющего потока'
_DURATION = 'Время работы'
_SECONDS = re.compile(r'([0-9]{1,8})[,.]([0-9]{3}) сек')
_COUNT = re.compile(r'[0-9]{1,10}')
_RUN = re.compile(r'([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}) \(Идентификатор основного сеанса\)')
_FIELDS = {_CLOCK, _CONTROLLER_CLOCK, _DURATION, *_PHASES, *_COUNTS}


def _milliseconds(value):
    match = _SECONDS.fullmatch(value)
    if not match:
        raise ValueError('unsupported access-update duration')
    return int(match[1]) * 1000 + int(match[2])


def _counter(value):
    if not _COUNT.fullmatch(value):
        raise ValueError('unsupported access-update count')
    return int(value)


def _metrics(row, aliases):
    unrecognized = dict(status='unrecognized_access_update_metrics')
    comment = row.get('comment')
    if row['severity'] != 'I' or not isinstance(comment, str) or not 1 <= len(comment) <= 8192:
        return unrecognized
    heading, *lines = comment.splitlines()
    role = _ROLES.get(heading)
    if role is None:
        return unrecognized
    values = {}
    for line in lines:
        label, separator, value = line.partition(': ')
        if label in _FIELDS:
            if not separator or label in values:
                return unrecognized
            values[label] = value
    try:
        duration = _milliseconds(values[_DURATION])
        started = datetime.strptime(values[_CLOCK], '%d.%m.%Y %H:%M:%S').isoformat()
        controller_started = (datetime.strptime(values[_CONTROLLER_CLOCK], '%d.%m.%Y %H:%M:%S').isoformat()
                              if role == 'worker' else None)
        phases = {key: _milliseconds(values[label]) for label, key in _PHASES.items() if label in values}
        counts = {key: _counter(values[label]) for label, key in _COUNTS.items() if label in values}
    except (KeyError, ValueError):
        return unrecognized
    if not _REQUIRED_PHASES[role] <= phases.keys() or _REQUIRED_COUNT[role] not in counts:
        return unrecognized
    data = row.get('data')
    run = None
    if isinstance(data, list) and len(data) == 2 and data[0] == 'S' and isinstance(data[1], str):
        match = _RUN.fullmatch(data[1])
        if match:
            run = aliases('jr_access_run', match[1].lower())
    return dict(status='reported_access_update_metrics', thread_role=role, run_marker=run,
                reported_session_start_local=started, reported_controller_session_start_local=controller_started,
                reported_duration_ms=duration, reported_phase_durations_ms=phases, reported_counts=counts)


def record_metrics(row, profile, aliases):
    if profile != native_jr.WINDOWS_SERVER_PROFILE:
        return dict(status='unsupported_profile')
    if row.get('event') != EVENT or {'event', 'comment'}.intersection(row.get('truncated_fields', ())):
        return dict(status='unsupported_event')
    return _metrics(row, aliases)


def view(state, doc, attachment, args, aliases):
    from .operations import _guard_dependency_paths
    from .profile_journals import _window

    window, basis = _window(doc, args.get('window'))
    if window is None:
        raise context_coverage.WindowRequired('select an access-update log window')
    _guard_dependency_paths(state, 'artifacts', attachment['target_id'])
    report = context_coverage._pinned_report(state, attachment)
    profile = report['result'].get('profile')
    if report['kind'] != 'native-jr':
        raise InputError('selected artifact is not a native registration journal')
    offset, limit = args.get('offset', 0), args.get('limit', 8)
    common = dict(profile=profile, window=window, offset=offset, clock_alignment='not_verified',
                  window_basis=basis,
                  timing_basis='application_reported_elapsed_time', can_establish_absence=False)
    if profile != native_jr.WINDOWS_SERVER_PROFILE:
        return dict(common, status='unsupported_profile', records=[], matched_count=None, next_offset=None)
    _, parsed = native_jr._parse_saved(state, report, select=native_jr._time_selection(window), window_event=EVENT)
    if context_coverage._pinned_report(state, attachment) != report:
        raise InputError('selected registration journal changed during verification')
    rows, coverage = native_jr._window_rows(parsed, window)
    selected = [row for row in rows if row['event'] == EVENT]
    page = [dict(record=context_fields.jr_event(row, aliases), metrics=_metrics(row, aliases))
            for row in selected[offset:offset + limit]]
    following = offset + len(page)
    return dict(common, status='examined', coverage=coverage, matched_count=len(selected), records=page,
                next_offset=following if following < len(selected) else None)
