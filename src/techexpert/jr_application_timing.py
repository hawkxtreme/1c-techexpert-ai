"""Typed timing reported by the ERP month-close stage in a native JR record."""
from datetime import datetime, timedelta
import re

VIEW = 'jr-application-timing'
READER_CAPABILITY = 17

_EVENT_PREFIX = 'Закрытие месяца.Расчет этапа.'
_LOCAL_DATE = r'[0-9]{2}\.[0-9]{2}\.[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}'
_HEADER = re.compile(
    r'Общее время: (?P<minutes>[0-9]{1,8}) мин\. '
    r'(?P<seconds>[0-5]?[0-9]),(?P<milliseconds>[0-9]{3}) сек\.\r?\n'
    rf'Дата начала: (?P<start>{_LOCAL_DATE})\r?\n'
    rf'Дата окончания: (?P<finish>{_LOCAL_DATE})(?=\r?\n|\Z)'
)


def project(record, *, sequential):
    timing = dict(status='unsupported_journal_profile', reported_duration_ms=None,
                  reported_start_local=None, reported_finish_local=None,
                  reported_clock_check='unknown')
    if not sequential:
        return timing
    event = record.get('event') or ''
    if not event.startswith(_EVENT_PREFIX) or len(event) == len(_EVENT_PREFIX):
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
    reported_ms = (int(match['minutes']) * 60 + int(match['seconds'])) * 1000 + int(match['milliseconds'])
    whole_clock_ms = ((finished - started) // timedelta(seconds=1)) * 1000
    consistent = whole_clock_ms >= 0 and abs(whole_clock_ms - reported_ms) < 1000
    return dict(
        status='reported_stage_timing',
        reported_duration_ms=reported_ms,
        reported_start_local=started.isoformat(),
        reported_finish_local=finished.isoformat(),
        reported_clock_check='consistent_at_second_precision' if consistent else 'inconsistent_at_second_precision',
    )
