"""SC-01 normalized lock waits and explicit sampled owner relationships."""

from collections import Counter
import re

from . import context_fields as fields
from .analysis import parse_time
from .inputs import InputError


VIEW = 'case-lock-waits'
CATEGORY = 'lock_waits'
READER_CAPABILITY = 33
LIMITATION = ('A normalized owner observation applies only at the cited instant in the selected run. '
              'It does not prove continuous ownership, a deadlock or the cause of the delay.')
MAX_DETAILS = 200
_LOCATION = re.compile(r's[1-9][0-9]{0,2}:[1-9][0-9]{0,8}')
_TOKEN = re.compile(r'[A-Za-z0-9._-]{1,96}')
STATES = ('reported_owner', 'missing_key', 'no_owner_sample', 'ambiguous', 'outside_wait',
          'invalid_owner', 'incomplete_input')


def _session(row, side, at):
    number = row.get(side + '_session')
    if type(number) is not int or not 1 <= number <= 2**31 - 1:
        return None
    try:
        started = parse_time(row.get(side + '_started_at'))
    except (ValueError, TypeError, OverflowError):
        return None
    if started <= at:
        return number, started.isoformat()


def _token(row, field):
    value = row.get(field)
    return value if type(value) is str and _TOKEN.fullmatch(value) else None


def _key(row):
    # load_manifest stamps the source itself. Direct analysis of a sequence
    # without provenance is confined to that single normalized sequence.
    source = row.get('evidence', {}).get('source')
    if source is not None and not fields.identifier(source, fields.SOURCE_ID):
        return None
    wait = _token(row, 'wait_id')
    if wait is not None:
        return source, wait


def _match(wait, start, end, samples, unique, complete):
    key = _key(wait)
    lock = _token(wait, 'lock_id')
    waiter = _session(wait, 'waiter', parse_time(wait['timestamp']))
    if not (key and lock and waiter):
        return 'missing_key', None
    if not complete:
        return 'incomplete_input', None
    if unique[key] != 1:
        return 'ambiguous', None
    if key not in samples:
        return 'no_owner_sample', None
    if samples[key] is None:
        return 'ambiguous', None
    item, when, ref = samples[key]
    peer = _session(item, 'waiter', when)
    if not peer or not _token(item, 'lock_id'):
        return 'missing_key', None
    if peer != waiter or item['lock_id'] != lock:
        return 'ambiguous', None
    if not start <= when < end:
        return 'outside_wait', None
    owner = _session(item, 'owner', when)
    if not owner or owner[0] == waiter[0]:
        return 'invalid_owner', None
    return 'reported_owner', dict(waiter_session=waiter[0], waiter_started_at=waiter[1],
                                  owner_session=owner[0], owner_started_at=owner[1],
                                  sampled_at=when.isoformat(), evidence=ref)


def summarize(selected, waits, complete):
    """Match within the already selected run. Do not infer duration of ownership."""
    samples = {}
    unique = Counter()
    for item, when, ref in selected:
        key = _key(item)
        if key is not None:
            if item.get('kind') == 'lock_owner':
                samples[key] = None if key in samples else (item, when, ref)
            elif item.get('kind') == 'wait':
                unique[key] += 1
    records, counts = [], Counter()
    for item, start, end, ref in waits:
        state, owner = _match(item, start, end, samples, unique, complete)
        counts[state] += 1
        if len(records) < MAX_DETAILS:
            records.append(dict(evidence=ref, start=start.isoformat(), end=end.isoformat(),
                                seconds=(end-start).total_seconds(), status=state, sample=owner))
    return dict(records=records, counts=dict(counts), omitted=len(waits)-len(records),
                ownership_scope='sample_only', cause_confirmed=False)


def _identity(sample, side, at, scope, aliases):
    value = _session(sample, side, at)
    if not value:
        raise InputError('Invalid retained session lifetime.')
    return aliases('session', f'{scope}/{value[0]}/{value[1]}')


def view(report, aliases, offset, limit):
    details = report.get('lock_waits')
    if not details or report.get('scenario') != 'SC-01':
        raise InputError('Select a case with normalized lock wait records.')
    rows = details['records']
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_DETAILS:
        raise InputError('Invalid retained wait observations.')
    records = []
    for row in rows[offset:offset+limit]:
        ref = fields.identifier(row['evidence'], _LOCATION)
        if not ref:
            raise InputError('Invalid retained wait location.')
        status = fields.enum(row['status'], STATES)
        record = dict(wait=ref, seconds=fields.number(row['seconds']), status=status)
        if status == 'reported_owner':
            sample = row['sample']
            peer = fields.identifier(sample['evidence'], _LOCATION)
            at = parse_time(sample['sampled_at'])
            source = ref.split(':')[0]
            if (not peer or peer == ref or peer.split(':')[0] != source
                    or not parse_time(row['start']) <= at < parse_time(row['end'])
                    or sample['owner_session'] == sample['waiter_session']):
                raise InputError('Invalid retained lock sample.')
            scope = report['case_id'] + '/' + source
            record.update(owner_evidence=peer, sampled_at=at.isoformat(),
                          waiter=_identity(sample, 'waiter', at, scope, aliases),
                          owner=_identity(sample, 'owner', at, scope, aliases))
        records.append(record)
    return dict(origin=fields.enum(report.get('origin'), ('synthetic','provided')),
                offset=offset, records=records, matched_count=len(rows),
                next_offset=offset+len(records) if offset+len(records)<len(rows) else None,
                omitted_from_report=fields.number(details['omitted']), ownership_scope='sample_only',
                cause_confirmed=False)
