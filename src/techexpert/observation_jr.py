"""Bounded incremental reads of a selected sequential registration journal."""

import base64
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import re

from . import native_jr, profile_journals, tj_capture
from .inputs import InputError, MAX_RECORD_BYTES


PART = re.compile(r'(?P<stamp>[0-9]{14})\.lgp', re.IGNORECASE)
PROPERTIES = {'application', 'computer', 'connection', 'metadata', 'session', 'severity'}
CHUNK_BYTES = 2 * 1024**2
DICTIONARY_BYTES = 256 * 1024
HEADER_BYTES = 80


def _part_time(name, offset):
    match = PART.fullmatch(name)
    if match is None:
        raise InputError('Выберите часть ЖР с именем ГГГГММДДччммсс.lgp.')
    try:
        local = datetime.strptime(match['stamp'], '%Y%m%d%H%M%S')
    except ValueError:
        raise InputError('Проверьте дату и время в имени части ЖР.') from None
    return datetime.fromisoformat(local.isoformat() + offset)


def selection(source, trigger, window):
    if profile_journals._configuration_status(source) != 'configured':
        raise InputError('Для ЖР укажите каталог, поддерживаемую версию и смещение UTC.')
    path = Path(source['path'])
    member = trigger.get('member')
    if not path.is_absolute() or '..' in path.parts or path.suffix.lower() in ('.lgd', '.lgp', '.lgf'):
        raise InputError('Для наблюдения выберите каталог последовательного ЖР с 1Cv8.lgf.')
    if not member:
        raise InputError('Выберите конкретную часть LGP в каталоге ЖР.')
    offset = source['settings']['utc_offset']
    part = _part_time(member, offset)
    if part >= datetime.fromisoformat(window['end']):
        raise InputError('Выбранная часть ЖР начинается после окна наблюдения.')
    version = source['settings']['platform_version']
    return path / member, dict(format=native_jr.SEQUENTIAL_PROFILES[version], platform_version=version,
                               utc_offset=offset, part_start=part.isoformat())


def next_part(plan, current, now):
    if not plan.get('follow_parts'):
        return None
    path = Path(current['path'])
    reader = current['reader']
    from .observation_capture import rotation_members

    previous = datetime.fromisoformat(reader['part_start'])
    end = datetime.fromisoformat(plan['window']['end'])
    candidates = []
    for entry in rotation_members(path.parent):
        if not PART.fullmatch(entry.name):
            continue
        try:
            part = _part_time(entry.name, reader['utc_offset'])
        except InputError:
            continue
        if previous < part <= now and part < end:
            candidates.append((part, entry))
    if not candidates:
        return None
    part, entry = min(candidates)
    return dict(path=str(entry), reader=dict(reader, part_start=part.isoformat()))


def _encode(raw):
    return base64.b64encode(raw).decode('ascii')


def _entries(buf, previous, path):
    journal = previous.get('journal_id')
    need_separator = previous.get('need_separator', False)
    start = 0
    if journal is None:
        header = native_jr.HEADER.match(buf)
        if header is None and len(buf) < HEADER_BYTES:
            return None, False, [], buf, []
        if header is None:
            raise InputError('Не подтверждён заголовок последовательной части ЖР.')
        journal, start = header[1].decode('ascii').lower(), header.end()
    entries, issues, need_separator = native_jr._scan_entries(buf, path.name, start, need_separator)
    tail = b''
    if issues and issues[-1]['code'] == 'incomplete_record':
        tail = buf[issues.pop()['byte_start']:]
    return journal, need_separator, entries, tail, [issue['code'] for issue in issues]


def _read_dictionary(path, journal, allowance):
    if allowance < 1:
        return {}, None, 0, ['jr_dictionary_byte_limit']
    raw, read = tj_capture.read_appended(path, None, min(DICTIONARY_BYTES, allowance))
    count = len(raw)
    if read['unread_observed_bytes']:
        return {}, None, count, ['jr_dictionary_byte_limit']
    header = native_jr.HEADER.match(raw)
    if header is None or header[1].decode('ascii').lower() != journal:
        return {}, None, count, ['jr_dictionary_identity_unverified']
    _, entries, issues = native_jr._scan(raw, path.name)
    if issues:
        return {}, None, count, ['jr_dictionary_incomplete']
    dictionary, _ = native_jr._dictionary(entries, path.name, issues)
    evidence = dict(member=path.name, read=read, sha256=sha256(raw).hexdigest(), raw_b64=_encode(raw))
    return dictionary, evidence, count, [issue['code'] for issue in issues]


def _window_entries(entries, reader, window):
    start, end = (datetime.fromisoformat(window[key]) for key in ('start', 'end'))
    zone = datetime.fromisoformat(reader['part_start']).tzinfo
    low = start.astimezone(zone).strftime('%Y%m%d%H%M%S')
    high = end.astimezone(zone).strftime('%Y%m%d%H%M%S')
    candidates = [(lo, hi, row) for lo, hi, row in entries if row and type(row[0]) is str and low <= row[0] <= high]
    return candidates, start, end


def _records(buf, candidates, path, journal, reader, dictionary, bounds, trigger, offset, dictionary_sha256):
    unresolved = Counter()
    limitations, records = [], []
    prop = trigger.get('property')
    start, end = bounds
    for number, (lo, hi, values) in enumerate(candidates, 1):
        row = native_jr._event_record(path.name, buf, journal, dictionary, reader['utc_offset'],
                                      unresolved, 'jr', number, lo, hi, values)
        if row is None:
            limitations.append('invalid_event_record')
            continue
        when = datetime.fromisoformat(row['timestamp'])
        if not start <= when < end:
            continue
        matched = row['event'] == trigger['event'] and (prop is None or row[prop['name']] == prop['equals'])
        records.append(dict(event=row['event'], timestamp=row['timestamp'], timestamp_utc=when.astimezone(timezone.utc).isoformat(),
                            duration_us=None, byte_start=offset + lo, byte_end=offset + hi, raw_b64=_encode(buf[lo:hi]),
                            record_sha256=row['sha256'], matched=matched, precision_seconds=row['precision_seconds'],
                            dictionary_sha256=dictionary_sha256))
    if unresolved:
        limitations.append('unresolved_dictionary_references')
    return records, limitations


def sample(plan, target, previous, allowance):
    previous = previous or {}
    path = Path(target['path'])
    reader = target['reader']
    data, read = tj_capture.read_appended(path, previous.get('position'), min(allowance, CHUNK_BYTES))
    reset = read['change'] not in (None, 'reader_domain_changed')
    prior = {} if reset else previous
    prior_tail = base64.b64decode(prior.get('tail', ''), validate=True)
    epoch = previous.get('epoch', 1) + int(reset)
    cursor = dict(prior, position=read['position'], epoch=epoch)
    capture = dict(read=read, charged_bytes=len(data), records=[], pending_frame_bytes=len(prior_tail), limitations=[])
    limits = capture['limitations']
    if read['change']:
        limits.append(read['change'])
    if reset and previous.get('tail'):
        limits.append('previous_incomplete_frame_lost')
    if not data or prior.get('suspended'):
        return cursor, capture

    buf = prior_tail + data
    try:
        journal, separator, entries, tail, parse_errors = _entries(buf, prior, path)
    except InputError:
        journal, separator, entries, tail, parse_errors = None, False, [], b'', ['jr_frame_unavailable']
    limits.extend(parse_errors)
    suspended = bool(parse_errors) or len(tail) > MAX_RECORD_BYTES
    if len(tail) > MAX_RECORD_BYTES:
        limits.append('record_boundary_unavailable')
        tail = b''
    cursor.update(journal_id=journal, need_separator=separator, suspended=suspended, tail=_encode(tail))
    capture['pending_frame_bytes'] = len(tail)
    candidates, start, end = _window_entries(entries, reader, plan['window'])
    if candidates:
        try:
            dictionary, evidence, count, errors = _read_dictionary(path.with_name('1Cv8.lgf'), journal,
                                                                   allowance - len(data))
        except (OSError, InputError):
            dictionary, evidence, count, errors = {}, None, min(DICTIONARY_BYTES, allowance - len(data)), ['jr_dictionary_unavailable']
        limits.extend(errors)
        capture['charged_bytes'] += count
        if evidence:
            digest = evidence['sha256']
            if digest != prior.get('dictionary_sha256'):
                capture['dictionary'] = evidence
                cursor['dictionary_sha256'] = digest
            rows, errors = _records(buf, candidates, path, journal, reader, dictionary, (start, end),
                                    plan['request']['trigger'], read['byte_start'] - len(prior_tail), digest)
            capture['records'] = rows
            limits.extend(errors)
    return cursor, capture
