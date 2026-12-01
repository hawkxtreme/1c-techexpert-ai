"""Read one bounded native TJ addition and preserve its exact event coordinates."""

import base64
from datetime import datetime
from hashlib import sha256
import io
import os
import stat
from pathlib import Path

from . import native_tj, input_files, observation_monitor, profile_journals, tj_capture
from .inputs import InputError, SnapshotReadError


CHUNK_BYTES = 1024**2
MAX_EVENT_ATTEMPTS = 4096
MAX_TAIL = 256 * 1024


def _encode(value):
    return base64.b64encode(value).decode('ascii')


def rotation_members(directory):
    """Enumerate potential successors without treating metadata churn as directory replacement."""
    identity = input_files.chain(directory)
    if identity[-1][-1] != stat.S_IFDIR or not identity[-1][2]:
        raise InputError('Каталог ротации не имеет проверяемой идентичности.')
    result = []
    with os.scandir(directory) as entries:
        for entry in entries:
            if len(result) == 512:
                raise InputError('Превышен предел файлов в выбранной папке журнала.')
            result.append(Path(entry.path))
    if input_files.chain(directory) != identity:
        raise SnapshotReadError('Каталог ротации заменён во время чтения.', 'rotation_directory_changed')
    return result


def next_hour(plan, current, now):
    if not plan.get('follow_hourly'):
        return None
    path = Path(current['path'])
    parts = native_tj.HOUR_FILENAME.fullmatch(path.name)
    if parts is None:
        raise InputError('Не удалось определить серию часового ТЖ.')
    family = path.name[:parts.start('hour')].casefold()
    candidates = []
    for entry in rotation_members(path.parent):
        match = native_tj.HOUR_FILENAME.fullmatch(entry.name)
        if match and entry.name[:match.start('hour')].casefold() == family:
            candidates.append(entry)
    reader = current['reader']
    first_hour = datetime.fromisoformat(reader['file_hour'])
    zone = first_hour.strftime('%z')
    offset = zone[:3] + ':' + zone[3:]
    hourly = profile_journals._hourly_members(candidates, plan['window'], offset)
    later = [(datetime.fromisoformat(spec['file_hour']), file, spec) for file,spec in hourly.items()
             if first_hour < datetime.fromisoformat(spec['file_hour']) <= now]
    if not later:
        return None
    _, file, spec = min(later)
    declared = dict(reader, **spec)
    return dict(path=str(file), reader=native_tj.validate_profile(declared, str(file)))


def sample(plan, target, previous, allowance):
    """Read from a verified cursor, preserving an unfinished frame for the next tick."""
    previous = previous or {}
    data, read = tj_capture.read_appended(Path(target['path']), previous.get('position'),
                                         min(allowance, CHUNK_BYTES))
    reset = read['change'] not in (None, 'reader_domain_changed')
    epoch = previous.get('epoch', 1) + int(reset)
    prior_tail = b'' if reset else base64.b64decode(previous.get('tail', ''), validate=True)
    retained_tail = prior_tail
    suspended = bool(previous.get('suspended', False)) and not reset
    records, limits = [], []
    if read['change']:
        limits.append(read['change'])
    if reset and previous.get('tail'):
        limits.append('previous_incomplete_frame_lost')
    start, end = (datetime.fromisoformat(plan['window'][key]) for key in ('start', 'end'))
    if data and not suspended:
        buf = prior_tail + data
        offset = read['byte_start'] - len(prior_tail)
        iterator = native_tj.iter_tj(io.BytesIO(buf), target['reader'], max_records=MAX_EVENT_ATTEMPTS,
                                    max_record_bytes=MAX_TAIL, max_input_bytes=len(buf))
        trigger = plan['request']['trigger']
        for row in iterator:
            when = datetime.fromisoformat(row['timestamp'])
            if not start <= when < end:
                continue
            raw = iterator.raw_record
            records.append(dict(event=row['event'], timestamp=row['timestamp'], timestamp_utc=row['timestamp_utc'],
                duration_us=row['duration_us'], byte_start=offset+row['byte_start'], byte_end=offset+row['byte_end'],
                raw_b64=_encode(raw), record_sha256=sha256(raw).hexdigest(),
                matched=observation_monitor._matches(row, trigger, start, end)))
        summary = iterator.summary
        limits.extend(item['code'] for item in summary['limitations']
                      if item['code'] not in ('truncated_record', 'ambiguous_record_boundary'))
        incomplete = iterator.incomplete_frame
        retained_tail = buf[incomplete['byte_start']:] if incomplete else b''
        if len(retained_tail) > MAX_TAIL or 'record_limit' in limits:
            suspended = True
            retained_tail = b''
            limits.append('record_boundary_unavailable')
    return dict(position=read['position'], tail=_encode(retained_tail), suspended=suspended, epoch=epoch), dict(
        read=read, records=records, limitations=sorted(set(limits)), charged_bytes=len(data),
        pending_frame_bytes=len(retained_tail))
