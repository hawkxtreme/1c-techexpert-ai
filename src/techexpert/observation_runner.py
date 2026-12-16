"""Owned observation runs, resumable byte cursors, and sealed episode results."""

import base64
from collections import deque
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import threading
import time
from uuid import uuid4

# Embedded Python and safe-path mode omit the working directory. Resolve the
# package from this installed worker, independently of cwd and PYTHONPATH.
if __name__ == '__main__' and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    __package__ = 'src.techexpert'

from . import observation_capture, observation_jr, observation_monitor, observation_signals, operation_state as fs
from .inputs import InputError, SnapshotReadError
from .storage import ROOT


FORMAT = 1
MAX_PAGES = 4096
MAX_RESULT_ROWS = 100
PERMIT_SECONDS = 8
WORKER_STARTUP_SECONDS = 30
TERMINAL = {'completed', 'expired', 'cancelled', 'byte_limit', 'checkpoint_limit', 'storage_limit'}
MAX_JOURNAL_BYTES = 64 * 1024**2
FINAL_PAGE_RESERVE = 512 * 1024
MAX_CASE_RUNS = 1024
_RUN_ID = re.compile(r'[0-9a-f]{64}')
_CASE_ID = re.compile(r'[0-9a-f]{32}')
_PAGE = re.compile(r'([0-9]{6})\.json')


def _now():
    return datetime.now(timezone.utc)


def _date(value):
    return datetime.fromisoformat(value)


def folder(state, run_id):
    if type(run_id) is not str or not _RUN_ID.fullmatch(run_id):
        raise InputError('Укажите идентификатор сохранённого наблюдения.')
    return fs.safe(Path(state) / 'observation-runs' / run_id)


def _optional(path):
    try:
        return fs.read(path)
    except FileNotFoundError:
        return None


def _saved_plan(directory):
    plan = fs.read(directory / 'plan.json', 256 * 1024)
    if (type(plan) is not dict or plan.get('schema_version') not in (FORMAT, observation_monitor.EXTENDED_FORMAT, observation_signals.FORMAT)
            or fs.digest(plan) != directory.name):
        raise InputError('Нарушена целостность сохранённого плана наблюдения.')
    return plan


def _case_index(state, case_id):
    if type(case_id) is not str or not _CASE_ID.fullmatch(case_id):
        raise InputError('Укажите идентификатор текущего расследования.')
    return fs.safe(Path(state) / 'observation-runs' / 'by-investigation' / case_id)


def _case_receipts(state, case_id):
    index = _case_index(state, case_id)
    try:
        with os.scandir(index) as entries:
            for bound, entry in enumerate(entries, 1):
                if bound > MAX_CASE_RUNS + 16:
                    raise InputError('Слишком много записей наблюдения в этом расследовании.')
                candidate = Path(entry.name)
                if candidate.suffix != '.json' or not _RUN_ID.fullmatch(candidate.stem):
                    continue
                receipt = fs.read(index / candidate, 8192)
                if (not isinstance(receipt, dict) or receipt.get('run_id') != candidate.stem
                        or receipt.get('investigation_id') != case_id):
                    raise InputError('Наблюдение связано с другим расследованием.')
                yield receipt
    except FileNotFoundError:
        if index.is_dir():
            raise


def latest(state, case_id):
    newest = max(_case_receipts(state, case_id), key=lambda r: (r['admitted_at'], r['run_id']), default=None)
    if newest is None:
        return dict(status='not_started', investigation_id=case_id, result_reference=None)
    answer = status(state, newest['run_id'])
    if answer['investigation_id'] != case_id:
        raise InputError('Нарушена связь наблюдения с расследованием.')
    return answer


def require_case_idle(state, case_id, *, protect_retained=False):
    for receipt in _case_receipts(state, case_id):
        directory = folder(state, receipt['run_id'])
        plan = _saved_plan(directory)
        if plan['request']['investigation_id'] != case_id:
            raise InputError('Нарушена связь наблюдения с расследованием.')
        if fs.writer_active(directory) or _launch_state(directory) in ('running', 'starting', 'unknown'):
            raise InputError('Ожидается подтверждённая остановка наблюдения по этому расследованию.')
        if protect_retained and 'retention_days' in plan:
            page, _ = _head(directory)
            retained = _retention(plan, page)
            boundary = retained['retain_until']
            if boundary is None or _date(boundary) > _now():
                raise InputError('Сохраните ревизии расследования до окончания срока хранения связанного наблюдения.')


def _bind_case(state, directory, plan):
    case_id = plan['request']['investigation_id']
    index = fs.private(_case_index(state, case_id))
    receipt = index / (directory.name + '.json')
    if _optional(receipt) is not None:
        return
    with fs.writer(index):
        if _optional(receipt) is None:
            if len(list(index.glob('*.json'))) >= MAX_CASE_RUNS:
                raise InputError('Превышен предел записей наблюдения в этом расследовании.')
            fs.write(receipt, dict(investigation_id=case_id, run_id=directory.name, admitted_at=fs.stamp()))


def _initial():
    return dict(stage='starting', actual_start=None, charged_bytes=0, target=None, cursor=None,
                trigger=None, source_state=None, gap_count=0, last_observed_at=None)


def _pages(directory):
    journal = directory / 'journal'
    names = []
    try:
        with os.scandir(fs.safe(journal)) as entries:
            for count, entry in enumerate(entries, 1):
                if count > MAX_PAGES + 16:
                    raise InputError('Не удалось проверить каталог контрольных точек.')
                match = _PAGE.fullmatch(entry.name)
                if match:
                    names.append(int(match[1]))
                    if len(names) > MAX_PAGES:
                        raise InputError('Превышен предел контрольных точек наблюдения.')
    except FileNotFoundError:
        return []
    names.sort()
    if names != list(range(1, len(names) + 1)):
        raise InputError('Обнаружен пробел в сохранённых точках наблюдения.')
    return names


def _page(directory, number):
    wrapped = fs.read(directory / 'journal' / f'{number:06d}.json')
    if type(wrapped) is not dict or set(wrapped) != {'value', 'sha256'}:
        raise InputError('Повреждена квитанция записи наблюдения.')
    value = wrapped['value']
    if (type(value) is not dict or value.get('schema_version') != FORMAT or value.get('sequence') != number
            or value.get('run_id') != directory.name or fs.digest(value) != wrapped['sha256']):
        raise InputError('Нарушена целостность точки наблюдения.')
    return value, wrapped['sha256']


def _head(directory, names=None):
    names = _pages(directory) if names is None else names
    return _page(directory, names[-1]) if names else (None, None)


def _envelope_bytes(page, digest):
    return len(fs.encode(dict(value=page, sha256=digest)))


def _history(directory, names):
    previous, charged, written = None, 0, 0
    dictionaries = set()
    for number in names:
        value, sealed = _page(directory, number)
        if previous != value['previous_sha256']:
            raise InputError('Нарушена цепочка подтверждённых точек наблюдения.')
        previous = sealed
        if value['previous_journal_bytes'] != written:
            raise InputError('Размер журнала не сходится с квитанциями.')
        written += _envelope_bytes(value, sealed)
        if written > MAX_JOURNAL_BYTES:
            raise InputError('Журнал превышает сохранённый предел.')
        sample = value.get('sample')
        if sample is not None:
            charged += sample['charged_bytes']
            dictionary = sample.get('dictionary')
            if dictionary is not None:
                raw = base64.b64decode(dictionary['raw_b64'], validate=True)
                if (len(raw) != dictionary['read']['byte_end'] or sha256(raw).hexdigest() != dictionary['sha256']
                        or dictionary['read']['sha256'] != dictionary['sha256']):
                    raise InputError('Повреждены байты сохранённого словаря ЖР.')
                dictionaries.add(dictionary['sha256'])
            for record in sample['records']:
                if 'dictionary_sha256' in record and record['dictionary_sha256'] not in dictionaries:
                    raise InputError('Отсутствует сохранённый словарь записи ЖР.')
                raw = base64.b64decode(record['raw_b64'], validate=True)
                if (len(raw) != record['byte_end'] - record['byte_start']
                        or sha256(raw).hexdigest() != record['record_sha256']):
                    raise InputError('Повреждены байты сохранённой записи журнала.')
        if charged != value['progress']['charged_bytes']:
            raise InputError('Расход бюджета наблюдения не сходится с квитанциями.')
        yield value, sealed


def _commit(directory, last, progress, *, sample=None, notes=()):
    previous, digest = last
    number = previous['sequence'] + 1 if previous else 1
    if number > MAX_PAGES:
        raise InputError('Превышен предел контрольных точек наблюдения.')
    written = previous['previous_journal_bytes'] + _envelope_bytes(previous, digest) if previous else 0
    page = dict(schema_version=FORMAT, sequence=number, run_id=directory.name, previous_sha256=digest,
                previous_journal_bytes=written, at=fs.stamp(), progress=progress, notes=list(notes))
    if sample is not None:
        page['sample'] = sample
    current = fs.digest(page)
    page_bytes = _envelope_bytes(page, current)
    estimate = written + page_bytes
    if sample is not None and (page_bytes > fs.MAX_DOCUMENT or estimate > MAX_JOURNAL_BYTES - FINAL_PAGE_RESERVE):
        reason = 'page_capacity_reached' if page_bytes > fs.MAX_DOCUMENT else 'journal_capacity_reached'
        note = dict(code=reason, gap=True, uncommitted_source_bytes=sample['charged_bytes'])
        old = previous['progress']
        return _commit(directory, last, dict(old, stage='storage_limit', gap_count=old['gap_count']+1), notes=[note])
    if estimate > MAX_JOURNAL_BYTES:
        raise InputError('Превышен сохранённый предел журнала наблюдения.')
    fs.write(directory / 'journal' / f'{number:06d}.json', dict(value=page, sha256=current))
    return page, current


def _launch_state(directory):
    receipt = _optional(directory / 'launch.json')
    if receipt is None:
        return 'unowned'
    identity = receipt.get('child')
    if identity is not None:
        return fs.inspect_process(identity)['state']
    return 'starting' if _now() < _date(receipt['permit_by']) else 'unowned'


def _retention(plan, page):
    if 'retention_days' not in plan:
        return None
    days = plan['retention_days']
    completed_at = page['at'] if page and page['progress']['stage'] in TERMINAL else None
    retain_until = (_date(completed_at) + timedelta(days=days)).isoformat() if completed_at else None
    return dict(days=days, starting_at=completed_at, retain_until=retain_until)


def _view(directory, plan, last):
    page, sealed = last
    progress = page['progress'] if page else _initial()
    stage = progress['stage']
    owned = fs.writer_active(directory)
    owner_state = _launch_state(directory)
    if stage not in TERMINAL:
        if (directory / 'cancel.json').is_file():
            stage = 'cancellation_requested'
        elif not owned:
            if owner_state in ('running', 'starting'):
                stage = 'starting'
            elif owner_state == 'unknown':
                stage = 'ownership_unverified'
            else:
                stage = 'interrupted' if page else 'prepared'
    answer = dict(run_id=directory.name, investigation_id=plan['request']['investigation_id'],
                investigation_revision=plan['request']['expected_revision'], profile_revision=plan['profile_revision'],
                executor=plan['executor'], status=stage, worker_lock=owned, process_state=owner_state,
                last_confirmed_stage=progress['stage'] if page else None,
                started_at=progress['actual_start'], last_observed_at=progress['last_observed_at'],
                window=plan['window'], charged_bytes=progress['charged_bytes'], max_bytes=plan['max_bytes'],
                 intervals={k:plan['request'][k] for k in ('before_seconds','after_seconds','step_seconds')},
                max_journal_bytes=MAX_JOURNAL_BYTES,
                gap_count=progress['gap_count'], source_state=progress['source_state'],
                result_reference=dict(run_id=directory.name, page_sha256=sealed) if stage in TERMINAL else None)
    if plan.get('source_kind') == 'jr':
        cursor = progress['cursor'] or {}
        answer.update(source_kind='jr', unread_observed_bytes=cursor.get('unread_observed_bytes'),
                      source_member=Path((progress['target'] or plan)['path']).name)
    if 'signal' in plan:
        answer.update(source_kind=plan['source_kind'], signal=plan['signal'],
                      checked_captures=len(progress.get('signal_checks', ())),
                      planned_captures=plan['companions'][0]['rounds'])
    if 'journal_sources' in plan:
        offset = int('signal' not in plan)
        journal_states = progress.get('journals', {})
        answer['journal_sources'] = [
            dict(source_id=stream['source_id'], base_id=stream['base_id'], kind=stream['source_kind'],
                 status=journal_states.get(str(index), {}).get('source_state'),
                 last_observed_at=journal_states.get(str(index), {}).get('last_observed_at'))
            for index,stream in enumerate(plan['journal_sources'], offset)
        ]
    retention = _retention(plan, page)
    if retention is not None:
        answer['retention'] = retention
    if stage == 'interrupted':
        failure = _optional(directory / 'worker-failure.json')
        launch = _optional(directory / 'launch.json')
        if failure and launch and failure['attempt'] == launch['attempt']:
            answer['worker_failure'] = {'at': failure['at'], 'kind': failure['kind']}
    return answer


def status(state, run_id):
    directory = folder(state, run_id)
    return _view(directory, _saved_plan(directory), _head(directory))


def result(state, run_id):
    directory = folder(state, run_id)
    plan = _saved_plan(directory)
    names = _pages(directory)
    # Use one sealed upper sequence for the entire read.
    last = _head(directory, names)
    answer = _view(directory, plan, last)
    if answer['status'] not in TERMINAL:
        return answer
    trigger = last[0]['progress']['trigger']
    counts, included, gaps = dict(before=0, event=0, after=0), [], []
    jr = plan.get('source_kind') == 'jr' or any(row['source_kind']=='jr' for row in plan.get('journal_sources', ()))
    grouped = jr or 'journal_sources' in plan
    if jr:
        counts['same_reported_second'] = 0
    if grouped:
        slices = dict(before=deque(maxlen=40), after=deque(maxlen=40), same_reported_second=deque(maxlen=19))
    omits = 0
    middle = _date(trigger['timestamp_utc']) if trigger else None
    if middle is not None:
        request = plan['request']
        low = max(_date(plan['window']['start']), middle - timedelta(seconds=request['before_seconds']))
        high = min(_date(plan['window']['end']), middle + timedelta(seconds=request['after_seconds']))
    for page, sealed in _history(directory, names):
        gaps.extend(dict(note, page=page['sequence'], at=page['at']) for note in page['notes'] if note.get('gap'))
        sample = page.get('sample')
        if sample is None or middle is None:
            continue
        for record in sample['records']:
            current = _date(record['timestamp_utc'])
            if not low <= current <= high:
                continue
            same = (page['sequence'] == trigger['page'] and trigger.get('byte_start') == record['byte_start'])
            row_jr = 'precision_seconds' in record
            # A JR timestamp identifies a UTC second, not its first instant. Either
            # side may have the lower resolution. Page order is not event order.
            coarse = row_jr or 'precision_seconds' in trigger
            if same:
                role = 'event'
            elif current == middle or (coarse and current.replace(microsecond=0) == middle.replace(microsecond=0)):
                role = 'same_reported_second'
            else:
                role = 'before' if current < middle else 'after'
            counts[role] = counts.get(role, 0) + 1
            display = {key: record[key] for key in ('event', 'timestamp', 'timestamp_utc', 'duration_us',
                                                     'byte_start', 'byte_end', 'record_sha256')}
            display['acquired'] = dict(start=sample['read']['started_at'], end=sample['read']['finished_at'])
            if row_jr:
                display.update(precision_seconds=record['precision_seconds'], dictionary_sha256=record['dictionary_sha256'])
            if 'source' in sample:
                display['source'] = sample['source']
            display.update(role=role, page=page['sequence'], page_sha256=sealed,
                           source_member=sample['source_member'], epoch=sample['epoch'])
            if grouped and not same:
                portion = slices[role]
                if len(portion) == portion.maxlen:
                    omits += 1
                    if role != 'before':
                        continue
                portion.append(display)
            elif len(included) < MAX_RESULT_ROWS:
                included.append(display)
            else:
                # A late trigger displaces a displayed row, never the limit.
                if same:
                    included[-1] = display
                omits += 1
    if grouped:
        for portion in slices.values():
            included.extend(portion)
    included.sort(key=lambda entry: (_date(entry['timestamp_utc']), entry['page'], entry['byte_start']))
    answer.update(episode_id=fs.digest(dict(run_id=run_id, trigger=trigger)) if trigger else None,
                  trigger=trigger, trigger_source=dict(source_id=plan['request']['trigger']['source_id'],
                                      base_id=plan['request']['trigger']['base_id'], kind=plan.get('source_kind', 'tj')),
                  event_counts=counts, records=included, omitted_records=omits, gaps=gaps[:MAX_RESULT_ROWS],
                  extra_gaps=max(0, len(gaps)-MAX_RESULT_ROWS), collection_coverage='unknown',
                  clock_alignment='not_verified', runtime_database_identity='not_verified',
                  companion_captures=last[0]['progress'].get('companion_captures',[]),
                  companion_controller_state=last[0]['progress'].get('companion_controller_state'))
    if 'signal' in plan:
        decisions = last[0]['progress'].get('signal_checks', [])
        observation_signals.verify(state,directory,plan,decisions,trigger)
        answer['signal_checks'] = decisions
    return answer


def start(state, plan, *, expected_sha256):
    """Start or resume exactly one admitted run, with a permit for the actual child."""
    if type(plan) is not dict or fs.digest(plan) != expected_sha256:
        raise InputError('Используйте точный просмотренный план и его хэш.')
    directory = folder(state, expected_sha256)
    if plan.get('executor') != socket.gethostname():
        raise InputError('Запустите согласованный план у указанного исполнителя.')
    existing = _optional(directory / 'plan.json')
    if existing is not None:
        saved = _saved_plan(directory)
        if _view(directory, saved, _head(directory))['status'] in TERMINAL:
            return status(state, expected_sha256)
    else:
        if observation_monitor.preview(state, plan.get('request'))['plan'] != plan:
            raise InputError('Источники или параметры плана изменились.')
        fs.require_free_space(state)
    from .investigation_retention import writer as case_writer

    fs.private(directory)
    fs.private(directory / 'journal')
    admission = fs.private(directory / 'admission')
    with fs.writer(admission), case_writer(state, plan['request']['investigation_id']):
        existing = _optional(directory / 'plan.json')
        if existing is None:
            if observation_monitor.preview(state, plan['request'])['plan'] != plan:
                raise InputError('Ревизия изменилась до регистрации запуска.')
            fs.write(directory / 'plan.json', plan)
        elif existing != plan or _saved_plan(directory) != plan:
            raise InputError('Сохранённый запуск относится к другому плану.')
        _bind_case(state, directory, plan)
        observed = _view(directory, plan, _head(directory))
        if observed['status'] in TERMINAL or observed['worker_lock']:
            return observed
        if observed['process_state'] in ('running', 'starting', 'unknown'):
            return observed
        if (directory / 'cancel.json').is_file():
            with fs.writer(directory):
                last = _head(directory)
                progress = dict(last[0]['progress'] if last[0] else _initial(), stage='cancelled')
                return _view(directory, plan, _commit(directory, last, progress))
        attempt = uuid4().hex
        intent = dict(attempt=attempt, child=None, permit_by=(_now()+timedelta(seconds=PERMIT_SECONDS)).isoformat())
        fs.write(directory / 'launch.json', intent)
        argv = [sys.executable, '-I', '-B', '-X', 'utf8', str(Path(__file__).resolve()),
                str(fs.safe(state)), expected_sha256, attempt]
        options = dict(cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if os.name == 'nt':
            options['creationflags'] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            options['start_new_session'] = True
        child = subprocess.Popen(argv, **options)
        try:
            identity = fs.process_identity(child.pid)
            if identity['state'] != 'running' or not identity['lifetime']:
                raise InputError('Не удалось подтвердить принадлежность процесса наблюдения.')
            # The native process is now owned. Allow bounded time for a cold interpreter to reach its permit.
            startup_deadline = (_now() + timedelta(seconds=WORKER_STARTUP_SECONDS)).isoformat()
            fs.write(directory / 'launch.json', dict(intent, child=identity, permit_by=startup_deadline))
        except BaseException:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=2)
            raise
        threading.Thread(target=child.wait, daemon=True).start()
    deadline = time.monotonic() + 1.25
    while time.monotonic() < deadline:
        answer = status(state, expected_sha256)
        if answer['last_confirmed_stage'] or answer['status'] not in ('starting', 'prepared'):
            return answer
        time.sleep(.05)
    return status(state, expected_sha256)


def cancel(state, run_id):
    directory = folder(state, run_id)
    plan = _saved_plan(directory)
    with fs.writer(directory / 'admission'):
        observed = _view(directory, plan, _head(directory))
        if observed['status'] in TERMINAL:
            return observed
        marker = directory / 'cancel.json'
        if _optional(marker) is None:
            fs.write(marker, dict(run_id=run_id, requested_at=fs.stamp()))
        if not observed['worker_lock'] and observed['process_state'] not in ('running', 'starting', 'unknown'):
            with fs.writer(directory):
                last = _head(directory)
                if last[0] is None or last[0]['progress']['stage'] not in TERMINAL:
                    progress = dict(last[0]['progress'] if last[0] else _initial(), stage='cancelled')
                    _commit(directory, last, progress)
    return status(state, run_id)


def _permit(directory, attempt):
    until = time.monotonic() + PERMIT_SECONDS
    identity = fs.process_identity(os.getpid())
    while time.monotonic() < until:
        receipt = _optional(directory / 'launch.json')
        if receipt is None or receipt.get('attempt') != attempt or _now() >= _date(receipt['permit_by']):
            return False
        if receipt.get('child') is not None:
            return receipt['child'] == identity
        time.sleep(.03)
    return False


def _sample(plan, progress):
    target = progress['target'] or dict(path=plan['path'], reader=plan['reader'])
    previous = progress['cursor']
    remaining = plan['max_bytes'] - progress['charged_bytes']
    jr = plan.get('source_kind') == 'jr'
    advance = observation_jr.next_part if jr else observation_capture.next_hour
    reader = observation_jr.sample if jr else observation_capture.sample
    if (previous is not None and not previous.get('unread_observed_bytes')) or progress['source_state'] == 'missing':
        following = advance(plan, target, _now())
    else:
        following = None
    cursor, capture = reader(plan, following or target, None if following else previous, remaining)
    if following is not None:
        target = following
        cursor['epoch'] = previous['epoch'] + 1 if previous is not None else 1
        capture['limitations'].append('prior_part_tail_not_reverified' if jr else 'prior_hour_tail_not_reverified')
        if jr and previous and previous.get('journal_id') != cursor.get('journal_id'):
            capture['limitations'].append('jr_journal_identity_changed')
        if previous and previous['tail']:
            capture['limitations'].append('previous_incomplete_frame_lost')
    cursor['unread_observed_bytes'] = capture['read']['unread_observed_bytes']
    capture.update(source_member=Path(target['path']).name, epoch=cursor['epoch'])
    return target, cursor, capture


def _source_error(error):
    if isinstance(error, FileNotFoundError):
        return 'missing'
    if isinstance(error, PermissionError):
        return 'access_denied'
    if isinstance(error, SnapshotReadError):
        return error.code
    return 'unavailable'


def _journal_step(plan, progress, updated, notes, stream, index):
    current = progress
    target_plan = plan
    origin = plan['request']['trigger'] if stream is None else stream
    source = {key: origin[key] for key in ('source_id', 'base_id')}
    source['kind'] = (stream or plan).get('source_kind', 'tj')
    tagged = stream is not None or 'journal_sources' in plan
    if stream is not None:
        saved = progress.get('journals', {}).get(str(index), _initial())
        current = dict(saved, charged_bytes=progress['charged_bytes'])
        target_plan = dict(stream, max_bytes=plan['max_bytes'], window=plan['window'],
                           request={'trigger': {'event': ''}})
    local, capture, evidence = {}, None, None
    try:
        target, cursor, capture = _sample(target_plan, current)
        local.update(target=target, cursor=cursor, source_state='observed',
                     last_observed_at=capture['read']['finished_at'])
        updated['charged_bytes'] = progress['charged_bytes']+capture['charged_bytes']
        if tagged:
            capture['source'] = source
        if current['source_state'] not in (None, 'observed'):
            notes.append(dict(code='source_access_restored', gap=False))
        notes.extend(dict(code=code, gap=code != 'ambiguous_property') for code in capture['limitations'])
        if stream is None and progress['trigger'] is None:
            match = next((row for row in capture['records'] if row['matched']), None)
            if match is not None:
                names = ('timestamp_utc', 'timestamp', 'event', 'byte_start', 'byte_end', 'record_sha256')
                if source['kind'] == 'jr':
                    names += ('precision_seconds', 'dictionary_sha256')
                evidence = dict({key: match[key] for key in names}, source_member=capture['source_member'], epoch=cursor['epoch'])
    except (OSError, InputError) as error:
        condition = _source_error(error)
        local['source_state'] = condition
        if condition != current['source_state']:
            notes.append(dict(code=condition, gap=True))
    if stream is None:
        updated.update(local)
    else:
        state = dict(progress.get('journals', {}))
        previous = state.get(str(index), {})
        changed = {key:value for key,value in local.items() if key != 'last_observed_at' and previous.get(key)!=value}
        if changed or capture and capture['charged_bytes'] or notes:
            state[str(index)] = dict(previous, **local)
            updated['journals'] = state
        for note in notes:
            note.setdefault('source', source)
    return capture, evidence


def _signal_step(directory, plan, progress, updated, notes):
    decisions = progress.get('signal_checks', [])
    try:
        decision, evidence = observation_signals.check(directory.parent.parent, directory, plan, decisions)
    except (OSError, InputError, ValueError) as error:
        condition = _source_error(error)
        updated['source_state'] = condition
        if condition != progress['source_state']:
            notes.append(dict(code=condition, gap=True))
        return None
    if decision is None:
        return None
    state = decision['status']
    updated.update(signal_checks=[*decisions, decision], source_state=state, last_observed_at=decision['checked_at'])
    if state not in ('at_or_above_threshold', 'below_threshold'):
        notes.append(dict(code=state, gap=True, round=decision['round']))
    return evidence


def _collect(directory, plan, last, progress):
    from .observation_companions import Collection, records

    companions = Collection(directory.parent.parent, directory, plan)
    conditioned = 'signal' in plan
    streams = ([] if conditioned else [None]) + plan.get('journal_sources', [])
    turn = 0

    def close():
        if not companions.threads:
            return {}
        stopped = companions.close()
        return dict(companion_captures=records(directory,plan),
                    companion_controller_state='local_threads_stopped' if stopped else 'local_stop_unverified')

    start_time, end_time = (_date(plan['window'][key]) for key in ('start', 'end'))
    deadline = time.monotonic() + max(0, (end_time-_now()).total_seconds())
    cancel_path = directory / 'cancel.json'
    finished = threading.Event()

    def watchdog():
        reason_at = None
        while not finished.wait(.2):
            tick = time.monotonic()
            if tick >= deadline or cancel_path.is_file():
                reason_at = reason_at or tick
                if tick - reason_at > 3:
                    os._exit(124)

    threading.Thread(target=watchdog, daemon=True).start()
    try:
        while True:
            now = _now()
            trigger = progress['trigger']
            endpoint = _date(trigger['post_deadline']) if trigger else None
            cap = plan['max_bytes'] - progress['charged_bytes']
            next_number = last[0]['sequence'] + 1
            reason = None
            if cancel_path.is_file():
                reason = 'cancelled'
            elif now >= end_time or time.monotonic() >= deadline:
                reason = 'expired'
            elif cap <= 0:
                reason = 'byte_limit'
            elif next_number >= MAX_PAGES:
                reason = 'checkpoint_limit'
            if reason is not None:
                _commit(directory, last, dict(progress, stage=reason, **close()))
                return
            if now < start_time:
                time.sleep(min(.25, max(0, (start_time-now).total_seconds())))
                continue
            capture, notes = None, []
            updated = dict(progress)
            if progress['stage'] == 'scheduled':
                updated['stage'] = 'awaiting_event'
            evidence = None
            if streams:
                index = turn % len(streams)
                capture, evidence = _journal_step(plan, progress, updated, notes, streams[index], index)
                turn += 1
            if conditioned and trigger is None:
                evidence = _signal_step(directory, plan, progress, updated, notes)
            if evidence is not None:
                found = _now()
                after = plan['request']['after_seconds']
                evidence.update(page=next_number, observed_at=found.isoformat(),
                                post_deadline=(found+timedelta(seconds=after)).isoformat())
                updated.update(stage='after_event' if after else 'completed', trigger=evidence)
            if endpoint is not None and now >= endpoint:
                updated['stage'] = 'completed'
            if updated['stage'] == 'completed':
                updated.update(close())
            if notes:
                updated['gap_count'] += sum(bool(note['gap']) for note in notes)
            changed = any(updated[key] != progress.get(key) for key in updated if key != 'last_observed_at')
            if changed or notes or capture and capture['charged_bytes']:
                # The trigger, cursor and captured records become visible together.
                last = _commit(directory, last, updated, sample=capture, notes=notes)
                progress = last[0]['progress']
            if progress['stage'] in TERMINAL:
                return
            trigger = progress['trigger']
            endpoint = _date(trigger['post_deadline']) if trigger else None
            delay_until = time.monotonic() + plan['request']['step_seconds']
            while time.monotonic() < min(delay_until, deadline):
                if cancel_path.is_file() or (endpoint is not None and _now() >= endpoint):
                    break
                time.sleep(min(.25, max(0, delay_until-time.monotonic())))
    finally:
        finished.set()
        companions.close()


def _worker(state, run_id, attempt):
    directory = folder(state, run_id)
    plan = _saved_plan(directory)
    if not _permit(directory, attempt):
        return 1
    with fs.writer(directory):
        # Check the permit again after serialization and validate every preceding byte receipt.
        receipt = _optional(directory / 'launch.json')
        if receipt is None or receipt['attempt'] != attempt or receipt['child'] != fs.process_identity(os.getpid()):
            return 1
        last = (None, None)
        for previous in _history(directory, _pages(directory)):
            last = previous
        if last[0] is not None and last[0]['progress']['stage'] in TERMINAL:
            return 0
        progress = dict(last[0]['progress']) if last[0] else _initial()
        now = _now()
        resumed = progress['actual_start'] is not None
        if not resumed:
            progress['actual_start'] = now.isoformat()
        if progress['stage'] in ('starting', 'scheduled'):
            progress['stage'] = 'scheduled' if now < _date(plan['window']['start']) else 'awaiting_event'
        note = dict(code='execution_resumed', gap=True, previous_checkpoint_at=last[0]['at']) if resumed else dict(
            code='execution_started', gap=False)
        progress['gap_count'] += int(resumed)
        if (last[0] and last[0]['sequence'] >= MAX_PAGES-1):
            _commit(directory, last, dict(progress, stage='checkpoint_limit'), notes=[note])
            return 0
        last = _commit(directory, last, progress, notes=[note])
        try:
            _collect(directory, plan, last, progress)
        except Exception as error:
            fs.write(directory / 'worker-failure.json', dict(at=fs.stamp(), attempt=attempt, kind=type(error).__name__))
            raise
    return 0


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit(2)
    raise SystemExit(_worker(*sys.argv[1:]))
