"""Explicit references to verified application timings in the desktop catalogue."""
import hashlib
import os
import re
from pathlib import Path
from typing import NamedTuple

from . import apdex_recorded, context_coverage, context_disclosure, context_policy, jr_access_update, kernel, operation_state as fs
from .inputs import InputError, json_value, read_snapshot
from .investigation_retention import writer as case_writer
from .jr_application_timing import JOB_VIEW

READER_CAPABILITY = 25
KIND = 'jr_job_stage'
TITLE = 'Этап закрытия месяца'
ACCESS_KIND = 'jr_access_update'
ACCESS_TITLE = 'Обновление доступа'
APDEX_KIND = 'apdex_measurement'
APDEX_PAGE_READER = 35
VIEWS = {KIND: JOB_VIEW, ACCESS_KIND: jr_access_update.RECORD_VIEW, APDEX_KIND: apdex_recorded.RECORD_VIEW}
_ID = re.compile(r'[a-f0-9]{64}')
_MAX_PINS = 4096
_MAX_RESPONSE = 128 * 1024
_UNAVAILABLE = 'Сохранённый замер недоступен. Проверьте ревизию обращения и разрешение на его источник.'


def _directory(state):
    return fs.safe(Path(state) / 'portal-jr-measurements')


def _identifier(pin):
    kind = pin.get('kind', KIND)
    if kind not in VIEWS or ('kind' in pin and kind == KIND):
        raise InputError(_UNAVAILABLE)
    identity = [kind, pin['investigation_id'], pin['revision'], pin['call_id'], pin['response_sha256']]
    if 'page_record' in pin:
        record = pin['page_record']
        if kind != APDEX_KIND or not isinstance(record, str) or not re.fullmatch(r's1:r[1-9][0-9]{0,15}', record):
            raise InputError(_UNAVAILABLE)
        identity.extend((apdex_recorded.RANK_VIEW, record))
    return fs.digest(identity)


def _stage(data):
    timing, link = data['timing'], data['job_link']
    if timing['status'] != 'reported_stage_timing':
        raise InputError('В выбранном событии нет поддержанной записи о длительности этапа.')
    marker_status = link['status']
    interval = None
    if timing['reported_clock_check'] == 'inconsistent_at_second_precision':
        marker_status = 'inconsistent_reported_time'
    elif marker_status == 'linked_in_retained_journal':
        marker_status = link['local_placement']['status']
        if marker_status == 'within_recorded_local_boundaries':
            job = link['job']
            interval_field = {'paired_markers':'recorded_wall_seconds',
                              'observed_marker_pair':'recorded_marker_interval_seconds'}[job['status']]
            interval = job[interval_field]
    return dict(title=TITLE, duration_ms=timing['reported_duration_ms'],
                start_local=timing['reported_start_local'], finish_local=timing['reported_finish_local'],
                marker_status=marker_status, marker_interval_seconds=interval)


def _sealed_result(directory, response, call_id, *, wire=None):
    if (response.get('name') != 'response.json' or response.get('exit_code') != 0
            or type(response.get('bytes')) is not int or not 0 < response['bytes'] <= _MAX_RESPONSE):
        raise InputError(_UNAVAILABLE)
    raw = read_snapshot(fs.safe(directory / 'response.json'), _MAX_RESPONSE, share_delete=True)
    if len(raw) != response['bytes'] or hashlib.sha256(raw).hexdigest() != response['sha256']:
        raise InputError('Проверка хэша результата не пройдена.')
    value = json_value(raw.decode('utf-8'), reject_duplicates=True)
    if wire is None:
        wire = 'structuredContent' in value
    if wire:
        value = value['structuredContent']
    if (value.get('kernel_call_id') != call_id or value.get('status') != 'succeeded'
            or value.get('operation') != 'context.read' or value.get('truncated') is not False):
        raise InputError(_UNAVAILABLE)
    return value


def _file_row_key(report, record, scope, profile):
    """Match saved copies of a row in one profile, without treating a file as an IB registration."""
    evidence = record['evidence']
    position = evidence['row_index']
    sources = report.get('sources', [])
    if (len(sources) != 1 or sources[0]['sha256'] != evidence['source_sha256']
            or type(position) is not int or position < 1 or evidence['id'] != f's1:r{position}'):
        raise InputError(_UNAVAILABLE)
    return fs.digest(dict(scope=scope, profile=profile, origin='measurement_file',
                          source_sha256=evidence['source_sha256'], row_index=position))


def _apdex_rows(data):
    """Only members of this sealed ranked page can be saved or opened."""
    rows = data['records']
    if (not isinstance(rows, list) or not 1 <= len(rows) <= context_disclosure.MAX_ROWS
            or data['offset'] + len(rows) > data['matched_count']):
        raise InputError('В выбранном ответе нет доступной страницы замеров APDEX.')
    by_id = {}
    for row in rows:
        evidence = row['evidence']
        number = evidence['row_index']
        key = evidence['id']
        if (type(number) is not int or number < 1 or key != f's1:r{number}' or key in by_id):
            raise InputError(_UNAVAILABLE)
        by_id[key] = row
    return by_id


class _RankedReply(NamedTuple):
    pin: dict
    records: dict
    report: dict
    scope: str
    document: dict
    attachment: str


def _handoff_key(pin, attachment, record):
    """Compare only destinations of verified APDEX rows. A click still reopens its own pin."""
    return fs.digest([APDEX_KIND, pin['investigation_id'], pin['revision'], attachment, record])


def _verified(state, case_id, revision, call_id, expected_kind, *, for_chat=False, verify_source=True,
              save_page=False, page_record=None, for_list=False):
    directory = kernel.folder(state, call_id)
    plan = fs.read(directory / 'plan.json', 65536)
    if plan['action'] != 'context-read' or plan['call_id'] != call_id:
        raise InputError('Нужен сохранённый вызов чтения замера.')
    selection = json_value(plan['arguments']['selection'], reject_duplicates=True)
    view = selection.get('kind')
    kind = next((name for name, supported in VIEWS.items() if supported == view), None)
    page = save_page or page_record is not None or for_list
    if page:
        if view != apdex_recorded.RANK_VIEW or expected_kind != APDEX_KIND or selection.get('record') is not None:
            raise InputError('Выберите страницу apdex-recorded-durations из нужной ревизии обращения.')
        kind = APDEX_KIND
    permitted = (ACCESS_KIND, KIND) if expected_kind is None else (expected_kind,)
    if (kind not in permitted
            or selection.get('investigation_id') != case_id
            or selection.get('revision') != revision or (not page and not selection.get('record'))):
        raise InputError('Выберите результат чтения замера из этой ревизии обращения.')
    call = kernel.inspect_call(state, call_id)
    if call.get('status') != 'finished' or call.get('action') != 'context-read':
        raise InputError('У вызова нет подтверждённого результата.')
    response = call['response']
    if (response.get('name') != 'response.json' or response.get('exit_code') != 0
            or not 0 < response['bytes'] <= _MAX_RESPONSE or response['plan_sha256'] != fs.digest(plan)):
        raise InputError('Для этого результата недоступно сохранение в каталоге.')
    binding = response['context_policy_binding']
    doc = context_policy.selected_investigation(state, case_id, revision)
    scope, _ = context_policy.scope(doc)
    if binding['investigation_id'] != case_id or binding['scope_sha256'] != scope:
        raise InputError(_UNAVAILABLE)
    current = context_policy.verify_delivery(state, binding)
    if not context_disclosure.allows_view(view, current) or not context_disclosure.allows_view(VIEWS[kind], current):
        raise InputError(_UNAVAILABLE)
    value = _sealed_result(directory, response, call_id, wire=bool(plan.get('wire_version')))
    entry = value['disclosure']
    saved = context_disclosure.receipt(state, case_id, entry['id'])
    if (entry != saved or entry['view'] != view or entry['state'] != 'prepared'
            or entry['category'] != context_disclosure.VIEWS[view][0] or entry['source_kind'] != 'artifact'
            or entry['investigation_revision'] != revision or entry['attachment'] != selection.get('attachment')
            or entry['policy_sha256'] != binding['policy_sha256'] or entry['policy_scope_sha256'] != scope
            or entry['rule_version'] != context_policy.RULE_VERSION or entry['policy'] != current):
        raise InputError(_UNAVAILABLE)
    target = next((item for item in doc['attachments'] if item['id'] == entry['attachment']), None)
    if (not target or target['kind'] != 'artifact' or target['target_id'] != entry['source_id']
            or target['report_sha256'] != entry['source_report_sha256']):
        raise InputError(_UNAVAILABLE)
    artifact_kind = 'apdex' if kind == APDEX_KIND else 'native-jr'
    pinned_report = context_coverage._pinned_report(state, target)
    if pinned_report['kind'] != artifact_kind:
        raise InputError(_UNAVAILABLE)
    data = value['data']
    payload = context_disclosure.compact(data).encode('utf-8')
    if (len(payload) != entry['payload_bytes'] or len(payload) > current['max_bytes']
            or hashlib.sha256(payload).hexdigest() != entry['payload_sha256']
            or (not page and data['record']['evidence']['id'] != selection['record'])):
        raise InputError(_UNAVAILABLE)
    pin = dict(investigation_id=case_id, revision=revision, call_id=call_id,
               response_sha256=response['sha256'], prepared_at=entry['at'])
    if kind != KIND:
        pin['kind'] = kind
    if kind == APDEX_KIND:
        records = _apdex_rows(data) if page else {selection['record']: data['record']}
        if verify_source:
            from .artifacts import load_artifact
            source = load_artifact(state, target['target_id'])
            if source != pinned_report or len(source['sources']) != 1:
                raise InputError(_UNAVAILABLE)
            if any(row['evidence']['source_sha256'] != source['sources'][0]['sha256'] for row in records.values()):
                raise InputError(_UNAVAILABLE)
        if for_list:
            context_policy.verify_delivery(state, binding)
            return _RankedReply(pin, records, pinned_report, scope, doc, entry['attachment'])
        if save_page:
            for row in records.values():
                _apdex_detail(state, pinned_report, row, scope, doc)
            context_policy.verify_delivery(state, binding)
            return [dict(pin, page_record=key) for key in records], data.get('next_offset')
        if page:
            pin['page_record'] = page_record
            selection = dict(selection, kind=apdex_recorded.RECORD_VIEW, record=page_record)
        public = _apdex_detail(state, pinned_report, records[selection['record']], scope, doc)
        if not verify_source:
            public['handoff_key'] = _handoff_key(pin, entry['attachment'], selection['record'])
    elif kind == ACCESS_KIND:
        metrics = data['metrics']
        if metrics['status'] != 'reported_access_update_metrics':
            raise InputError('В выбранном событии нет подтверждённого замера обновления доступа.')
        public = dict(title=ACCESS_TITLE, duration_ms=metrics['reported_duration_ms'],
                      start_local=metrics['reported_session_start_local'], thread_role=metrics['thread_role'],
                      phase_durations_ms=metrics['reported_phase_durations_ms'], counts=metrics['reported_counts'])
    else:
        public = _stage(data)
    if for_chat:
        public = {key: selection[key] for key in ('investigation_id', 'revision', 'kind', 'attachment', 'record')}
    context_policy.verify_delivery(state, binding)
    return pin, public


def _apdex_detail(state, report, record, scope, doc):
    from .bsp_posting import FORMAT as BSP_DAY, saved_episode_scope
    public = apdex_recorded.display_record(record)
    native = report['result'].get('native_posting_day', {})
    # A file can contain arbitrary labels. Only the verified intake report identifies a direct read.
    if native.get('format') == BSP_DAY:
        scope_fields = saved_episode_scope(state, report, record['evidence'], investigation=doc)
        public.update(**scope_fields, origin='bsp_register', maximum_per_key=native['maximum_per_key'],
                      under_seconds=native['under_seconds'], recorded_day=native['selected_day'])
    else:
        public['origin'] = 'measurement_file'
        public['file_row_key'] = _file_row_key(report, record, scope, doc.get('profile_sha256'))
    return public


def _store(state, pins):
    """Preflight the whole page, then add only missing immutable references. A retry can finish an interrupted save."""
    directory = fs.private(_directory(state))
    keys = [_identifier(pin) for pin in pins]
    if len(set(keys)) != len(keys):
        raise InputError(_UNAVAILABLE)
    with fs.writer(directory):
        missing = []
        for key, pin in zip(keys, pins):
            target = fs.safe(directory / (key + '.json'))
            if target.exists():
                if fs.read(target, 2048) != pin:
                    raise InputError(_UNAVAILABLE)
            else:
                missing.append((target, pin))
        if missing and len(_names(directory)) + len(missing) > _MAX_PINS:
            raise InputError('Каталог сохранённых замеров заполнен.')
        for target, pin in missing:
            fs.write(target, pin)
    return keys


def save_apdex_page(state, case_id, revision, call_id):
    """Explicitly save one checked reply. Never issue another read, follow a cursor or change permissions."""
    try:
        with case_writer(state, case_id):
            pins, following = _verified(state, case_id, revision, call_id, APDEX_KIND, save_page=True)
            keys = _store(state, pins)
    except (OSError, KeyError, TypeError, AttributeError) as error:
        raise InputError('Не удалось проверить страницу замеров. Повторите сохранение того же вызова.') from error
    return dict(status='saved', kind=APDEX_KIND, count=len(keys), next_offset=following)


def save(state, case_id, revision, call_id, *, expected_kind=KIND):
    try:
        with case_writer(state, case_id):
            pin, _ = _verified(state, case_id, revision, call_id, expected_kind)
            key, = _store(state, [pin])
    except (OSError, KeyError, TypeError) as error:
        raise InputError('Нет проверяемой ссылки на ответ и квитанцию этого вызова. Откройте актуальную запись замера.') from error
    return dict(status='saved', kind=pin.get('kind', KIND), reference=dict(measurement_id=key))


def _names(directory):
    names = []
    with os.scandir(directory) as entries:
        for index, entry in enumerate(entries):
            if index >= _MAX_PINS + 16:
                raise InputError('Слишком много сохранённых замеров.')
            if re.fullmatch(r'[a-f0-9]{64}\.json', entry.name):
                names.append(entry.name[:-5])
    return names


def _pin(state, key):
    if not isinstance(key, str) or not _ID.fullmatch(key):
        raise InputError('Выберите сохранённый замер из списка.')
    pin = fs.read(_directory(state) / (key + '.json'), 2048)
    if _identifier(pin) != key:
        raise InputError(_UNAVAILABLE)
    return pin


def _permitted_response(state, pin):
    folder = kernel.folder(state, pin['call_id'])
    response = kernel._checked(folder / 'response-receipt.json', 16384)
    binding = response['context_policy_binding']
    if response['sha256'] != pin['response_sha256'] or binding['investigation_id'] != pin['investigation_id']:
        raise InputError(_UNAVAILABLE)
    current = context_policy.verify_delivery(state, binding)
    kind = pin.get('kind', KIND)
    allowed = context_disclosure.allows_view(VIEWS[kind], current)
    if 'page_record' in pin:
        allowed = allowed and context_disclosure.allows_view(apdex_recorded.RANK_VIEW, current)
    return folder, response, kind, allowed


def _apdex_duration(row):
    seconds = row['duration_seconds']
    if type(seconds) not in (int, float) or not 0 <= seconds < float('inf'):
        raise InputError(_UNAVAILABLE)
    return seconds * 1000


def recorded_duration(state, key, *, expected_kind):
    """Read only the recorded duration from a permitted, hash-verified saved reply."""
    try:
        pin = _pin(state, key)
        folder, response, kind, allowed = _permitted_response(state, pin)
        if not allowed or kind != expected_kind:
            raise InputError(_UNAVAILABLE)
        value = _sealed_result(folder, response, pin['call_id'])
        entry = value['disclosure']
        view = apdex_recorded.RANK_VIEW if 'page_record' in pin else VIEWS[kind]
        if (entry['view'] != view or entry['category'] != context_disclosure.VIEWS[view][0] or entry['state'] != 'prepared'
                or entry['investigation_revision'] != pin['revision']
                or entry['policy_sha256'] != response['context_policy_binding']['policy_sha256']):
            raise InputError(_UNAVAILABLE)
        if kind == APDEX_KIND:
            data = value['data']
            row = _apdex_rows(data)[pin['page_record']] if 'page_record' in pin else data['record']
            elapsed = _apdex_duration(row)
        else:
            field = 'metrics' if kind == ACCESS_KIND else 'timing'
            elapsed = value['data'][field]['reported_duration_ms']
        if type(elapsed) not in (int, float) or not 0 <= elapsed < float('inf'):
            raise InputError(_UNAVAILABLE)
        context_policy.verify_delivery(state, response['context_policy_binding'])
        return elapsed
    except (OSError, ValueError, KeyError, TypeError, RecursionError, AttributeError) as error:
        raise InputError(_UNAVAILABLE) from error


class RankedPages:
    """Group verified APDEX replies only for one local list request. Detail and handoff always read afresh."""

    def __init__(self, state):
        self.state = state
        self._allowed = {}
        self._pins = {}
        self._replies = {}
        self._signatures = {}

    def add(self, key, pin):
        # The response hash and lifetime of the call are part of the key. Never group by attachment or row alone.
        identity = fs.digest({name: value for name, value in pin.items() if name != 'page_record'})
        if identity not in self._allowed:
            self._allowed[identity] = _permitted_response(self.state, pin)[3]
        if self._allowed[identity]:
            self._pins[key] = identity, pin
            return True
        return False

    def __contains__(self, key):
        return key in self._pins

    def _open(self, pin):
        return _verified(self.state, pin['investigation_id'], pin['revision'], pin['call_id'],
                         APDEX_KIND, verify_source=False, for_list=True)

    def entry(self, key):
        try:
            identity, pin = self._pins[key]
            if identity not in self._replies:
                page = self._open(pin)
                signature = fs.digest(page)
                if self._signatures.setdefault(identity, signature) != signature:
                    raise InputError(_UNAVAILABLE)
                # Retain only four decoded replies even if the bounded scan skips many pages.
                if len(self._replies) >= 4:
                    self._replies.pop(next(iter(self._replies)))
                self._replies[identity] = page
            page = self._replies[identity]
            point = pin['page_record']
            if dict(page.pin, page_record=point) != pin:
                raise InputError(_UNAVAILABLE)
            return page, page.records[point]
        except (OSError, ValueError, KeyError, TypeError, RecursionError, AttributeError) as error:
            raise InputError(_UNAVAILABLE) from error

    def duration(self, key):
        _, row = self.entry(key)
        return _apdex_duration(row)

    def detail(self, key):
        page, row = self.entry(key)
        try:
            detail = _apdex_detail(self.state, page.report, row, page.scope, page.document)
            detail['handoff_key'] = _handoff_key(page.pin, page.attachment, row['evidence']['id'])
            return detail
        except (OSError, ValueError, KeyError, TypeError, RecursionError, AttributeError) as error:
            raise InputError(_UNAVAILABLE) from error

    def invalidated(self, rows):
        """Check each visible pin, then revalidate its complete sealed page, policy and retention before returning."""
        visible = {}
        invalid = set()
        for row in rows:
            if row.get('kind') != APDEX_KIND:
                continue
            key = row['reference'].get('measurement_id')
            if key not in self._pins:
                continue
            identity, pin = self._pins[key]
            try:
                if _pin(self.state, key) != pin:
                    raise InputError(_UNAVAILABLE)
                visible.setdefault(identity, []).append(key)
            except (OSError, ValueError, KeyError, TypeError, RecursionError, AttributeError):
                invalid.add(key)
        for identity, keys in visible.items():
            try:
                _, pin = self._pins[keys[0]]
                if fs.digest(self._open(pin)) != self._signatures[identity]:
                    raise InputError(_UNAVAILABLE)
            except (OSError, ValueError, KeyError, TypeError, RecursionError, AttributeError):
                invalid.update(keys)
        return invalid


def candidates(state, *, ranked_pages=None):
    directory = _directory(state)
    try:
        keys = _names(directory)
    except FileNotFoundError:
        return [], 0
    rows, unavailable = [], 0
    for key in keys:
        try:
            pin = _pin(state, key)
            if ranked_pages is not None and 'page_record' in pin:
                kind, allowed = APDEX_KIND, ranked_pages.add(key, pin)
            else:
                _, _, kind, allowed = _permitted_response(state, pin)
            if allowed:
                rows.append((pin['prepared_at'], kind, key))
        except (OSError, ValueError, KeyError, TypeError):
            unavailable += 1
    return rows, unavailable


def read(state, reference, *, expected_kind=KIND, for_chat=False, verify_source=True):
    try:
        if set(reference) != {'measurement_id'}:
            raise InputError(_UNAVAILABLE)
        pin = _pin(state, reference['measurement_id'])
        if pin.get('kind', KIND) != expected_kind:
            raise InputError(_UNAVAILABLE)
        actual, public = _verified(state, pin['investigation_id'], pin['revision'], pin['call_id'], expected_kind,
                                   for_chat=for_chat, verify_source=verify_source, page_record=pin.get('page_record'))
        if actual != pin:
            raise InputError(_UNAVAILABLE)
        return public
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        raise InputError(_UNAVAILABLE) from error
