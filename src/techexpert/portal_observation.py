"""Prepared observation launches and saved measurements in the local portal."""

from collections import Counter
from datetime import datetime, timedelta, timezone
import os
import re
import unicodedata
from heapq import nlargest
from itertools import islice
from pathlib import Path

from . import artifacts, investigations, observation_monitor, observation_runner, observation_settings, os_storage
from . import operation_state as fs, portal_client_measurements, portal_handoff, portal_jr_measurements
from .inputs import InputError
from .jr_recorded_durations import DEFAULT_UNDER_MINUTES
from .investigation_retention import writer as case_writer

_LIMIT = 256 * 1024
_SHA = re.compile(r'[a-f0-9]{64}')
_CASE_ID = re.compile(r'[a-f0-9]{32}')
_SAVED_PAGE = 24
_CLIENT_CHOICE_PAGE = 240
_MAX_CLIENT_CHOICE_QUERY = 240
_MAX_JOURNAL_DURATION_SCAN = 128
_MAX_ADMISSIONS = 4096


def _path(state, identifier):
    if not isinstance(identifier, str) or not _CASE_ID.fullmatch(identifier):
        raise InputError('Выберите расследование для запуска наблюдения.')
    return fs.safe(Path(state) / 'observation-portal' / identifier / 'offer.json')


def prepare(state, request):
    identifier = request['investigation_id']
    destination = _path(state, identifier)
    with case_writer(state, identifier):
        reviewed = observation_monitor.preview(state, request)
        plan = reviewed['plan']
        if observation_settings._date(plan['window']['end']) <= observation_runner._now():
            raise InputError('Окно наблюдения уже истекло.')
        receipt = dict(plan=plan, sha256=reviewed['plan_sha256'])
        if len(fs.encode(receipt)) > _LIMIT:
            raise InputError('План наблюдения превышает допустимый размер.')
        folder = fs.private(destination.parent)
        with fs.writer(folder):
            fs.write(destination, receipt)
    return dict(status='prepared_for_portal', plan_sha256=receipt['sha256'], window=plan['window'])


def _load(state, doc):
    try:
        receipt = fs.read(_path(state, doc['investigation_id']), _LIMIT)
    except FileNotFoundError:
        return None
    if not isinstance(receipt, dict) or set(receipt) != {'plan', 'sha256'}:
        raise InputError('Квитанция подготовки наблюдения повреждена.')
    digest, plan = receipt['sha256'], receipt['plan']
    if not isinstance(digest, str) or not _SHA.fullmatch(digest) or not isinstance(plan, dict) or fs.digest(plan) != digest:
        raise InputError('Хэш сохранённого плана наблюдения не совпал.')
    if not _matches_case(plan, doc):
        return None
    return receipt


def _matches_case(plan, doc):
    request = plan['request']
    return (request['investigation_id'] == doc['investigation_id']
            and request['expected_revision'] == doc['revision']
            and plan['profile_sha256'] == doc['profile_sha256']
            and plan['observation_plan_sha256'] == fs.digest(doc['observation_plan']))


def _execution_condition(plan):
    """Describe only the trigger. Start and end conditions belong to the measured operation."""
    signal = plan.get('signal')
    if signal:
        minimum = str(signal['minimum']).replace('.', ',')
        if signal['kind'] == 'sql_blocking':
            return (f"Блокирующих сеансов SQL не менее {minimum}. "
                    f"Снимков подряд — {signal['consecutive']}")
        unit = ' %' if signal['unit'] == 'percent' else ''
        return f"{signal['event']} от {minimum}{unit}"
    event = plan['request']['trigger']['event']
    return {'EXCP': 'Исключение 1С', 'TTIMEOUT': 'Истечение времени ожидания',
            'TDEADLOCK': 'Взаимная блокировка'}.get(event, event)


def _saved_run_plan(state, doc, run):
    if not run.get('run_id') or run.get('investigation_revision') != doc['revision']:
        return None
    directory = observation_runner.folder(state, run['run_id'])
    plan = observation_runner._saved_plan(directory)
    return plan if _matches_case(plan, doc) else None


def settings(state, doc):
    result = observation_settings.view(state, doc)
    receipt = _load(state, doc)
    result['launch'] = None
    result['execution_source_ids'] = None
    result['execution_condition'] = None
    run = result['run']
    plan = receipt['plan'] if receipt else _saved_run_plan(state, doc, run)
    if plan is None:
        return result
    request = plan['request']
    streams = [request['trigger'], *request.get('journal_sources', ()), *request.get('companions', ())]
    result['execution_source_ids'] = list(dict.fromkeys(row['source_id'] for row in streams))
    result['execution_condition'] = _execution_condition(plan)
    if receipt is None:
        return result
    key = receipt['sha256']
    if (run.get('run_id') == key and
            (run['status'] in observation_runner.TERMINAL or run.get('worker_lock')
             or run.get('process_state') in ('running', 'starting', 'unknown'))):
        return result
    if observation_settings._date(plan['window']['end']) <= observation_runner._now():
        return result
    trigger = request['trigger']
    result['launch'] = {
        'plan_sha256': key,
        'event': trigger.get('event'),
        'source_id': trigger['source_id'],
        'before_seconds': request['before_seconds'],
        'after_seconds': request['after_seconds'],
        'step_seconds': request['step_seconds'],
        'max_bytes': plan['max_bytes'],
    }
    return result


def start(state, identifier, expected_sha256):
    if not isinstance(expected_sha256, str) or not _SHA.fullmatch(expected_sha256):
        raise InputError('Сверьте хэш просмотренного плана наблюдения.')
    doc = investigations.read_for_display(state, identifier)
    receipt = _load(state, doc)
    if receipt is None or receipt['sha256'] != expected_sha256:
        raise InputError('План или профиль изменился. Откройте актуальный план.')
    run = observation_runner.latest(state, identifier)
    if run.get('run_id') != expected_sha256:
        if observation_settings._date(receipt['plan']['window']['end']) <= observation_runner._now():
            raise InputError('Окно наблюдения уже истекло.')
        if run.get('worker_lock') or run.get('process_state') in ('running', 'starting', 'unknown'):
            raise InputError('Сначала проверьте состояние уже запущенного наблюдения.')
    return observation_runner.start(state, receipt['plan'], expected_sha256=expected_sha256)

def _saved_key(stamp, identifier):
    if not isinstance(stamp, str) or len(stamp) > 40:
        raise InputError('Время сохранения замера повреждено.')
    try:
        timestamp = datetime.fromisoformat(stamp)
        if timestamp.tzinfo is not None:
            return timestamp.astimezone(timezone.utc).isoformat(timespec='microseconds'), identifier
    except (ValueError, OverflowError) as error:
        raise InputError('Время сохранения замера повреждено.') from error
    raise InputError('У времени сохранения замера нет часового пояса.')


def _saved_admissions(state):
    root = fs.safe(Path(state) / 'observation-runs' / 'by-investigation')
    try:
        index = os.scandir(root)
    except FileNotFoundError:
        return [], 0
    admissions = []
    unavailable = 0
    with index:
        for count, entry in enumerate(index, 1):
            if count > _MAX_ADMISSIONS:
                raise InputError('В списке слишком много расследований. Откройте нужный замер из чата.')
            if not _CASE_ID.fullmatch(entry.name):
                continue
            try:
                for receipt in observation_runner._case_receipts(state, entry.name):
                    key = _saved_key(receipt.get('admitted_at'), receipt['run_id'])
                    admissions.append((key, 'observation', receipt))
            except (OSError, ValueError):
                unavailable += 1
            if len(admissions) > _MAX_ADMISSIONS:
                raise InputError('В списке слишком много запусков. Откройте нужный замер из чата.')
    return admissions, unavailable


SAVED_DURATION_MODES = ('', 'work', '20', 'min1', 'min5')
_DURATION_FLOORS = {'min1': 1, 'min5': 5}


def _duration_visible(mode, elapsed, cutoff):
    if not mode:
        return True
    if type(elapsed) not in (int, float) or not 0 <= elapsed < float('inf'):
        return mode == 'work'
    # The client view uses seconds. Saved journal and APDEX rows use milliseconds.
    return _DURATION_FLOORS.get(mode, 0) * (cutoff / DEFAULT_UNDER_MINUTES) <= elapsed < cutoff


def _empty_posting_message(native):
    first = datetime.fromisoformat(native['window_from'])
    last = datetime.fromisoformat(native['window_end_exclusive']) - timedelta(days=1)
    window = first.strftime('%d.%m.%Y')
    if first != last:
        window += ' — ' + last.strftime('%d.%m.%Y')
    if native['key_count']:
        return f'В сохранённой выборке БСП за {window} нет проведений короче {native["under_seconds"] // 60} минут.'
    return f'В сохранённой проверке БСП за {window} не найдены ключи проведения заказов и реализаций.'


def for_saved_base(state, selection, *, before=None):
    """Open a local page with a verified registration filter, without contacting the source."""
    from . import bsp_posting, case_prompts, profiles

    selected = case_prompts.resolve(state, selection)
    profile, _, position, _ = selected
    target = bsp_posting.targets(profile)[position]
    if not target:
        raise InputError('У этой базы нет сохранённой регистрации для замеров БСП.')
    page = saved_measurements(state, before, duration_mode='work', posting_target=target)
    if selected != case_prompts.resolve(state, selection):
        raise profiles.ProfileRevisionConflict('Подключение изменилось.')
    page.pop('client_choices', None)
    return dict(page, selected_base=bsp_posting.measurement_scope(target))


def access_row_fields(detail):
    """Expose just the role and selected integer metrics from an already permitted access measurement."""
    fields = {}
    role = detail.get('thread_role')
    if role in ('worker', 'controller', 'single_session'):
        fields['thread_role'] = role
    # Match the JR reader's bounds of eight digits for seconds and ten for counters.
    phases = detail.get('phase_durations_ms')
    if isinstance(phases, dict):
        wait = phases.get('wait_for_new_jobs')
        if type(wait) is int and 0 <= wait < 100_000_000_000:
            fields['wait_for_new_jobs_ms'] = wait
    counts = detail.get('counts')
    if isinstance(counts, dict):
        for key in ('completed_jobs', 'issued_jobs'):
            value = counts.get(key)
            if type(value) is int and 0 <= value < 10_000_000_000:
                fields[key] = value
    return fields


def _saved_cursor(before):
    if before is not None:
        if (type(before) is not list or len(before) != 2 or not isinstance(before[1], str)
                or not _SHA.fullmatch(before[1])):
            raise InputError('Обновите список замеров.')
        before = _saved_key(*before)
    return before


def _ordered_artifact_rows(records, kind, unavailable):
    rows = []
    for created_at, row in records:
        try:
            identifier = fs.digest([kind, row['reference']['artifact_id']])
            rows.append((_saved_key(created_at, identifier), row))
        except ValueError:
            unavailable += 1
    return rows, unavailable


def _client_rows(state):
    clients, unavailable = portal_client_measurements.saved_rows(state)
    return _ordered_artifact_rows(clients, 'client_ui', unavailable)


_OS_KIND = 'os_metrics'
CLOCK_KIND = 'os_clock'
_OS_OBJECT_PAGE = 24
_OS_ROLES = {
    'onec': 'Сервер 1С', 'sql': 'Сервер СУБД', 'storage': 'Хранилище',
    'client': 'Клиент 1С', 'terminal': 'Терминал', 'web': 'Веб-сервер', 'other': 'Другой узел',
}
_OS_SCOPES = {
    'windows_host': 'Узел Windows',
    'linux_kernel_and_current_network_namespace': 'Ядро Linux и текущее сетевое пространство',
}
_OS_GROUPS = {'disk': 'Диск', 'cpu': 'Процессор', 'memory': 'Память', 'network': 'Сеть'}
_OS_COUNTERS = {
    'disk.avg_queue': 'Средняя очередь диска',
    'disk.inflight': 'Запросы к диску в работе',
    'disk.read_latency': 'Задержка чтения',
    'disk.write_latency': 'Задержка записи',
    'disk.read_iops': 'Операции чтения',
    'disk.write_iops': 'Операции записи',
    'disk.read_bytes_per_second': 'Объём чтения',
    'disk.write_bytes_per_second': 'Объём записи',
    'cpu.busy_percent': 'Загрузка процессора',
    'memory.available': 'Доступная память',
    'network.rx_bytes_per_second': 'Приём по сети',
    'network.tx_bytes_per_second': 'Передача по сети',
}
_OS_UNITS = {'requests': 'запр.', 'seconds': 'с', 'operations/second': 'оп/с',
             'bytes/second': 'байт/с', 'percent': '%', 'bytes': 'байт'}


def _os_label(value):
    if not isinstance(value, str):
        return None
    label = ''.join(' ' if unicodedata.category(char).startswith('C') else char for char in value).strip()
    if len(label) > 160:
        return label[:148] + '… ' + fs.digest(value)[:8]
    return label or None


def _os_summary_fields(summary):
    from .context_os_window import _time

    start, end = summary.get('started_at'), summary.get('finished_at')
    role, scope = summary.get('role'), summary.get('scope')
    return dict(
        node=_os_label(summary.get('node')),
        hostname=_os_label(summary.get('observed_hostname')),
        started_at=start if _time(start) is not None else None,
        finished_at=end if _time(end) is not None else None,
        role=_OS_ROLES.get(role) if isinstance(role, str) else None,
        scope=_OS_SCOPES.get(scope) if isinstance(scope, str) else None,
        observed_samples=summary['observed_samples'], expected_samples=summary['expected_samples'],
        covered_plan_points=summary['expected_samples'] - summary['missing_samples'],
        missing_samples=summary['missing_samples'], interval_seconds=summary['plan']['interval_seconds'],
        coverage=summary['coverage_status'],
    )


def _os_title(view):
    node = view['node'] or view['hostname']
    return f'Метрики ОС · {node}' if node else 'Метрики ОС'


def _os_row(_state, report, digest):
    view = _os_summary_fields(report['result'])
    status = ('unavailable' if not view['observed_samples'] else
              'completed' if view['coverage'] == 'complete' else 'partial')
    return dict(kind=_OS_KIND, title=_os_title(view), operations=[],
                measured_at=view['started_at'], ended_at=report['created_at'], status=status,
                node_role=view['role'], os_samples=view['observed_samples'],
                reference=dict(artifact_id=report['artifact_id'], report_sha256=digest))


_CLOCK_MESSAGES = {
    None: 'Получены текущие отсчёты',
    'windows_clock_access_denied': 'Узел отказал в чтении часов',
    'windows_clock_read_unavailable': 'Часы узла прочитать не удалось',
    'windows_clock_requires_windows': 'Запрос часов узла поддерживается с компьютера Windows',
    'local_clock_changed_during_check': 'Часы компьютера изменились во время проверки',
    'cancelled': 'Проверка остановлена',
}
_CLOCK_SCOPE = 'Диапазон описывает момент проверки. Смещение архивного журнала определяйте по данным журнала.'


def _clock_title(result):
    host = _os_label(result['host'])
    return f'Часы Windows · {host}' if host else 'Часы Windows'


def _clock_row(_state, report, digest):
    result = report['result']
    status = {'observed': 'completed', 'partial': 'partial', 'cancelled': 'cancelled'}.get(result['status'], 'unavailable')
    return dict(kind=CLOCK_KIND, title=_clock_title(result), operations=[], measured_at=None,
                ended_at=report['created_at'], status=status, os_samples=result['observed_samples'],
                reference=dict(artifact_id=report['artifact_id'], report_sha256=digest))


def _system_rows(records, unreadable):
    rows = []
    unavailable = 0
    for kind in (_OS_KIND, CLOCK_KIND):
        group, missing = _ordered_artifact_rows(records[kind], kind, unreadable[kind])
        rows.extend(group)
        unavailable += missing
    return rows, unavailable


def saved_os_rows(state):
    records, unreadable = artifacts.saved_rows(state, {_OS_KIND: _os_row, CLOCK_KIND: _clock_row})
    rows, unavailable = _system_rows(records, unreadable)
    return [row for _, row in sorted(rows, key=lambda pair: pair[0], reverse=True)], unavailable + unreadable[None]


def saved_clock_measurement(state, reference):
    error = 'Не удалось проверить сохранённые часы Windows. Обновите список замеров.'
    if (type(reference) is not dict or set(reference) != {'artifact_id', 'report_sha256'}
            or not isinstance(reference['artifact_id'], str) or not _CASE_ID.fullmatch(reference['artifact_id'])
            or not isinstance(reference['report_sha256'], str) or not _SHA.fullmatch(reference['report_sha256'])):
        raise InputError(error)
    try:
        identifier, digest = reference['artifact_id'], reference['report_sha256']
        report = artifacts.load_artifact(state, identifier, expected_report_sha256=digest)
        if report['kind'] != CLOCK_KIND or artifacts.checked_record(state, identifier)[1] != digest:
            raise InputError('saved clock report changed')
        result = report['result']
        margin = result['observed_peer_minus_local_ns']
        difference = None
        if margin is not None:
            lower_ms = margin['lower'] // 1_000_000
            upper_ms = -(-margin['upper'] // 1_000_000)
            difference = f'от {lower_ms / 1000:+.3f} до {upper_ms / 1000:+.3f} с'.replace('.', ',')
        offset_minutes = result['peer_reported_minutes_east']
        offset = None
        if offset_minutes is not None:
            hours, minutes = divmod(abs(offset_minutes), 60)
            offset = f"UTC{'+' if offset_minutes >= 0 else '-'}{hours:02d}:{minutes:02d}"
        return dict(title=_clock_title(result), saved_at=report['created_at'],
                    status=_CLOCK_MESSAGES.get(result['reason'], 'Исход проверки неизвестен'),
                    samples=result['observed_samples'], precision_seconds=result['precision_ns'] / 1_000_000_000,
                    difference=difference, reported_offset=offset, scope=_CLOCK_SCOPE)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError) as exc:
        raise InputError(error) from exc


def _os_storage_matches(capture, saved):
    from .context_os_window import COUNTERS

    storage = os_storage.saved_binding(capture, saved)
    if storage is None:
        return set(), None
    identities = {
        os_storage.counter_object(item, 'disk')
        for sample in capture['samples'] for item in sample['metrics']
        if item['metric'].startswith('disk.') and COUNTERS.get(item['metric']) == item['unit']
    } if storage['device_keys'] else set()
    exact, ambiguous = os_storage.matching_counter_objects(identities, storage)
    by_label = Counter(key[1] for key in identities)
    # The portal's saved summary groups counters by label. A reused label may
    # combine measurements of different devices even if one device matches.
    preferred = {(key[0], key[1]) for key in exact if by_label[key[1]] == 1}
    return preferred, dict(status=storage['status'], origin=storage['origin'],
                           matching_objects=len(preferred), ambiguous_devices=ambiguous + len(exact) - len(preferred))


def _os_objects(metrics, preferred):
    from .context_os_window import COUNTERS

    grouped = {}
    for metric in metrics:
        name, instance, unit = metric['metric'], metric['instance'], metric['unit']
        if COUNTERS.get(name) != unit:
            continue
        group = name.partition('.')[0]
        grouped.setdefault((group, instance), {})[name] = dict(
            label=_OS_COUNTERS[name], unit=_OS_UNITS[unit], mean=metric['sample_mean'],
            maximum=metric['maximum'], known=metric['known'], unknown=metric['unknown'],
            absent=metric['missing_object_samples'],
        )
    def order(key):
        group, label = key
        return tuple(_OS_GROUPS).index(group), key not in preferred, label.casefold(), label

    for group, instance in sorted(grouped, key=order):
        label = _os_label(instance)
        readings = grouped[group, instance]
        item = dict(label=f'{_OS_GROUPS[group]} · {label}' if label else _OS_GROUPS[group],
                    readings=[readings[name] for name in _OS_COUNTERS if name in readings])
        if (group, instance) in preferred:
            item['storage_match'] = True
        yield item


def saved_os_measurement(state, reference, *, offset=0):
    """Read one bounded page of OS objects from the verified saved capture."""
    from .os_metrics import read_saved_capture

    if (type(reference) is not dict or set(reference) != {'artifact_id', 'report_sha256'}
            or not isinstance(reference['artifact_id'], str) or not _CASE_ID.fullmatch(reference['artifact_id'])
            or not isinstance(reference['report_sha256'], str) or not _SHA.fullmatch(reference['report_sha256'])
            or type(offset) is not int or not 0 <= offset <= 1801 * 1024 or offset % _OS_OBJECT_PAGE):
        raise InputError('Выберите замер метрик ОС из списка.')
    identifier, expected = reference['artifact_id'], reference['report_sha256']
    try:
        report, digest = artifacts.checked_record(state, identifier)
        if digest != expected:
            raise InputError('saved OS report revision mismatch')
        _, capture, summary = read_saved_capture(state, report)
        preferred, storage = _os_storage_matches(capture, report['result'].get('storage_binding'))
        objects = list(islice(_os_objects(summary['metrics'], preferred), offset, offset + _OS_OBJECT_PAGE + 1))
        if (offset and not objects) or artifacts.checked_record(state, identifier)[1] != expected:
            raise InputError('saved OS report changed during verification')
        projection = _os_summary_fields(summary)
        if storage is not None:
            projection['storage_binding'] = storage
        return dict(**projection, title=_os_title(projection),
                    objects=objects[:_OS_OBJECT_PAGE], previous_offset=offset - _OS_OBJECT_PAGE if offset else None,
                    next_offset=offset + _OS_OBJECT_PAGE if len(objects) > _OS_OBJECT_PAGE else None)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError) as error:
        raise InputError('Не удалось проверить сохранённый замер ОС. Обновите список замеров.') from error


def _choice_search_text(value):
    return unicodedata.normalize('NFC', value).lower().replace('ё', 'е')


def _choice_clock(value):
    # The portal and terminal run on the same local executor. Retain the source
    # timestamp separately so an ISO date from the log can also be found.
    try:
        stamp = datetime.fromisoformat(value).astimezone()
        zone = stamp.strftime('%z')
        suffix = 'UTC' if zone in ('', '+0000', '-0000') else f'UTC{zone[:3]}:{zone[3:5]}'
        return f"{stamp.strftime('%d.%m.%Y, %H:%M:%S')} {suffix}"
    except (ValueError, OverflowError, OSError):
        return value


def _choice_row(row):
    title = row.get('display_title') or row['title']
    title = ''.join(' ' if unicodedata.category(char).startswith('C') else char for char in title)
    measured_at = row['measured_at']
    seconds = (row.get('timing') or {}).get('seconds')
    elapsed = 'Нет итогового времени' if seconds is None else portal_client_measurements.duration_label(seconds)
    return dict(title=title, measured_at=measured_at, seconds=seconds, reference=row['reference'],
                label=' · '.join((_choice_clock(measured_at), title, elapsed)))


def _choice_page(clients, unavailable, before, *, words=(), first=None):
    def candidates():
        for key, row in clients:
            if ((before is not None and key >= before) or not row.get('pairable') or row.get('over_limit')
                    or row['reference']['artifact_id'] == first
                    or not _duration_visible('work', (row.get('timing') or {}).get('seconds'), DEFAULT_UNDER_MINUTES * 60)):
                continue
            choice = _choice_row(row)
            if words:
                text = _choice_search_text(choice['label'] + ' ' + choice['measured_at'])
                if not all(word in text for word in words):
                    continue
            yield key, choice

    # Page only eligible results. The list and the comparison retain their
    # independent checks on the content hashes when opening a report.
    page = nlargest(_CLIENT_CHOICE_PAGE + 1, candidates(), key=lambda item: item[0])
    cursor = list(page[-2][0]) if len(page) > _CLIENT_CHOICE_PAGE else None
    return dict(rows=[choice for _, choice in page[:_CLIENT_CHOICE_PAGE]], before=cursor, unavailable=unavailable)


def client_choices(state, before, *, query=None, first=None):
    cursor = _saved_cursor(before)
    words = ()
    if query is not None or first is not None:
        if (not isinstance(query, str) or not 1 <= len(query) <= _MAX_CLIENT_CHOICE_QUERY
                or not query.strip() or any(unicodedata.category(char) == 'Cc' for char in query)):
            raise InputError('Введите часть названия или дату замера.')
        if not isinstance(first, str) or not portal_client_measurements._ID.fullmatch(first):
            raise InputError('Снова откройте первый замер.')
        words = _choice_search_text(query).split()
    clients, unavailable = _client_rows(state)
    return _choice_page(clients, unavailable, cursor, words=words, first=first)


def saved_measurements(state, before, *, duration_mode=None, posting_target=None):
    """Page through saved measurements, applying operation times before pagination."""
    if duration_mode is not None and duration_mode not in SAVED_DURATION_MODES:
        raise InputError('Выберите режим длительности из списка.')
    before = _saved_cursor(before)
    candidates, unavailable = _saved_admissions(state)
    filtered_out = False
    if duration_mode and duration_mode != 'work' and candidates:
        # A collection window does not measure the duration of a business operation.
        candidates = []
        filtered_out = True
    cutoff_seconds = DEFAULT_UNDER_MINUTES * 60
    projections = {'client_ui': portal_client_measurements.saved_row, _OS_KIND: _os_row, CLOCK_KIND: _clock_row}
    if posting_target is not None and before is None:
        from . import bsp_posting

        projections['apdex'] = bsp_posting.posting_attempt
    records, unreadable = artifacts.saved_rows(state, projections)
    clients, unreadable_clients = _ordered_artifact_rows(records['client_ui'], 'client_ui', unreadable['client_ui'])
    os_rows, unreadable_os = _system_rows(records, unreadable)
    unavailable += unreadable_clients + unreadable_os + unreadable[None]
    if not duration_mode or duration_mode == 'work':
        candidates.extend((key, row['kind'], row) for key, row in os_rows)
    elif os_rows:
        filtered_out = True
    for key, row in clients:
        timing = row.get('timing')
        elapsed = (timing or {}).get('seconds') if 'timing' in row else row.get('ready_seconds')
        if ((duration_mode and row.get('over_limit'))
                or not _duration_visible(duration_mode, elapsed, cutoff_seconds)):
            filtered_out = True
            continue
        candidates.append((key, 'client_ui', row))
    ranked_pages = portal_jr_measurements.RankedPages(state)
    journal_rows, unreadable_rows = portal_jr_measurements.candidates(state, ranked_pages=ranked_pages)
    unavailable += unreadable_rows
    for prepared_at, kind, key in journal_rows:
        try:
            candidates.append((_saved_key(prepared_at, key), kind, key))
        except ValueError:
            unavailable += 1
    page = sorted((row for row in candidates if before is None or row[0] < before),
                  key=lambda row: row[0], reverse=True)
    rows = []
    examined = 0
    scan_limit = _SAVED_PAGE
    for (saved_at, _), kind, receipt in page:
        if examined >= scan_limit:
            break
        examined += 1
        if kind in portal_jr_measurements.VIEWS:
            reference = dict(measurement_id=receipt)
            try:
                if duration_mode:
                    elapsed = (ranked_pages.duration(receipt) if receipt in ranked_pages else
                               portal_jr_measurements.recorded_duration(state, receipt, expected_kind=kind))
                    if not _duration_visible(duration_mode, elapsed, cutoff_seconds * 1000):
                        filtered_out = True
                        scan_limit = min(scan_limit + 1, _MAX_JOURNAL_DURATION_SCAN)
                        continue
                detail = (ranked_pages.detail(receipt) if receipt in ranked_pages else
                          portal_jr_measurements.read(state, reference, expected_kind=kind, verify_source=False))
                if not _duration_visible(duration_mode, detail['duration_ms'], cutoff_seconds * 1000):
                    filtered_out = True
                    continue
                item = dict(kind=kind, title=detail['title'], status='observed', operations=[],
                            ended_at=saved_at, event_at=detail.get('started_at_utc'), start_local=detail.get('start_local'),
                            duration_ms=detail['duration_ms'], reference=reference)
                if kind == portal_jr_measurements.APDEX_KIND:
                    item['origin'] = detail['origin']
                    # Filter only on classified fields of the verified record. Similar titles are not evidence.
                    if (detail.get('document_kind') in ('customer_order', 'sales_invoice')
                            and detail.get('action') in ('post', 'post_and_close')):
                        item['posting_operation'] = detail['document_kind'] + '.' + detail['action']
                    for field in ('episode_key', 'base_scope', 'file_row_key', 'handoff_key'):
                        if field in detail:
                            item[field] = detail[field]
                elif kind == portal_jr_measurements.ACCESS_KIND:
                    item.update(access_row_fields(detail))
                rows.append(item)
            except InputError:
                unavailable += 1
            continue
        if kind in ('client_ui', _OS_KIND, CLOCK_KIND):
            rows.append(receipt)
            continue
        identifier, run_id = receipt['investigation_id'], receipt['run_id']
        try:
            directory = observation_runner.folder(state, run_id)
            plan = observation_runner._saved_plan(directory)
            if plan['request']['investigation_id'] != identifier:
                raise InputError('Нарушена связь наблюдения с расследованием.')
            checkpoint, digest = observation_runner._head(directory)
            if checkpoint is None or checkpoint['progress']['stage'] not in observation_runner.TERMINAL:
                continue
            case = investigations.read_for_display(state, identifier, revision=plan['request']['expected_revision'])
            if (case['profile_sha256'] != plan['profile_sha256']
                    or fs.digest(case['observation_plan']) != plan['observation_plan_sha256']):
                raise InputError('Изменилась исходная ревизия наблюдения.')
            event = checkpoint['progress'].get('trigger') or {}
            rows.append(dict(title=case['task'], operations=case['observation_plan']['operations'],
                             status=checkpoint['progress']['stage'], ended_at=checkpoint['at'],
                             event_at=event.get('timestamp_utc'),
                             reference=dict(investigation_id=identifier, run_id=run_id, page_sha256=digest)))
        except (OSError, ValueError, KeyError, TypeError):
            unavailable += 1
    # Direct callers must be able to pass this cursor back unchanged without a JSON round trip.
    next_page = list(page[examined - 1][0]) if examined < len(page) else None
    revoked = ranked_pages.invalidated(rows)
    if revoked:
        rows = [row for row in rows if row.get('kind') != portal_jr_measurements.APDEX_KIND
                or row['reference'].get('measurement_id') not in revoked]
        unavailable += len(revoked)
    result = dict(available=True, rows=rows, before=next_page, unavailable=unavailable)
    if before is None and duration_mode == 'work' and clients:
        result['client_choices'] = _choice_page(clients, unreadable_clients + unreadable[None], None)
    if duration_mode is not None:
        result.update(duration_mode=duration_mode, filtered_out=filtered_out)
    if records.get('apdex'):
        empty_read = bsp_posting.latest_empty_read(state, posting_target, records['apdex'])
        if empty_read is not None:
            result['empty_posting_search'] = _empty_posting_message(empty_read)
    return result


def posting_request(state, data, investigation_id=None):
    """Prepare a scoped chat request from saved configuration only."""
    from . import bsp_posting, case_prompts

    if (type(data) is not dict or 'days' not in data or type(data['days']) is not int
            or data['days'] not in (1, 7, 21, 31) or ('through_day' in data and data['days'] != 1)):
        raise InputError('Выберите сохранённую базу и период из списка.')
    save_all = data.get('save_all', False)
    if type(save_all) is not bool:
        raise InputError('Выберите, какие проведения добавить в «Замеры».')
    target = {key: value for key, value in data.items() if key not in ('days', 'through_day', 'save_all')}
    profile, location, _, _ = case_prompts.resolve(state, target, investigation_id)
    selected = next((target for base, target in zip(profile['bases'], bsp_posting.targets(profile))
                     if base['id'] == data['base_id']), None)
    if not selected:
        raise InputError('Проверьте сохранённую регистрацию выбранной базы через RAS.')
    digest = bsp_posting.registration_digest(selected)
    through = case_prompts.requested_date(data['through_day']) if 'through_day' in data else datetime.now().date().isoformat()
    first, _ = bsp_posting.day_window(through, data['days'])
    review = case_prompts.review_notice(state, profile, 'apdex')
    instruction = (
        "Добавь в «Замеры» все найденные проведения из этой выборки. "
        "Сохрани каждую проверенную страницу apdex-recorded-durations через kernel-call с --save-apdex-page-for. "
        "Укажи число сохранённых операций и ограничения выборки."
        if save_all else "Сохрани в портале по одному самому долгому примеру каждого вида."
    )
    text = (
        f"Найди в БСП медленные проведения заказов клиента и реализаций с {first} по {through} включительно. "
        f"Бери только замеры короче 20 минут. {instruction} "
        f"{location}, версия профиля {profile['revision']}. "
        f"В profile_bsp при выборе и чтении передай registration_sha256={digest}. "
        f"Для чтения добавь days={data['days']}, through_day={through}. "
        "Если регистрация не совпадает, останови чтение и уточни выбор базы. "
        "Перед сбором проверь доступность сводок APDEX для чата. Если нужно, согласуй состав со мной. "
        "Если в этом обращении уже есть выборка за тот же период для выбранной базы, продолжи с сохранённого вложения."
    )
    return dict(review_notice=review, text=portal_handoff.mark(state, text, (data, profile), investigation_id=investigation_id))


def initial_topic_request(state, topic):
    """Quote an initial symptom for article selection without connecting or choosing a profile."""
    from . import profiles

    if (not isinstance(topic, str) or len(topic) > 160
            or not re.fullmatch('[а-яА-ЯёЁa-zA-Z0-9 ?-]+', topic)
            or not re.search('[а-яА-ЯёЁ]', topic)
            or not (re.fullmatch('[а-яА-ЯёЁ]{3,}', topic) or 2 <= len(topic.split()) <= 16)
            or re.search('парол|логин|токен|секрет|password|pwd|token|secret|authorization', topic, re.I)):
        raise InputError('Кратко опишите проблему по-русски без адресов, имён пользователей и паролей.')
    if profiles.load_profile(state) is not None:
        raise InputError('Подключение уже выбрано. Обновите страницу и выберите нужную базу.')
    text = (f'{portal_handoff.INITIAL_TOPIC_PREFIX}{topic}». '
            'Используй цитату только для подбора статей из встроенной базы знаний. '
            'Уточни у меня, какой один источник разрешено использовать. '
            'До выбора не подключайся к источникам, не читай данные и не запускай сбор.')
    request = portal_handoff.mark(state, text)
    if portal_handoff.selected_profile(state, request) is not portal_handoff.NO_PROFILE:
        raise InputError('Не удалось подтвердить рабочее место. Обновите страницу.')
    return dict(text=request)


def first_measurement_request(state):
    """Pin only the active profile at copy time, including an explicit empty selection."""
    from . import profiles

    profile = profiles.load_profile(state)
    if profile is None:
        text = ('Помоги выбрать источник для поиска медленной операции короче 20 минут. '
                'Текущее подключение не выбрано. Сначала уточни у меня базу или источник. '
                'До выбора не открывай другие подключения и не читай данные.')
        return dict(text=portal_handoff.mark(state, text))
    revision = profile.get('revision')
    if type(revision) is not int or revision < 1:
        raise InputError('Проверьте сохранённую версию текущего подключения.')
    text = ('Найди в доступных данных медленную операцию короче 20 минут и сохрани её замер. '
            f'Используй только текущее подключение, версия профиля {revision}. '
            'Если в профиле несколько баз, уточни выбор перед чтением. '
            'Если данных пока нет, помоги выбрать источник для этого подключения.')
    return dict(text=portal_handoff.mark(state, text, (dict(reference=None), profile)))


def saved_measurement_request(state, data):
    if (not isinstance(data, dict) or set(data) != {'kind', 'reference'}
            or not isinstance(data['kind'], str) or not isinstance(data['reference'], dict)):
        raise InputError('Откройте сохранённый замер из списка.')
    kind, ref = data['kind'], data['reference']
    if kind in portal_jr_measurements.VIEWS:
        selected = portal_jr_measurements.read(state, ref, expected_kind=kind, for_chat=True)
        reference = (f"В обращении {selected['investigation_id']}, ревизия {selected['revision']}, "
                     f"прочитай {selected['kind']} по вложению {selected['attachment']} и записи {selected['record']}.")
    elif kind == 'client_ui_pair':
        portal_client_measurements.compare(state, ref)
        parts = [f"Выбран клиентский замер {ref[key]['artifact_id']} с SHA-256 отчёта {ref[key]['report_sha256']}."
                 for key in ('first', 'second')]
        reference = (' '.join(parts) +
                     ' Сверь оба вложения и условия. Раздели ответ Testpilot, готовность форм и время проверки. '
                     'Укажи недостающие отметки и как проверить обновление списка отдельно.')
    elif kind == 'client_ui':
        portal_client_measurements.read(state, ref)
        reference = (f"Выбран клиентский замер {ref['artifact_id']} с SHA-256 отчёта {ref['report_sha256']}. "
                     "Сверь его связь с доступным вложением обращения.")
    elif kind == _OS_KIND:
        saved_os_measurement(state, ref)
        text = ('Разбери выбранный замер. '
                f"Выбран замер ОС {ref['artifact_id']} с SHA-256 отчёта {ref['report_sha256']}. "
                'Сверь сохранённый артефакт в этом рабочем месте и его связь с вложением обращения. '
                'Используй os-window для доступного окна и проверь пропуски. '
                'Сопоставь очередь, задержки и объём на одном устройстве в интервале операции, если он известен.')
        return dict(text=portal_handoff.mark(state, text, measurement=True))
    elif kind == CLOCK_KIND:
        saved_clock_measurement(state, ref)
        text = ('Разбери выбранный замер. Проверь сохранённое наблюдение часов Windows. '
                f"Артефакт {ref['artifact_id']}, SHA-256 отчёта {ref['report_sha256']}. "
                'Сверь время проверки, точность, диапазон расхождения и смещение UTC по ответу узла. '
                'Для архивных журналов определи смещение и принадлежность записей по их собственным данным.')
        return dict(text=portal_handoff.mark(state, text, measurement=True))
    elif kind == 'observation_timeline':
        saved_timeline(state, ref)
        reference = (f"В обращении {ref['investigation_id']} выбрана хронология {ref['run_id']} "
                     f"с SHA-256 страницы {ref['page_sha256']}.")
    else:
        raise InputError('Выберите поддерживаемый сохранённый замер.')
    opening = 'Сравни два клиентских замера в указанном порядке. ' if kind == 'client_ui_pair' else 'Разбери выбранный замер. '
    text = (opening + reference +
            ' Покажи подтверждённое время операции и следующий шаг для проверки причины.')
    return dict(text=portal_handoff.mark(state, text, measurement=True))


def saved_timeline(state, reference):
    from . import observation_timeline

    if (set(reference) != {'investigation_id', 'run_id', 'page_sha256'}
            or not isinstance(reference['page_sha256'], str) or not _SHA.fullmatch(reference['page_sha256'])):
        raise InputError('Выберите замер из списка.')
    identifier, run_id = reference['investigation_id'], reference['run_id']
    directory = observation_runner.folder(state, run_id)
    try:
        receipt = fs.read(observation_runner._case_index(state, identifier) / (run_id + '.json'), 8192)
        if (not isinstance(receipt, dict) or receipt.get('investigation_id') != identifier
                or receipt.get('run_id') != run_id):
            raise InputError('Замер относится к другому расследованию.')
        plan = observation_runner._saved_plan(directory)
        if plan['request']['investigation_id'] != identifier:
            raise InputError('Замер относится к другому расследованию.')
        timeline = observation_timeline.build(state, run_id)
    except FileNotFoundError as error:
        raise InputError('Замер или его материалы недоступны. Обновите список.') from error
    if timeline['result_reference']['page_sha256'] != reference['page_sha256']:
        raise InputError('Результат замера изменился. Обновите список.')
    return timeline
