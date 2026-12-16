"""Prepare an observation plan in a saved investigation without starting a collector."""

from datetime import datetime, timedelta, timezone
import math
import re

from .inputs import InputError


READER_CAPABILITY = 3
RETENTION_READER_CAPABILITY = 4
CHART_THRESHOLD_READER_CAPABILITY = 5
MAX_RETENTION_DAYS = 36500
MAX_OBSERVATION_SECONDS = 7 * 86400
MAX_STORAGE_BYTES = 64 * 1024**2
MAX_RUNS = 32
MAX_CHART_THRESHOLDS = 32
CHART_METRICS = {'sql_wait_seconds': 'sql', 'sql_blocking_sessions': 'sql',
                 'process_cpu_cores': 'os', 'disk_queue_requests': 'os'}
SUPPORTED_SOURCES = ('tj', 'jr', 'sql', 'os', 'client', 'apdex')
_BUDGET = {'max_runs', 'max_seconds', 'min_gap_seconds'}
_MEASUREMENT = {'start_condition', 'end_condition', 'target_seconds', 'target_reason', 'target_score', 'methodology_revision'}
_FIELDS = {'operation', 'window_start', 'window_end', 'sources', 'responsible', 'verification',
           'max_bytes', 'collection_budget', 'measurement'}
_SAVE_REQUEST = {'investigation_id', 'expected_revision', 'expected_profile_revision', 'form'}
_SECRET = re.compile(r'(?:pwd|password|token|secret|authorization)\s*[=:]|://[^/]*@', re.I)


def _text(value, limit=512):
    if (type(value) is not str or not 1 <= len(value.strip()) <= limit
        or any(ord(char) < 32 for char in value) or _SECRET.search(value)):
        raise InputError('Укажите обычный текст настройки без учётных данных.')
    return value.strip()


def _integer(value, minimum, maximum, message):
    if type(value) is not int or not minimum <= value <= maximum:
        raise InputError(message)
    return value


def _date(value):
    value = _text(value, 80)
    try:
        date = datetime.fromisoformat(value)
    except ValueError:
        raise InputError('Укажите дату, время и смещение в формате ISO 8601.') from None
    if date.utcoffset() is None or value.endswith('-00:00'):
        raise InputError('Для границы окна укажите известное смещение UTC.')
    return date


def _validate_chart_thresholds(plan, profile):
    from .profile_resources import effective_profile

    rules = plan['chart_thresholds']
    if type(rules) is not list or len(rules) > MAX_CHART_THRESHOLDS:
        raise InputError('Укажите до 32 порогов графиков в плане замера.')
    sources = {row['id']: row for row in effective_profile(profile)['sources']
               if row['id'] in plan['sources']} if profile else {}
    seen = set()
    for rule in rules:
        required = {'source_id', 'base_id', 'metric', 'limit'}
        if type(rule) is not dict or not required <= rule.keys() <= required | {'instance'}:
            raise InputError('Для порога укажите метрику, источник, ИБ и значение.')
        metric = _text(rule['metric'], 48)
        source_id = _text(rule['source_id'], 128)
        base_id = _text(rule['base_id'], 128)
        if any(normalized != rule[key] for key, normalized in (('metric', metric), ('source_id', source_id), ('base_id', base_id))):
            raise InputError('Используйте идентификаторы источника, ИБ и метрики без пробелов по краям.')
        source = sources.get(source_id)
        if not source or base_id not in source['base_ids'] or source['type'] != CHART_METRICS.get(metric):
            raise InputError('Порог должен относиться к источнику и ИБ из сохранённого плана.')
        if source['type'] == 'sql' and not source['settings'].get('databases', {}).get(base_id):
            raise InputError('Укажите имя базы в настройках SQL для выбранного порога.')
        if metric == 'sql_wait_seconds' and source['settings'].get('engine') != 'sqlserver':
            raise InputError('Этот источник не предоставляет длительность ожидания SQL.')
        limit = rule['limit']
        if (type(limit) not in (int, float) or not 0 <= limit <= 10**9
                or metric == 'sql_blocking_sessions' and type(limit) is not int):
            raise InputError('Проверьте значение порога для выбранной метрики.')
        if ('instance' in rule) != (metric == 'disk_queue_requests'):
            raise InputError('Укажите имя диска только для порога очереди диска.')
        instance = _text(rule['instance'], 120) if 'instance' in rule else None
        if instance != rule.get('instance'):
            raise InputError('Скопируйте точное имя диска из измерений источника.')
        key = (source_id, base_id, metric, instance)
        if key in seen:
            raise InputError('У этого источника и ИБ уже есть порог для выбранной метрики.')
        seen.add(key)


def validate_plan_options(plan, profile=None):
    if 'chart_thresholds' in plan:
        _validate_chart_thresholds(plan, profile)
    if 'retention_days' in plan:
        _integer(plan['retention_days'], 0, MAX_RETENTION_DAYS, 'Укажите срок хранения в целых днях от 0 до 36500.')
    measurement = plan.get('measurement')
    if 'measurement' in plan:
        if (type(measurement) is not dict or set(measurement) - _MEASUREMENT
            or not {'start_condition', 'end_condition'} <= measurement.keys()):
            raise InputError('Укажите границы измерения выбранной операции.')
        for key in ('start_condition', 'end_condition'):
            _text(measurement[key])
        if ('target_seconds' in measurement) != ('target_reason' in measurement):
            raise InputError('Для цели APDEX укажите одновременно порог в секундах и его обоснование.')
        if 'target_seconds' in measurement:
            target = measurement['target_seconds']
            if type(target) not in (float, int) or not 0 < target <= 31536000 or not math.isfinite(target):
                raise InputError('Укажите положительное целевое время APDEX в секундах.')
            _text(measurement['target_reason'])
        if 'target_score' in measurement:
            score = measurement['target_score']
            if ('target_seconds' not in measurement or type(score) not in (float, int)
                or not 0 <= score <= 1 or not math.isfinite(score)):
                raise InputError('Для цели APDEX укажите долю от 0 до 1 и согласованный порог времени.')
        if 'methodology_revision' in measurement:
            _text(measurement['methodology_revision'], 256)
    budget = plan.get('collection_budget')
    if 'collection_budget' in plan:
        if type(budget) is not dict or set(budget) != _BUDGET:
            raise InputError('Укажите число запусков, общее время и минимальную паузу.')
        _integer(budget['max_runs'], 1, MAX_RUNS, 'Допускается от 1 до 32 запусков.')
        _integer(budget['max_seconds'], 1, MAX_OBSERVATION_SECONDS, 'Укажите общее время сбора в секундах.')
        _integer(budget['min_gap_seconds'], 0, 86400, 'Пауза между запусками должна быть от 0 до 86400 секунд.')
        if budget['max_seconds'] > plan['duration_seconds']:
            raise InputError('Суммарное время работы сборщика должно укладываться в окно наблюдения.')


def _sources(doc):
    from .profile_resources import effective_profile

    graph = doc['profile_snapshot']
    if graph is None:
        return []
    scoped = effective_profile(graph)
    names = {row['id']: row['name'] for row in scoped['bases']}
    selected = []
    for row in scoped['sources']:
        if row['type'] not in SUPPORTED_SOURCES:
            continue
        settings = row['settings']
        entry = dict(id=row['id'], type=row['type'], base_names=[names[key] for key in row['base_ids']],
                     node=row['host'] or None)
        if row['type'] == 'sql':
            entry['engine'] = settings.get('engine')
        if row['type'] == 'os':
            entry['collector'] = {key: row['settings'][key] for key in
                                  ('transport', 'role', 'duration_seconds', 'interval_seconds', 'max_bytes')}
        selected.append(entry)
    return selected


def _read_only(state, doc, run=None):
    from .observation_runner import latest
    from .os_observation import read_ledger

    current = doc['observation_plan']
    run = latest(state, doc['investigation_id']) if run is None else run
    active = run.get('investigation_revision') == doc['revision'] and (
        run.get('worker_lock') or run.get('process_state') in ('running', 'starting', 'unknown'))
    return active or bool(current and (current['status'] != 'proposed' or current.get('collection_state') not in
                             (None, 'unknown', 'not_started'))) or read_ledger(state, doc['investigation_id']) is not None


def view(state, doc):
    from .observation_runner import latest

    selected = _sources(doc)
    run = latest(state, doc['investigation_id'])
    return dict(plan=doc['observation_plan'], sources=selected, operation=doc['episode'].get('operation'),
                 can_save=bool(selected) and not _read_only(state, doc, run), run=run,
                 investigation_revision=doc['revision'],
                 profile_revision=doc['profile_snapshot']['revision'] if doc['profile_snapshot'] else None)


def settings(state, identifier):
    from . import investigations

    return view(state, investigations.read_for_display(state, identifier))


def save_request(state, request, *, next_minutes=None):
    if type(request) is not dict or set(request) != _SAVE_REQUEST or type(request['form']) is not dict:
        raise InputError('Укажите обращение, две ожидаемые ревизии и поля плана.')
    form = request['form']
    if next_minutes is not None:
        if type(next_minutes) is not int or next_minutes not in (15, 60):
            raise InputError('Выберите окно наблюдения на 15 минут или на час.')
        start = datetime.now(timezone.utc).replace(microsecond=0)
        end = start + timedelta(minutes=next_minutes)
        form = dict(form, window_start=start.astimezone().isoformat(), window_end=end.astimezone().isoformat())
    saved = save(state, request['investigation_id'], form, expected_revision=request['expected_revision'],
                 expected_profile=request['expected_profile_revision'])
    return view(state, saved)


def prepare(doc, value):
    if type(value) is not dict or not _FIELDS <= set(value) <= _FIELDS | {'retention_days', 'chart_thresholds'}:
        raise InputError('Укажите параметры окна, выбранные источники, цель и пределы наблюдения.')
    scoped = {row['id']: row for row in _sources(doc)}
    ids = value['sources']
    if (type(ids) is not list or not 1 <= len(ids) <= 100
        or any(type(key) is not str or key not in scoped for key in ids) or len(ids) != len(set(ids))):
        raise InputError('Выберите источники, сохранённые в профиле этого расследования.')
    begin, finish = _date(value['window_start']), _date(value['window_end'])
    duration = (finish - begin).total_seconds()
    if not 0 < duration <= MAX_OBSERVATION_SECONDS:
        raise InputError('Конец должен следовать за началом. Окно ограничено семью сутками.')
    plan = dict(
        operations=[_text(value['operation'])], sources=ids, metrics=[],
        duration_seconds=duration, max_bytes=_integer(value['max_bytes'], 16384, MAX_STORAGE_BYTES,
                                                      'Укажите общий предел от 16 КиБ до 64 МиБ.'),
        responsible=_text(value['responsible']), verification=_text(value['verification']),
        rollback='Завершить только сбор, начатый для этого плана. Вернуть настройки по согласованному плану отката.',
        status='proposed', collection_state='not_started', start=begin.isoformat(), end=finish.isoformat(),
        measurement=value['measurement'], collection_budget=value['collection_budget'],
    )
    if 'retention_days' in value:
        plan['retention_days'] = value['retention_days']
    if 'chart_thresholds' in value:
        plan['chart_thresholds'] = value['chart_thresholds']
    validate_plan_options(plan, doc['profile_snapshot'])
    return plan


def save(state, identifier, value, *, expected_revision, expected_profile):
    from . import investigations, profiles
    from .investigation_retention import writer
    from .observation_runner import require_case_idle

    with writer(state, identifier):
        doc = investigations.read_for_display(state, identifier)
        if type(expected_revision) is not int or doc['revision'] != expected_revision:
            raise profiles.ProfileRevisionConflict('Обновите ревизию расследования перед сохранением плана.')
        profiles.require_profile_revision(doc['profile_snapshot'], expected_profile)
        if _read_only(state, doc):
            raise InputError('Действующий план доступен для просмотра. Сначала сверите состояние сбора в текущем чате.')
        require_case_idle(state, identifier)
        plan = prepare(doc, value)
        return investigations._revise(state, identifier, {'observation_plan': plan}, expected_revision=expected_revision)
