"""Evaluate finite observation conditions using sealed SQL and OS captures."""

from datetime import datetime, timezone
import math

from . import observation_companions as captures, observation_settings as settings, operation_state as fs
from .inputs import InputError


FORMAT = 3
KINDS = ('sql_blocking', 'os_metric')
METRICS = {'cpu.busy_percent': 'percent', 'disk.avg_queue': 'requests'}
_SELECTED = {'source_id', 'base_id', 'kind', 'capture'}
_CADENCE = {'rounds', 'step_seconds'}
_SQL_FIELDS = {'minimum_blockers', 'consecutive'}
_OS_FIELDS = {'metric', 'instance', 'minimum'}


def compile_condition(state, doc, sources, source, request, duration):
    trigger = request['trigger']
    sql = trigger['kind'] == 'sql_blocking'
    if set(trigger) != _SELECTED | (_SQL_FIELDS if sql else _OS_FIELDS):
        raise InputError('Укажите точное условие срабатывания и параметры снятия показаний.')
    cadence = trigger['capture']
    extra = set() if sql else {'approval_sha256', 'duration_seconds'}
    if type(cadence) is not dict or set(cadence) != _CADENCE | extra:
        raise InputError('Укажите шаг и число снимков, а для ОС используйте согласованный сборщик.')
    if source['type'] != ('sql' if sql else 'os'):
        raise InputError('Тип условия не соответствует выбранному источнику ИБ.')
    companions = request.get('companions', [])
    if type(companions) is not list:
        raise InputError('Укажите список сопутствующих источников.')
    selector = dict(cadence, source_id=source['id'], base_id=trigger['base_id'])
    jobs = captures.compile_jobs(state, doc, sources, [selector, *companions], duration, blocking_primary=sql)
    job = jobs[0]
    if sql:
        limit = settings._integer(trigger['minimum_blockers'], 1, 200, 'Укажите порог от 1 до 200 блокирующих сеансов.')
        count = settings._integer(trigger['consecutive'], 2, job['rounds'], 'Нужно не менее двух последовательных снимков.')
        query = 'blockers' if source['settings']['engine'] == 'sqlserver' else 'locks'
        sequence = next(i for i, t in enumerate(job['templates'], 1) if t['arguments']['query'] == query)
        rule = dict(kind=trigger['kind'], sequence=sequence, minimum=limit, consecutive=count,
                    unit='blocking_sessions', event='Блокирующие сеансы SQL')
    else:
        metric, threshold = trigger['metric'], trigger['minimum']
        if type(metric) is not str or metric not in METRICS:
            raise InputError('Выберите измеряемую загрузку CPU или среднюю длину очереди диска.')
        if type(threshold) not in (int, float) or not 0 <= threshold <= (100 if metric == 'cpu.busy_percent' else 10**9):
            raise InputError('Проверьте числовой порог выбранной метрики.')
        instance = settings._text(trigger['instance'], 120)
        if metric == 'cpu.busy_percent' and instance != 'all':
            raise InputError('Укажите all для суммарной загрузки CPU.')
        rule = dict(kind=trigger['kind'], sequence=1, metric=metric, instance=instance, minimum=threshold,
                    consecutive=1, unit=METRICS[metric], event=('Загрузка CPU' if metric == 'cpu.busy_percent'
                                                               else 'Средняя длина очереди диска'))
    return dict(schema_version=FORMAT, source_kind=source['type'], signal=rule, companions=jobs)


def _time(value):
    if not isinstance(value,str) or value.endswith('-00:00'):
        return None
    try:
        stamp = datetime.fromisoformat(value)
        return stamp.astimezone(timezone.utc) if stamp.utcoffset() is not None else None
    except (ValueError, TypeError, OverflowError):
        return None


def _inside(instant, bounds):
    return instant is not None and bounds[0] <= instant < bounds[1]


def _unavailable(result):
    if result.get('reason') in ('permission_denied','access_denied','authentication_failed'):
        return 'access_denied'
    return 'unavailable'


def _blocking_ids(kind, rows):
    if kind == 'sqlserver':
        if any(type(row.get('session_id')) is not int or row['session_id'] < 1 or
               type(row.get('waiting_tasks')) is not int or row['waiting_tasks'] < 1 for row in rows):
            return None
        return {row['session_id'] for row in rows}
    values = set()
    for row in rows:
        blockers = row.get('blocking_pids')
        if type(blockers) is not list or any(type(pid) is not int or pid < 0 for pid in blockers):
            return None
        values.update(pid for pid in blockers if pid > 0)
    return values


def _sql(artifact, rule, template, bounds):
    result = artifact['result']
    if result.get('status') != 'observed':
        return dict(status=_unavailable(result))
    native = (result.get('metadata') or {}).get('captured_at_utc') if artifact['kind'] == 'sqlserver' else result.get('captured_at')
    at = _time(native)
    started, finished = (_time(result.get(key)) for key in ('started_at','finished_at'))
    if (not _inside(at,bounds) or not _inside(started,bounds) or finished is None or not started <= finished <= bounds[1]):
        return dict(status='time_scope_unverified')
    if (result.get('database') != template['arguments']['database']
            or result.get('operation') != template['arguments']['query']):
        return dict(status='database_scope_unverified')
    rows = result.get('rows')
    if type(rows) is not list or any(type(row) is not dict for row in rows):
        return dict(status='invalid_sample')
    ids = _blocking_ids(artifact['kind'],rows)
    if ids is None:
        return dict(status='invalid_sample')
    known_visibility = str(result.get('visibility') or '').endswith('_permission_reported')
    hit = len(ids) >= rule['minimum']
    if hit:
        status = 'at_or_above_threshold'
    elif result.get('rows_may_be_truncated'):
        status = 'truncated_selection'
    elif known_visibility:
        status = 'below_threshold'
    else:
        status = 'visibility_unknown'
    return dict(status=status, value=len(ids), lower_bound_only=bool(result.get('rows_may_be_truncated') or not known_visibility),
                timestamp_utc=at.isoformat(), reported_at=native,
                interval=dict(start=started.isoformat(),end=finished.isoformat()))


def _os(state, artifact, rule, bounds):
    from .observation_timeline import _read_os

    raw = _read_os(state, artifact)
    found = None
    previous = None
    for index,row in enumerate(raw['samples']):
        instant = _time(row.get('timestamp'))
        if _inside(previous,bounds) and _inside(instant,bounds) and previous < instant:
            for metric in row['metrics']:
                if (metric['metric'],metric['instance'],metric['unit']) != (rule['metric'],rule['instance'],rule['unit']):
                    continue
                if metric['status'] != 'known' or metric['value'] is None:
                    break
                value = metric['value']
                if not math.isfinite(value):
                    break
                status = 'at_or_above_threshold' if value >= rule['minimum'] else 'below_threshold'
                point = dict(status=status, value=value, sample=index, previous_sample=index-1,
                             node=raw.get('observed_hostname'),
                             timestamp_utc=instant.isoformat(), reported_at=row['timestamp'],
                             interval=dict(start=previous.isoformat(),end=instant.isoformat()))
                if status == 'at_or_above_threshold':
                    return point
                if found is None or value > found['value']:
                    found = point
                break
        previous = instant
    if found is not None:
        return found
    return dict(status='metric_unavailable')


def check(state, directory, plan, decisions):
    """Advance one durable sample position, retaining exact references for replay."""
    rule, job = plan['signal'], plan['companions'][0]
    round_number = len(decisions) + 1
    if round_number > job['rounds']:
        return None, None
    receipt = captures.read_capture(directory, job, round_number, rule['sequence'])
    if receipt is None:
        return None, None
    if (receipt['round'], receipt['sequence']) != (round_number,rule['sequence']):
        raise InputError('Номер сохранённого снимка изменился.')
    evidence, artifact = captures.verified_capture(state,plan,directory.name,job,receipt)
    bounds = tuple(_time(plan['window'][key]) for key in ('start','end'))
    if artifact is None:
        measurement = dict(status=_unavailable(receipt))
    elif rule['kind'] == 'sql_blocking':
        measurement = _sql(artifact,rule,job['templates'][rule['sequence']-1],bounds)
    else:
        measurement = _os(state,artifact,rule,bounds)
    decision = dict(round=round_number, checked_at=receipt['finished_at'], capture_sha256=fs.digest(receipt),
                    evidence=evidence, **measurement)
    recent = [*decisions[-(rule['consecutive']-1):], decision] if rule['consecutive'] > 1 else [decision]
    if len(recent) != rule['consecutive'] or any(row['status'] != 'at_or_above_threshold' for row in recent):
        return decision, None
    times = [_time(row['timestamp_utc']) for row in recent]
    if any(a >= b for a,b in zip(times,times[1:])):
        return decision, None
    return decision, dict(event=rule['event'], timestamp=measurement['reported_at'],
                          timestamp_utc=measurement['timestamp_utc'], signal_kind=rule['kind'],
                          minimum=rule['minimum'], consecutive=rule['consecutive'], unit=rule['unit'],
                          samples=recent)


def verify(state, directory, plan, decisions, trigger):
    replayed = []
    match = None
    for recorded in decisions:
        if match is not None:
            raise InputError('Сохранено несколько событий одного наблюдения.')
        current, match = check(state,directory,plan,replayed)
        if current != recorded:
            raise InputError('Снимки не воспроизводят сохранённую проверку условия.')
        replayed.append(current)
    if ((match is None) != (trigger is None)
            or match is not None and any(trigger.get(key) != value for key,value in match.items())):
        raise InputError('Снимки не подтверждают выбранное событие.')
