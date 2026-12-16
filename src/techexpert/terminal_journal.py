"""Read permitted, saved registration journal measurements in the setup terminal."""
from datetime import datetime

from . import portal_jr_measurements as journal, portal_observation
from .inputs import InputError
from .jr_recorded_durations import DEFAULT_UNDER_MINUTES


_TITLES = {journal.ACCESS_KIND: journal.ACCESS_TITLE, journal.KIND: journal.TITLE}
_ROLES = {'worker': 'Исполняющий поток', 'controller': 'Управляющий поток', 'single_session': 'Один сеанс'}
_EXTRA_PHASES = {
    'execute_jobs_with_retries': 'Выполнение заданий с повторами',
    'check_and_update_restrictions': 'Проверка и обновление ограничений',
    'update_restrictions': 'Обновление ограничений',
}
_EXTRA_COUNTS = {
    'retried_jobs': 'Заданий с повторами',
    'job_retries': 'Повторов из-за ошибок',
    'waits_for_new_jobs': 'Ожиданий новых заданий',
    'workers_over_time_limit': 'Потоков с превышением времени',
    'workers_abnormally_terminated': 'Аварийных завершений потоков',
}
_MARKERS = {
    'within_recorded_local_boundaries': 'По местному времени этап попадает между отметками этого задания.',
    'inconsistent_reported_time': 'Начало и окончание этапа расходятся с длительностью, которую указала 1С.',
    'reported_time_inconsistent_with_journal': 'Время этапа расходится с отметками задания в журнале.',
    'ambiguous_job_markers': 'Для этого этапа есть несколько возможных пар отметок задания.',
}


def _local(value):
    return datetime.fromisoformat(value).strftime('%d.%m.%Y %H:%M:%S')


def _duration(ms):
    if type(ms) is not int or ms < 0:
        return 'нет данных'
    minutes, rest = divmod(ms, 60_000)
    seconds, fraction = divmod(rest, 1000)
    decimal = f',{fraction:03d}'.rstrip('0') if fraction else ''
    return (f'{minutes} мин ' if minutes else '') + f'{seconds}{decimal} с'


def _count(number):
    return f'{number:,}'.replace(',', ' ') if type(number) is int and number >= 0 else 'нет данных'


def _wait_share(wait, total):
    if type(wait) is not int or type(total) is not int or total <= 0 or not 0 <= wait <= total:
        return None
    # Round to the nearest tenth of a percent without turning a short wait into a recorded zero.
    tenths = (2000 * wait + total) // (2 * total)
    if tenths == 0 and wait:
        share = 'менее 0,1'
    elif tenths == 1000 and wait < total:
        share = 'более 99,9'
    else:
        whole, fraction = divmod(tenths, 10)
        share = f'{whole},{fraction}' if fraction else str(whole)
    return share + ' %'


def _wait(wait, total):
    share = _wait_share(wait, total)
    if share is not None:
        return f'Исполнитель ждал новых заданий {_duration(wait)} ({share} времени сеанса).'
    unknown = 'Доля ожидания новых заданий неизвестна. '
    if type(wait) is not int or wait < 0:
        return unknown + 'В записи нет времени ожидания.'
    if total == 0:
        return unknown + 'Длительность сеанса в записи равна нулю.'
    if type(total) is not int or total < 0:
        return unknown + 'В записи нет длительности сеанса.'
    return unknown + f'Время ожидания ({_duration(wait)}) больше длительности сеанса.'


def _access(say, data):
    role = data.get('thread_role')
    if not isinstance(role, str) or role not in _ROLES:
        raise InputError('Не удалось определить роль потока в сохранённом замере.')
    times = data['phase_durations_ms'] if isinstance(data.get('phase_durations_ms'), dict) else {}
    counts = data['counts'] if isinstance(data.get('counts'), dict) else {}
    say(f"{journal.ACCESS_TITLE} · {_ROLES[role]} · {_duration(data['duration_ms'])} по данным 1С")
    say(f"Начало сеанса по местному времени приложения — {_local(data['start_local'])}")
    if role == 'controller':
        say(f"Выдано заданий — {_count(counts.get('issued_jobs'))}")
        say(f"Ожидание свободного исполнителя — {_duration(times.get('wait_for_available_worker'))}")
        say(f"Выдача заданий — {_duration(times.get('dispatch_jobs'))}")
        say(f"Обработка результатов — {_duration(times.get('process_job_results'))}")
    else:
        if role == 'worker':
            say(_wait(times.get('wait_for_new_jobs'), data['duration_ms']))
        say(f"Время выполнения заданий — {_duration(times.get('execute_jobs'))}")
        say(f"Выполнено заданий — {_count(counts.get('completed_jobs'))}")
    for labels, values, format_value in ((_EXTRA_PHASES, times, _duration), (_EXTRA_COUNTS, counts, _count)):
        for field, label in labels.items():
            if field in values:
                say(f'{label} — {format_value(values[field])}')
    if role == 'controller':
        say('Сравните со счётчиками исполнителей за тот же запуск. Разница сама по себе не доказывает потерю заданий.')
    elif role == 'worker':
        say('Сравните ожидание с выдачей заданий управляющим потоком в том же запуске.')
    if role != 'single_session':
        say('Этапы и потоки могут выполняться одновременно. Не складывайте их длительности.')
    else:
        say('Этапы могут пересекаться.')


def _stage(say, data):
    say(f"{journal.TITLE} · {_duration(data['duration_ms'])} по данным 1С")
    say(f"По местному времени приложения с {_local(data['start_local'])} до {_local(data['finish_local'])}")
    interval = data['marker_interval_seconds']
    span = 'не установлен' if interval is None else _duration(round(interval * 1000))
    say(f'Интервал между отметками фонового задания — {span}')
    say(_MARKERS.get(data['marker_status'], 'По журналу связь этапа с конкретным заданием не подтверждена.'))
    say('Длительность всего закрытия месяца нужно проверить отдельно.')


def _caption(row):
    if row is None:
        return 'Проверить более ранние сохранения'
    parts = [_TITLES[row['kind']]]
    role = row.get('thread_role')
    if row['kind'] == journal.ACCESS_KIND and isinstance(role, str) and role in _ROLES:
        parts.append(_ROLES[role])
        field, label = ('issued_jobs', 'выдано') if role == 'controller' else ('completed_jobs', 'выполнено')
        jobs = row.get(field)
        if type(jobs) is int and 0 <= jobs < 10_000_000_000:
            # Keep all digits together so that the terminal's numeric search can find this row.
            parts.append(f'{label} заданий — {jobs}')
        if role == 'worker':
            share = _wait_share(row.get('wait_for_new_jobs_ms'), row['duration_ms'])
            parts.append(f'ожидание {share}' if share is not None else 'доля ожидания неизвестна')
    parts.extend((_duration(row['duration_ms']), _local(row['start_local'])))
    return ' · '.join(parts)


def _rank(row):
    return (row['kind'] == journal.ACCESS_KIND, row['duration_ms']) if row else (False, -1)


def _select(terminal):
    terminal.reset_measurement_filters()
    terminal.say('Сохранённые замеры журнала регистрации короче 20 минут. Время начала указано по часам приложения.')
    rows = []
    before = None
    while True:
        page = portal_observation.saved_measurements(terminal.setup.state, before, duration_mode='20')
        if page['unavailable']:
            terminal.say('Часть сохранённых замеров недоступна.')
        for row in page['rows']:
            elapsed = row.get('duration_ms')
            if row.get('kind') in _TITLES and type(elapsed) is int and 0 <= elapsed < DEFAULT_UNDER_MINUTES * 60_000:
                rows.append(row)
        before = list(page['before']) if page['before'] else None
        if not rows and not before:
            terminal.say('Среди доступных сохранений подходящих замеров нет.')
            terminal.say('Попросите агента найти в журнале регистрации и сохранить замер обновления доступа '
                         'или этапа закрытия месяца короче 20 минут. Готовый журнал можно добавить через пункт 1.')
            return None
        if not rows:
            terminal.say('В просмотренной части подходящих замеров нет.')
        elif len({row['kind'] for row in rows}) > 1:
            rows.sort(key=lambda row: row['kind'] != journal.ACCESS_KIND)
            terminal.say('Сначала замеры обновления доступа. Сортировка по времени действует внутри каждой группы.')
        if before:
            terminal.say('Последний пункт загружает более ранние сохранения.')
        selected = terminal.choose(rows + ([None] if before else []), _caption, duration=_rank,
                                   elapsed_ms=lambda row: row['duration_ms'],
                                   displayed_day=lambda row: _local(row['start_local'])[:10])
        if not selected:
            return None
        if selected[0] is not None:
            return selected[0]


def show(terminal):
    """Offer a local chat handoff only after the selected, reverified summary is shown."""
    state = terminal.setup.state
    while row := _select(terminal):
        kind, reference = row['kind'], row['reference']
        detail = journal.read(state, reference, expected_kind=kind)
        actual = dict(duration_ms=detail['duration_ms'], start_local=detail['start_local'])
        if kind == journal.ACCESS_KIND:
            actual.update(portal_observation.access_row_fields(detail))
        if any(row[key] != actual.get(key) for key in ('duration_ms', 'start_local', 'thread_role',
                 'wait_for_new_jobs_ms', 'completed_jobs', 'issued_jobs') if key in row):
            raise InputError('Замер изменился. Откройте список заново.')
        render = _access if kind == journal.ACCESS_KIND else _stage
        render(terminal.say, detail)
        terminal.say('По одной записи причину задержки установить нельзя.')
        action = terminal.option('Что сделать с замером?', [
            ('chat', 'Подготовить запрос для разбора в чате'), ('another', 'Выбрать другой замер'),
        ])
        if action == 'another':
            continue
        if action == 'chat':
            request = portal_observation.saved_measurement_request(state, dict(kind=kind, reference=reference))
            terminal.say('Вставьте запрос целиком в чат с агентом. После смены рабочего места откройте новый чат.')
            terminal.say(request['text'])
        return
