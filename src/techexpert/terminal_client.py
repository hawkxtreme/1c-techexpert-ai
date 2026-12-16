"""Read stored client measurements using the same evidence and timing rules as the portal."""
import unicodedata

from . import operation_state as fs, portal_client_measurements as client, portal_observation
from .inputs import InputError
from .jr_recorded_durations import DEFAULT_UNDER_MINUTES

_STATES = {'observed': 'Измерено', 'partial': 'Частичный замер',
           'cancelled': 'Остановлен', 'unavailable': 'Нет данных'}
_BASIS = {'selected_forms_ready': 'Готовность всех выбранных форм',
          'reported_wall_clock': 'По отметкам оператора', 'observed_ready': 'Готовность формы'}
_PREDICATES = {'expected_state': 'Проверено ожидаемое состояние', 'readable': 'Форма доступна для чтения'}


def _label(text):
    # Imported labels can contain direction switches and Unicode line separators.
    return ' '.join(''.join(' ' if unicodedata.category(c).startswith('C') else c for c in text).split())


def _elapsed_ms(row):
    # An unconfirmed end stays visible but never qualifies for a minimum duration.
    return row['timing']['seconds'] * 1000 if row['timing'] else -1


def _caption(row):
    title = _label(row.get('display_title') or row['title'])
    state = _STATES.get(row['status'], 'Нет данных')
    timing = row['timing']
    elapsed = (_BASIS[timing['basis']] + ' · ' + client.duration_label(timing['seconds'])
               if timing else 'Длительность не измерена')
    return f"{title} · {state} · {elapsed} · {row['clock']}"


def _show_detail(say, detail):
    manual = detail['origin'] == 'manual'
    source = ('Ручной замер' if manual else 'Testpilot · импорт из файла'
              if detail['capture_basis'] == 'provided_trace' else 'Testpilot · измерено в сеансе')
    build = detail.get('platform_build')
    say(source + (' · 1С ' + _label(build) if build else ''))
    if detail['reason']:
        say(detail['reason'])
    if not detail['action_recorded']:
        return
    times = detail['durations_seconds']
    say('Интервалы от начала действия')
    if manual:
        say('По отметкам оператора · ' + client.duration_label(times['reported_wall_clock']))
    else:
        say('Ответ Testpilot · ' + client.duration_label(times['tool_response']))
        if times['observed_ready'] is not None:
            say('Готовность формы · ' + client.duration_label(times['observed_ready']))
    if times['selected_forms_ready'] is not None:
        say('Готовность всех выбранных форм · ' + client.duration_label(times['selected_forms_ready']))
    forms = detail['forms']
    for number, form in enumerate(forms, 1):
        name = _label(form['name'])
        marker = _PREDICATES.get(form['predicate'])
        say(f"  {number}. {name} · " + client.duration_label(form['seconds']) + (' · ' + marker if marker else ''))
    if forms and times['application_write'] is None and times['refresh'] is None:
        say('Время записи и обновления списка отдельно не измерено.')


def _show_pair(say, pair):
    def elapsed(ns):
        return client.duration_label(ns / 1e9) if ns is not None else 'Нет отметки'

    say('Сравнение двух клиентских замеров')
    for key, label in (('first', 'Первый'), ('second', 'Второй')):
        column = pair[key]
        say(label + ' · ' + _label(column['title']) + ' · ' + _label(column['measured_at']))
        say('Ответ Testpilot · ' + elapsed(column['tool_ns']))
        say('Готовность всех выбранных форм · ' + elapsed(column['selected_ns']))
        say('После ответа Testpilot до последней выбранной формы · ' + elapsed(column['after_tool_ns']))
        for number, form in enumerate(column['forms'], 1):
            line = f"  {number}. " + _label(form['name']) + ' · ' + elapsed(form['ns'])
            if form['predicate']:
                line += ' · ' + _PREDICATES[form['predicate']]
                line += ' · от предыдущей отметки ' + elapsed(form['gap_ns'])
            say(line)
    delta = pair['difference_ns']
    if delta is not None:
        sign = '+' if delta > 0 else '−' if delta < 0 else ''
        say('Второй минус первый по выбранным формам · ' + sign + elapsed(abs(delta)))
    for text in [*pair['issues'], pair['guidance']]:
        say(text)


def show(terminal):
    """Opening a saved result never starts a client or associates a session with an infobase."""
    state = terminal.setup.state
    terminal.reset_measurement_filters()
    saved, unreadable = client.saved_rows(state)
    entries = []
    skipped = 0
    for created_at, row in saved:
        try:
            elapsed = row['timing']['seconds'] if row['timing'] else None
            if row.get('over_limit') or not portal_observation._duration_visible('work', elapsed, DEFAULT_UNDER_MINUTES * 60):
                skipped += 1
                continue
            order = portal_observation._saved_key(created_at, fs.digest(['client_ui', row['reference']['artifact_id']]))
            clock = terminal.measurement_clock(row['measured_at'])
            item = dict(row, clock=_label(clock))
            item['caption'] = _caption(item)
            entries.append((order, item))
        except (KeyError, ValueError, TypeError, OverflowError):
            unreadable += 1
    if unreadable:
        terminal.say('Часть сохранённых замеров недоступна. Проверьте комплект данных.')
    if skipped:
        terminal.say('Скрыты замеры длительностью от 20 минут.')
    if not entries:
        if not skipped and not unreadable:
            terminal.say('Сохранённых клиентских замеров нет. Опишите действие в чате с агентом.')
        return
    terminal.say('Замеры клиента 1С этого рабочего места. Привязку к базе нужно проверить отдельно.')
    terminal.say('Выберите замер, чтобы увидеть интервалы и получить вопрос для чата.')
    entries.sort(key=lambda pair: pair[0], reverse=True)
    can_pair = sum(bool(row.get('pairable')) for _, row in entries) >= 2
    if can_pair:
        terminal.say('Для сравнения двух замеров с формами введите номера через запятую, например 2,1.')
    choice = terminal.choose([row for _, row in entries], lambda row: row['caption'], duration=_elapsed_ms,
                             multiple=can_pair, pair=can_pair,
                             elapsed_ms=_elapsed_ms, displayed_day=lambda row: row['clock'][:10])
    if not choice:
        return
    if len(choice) == 2:
        ref = dict(first=choice[0]['reference'], second=choice[1]['reference'])
        pair = client.compare(state, ref)
        request = portal_observation.saved_measurement_request(state, dict(kind='client_ui_pair', reference=ref))
        _show_pair(terminal.say, pair)
        terminal.say('Вставьте запрос целиком в чат с агентом в том же рабочем месте.')
        terminal.say(request['text'])
        return
    row, = choice
    detail = client.read(state, row['reference'])
    if (any(row.get(field) != detail.get(field) for field in ('title', 'display_title', 'status', 'measured_at'))
            or client.operation_timing(detail) != row['timing']):
        raise InputError('Замер изменился. Откройте список заново.')
    request = portal_observation.saved_measurement_request(state, dict(kind='client_ui', reference=row['reference']))
    terminal.say(row['caption'])
    _show_detail(terminal.say, detail)
    terminal.say('Вставьте запрос целиком в чат с агентом. После смены рабочего места откройте новый чат.')
    terminal.say(request['text'])
