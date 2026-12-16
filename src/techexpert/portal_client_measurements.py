"""Read saved client timings for the authenticated desktop portal."""

import re

from . import artifacts, client_episode
from .inputs import InputError
from .testpilot_navigation import describe_recorded_action, normalize as normalize_navigation

_ID = re.compile(r'[a-f0-9]{32}')
_SHA = re.compile(r'[a-f0-9]{64}')
_INTERVALS = ('tool_response', 'observed_ready', 'reported_wall_clock',
              'application_write', 'refresh', 'selected_forms_ready')
_PRE_ACTION_REASONS = {
    'endpoint_unavailable_or_changed': 'Выбранный TestClient недоступен или его сеанс изменился.',
    'testclient_endpoint_busy_or_unavailable': 'Выбранный TestClient занят или недоступен.',
    'testclient_connection_unavailable': 'Testpilot не смог подключиться к выбранному клиенту 1С.',
    'testclient_connection_owner_unverified': 'Testpilot не смог подтвердить владельца соединения.',
    'testclient_platform_mismatch': 'Версия платформы клиента отличается от выбранной.',
    'active_window_unavailable': 'Активная форма 1С недоступна для замера.',
    'navigation_baseline_missing': 'Активная форма 1С недоступна для замера.',
    'selected_list_row_unavailable': 'Выбранная строка списка недоступна.',
    'selected_list_row_changed': 'Выбранная строка списка изменилась до замера.',
    'search_current_value_unavailable': 'В выбранной строке нет подходящего текста для поиска.',
    'search_scope_changed': 'Окно или выбранная строка изменились до поиска.',
    'search_command_unverified': 'Команда «Расширенный поиск» выбранного списка недоступна.',
    'search_dialog_unverified': 'Не удалось подтвердить открытие диалога поиска.',
    'search_selection_unverified': 'Не удалось подтвердить поле, текст или режим поиска.',
    'testpilot_version_unsupported': 'Версия Testpilot не поддерживается.',
    'testpilot_dependency_unavailable': 'Testpilot недоступен в выбранном окружении Python.',
    'driver_unavailable': 'Не удалось запустить выбранное окружение Testpilot.',
}


def _measurement(state, report, digest):
    if report['kind'] != 'client_ui':
        return None
    result = report['result']
    if result['profile'] not in client_episode.PROFILES.values():
        return None
    action = result['action']
    if action is not None:
        measurement = dict(title=action['label'], measured_at=action['started_at'],
                           status=result['status'], action_recorded=True)
        if result['origin'] == 'testpilot':
            measurement.update(describe_recorded_action(action, result.get('before')) or {})
        return measurement
    if result['origin'] != 'testpilot' or result['session_identity_basis'] != 'approved_live_capture':
        return None
    request = artifacts.read_artifact_request(state, report['artifact_id'], expected_report_sha256=digest)
    if 'navigation' not in request:
        return None
    navigation = normalize_navigation(request['navigation'])
    if 'link' in navigation:
        subject = navigation['link'].rsplit('/', 1)[1]
        title = 'Открытие списка · ' + subject
    elif 'advanced_search' in navigation:
        subject = navigation['ready_form'].split('.', 2)[1]
        title = 'Поиск в списке · ' + subject
    else:
        subject = navigation['current_row']['list_form'].split('.', 2)[1]
        title = 'Открытие карточки · ' + subject
    status = 'cancelled' if result['status'] == 'cancelled' else 'unavailable'
    return dict(title=title, measured_at=result['timestamps']['started_at'],
                status=status, action_recorded=False)


def _pre_action_reason(result):
    if result.get('action_may_have_run'):
        return 'Действие могло выполниться. Время готовности формы неизвестно.'
    if result['status'] == 'cancelled':
        return 'Замер остановлен до начала действия.'
    return next((_PRE_ACTION_REASONS[issue] for issue in result['issues'] if issue in _PRE_ACTION_REASONS),
                'Testpilot не зафиксировал начало действия.')


def duration_label(seconds):
    """Format the saved duration without rounding an interval into the next minute."""
    if seconds is None:
        return 'Нет отметки'
    if seconds < 1:
        return f'{seconds * 1000:.6f}'.rstrip('0').rstrip('.').replace('.', ',') + ' мс'
    minutes, rest = divmod(round(seconds * 1_000_000_000), 60_000_000_000)
    if minutes and not rest:
        return f'{minutes} мин'
    value = f'{rest / 1_000_000_000:.9f}'.rstrip('0').rstrip('.').replace('.', ',')
    return (f'{minutes} мин ' if minutes else '') + value + ' с'


def operation_timing(result):
    """Use the selected-form end for both a stored result and its verified display detail."""
    if result.get('forms') or (result.get('form_observation') or {}).get('selection'):
        basis = 'selected_forms_ready'
    elif result['origin'] == 'manual':
        basis = 'reported_wall_clock'
    else:
        basis = 'observed_ready'
    seconds = result['durations_seconds'].get(basis)
    return dict(basis=basis, seconds=seconds) if seconds is not None else None


def saved_row(state, report, digest):
    measurement = _measurement(state, report, digest)
    if measurement is None:
        return None
    result = report['result']
    return dict(
        kind='client_ui', title=measurement['title'], operations=[],
        display_title=measurement.get('display_title'), navigation_kind=measurement.get('navigation_kind'),
        timing=operation_timing(result), pairable=_pairable(result), over_limit=_limit_reached(result),
        ready_seconds=result['durations_seconds'].get('observed_ready'),
        status=measurement['status'], ended_at=result['timestamps']['finished_at'],
        event_at=None, measured_at=measurement['measured_at'],
        reference=dict(artifact_id=report['artifact_id'], report_sha256=digest),
    )


def saved_rows(state):
    rows, unavailable = artifacts.saved_rows(state, {'client_ui': saved_row})
    return rows['client_ui'], unavailable[None] + unavailable['client_ui']


def _verified(state, reference):
    if type(reference) is not dict:
        raise InputError('Выберите клиентский замер из списка.')
    identifier, digest = reference.get('artifact_id'), reference.get('report_sha256')
    if (set(reference) != {'artifact_id', 'report_sha256'} or not isinstance(identifier, str)
            or not _ID.fullmatch(identifier) or not isinstance(digest, str) or not _SHA.fullmatch(digest)):
        raise InputError('Выберите клиентский замер из списка.')
    try:
        report, actual_digest = artifacts.checked_record(state, identifier)
        if actual_digest != digest or report['kind'] != 'client_ui':
            raise InputError('Результат замера изменился.')
        report = artifacts.load_artifact(state, identifier, expected_report_sha256=digest)
        measurement = _measurement(state, report, digest)
        if measurement is None:
            raise InputError('Результат замера изменился.')
        result = report['result']
        durations = result['durations_seconds']
        forms = []
        observation = result.get('form_observation')
        if observation and observation['selection']:
            names = {row['slot']: row['form_name'] for row in observation['baseline']['items']}
            observed = {row['slot']: row for row in observation['ready']}
            for slot in observation['selection']:
                marker = observed.get(slot)
                forms.append(dict(name=names[slot],
                                  seconds=marker['elapsed_ns'] / 1e9 if marker else None,
                                  predicate=marker['predicate'] if marker else None))
        action = result['action']
        ready = action['ready'] if action else None
        reason = None if action else _pre_action_reason(result)
        if 'search_first_row_unverified' in result['issues']:
            reason = 'После команды поиска не удалось прочитать первую подходящую строку.'
        missing = sum(form['seconds'] is None for form in forms)
        if missing and action:
            reason = (f'Нет отметки готовности для {missing} из {len(forms)} выбранных форм. '
                      'Полное время действия неизвестно.')
        return dict(**measurement, origin=result['origin'], capture_basis=result.get('session_identity_basis'),
                    reason=reason,
                    platform_build=(result['session'] or {}).get('platform_build'),
                    ready_form=ready['form_name'] if ready else None,
                    durations_seconds={name: durations.get(name) for name in _INTERVALS},
                    forms=forms), result
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        raise InputError('Не удалось проверить сохранённые материалы замера. Обновите список.') from error


def read(state, reference):
    return _verified(state, reference)[0]


def _limit_reached(result):
    # A missing marker leaves the end unknown, but an observed lower bound can already exceed the limit.
    from .jr_recorded_durations import DEFAULT_UNDER_MINUTES

    ceiling = DEFAULT_UNDER_MINUTES * 60
    durations = result['durations_seconds']
    return (any(value is not None and value >= ceiling for value in (durations.get(k) for k in _INTERVALS))
            or any(row['elapsed_ns'] >= ceiling * 1_000_000_000
                   for row in (result.get('form_observation') or {}).get('ready', ())))


def _pairable(result):
    return bool(result['origin'] == 'testpilot' and result['action']
                and (result.get('form_observation') or {}).get('selection') and not _limit_reached(result))


def _column(detail, result):
    observation = result['form_observation']
    baseline = observation['baseline']
    names = {row['slot']: row['form_name'] for row in baseline['items']}
    markers = {row['slot']: row for row in observation['ready']}
    response = result['action']['returned_ns']
    last = observation['ready'][-1] if observation['status'] == 'observed' else None
    final = last['elapsed_ns'] if last else None
    previous = response
    gaps = {}
    for marker in observation['ready']:
        gaps[marker['slot']] = marker['elapsed_ns'] - previous
        previous = marker['elapsed_ns']
    forms = []
    for slot in [*markers, *observation['missing']]:
        mark = markers.get(slot)
        forms.append(dict(name=names[slot], ns=mark['elapsed_ns'] if mark else None,
                          predicate=mark['predicate'] if mark else None, gap_ns=gaps.get(slot)))
    return dict(title=detail.get('display_title') or detail['title'],
                measured_at=detail['measured_at'], status=detail['status'],
                tool_ns=response, selected_ns=final, after_tool_ns=final - response if last else None,
                last_form=names[last['slot']] if last else None, forms=forms)


def _form_signature(result):
    obs = result['form_observation']
    labels = {row['slot']: row['form_name'] for row in obs['baseline']['items']}
    return (sorted(labels.values()), sorted(labels[s] for s in obs['selection']),
            [(labels[r['slot']], r['predicate']) for r in obs['ready']])


def compare(state, reference):
    """Describe two independently verified traces without assigning elapsed time to server work."""
    if type(reference) is not dict or set(reference) != {'first', 'second'}:
        raise InputError('Выберите два клиентских замера.')
    refs = [reference[key] for key in ('first', 'second')]
    if not all(type(ref) is dict for ref in refs) or refs[0].get('artifact_id') == refs[1].get('artifact_id'):
        raise InputError('Выберите два разных замера.')
    checked = [_verified(state, ref) for ref in refs]
    if not all(_pairable(result) for _, result in checked):
        raise InputError('Для сравнения нужны два замера Testpilot с выбранными формами короче 20 минут.')
    (first_detail, a), (second_detail, b) = checked
    if a == b:
        raise InputError('Записи содержат один и тот же клиентский эпизод. Выберите другой запуск.')
    first, second = _column(first_detail, a), _column(second_detail, b)
    issues = []
    session_keys = ('platform_build', 'client_type', 'database_mode')
    if any(a['session'][k] != b['session'][k] or a['session'][k] in (None, 'unknown') for k in session_keys):
        issues.append('Различаются или неизвестны версия платформы, тип клиента или режим базы.')
    if any(a['action'][key] != b['action'][key] for key in ('label', 'ready_criterion')):
        issues.append('Различаются названия действий или критерии готовности.')
    if any(r['action']['status'] != 'returned_ok' or r['status'] != 'observed' for r in (a, b)):
        issues.append('Есть неполный замер или действие без подтверждённого успешного ответа.')
    if any(c['selected_ns'] is None for c in (first, second)):
        issues.append('Нет всех отметок. Разницу итогового времени вычислить нельзя.')
    inventory_a, selected_a, checks_a = _form_signature(a)
    inventory_b, selected_b, checks_b = _form_signature(b)
    if inventory_a != inventory_b or selected_a != selected_b:
        issues.append('Набор форм изменился. Для проверки эффекта повторите исходный набор.')
    if len(set(inventory_a)) != len(inventory_a) or len(set(inventory_b)) != len(inventory_b):
        issues.append('Имена форм повторяются. Окна разных запусков не сопоставлены.')
    if checks_a != checks_b and selected_a == selected_b:
        issues.append('Различаются порядок, полнота или условия проверки форм.')
    if any(predicate == 'readable' for _, predicate in checks_a + checks_b):
        issues.append('Доступность формы для чтения ещё не подтверждает обновление данных.')
    settings = [r['form_observation']['baseline']['settings_sha256'] for r in (a, b)]
    if not all(settings):
        issues.append('Настройки форм подтверждены не для обоих запусков.')
    elif settings[0] != settings[1]:
        issues.append('Контрольные суммы настроек различаются. Сверьте отборы и сортировку.')
    delta = (second['selected_ns'] - first['selected_ns']
             if first['selected_ns'] is not None and second['selected_ns'] is not None else None)
    return dict(first=first, second=second, difference_ns=delta, issues=issues,
                guidance=('Разница относится к отметкам выбранных форм и включает время проверок. '
                          'Время записи и обновления списка отдельно не измерено. '
                          'Сверьте базу, действие, права и объём работы. Проверьте обновление списка отдельно.'),
                effect=None, cause=None)
