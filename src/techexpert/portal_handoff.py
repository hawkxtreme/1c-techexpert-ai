"""Bind copied requests to their local workspace and immutable profile selection.

This is a mismatch check, never an authorization, a source selector for adapters,
or permission to collect data. The marker contains no local path or server name.
"""
import os
import re
import socket

from . import operation_state as fs
from .inputs import InputError
from .investigation_task import TaskError


# An explicitly unconfigured workspace must stay unbound if a profile appears during creation.
NO_PROFILE = object()
INITIAL_TOPIC_PREFIX = 'Жалоба сотрудника «'
JOURNAL_REQUEST = 'Прочитай журнал регистрации выбранного источника.'
_TITLE = 'Запрос ТехЭксперта · '
_PREFIX = '[ТЭ1:'
_SELECTION = r'(?:a|n[0-9a-f]{32}|i[0-9a-f]{32}\.[1-9][0-9]{0,3})'
_MARK = re.compile(r'\[ТЭ1:([0-9a-f]{8}):([wmu]|' + _SELECTION + r'(?:,' + _SELECTION + r')?):([1-9][0-9]{0,3}):([0-9a-f]{64})\]')


# Draft cleanup cannot depend on the current profile or require a historical workspace to be online.
_REQUEST = re.compile(re.escape(_TITLE) + r'([^\[\r\n]{1,8192})(?:\r?\n)?' + _MARK.pattern)
# Older copies have no verification line. Match only the labelled references used by the portal.
_REFERENCE = re.compile(
    r'(?i)((?:Сохранённое подключение|Обращени[еи]|Выбран клиентский замер|Выбран замер ОС|выбрана хронология|'
    r'SHA-256 (?:отчёта|страницы)) |(?:registration|selection)_sha256=|"(?:registration|selection)_sha256"\s*:\s*")'
    r'([0-9a-f]{32}|[0-9a-f]{64})\b')


def has_private_fields(text):
    return _PREFIX in text or _TITLE in text or INITIAL_TOPIC_PREFIX in text or bool(_REFERENCE.search(text))


def public_wording(text, alias):
    """Keep the symptom and surrounding employee text, never the generated instructions or routing fields."""
    from . import case_prompts

    def subject(match):
        prompt = match[1]
        if prompt.startswith(INITIAL_TOPIC_PREFIX):
            return 'Вопрос о работе 1С'
        for key, instruction in case_prompts._INSTRUCTIONS.items():
            if prompt.startswith(instruction):
                return case_prompts.TOPICS[key][0]
        if prompt.startswith(JOURNAL_REQUEST):
            return 'Разбор журнала регистрации'
        if prompt.startswith('Найди в БСП медленные проведения'):
            return case_prompts.TOPICS['posting'][0]
        if prompt.startswith('Найди медленные операции в одном выбранном файле'):
            return 'Медленные операции по замерам из файла'
        if prompt.startswith(('Найди в доступных данных медленную операцию', 'Помоги выбрать источник для поиска')):
            return 'Поиск медленной операции в 1С'
        if prompt.startswith('Сравни два клиентских замера в указанном порядке.'):
            return 'Сравнение клиентских замеров 1С'
        if prompt.startswith('Разбери выбранный замер.'):
            return 'Разбор сохранённого замера 1С'
        raise InputError('Для публичного черновика укажите симптом без служебного запроса.')

    text = _REQUEST.sub(subject, text)
    if _PREFIX in text or _TITLE in text or INITIAL_TOPIC_PREFIX in text:
        raise InputError('Для публичного черновика уберите неполную строку сверки и опишите симптом.')
    return _REFERENCE.sub(lambda match: match[1] + alias('ID', match[2]), text)


def _workspace(state):
    path = os.path.normcase(os.path.realpath(os.path.abspath(state)))
    return fs.digest(dict(purpose='portal-workspace-v1', host=socket.gethostname().casefold(), path=path))


def label(state):
    return _workspace(state)[:8]


def _signature(state, targets, text, *, workspace=None):
    return fs.digest(dict(purpose='portal-selection-v1', workspace=workspace or _workspace(state),
                          targets=targets, text=text))


def _target(key, profile):
    return key, fs.digest(profile)


def mark(state, text, *selections, investigation_id=None, measurement=False):
    return mark_options(state, [text], *selections, investigation_id=investigation_id, measurement=measurement)[0]


def mark_options(state, options, *selections, investigation_id=None, measurement=False, one_line=False):
    """Prepare each visible choice against the same immutable profile selection."""
    texts = [_TITLE + text for text in options]
    targets = []
    for selection, profile in selections:
        reference = selection['reference']
        if reference:
            key = 'n' + reference['connection_id']
        elif investigation_id:
            from . import investigations
            doc = investigations.read_for_display(state, investigation_id)
            if doc['profile_snapshot'] != profile:
                raise _changed()
            key = 'i' + investigation_id + '.' + str(doc['revision'])
            location = f"Обращение {investigation_id}, ревизия {doc['revision']}"
            if any(location not in text for text in texts):
                raise _changed()
        else:
            key = 'a'
        targets.append(_target(key, profile))
    if measurement:
        if targets:
            raise _changed()
        targets.append(('m', None))
    elif not targets:
        targets.append(('u', None))
    keys = ','.join(key for key, _ in targets)
    workspace = _workspace(state)
    separator = ' ' if one_line else '\n'
    return [f'{text}{separator}{_PREFIX}{workspace[:8]}:{keys}:{len(text)}:{_signature(state, targets, text, workspace=workspace)}]'
            for text in texts]


def _changed():
    return TaskError('portal_selection_changed',
                     'Выбор в запросе изменился. Откройте нужную карточку и скопируйте запрос заново.')


def check_workspace(state, text):
    """Fast preflight before an inline MCP request can be spooled."""
    if not text or (_PREFIX not in text and _TITLE not in text):
        return None
    match = _MARK.search(text)
    if not match or text.count(_PREFIX) != 1 or text.count(_TITLE) != 1:
        raise _changed()
    if match[1] != label(state):
        raise TaskError('portal_workspace_mismatch',
                        'Запрос из другого рабочего места. Откройте новый чат с плагином в выбранном рабочем месте и вставьте запрос целиком.')
    return match


def measurement_only(state, text):
    """Check routing only. Saved evidence and its disclosure policy still need verification."""
    match = check_workspace(state, text)
    if not match or match[2] != 'm':
        return False
    _verify(state, text, match, [('m', None)])
    return True


def _verify(state, text, match, targets):
    preceding = text[:match.start()].rstrip()
    length = int(match[3])
    if len(preceding) < length or _signature(state, targets, preceding[-length:]) != match[4]:
        raise _changed()


def binding_hint(text):
    """Describe the remaining binding step, never declare that a source is ready."""
    match = _MARK.search(text or '')
    if not match:
        return None
    selectors = set(match[2].split(','))
    if len(selectors) < 2:
        return None
    return 'keep_current_and_bind_named' if 'a' in selectors else 'bind_both_named'


def selected_profile(state, text, current=None):
    """Resolve current heads only for a new note. Prior receipts stay replayable."""
    from . import profiles, profile_catalogue

    match = check_workspace(state, text)
    if not match:
        return None
    if match[2] == 'm':
        raise TaskError('portal_measurement_only',
                        'Запрос относится к сохранённому замеру. Передайте его в investigation-task без создания нового обращения.')
    if match[2] == 'w':
        # Earlier first-use requests pinned the workspace only, never its active profile.
        raise TaskError('portal_selection_changed', 'Скопируйте запрос заново в разделе «Замеры».')
    if match[2] == 'u':
        _verify(state, text, match, [('u', None)])
        if profiles.load_profile(state) is not None:
            raise TaskError('portal_selection_changed',
                            'Подключение уже выбрано. Обновите страницу и скопируйте запрос заново.')
        if current is not None and current['profile_snapshot'] is not None:
            raise TaskError('portal_profile_mismatch',
                            'В обращении уже выбрано подключение. Начните отдельное обращение без подключения.')
        return NO_PROFILE
    targets = []
    primary = None
    for key in match[2].split(','):
        if key == 'a':
            profile = profiles.load_profile(state)
        elif key.startswith('n'):
            try:
                _, profile = profile_catalogue.inspect(state, key[1:])
            except (OSError, ValueError, KeyError) as error:
                raise _changed() from error
        else:
            if current is None or key != f"i{current['investigation_id']}.{current['revision']}":
                raise TaskError('portal_investigation_mismatch',
                                'Продолжите указанное в запросе обращение в его текущей версии. Если версия изменилась, скопируйте запрос заново.')
            profile = current['profile_snapshot']
        if not profile:
            raise _changed()
        # The unnamed active profile cannot be added via a catalogue reference.
        # Keep it as the anchor even when it was selected second.
        if primary is None or key == 'a':
            primary = profile
        targets.append(_target(key, profile))
    _verify(state, text, match, targets)
    if current is not None and primary is not None and current['profile_snapshot'] != primary:
        raise TaskError('portal_profile_mismatch',
                        'В этом обращении выбрано другое подключение. Начните отдельное обращение по скопированному запросу.')
    return primary
