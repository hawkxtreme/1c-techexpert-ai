"""Build bounded employee requests from saved profile revisions. No connection or collection."""

from datetime import date

from . import investigations, portal_handoff, profile_catalogue, profiles
from .inputs import InputError
from .profile_resources import effective_profile
from .registrations import configuration_key


TOPICS = {
    'posting': ('Проведение заказов и реализаций', 'Найдём примеры проведения документов в регистре БСП.'),
    'exchange': ('Задержка или ошибка обмена', 'Проверьте вторую базу. Агент сопоставит отправку и получение.'),
    'item': ('Долго открывается карточка номенклатуры', 'Проверим время открытия одной карточки по доступным замерам.'),
    'month': ('Долгое закрытие месяца', 'Поищем самый долгий этап и записи о нём в журнале регистрации.'),
    'access': ('Медленно обновляются права доступа', 'Проверим длительность этапов и повторы заданий в журнале регистрации.'),
    'slow': ('Другая медленная операция', 'Поищем последний подходящий пример в доступных источниках этой базы.'),
    'locks': ('Блокировка или тайм-аут', 'Если помните дату ошибки, выберите её. Агент проверит журнал и покажет, каких данных о второй стороне не хватает.'),
}
_INSTRUCTIONS = {
    'exchange': ('Проверь задержку или ошибку обмена между двумя выбранными базами. '
                 'Определи направление по данным. Сопоставь отправку, очередь и получение. '
                 'Не считай одинаковое время подтверждением связи событий.'),
    'item': ('Проверь медленное интерактивное открытие карточки номенклатуры. '
             'Отдели готовность формы от длительности серверных и SQL-вызовов. Используй уже доступные замеры.'),
    'month': ('Найди в журнале регистрации самый долгий подтверждённый этап закрытия месяца. '
              'Отдели длительность этапа от времени всей операции.'),
    'access': ('Найди в журнале регистрации медленное обновление прав доступа. '
               'Покажи отдельно подтверждённые этапы, повторы и время работы потока.'),
    'locks': ('Проверь блокировку или тайм-аут в выбранной базе. Начни с доступных снимков. '
              'Различай ожидание, истечение времени ожидания и взаимоблокировку. '
              'Сопоставь операцию, участников, ресурс и границы транзакций по ссылкам на записи. '
              'Если видна одна сторона, укажи, какие данные нужны о второй.'),
    'slow': ('Найди последний подтверждённый пример медленной операции в доступных источниках этой базы. '
             'Укажи название, длительность и границы наблюдения.'),
}


def topics():
    return [dict(key=key, title=title, hint=hint) for key, (title, hint) in TOPICS.items()]


def review_notice(state, profile, category, *, file=False):
    """Explain a pending decision locally. Only context-read can authorize delivery at use time."""
    from . import context_policy, operation_state

    label = {'apdex': 'замеры из файла' if file else 'замеры БСП', 'jr': 'сводки журнала регистрации',
             'tj': 'сводки технологического журнала', 'client': 'замеры открытия формы'}[category]
    try:
        scope = operation_state.digest(profiles.validate_profile(profile))
        view = context_policy.describe_scope(state, scope, 'saved_environment')
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return 'Состав данных для чата сейчас неизвестен. Агент проверит его до сбора.'
    if view['status'] == 'configured' and category in view['policy']['categories']:
        return ''
    return f'Чтобы показать {label} в чате, агент сначала предложит согласовать состав данных.'


def requested_date(value):
    try:
        day = date.fromisoformat(value)
        if day.isoformat() != value or not 2000 <= day.year <= 2099 or day > date.today():
            raise ValueError()
    except (TypeError, ValueError):
        raise InputError('Выберите дату с 2000 года по сегодняшний день.') from None
    return value


class SelectionUnavailable(InputError):
    """A previously displayed saved connection cannot be resolved."""


def resolve(state, selection, investigation_id=None):
    """Only the displayed head of a named, active or case-bound profile is eligible."""
    if (type(selection) is not dict or set(selection) != {'profile_revision', 'reference', 'base_id'}
            or type(selection['profile_revision']) is not int or selection['profile_revision'] < 1
            or not isinstance(selection['base_id'], str)):
        raise InputError('Выберите сохранённую базу.')
    reference = selection['reference']
    if reference is not None:
        profile_catalogue.validate_reference(reference)
        try:
            profile = profile_catalogue.resolve(state, reference)
            _, current = profile_catalogue.inspect(state, reference['connection_id'])
        except (InputError, FileNotFoundError):
            raise SelectionUnavailable('Подключение недоступно. Обновите список баз и выберите его заново.') from None
        if current != profile:
            raise profiles.ProfileRevisionConflict('Подключение изменилось.')
        location = f"Сохранённое подключение {reference['connection_id']}"
    elif investigation_id:
        doc = investigations.read_for_display(state, investigation_id)
        profile = doc['profile_snapshot']
        location = f"Обращение {investigation_id}, ревизия {doc['revision']}"
    else:
        profile = profiles.load_profile(state)
        location = 'Текущее подключение'
    if not profile or profile.get('revision') != selection['profile_revision']:
        raise profiles.ProfileRevisionConflict('Настройки изменились.')
    for index, base in enumerate(effective_profile(profile)['bases']):
        if base['id'] == selection['base_id']:
            return profile, location, index, base
    raise InputError('Выберите базу из этой версии подключения.')


def _identity(base):
    key = configuration_key(base['mode'], base['connection'])
    if key and key[0] == 'server':
        return (*key[:-1], key[-1].casefold())
    return key


def needs_file_path(base):
    """A relative path alone cannot distinguish the two exchange participants."""
    return base['mode'] == 'file' and not _identity(base)


def distinct_pair(first, second):
    left, right = _identity(first), _identity(second)
    return bool(left and right and left != right)


def participants(state, selection, investigation_id=None):
    """A case editor can only offer other members of the selected saved scope."""
    saved, _, _, base = resolve(state, selection, investigation_id)
    current = _identity(base)
    if not current:
        return []
    if investigation_id:
        entries = [dict(reference=selection['reference'], profile_revision=saved['revision'],
                        bases=effective_profile(saved)['bases'], name=saved['name'])]
    else:
        directory = profile_catalogue.listing(state)
        entries = [directory['active_profile'], *directory['connections']]
    result = []
    for entry in entries:
        if not entry:
            continue
        reference = entry.get('reference')
        revision = reference['profile_revision'] if reference else entry['profile_revision']
        for other in entry['bases']:
            key = _identity(other)
            if not key or key == current:
                continue
            result.append(dict(selection=dict(profile_revision=revision, reference=reference, base_id=other['id']),
                               group=entry['name'], base=other))
    return result


def _reported_base(resolved):
    profile, _, _, base = resolved
    member = next(item for item in profile['bases'] if item['id'] == base['id'])
    cluster = next((item for item in profile.get('clusters', ()) if item['id'] == member.get('cluster_id')), None)
    if cluster and cluster.get('reported_identity') and member.get('reported_identity'):
        return cluster['reported_identity'].casefold(), member['reported_identity'].casefold()
    return None


def _label(resolved):
    profile, location, index, _ = resolved
    return f"{location}, версия профиля {profile['revision']}, база №{index + 1} из {len(profile['bases'])} в порядке профиля."


class PeerChanged(InputError):
    """The other side of the exchange is no longer available at the displayed revision."""


def prepare(state, data, investigation_id=None):
    if (type(data) is not dict or set(data) != {'topic', 'selection', 'peer', 'day'}
            or not isinstance(data['topic'], str) or data['topic'] not in _INSTRUCTIONS):
        raise InputError('Выберите задачу для разбора.')
    selected = data['selection']
    topic = data['topic']
    day = requested_date(data['day']) if data['day'] is not None else None
    primary = resolve(state, selected, investigation_id)
    locations = [_label(primary)]
    targets = [(selected, primary[0])]
    if topic == 'exchange':
        peer = data['peer']
        if (not peer or (investigation_id and
                (type(peer) is not dict or peer.get('reference') != selected['reference']))):
            raise InputError('Выберите вторую базу этого обращения.')
        try:
            secondary = resolve(state, peer, investigation_id)
        except (SelectionUnavailable, profiles.ProfileRevisionConflict):
            if resolve(state, selected, investigation_id) != primary:
                raise profiles.ProfileRevisionConflict('Настройки изменились.') from None
            raise PeerChanged('Вторая база изменилась или недоступна. Проверьте обновлённый список.') from None
        if needs_file_path(primary[3]) or needs_file_path(secondary[3]):
            raise InputError('Для обмена укажите полный путь к каждой файловой базе.')
        first_identity = _reported_base(primary)
        if not distinct_pair(primary[3], secondary[3]) or (first_identity and first_identity == _reported_base(secondary)):
            raise InputError('Для обмена выберите две разные базы с известными адресами.')
        locations.append(_label(secondary))
        targets.append((peer, secondary[0]))
        if resolve(state, selected, investigation_id) != primary:
            raise profiles.ProfileRevisionConflict('Состав подключения изменился.')
    elif data['peer'] is not None:
        raise InputError('Для этой задачи выберите одну базу.')
    period = (f'Дата эпизода со слов сотрудника {day}. Сверь часовые пояса источников. ' if day else '')
    category = {'item':'client', 'access':'jr', 'month':'jr', 'locks':'tj'}.get(topic)
    scope_hint = ''
    if topic == 'locks':
        scope_hint = {
            'file': ' Для файловой базы пропусти проверки внешней СУБД.',
            'server': ' Разделяй блокировки 1С и СУБД. Их связь докажи отдельно.',
            'unknown': ' Сначала проверь режим базы. Применимость проверок СУБД пока неизвестна.',
        }[primary[3]['mode']]
    review = review_notice(state, primary[0], category) if category else ''
    text = (
        _INSTRUCTIONS[topic] + scope_hint + ' ' + period + ' '.join(locations) +
        (' До сбора проверь разрешённые данные для чата. При необходимости согласуй состав сводки.' if review else '') +
        ' Сверь указанные версии перед чтением. Используй только выбранные базы. '
        'Исключи операции от 20 минут до ранжирования. При наличии подтверждённого замера сохрани его в портале. '
        'Отдели наблюдения от гипотез и укажи следующий шаг. Не меняй данные и настройки.'
    )
    return dict(review_notice=review, text=portal_handoff.mark(state, text, *targets, investigation_id=investigation_id))


def file_request(state, data, investigation_id=None):
    """Refer to one configured APDEX source. Never open its path or include it in the prompt."""
    from pathlib import Path
    from . import apdex

    if type(data) is not dict or set(data) != {'selection', 'source_id'} or type(data['source_id']) is not str:
        raise InputError('Выберите сохранённый файл замеров.')
    profile, location, _, base = resolve(state, data['selection'], investigation_id)
    files = apdex.file_aliases(effective_profile(profile))
    for alias, source in files.items():
        if source['id'] != data['source_id'] or base['id'] not in source['base_ids']:
            continue
        path = Path(source['path'])
        if not path.is_absolute() or path.suffix.casefold() != '.json':
            raise InputError('Сначала сохраните полный путь к файлу замеров JSON.')
        digest = apdex.file_selections(profile, [alias])[alias]
        text = (
            'Найди медленные операции в одном выбранном файле замеров. '
            f"{location}, версия профиля {profile['revision']}. "
            f'В profile_apdex передай selection_sha256={digest} для source.check и apdex.import. '
            f'Проверь, что в списке только {alias}. Для импорта укажи source={alias}. '
            'Если выбор изменился, остановись. Не подключайся к базам и не открывай другие файлы. '
            'Перед чтением проверь разрешённый состав данных для чата. При необходимости согласуй его. '
            'Если в обращении уже есть нужный снимок, продолжи с него. '
            'До ранжирования исключи операции от 20 минут. Покажи самый долгий оставшийся пример по каждой операции. '
            'Сохрани подтверждённые замеры в портале. Укажи, что ещё нужно проверить. '
            'Не назначай целевое время и не делай вывод о причине по одной длительности.'
        )
        return dict(review_notice=review_notice(state, profile, 'apdex', file=True),
                    text=portal_handoff.mark(state, text, (data['selection'], profile), investigation_id=investigation_id))
    raise InputError('Файл недоступен для этого подключения. Откройте сохранённый источник заново.')


def request(state, data, investigation_id=None):
    if type(data) is dict and set(data) == {'measurement_file'}:
        return file_request(state, data['measurement_file'], investigation_id)
    if type(data) is dict and set(data) == {'participants_for'}:
        return dict(participants=participants(state, data['participants_for'], investigation_id))
    try:
        return prepare(state, data, investigation_id)
    except PeerChanged:
        return dict(status='peer_changed', participants=participants(state, data['selection'], investigation_id))
