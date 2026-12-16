"""Read the installed article catalogue from the setup terminal without any source access."""

from . import knowledge
from .inputs import InputError
from .knowledge_search import _rank_entries


_FIELDS = {
    'platform_version': 'Версия платформы 1С',
    'configuration_name': 'Конфигурация',
    'configuration_version': 'Версия конфигурации',
    'bsp_version': 'Версия БСП',
    'database_mode': 'Режим работы',
    'dbms_engine': 'СУБД',
    'dbms_version': 'Версия СУБД',
}
_NAMES = {'sqlserver': 'Microsoft SQL Server', 'postgresql': 'PostgreSQL',
          'file': 'Файловая ИБ', 'server': 'Серверная ИБ'}
_RULES = 'applicability_constraints'
_EXAMPLE = 'recorded_environment'
_KINDS = {_RULES: 'Условия применения', _EXAMPLE: 'Среда в примере'}
_SIZE = 8


def _values(environment, field):
    value = environment.get(field, [])
    return [value] if isinstance(value, str) else value


def _environments(card, kind):
    if kind == _EXAMPLE:
        return knowledge.recorded_environments(card) or [{}]
    return [card.get(kind, {})]


def _matching_environments(card, kind, selected, omit=None):
    return [example for example in _environments(card, kind)
            if all(key == omit or value in _values(example, key) for key, value in selected.items())]


def _describe(kind, values):
    parts = []
    for key, title in _FIELDS.items():
        current = _values(values, key)
        if current:
            parts.append(title + ' — ' + ', '.join(_NAMES.get(x, x) for x in current))
    return _KINDS[kind] + ' · ' + (' · '.join(parts) or 'Нет сведений')


def _pick(terminal, cards, kind, selected):
    mode = terminal.option('Где искать значения', [*_KINDS.items(), ('clear', 'Снять отбор по среде')], kind)
    if mode is None:
        return kind, selected
    if mode == 'clear':
        return _RULES, {}
    available_fields = {key for card in cards for environment in _environments(card, mode) for key in environment}
    choices = [(key, label) for key, label in _FIELDS.items() if key in selected or key in available_fields]
    if not choices:
        terminal.say('У найденных статей нет этих сведений. Уточните запрос или сбросьте поиск.')
        return kind, selected
    key = terminal.option(_KINDS[mode], choices)
    if not key:
        return kind, selected
    counts = {}
    for card in cards:
        values = {value for example in _matching_environments(card, mode, selected, omit=key)
                  for value in _values(example, key)}
        for value in values:
            counts[value] = counts.get(value, 0) + 1
    options = [('', 'Любое значение')]
    options.extend((value, _NAMES.get(value, value) + ' · ' + str(counts[value]))
                   for value in sorted(counts, key=lambda x: _NAMES.get(x, x).casefold()))
    choice = terminal.option(_FIELDS[key], options, selected.get(key, ''))
    if choice is None:
        return kind, selected
    result = dict(selected)
    if choice:
        result[key] = choice
    else:
        result.pop(key, None)
    return mode, result


def _article(terminal, library, card):
    say = terminal.say
    status = {'draft': 'Черновик', 'reviewed': 'Редакторская проверка',
              'validated_in_lab': 'Проверено в лаборатории', 'deprecated': 'Устарела'}
    say(f"{card['title']} · {card['id']} · редакция {card['revision']}")
    say(status.get(card['status'], card['status']))
    review = knowledge.card_review(library, card['id'])
    if review['review_required'] or review['open_conflicts']:
        say('Основания требуют повторной проверки. Сверьте статус и связи статьи перед использованием.')
    say('Признаки')
    for sign in card['signs']:
        say('  · ' + sign)
    say('Применимость')
    say(card['applicability'])
    for kind in _KINDS:
        for environment in _environments(card, kind):
            if environment:
                say(_describe(kind, environment))
    say('Что проверить')
    for index, step in enumerate(card['steps'], 1):
        say(f'  {index}. {step}')
    if review['link_warnings']:
        say('Доступность некоторых ссылок требует проверки.')
    say('Для разбора передайте код статьи агенту в текущем чате.')


def _search(library, phrase):
    if not phrase:
        return library['cards']
    if len(phrase) > 500:
        raise InputError('Сократите запрос до 500 символов.')
    ranked, _, _, _ = _rank_entries(library, phrase, events=(), environment={}, card_type=None)
    return [card for _, _, card in ranked]


def browse(terminal):
    """Keep the employee's place in the catalogue until they return to setup."""
    library = knowledge.load_library()
    cards, kind, selected, page = library['cards'], _RULES, {}, 0
    while True:
        rows = [card for card in cards if _matching_environments(card, kind, selected)]
        if selected:
            terminal.say(_describe(kind, selected))
        terminal.say(f'Статьи · найдено {len(rows)}')
        shown = rows[page * _SIZE:(page + 1) * _SIZE]
        for index, item in enumerate(shown, 1):
            terminal.say(f"  {index}  {item['title']} · {item['id']}")
        if len(rows) > _SIZE:
            terminal.say(f'Страница {page+1} из {(len(rows)+_SIZE-1)//_SIZE}.   > Вперёд    < Назад')
        terminal.say('Отбор по среде — :отбор. Показать все статьи — :все. Вернуться к настройке — 0.')
        text = terminal.ask('Номер статьи, код или описание проблемы')
        if text == '0':
            return
        if text.casefold() == ':отбор':
            kind, selected = _pick(terminal, cards, kind, selected)
            page = 0
        elif text.casefold() == ':все':
            cards, selected, kind, page = library['cards'], {}, _RULES, 0
        elif text in ('>', '<'):
            page = min(max(0, (len(rows)-1)//_SIZE), max(0, page + (1 if text == '>' else -1)))
        elif text.isdecimal() and len(text) <= 2 and 1 <= int(text) <= len(shown):
            _article(terminal, library, shown[int(text)-1])
            terminal.ask('Enter — к списку статей')
        elif text:
            cards, page = _search(library, text), 0
            exact = next((item for item in cards if item['id'].casefold() == text.casefold()), None)
            if exact and _matching_environments(exact, kind, selected):
                _article(terminal, library, exact)
                terminal.ask('Enter — к списку статей')
