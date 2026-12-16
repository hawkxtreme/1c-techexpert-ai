"""Interactive source setup using the existing profile and investigation services."""

from datetime import datetime, timedelta, timezone
from pathlib import Path, PureWindowsPath
import re
import sys
from typing import NamedTuple
from uuid import uuid4

from . import discovery, native_tj, portal_source_status, profile_files, profile_ssh
from .inputs import InputError
from .jr_recorded_durations import DEFAULT_UNDER_MINUTES
from .profile_files import credential_address
from .rac import InfobaseAccessDenied
from .source_help import journal_builds
from .sql_text import certificate_time
from .profile_resources import COMMON, editor_context, effective_profile
from .registrations import candidate_matches, source_suggestions
from .setup_profile import (FILE_SOURCE_CHOICES, JOURNAL_PARTS, STARTER_SYMPTOMS, UNKNOWN_INFOBASE,
                            SetupProfile, check_source, ras_connection, scoped_ras)


SOURCE_NAMES = {
    'tj': 'Технологический журнал',
    'jr': 'Журнал регистрации',
    'source': 'Исходники 1С',
    'rac': 'Кластер 1С · RAS',
    'sql': 'СУБД',
    'os': 'Метрики узла',
    'client': 'Клиентский сеанс 1С · Testpilot',
    'apdex': 'Файл замеров APDEX',
}
CHECK_TIMEOUT = {
    'kernel_admission_timeout': 'Истекло время подготовки проверки. Доступность источника пока неизвестна.',
    'kernel_timeout': 'Истекло время проверки. Доступность источника пока неизвестна.',
}
CHECK_STATUS = {
    **CHECK_TIMEOUT,
    'header_seen': 'Заголовок прочитан',
    'partial_headers': 'Распознана часть заголовков ТЖ. Проверьте состав файлов.',
    'mixed_tj_headers': 'В выборке разные форматы ТЖ. Разделите файлы по формату.',
    'archive_selection_required': 'Просмотрен состав ZIP',
    'archive_preview_unavailable': 'Не удалось прочитать состав ZIP. Проверьте формат, размеры и отсутствие вложенных архивов.',
    'header_unrecognized': 'Заголовок не распознан. Проверьте формат файла.',
    'select_journal_parts': 'В журнале больше 31 части. Уточните период и формат журнала.',
    'journal_group_ambiguous': 'Обнаружены разные комплекты ЖР. Выберите один каталог.',
    'journal_group_incomplete': 'Нужны словарь 1Cv8.lgf и хотя бы одна часть LGP.',
    'recognized': 'Формат распознан',
    'source_files_seen': 'Найдены файлы исходников XML/BSL',
    'repository_marker_seen': 'Найден признак репозитория. Ревизию проверит агент.',
    'directory_required': 'Укажите каталог исходников или локального Git-репозитория.',
    'no_supported_files_seen': 'Подходящие файлы в проверенной области не найдены.',
    'scan_limit': 'Достигнут предел просмотра. Укажите более узкий каталог.',
    'not_found': 'Путь не найден',
    'absolute_path_required': 'Укажите абсолютный путь',
    'check_unavailable': 'Проверку выполнить не удалось',
    'access_denied': 'Доступ запрещён',
    'file_busy': 'Файл занят',
    'observed': 'Доступ проверен',
    'unavailable': 'Доступ не подтверждён',
    'separate_access_required': 'Для адреса нужна отдельная проверка доступа',
    'remote_prerequisites_not_checked': 'План подключения сохранён в настройках',
    'local_collector_available': 'Локальный сборщик доступен',
    'winrm_session_verified': 'Вход через WinRM подтверждён. Замер запускается отдельно.',
    'configuration_required': 'Укажите адрес и имя базы СУБД',
    'credential_reference_unresolved': 'Для проверки требуется доступ по выбранной ссылке на учётные данные',
    'client_endpoint_verified': 'Локальный порт и сборка TestClient подтверждены',
    'client_build_changed': 'На выбранном порту обнаружена другая сборка TestClient',
    'client_endpoint_unavailable': 'Подготовленный TestClient на локальном порту не подтверждён',
    'inventory': 'Формат замеров распознан',
    'empty': 'Для выбранной операции замеры отсутствуют',
}


SQL_CHECKS = {
    'sqlserver': [('requests', 'Текущие запросы'), ('waits', 'Ожидания'), ('locks', 'Блокировки'),
                  ('query_store', 'Статистика Query Store за период'), ('capabilities', 'Соединение и права'),
                  ('blockers', 'Блокирующие сеансы')],
    'postgresql': [('activity', 'Текущая активность и ожидания'), ('locks', 'Блокировки'),
                   ('database_stats', 'Счётчики базы'), ('statements', 'Накопленная статистика запросов'),
                   ('capabilities', 'Соединение и права')],
}
CHECK_REASONS = {
    **CHECK_TIMEOUT,
    'connection_unavailable': 'Не удалось подключиться к СУБД по указанному адресу и порту',
    'authentication_refused': 'Сервер отклонил вход с указанной учётной записью',
    'permission_denied': 'Учётной записи не хватает прав для этой проверки',
    'statements_unavailable': 'Представление статистики запросов PostgreSQL недоступно',
    'tls_certificate_name_mismatch': 'Имя SQL-сервера расходится с сертификатом TLS. Укажите DNS-имя из сертификата СУБД.',
    'tls_certificate_time_invalid': 'Клиент отклонил сертификат TLS по времени. Сверьте часы компьютера и срок действия сертификата на сервере. Методика в базе знаний PLAYBOOK-SQL-CERTIFICATE-TIME.',
    'sqlcmd_not_found': 'SQLCMD не найден. Выберите SQLCMD 18 (ODBC) или SQLCMD Go 1.10.x в настройках подключения. Запрос к серверу не отправлялся.',
    'sqlcmd_launch_denied': 'Компьютер запретил запуск SQLCMD. Проверьте права на запуск файла или выберите другой клиент. Запрос к серверу не отправлялся.',
    'unsupported_client_profile': 'В настройках подключения укажите путь к SQLCMD 18 (ODBC) или SQLCMD Go 1.10.x.',
    'winrm_address_required': 'Укажите имя узла и порт WinRM.',
    'winrm_windows_required': 'Для проверки WinRM запустите помощник на Windows.',
    'winrm_port_refused': 'Узел отклонил соединение на порту WinRM. Проверьте адрес, порт и слушатель WinRM.',
    'winrm_port_unavailable': 'Порт WinRM недоступен. Проверьте адрес, порт и маршрут до узла.',
    'winrm_access_denied': 'Узел отклонил вход через WinRM для текущей учётной записи Windows.',
    'winrm_account_required': 'Порт WinRM доступен. Клиенту не удалось использовать текущую учётную запись Windows.',
    'winrm_check_timeout': 'Истекло время проверки WinRM. Проверьте доступность выбранного узла.',
    'winrm_session_unavailable': 'Не удалось открыть сеанс WinRM. Проверьте адрес, протокол и настройки удалённого входа.',
}


def _display_name(base):
    name = base['name']
    if base.get('mode') == 'server' and re.match(r'(?i)^\s*(Srvr|Ref)\s*=', name):
        try:
            return discovery.connection_parameters(base['connection'], allow_options=False).get('ref') or name
        except InputError:
            pass
    return name


def _group_name(name, bases):
    if not bases or not re.match(r'(?i)^\s*(Srvr|Ref)\s*=', name):
        return name
    labels = [_display_name(b) for b in bases]
    return ' + '.join(labels) if len(labels) <= 2 else f'{labels[0]} и ещё {len(labels) - 1}'


def _base_name(base):
    address = base['connection']
    if base.get('mode') == 'server' and address:
        try:
            parts = discovery.connection_parameters(address, allow_options=False)
        except InputError:
            parts = {}
        if parts.get('srvr') and parts.get('ref'):
            address = parts['srvr'] + ' / ' + parts['ref']
    name = _display_name(base)
    return f"{name} · {address}" if address else name


def _source_address(source):
    if source['type'] == 'client':
        return '127.0.0.1:' + str(source['settings']['port'])
    return ' · '.join(part for part in (source['host'], source['path']) if part) or 'локальный узел'


def _symptom_words(value):
    # A sentence break is a space. Keep dots and colons inside addresses for rejection.
    return re.sub(r'[,.:!?…]+[ \u00a0]+', ' ', value.strip().rstrip('.!?…')).strip()


def _article_phrase(value, *, starter=False):
    topic = value.casefold() in STARTER_SYMPTOMS if starter else re.fullmatch('[а-яё]{3,}', value, re.I)
    return (len(value) <= 160 and (topic or 2 <= len(value.split()) <= 16) and re.search('[а-яё]', value, re.I)
            and re.fullmatch('[а-яёa-z0-9 ?-]+', value, re.I)
            and not re.search('парол|логин|токен|секрет|password|pwd|token|secret|authorization', value, re.I))


class _AddressChoice(NamedTuple):
    address: str


class _FileChoice(NamedTuple):
    path: str
    kinds: tuple[str, ...]


def _source_parent(path):
    # Parse the selected address locally without probing the share or following links.
    folder = path[:max(path.rfind('/'), path.rfind('\\'))].rstrip('\\/')
    parts = [part for part in re.split(r'[\\/]+', folder) if part]
    if not parts or any(part in ('.', '..') for part in parts):
        return None
    if re.match(r'^[\\/]{2}', path):
        if len(parts) < 3 or parts[0] == '?':
            return None
    elif re.match(r'^[A-Za-z]:', path) and len(parts) < 2:
        return None
    return folder


def _pasted_source(value):
    path = value[1:-1] if len(value) > 1 and value.startswith('"') and value.endswith('"') else value
    if len(value) > 1500 or not (PureWindowsPath(path).is_absolute() or path.startswith('/')):
        return None
    if (credential_address(path) or
            re.search(r'(?i)(?:^|[^\w])(?:usr|user(?:\s+id)?|uid|пароль|логин|токен|секрет)\s*[:=]', path)):
        raise InputError('Укажите путь без учётных данных.')
    if re.search(r'(?i)[\\/]1cv8log[\\/]*$', path):
        return _FileChoice(path, ('jr',))
    if re.search(r'(?i)[\\/]src[\\/]cf[\\/]*$|[\\/]configuration\.xml$', path):
        return _FileChoice(path, ('source',))
    kinds = FILE_SOURCE_CHOICES.get(PureWindowsPath(path).suffix.casefold())
    return _FileChoice(path, kinds) if kinds else None


class Back(Exception):
    """Return to the setup menu without applying the current form."""


class TerminalSetup:
    def __init__(self, setup, stdin, output):
        self.setup = setup
        self.stdin = stdin
        self.output = output
        self.checks = {}
        self.check_results = {}
        self.longest_first = False
        self.reset_measurement_filters()
        self.draft_warning = False

    def recent_draft(self):
        try:
            return self.setup.recent_draft()
        except (ValueError, OSError, RecursionError):
            if not self.draft_warning:
                self.say('Не удалось проверить последний черновик. Можно продолжить настройку без него.')
                self.draft_warning = True
            return None

    def continue_draft(self, offered):
        try:
            self.setup.open_recent_draft(offered)
        except InputError:
            raise
        except (ValueError, OSError, RecursionError, KeyError, TypeError) as error:
            raise InputError('Не удалось открыть выбранный черновик. Профиль не изменён.') from error
        self.say('Черновик открыт. Проверьте настройки. Для сохранения профиля выберите 8.')

    def say(self, text=''):
        print(text, file=self.output, flush=True)

    def ask(self, caption, default=None, *, required=False):
        if default not in (None, ''):
            caption += f' [{default}]'
        print(caption + ' › ', file=self.output, end='', flush=True)
        value = self.stdin.readline()
        if not value:
            raise EOFError
        answer = value.strip() or ('' if default is None else str(default))
        if answer.casefold() == ':назад':
            raise Back
        if required and not answer:
            raise InputError('Укажите значение или вернитесь в меню.')
        return answer

    def number(self, caption, default, minimum, maximum):
        text = self.ask(caption, default)
        if not text.isdecimal() or len(text) > 9 or not minimum <= int(text) <= maximum:
            raise InputError(f'Введите число от {minimum} до {maximum}.')
        return int(text)

    def option(self, caption, options, default=None):
        self.say(caption)
        for index, (_, label) in enumerate(options, 1):
            self.say(f'  {index}  {label}')
        self.say('  0  Назад')
        initial = next((str(i) for i, (key, _) in enumerate(options, 1) if key == default), None)
        index = self.number('Номер', initial, 0, len(options))
        return options[index - 1][0] if index else None

    def choose_bases(self, rows, *, multiple=False, registrations=None):
        return self.choose(rows, _base_name, multiple=multiple, search_alias=lambda row: row['connection'],
                           registrations=registrations)

    @staticmethod
    def measurement_clock(value):
        if not value:
            return ''
        try:
            instant = datetime.fromisoformat(value)
            if instant.utcoffset() is None:
                return value
            local = instant.astimezone()
            offset = local.strftime('%z')
            return f"{local:%d.%m.%Y %H:%M:%S},{local.microsecond // 1000:03d} UTC{offset[:3]}:{offset[3:]}"
        except (OSError, OverflowError, TypeError, ValueError):
            return value

    def reset_measurement_filters(self):
        self.minimum_minutes = 0
        self.measurement_day = ''
        self.posting_operation = ''
        self.measurement_query = ''
        self.measurement_pages_left = 0

    def choose(self, rows, label, *, multiple=False, search_alias=None, allow_paste=False, duration=None,
               registrations=None, elapsed_ms=None, displayed_day=None, posting_key=None, pair=False):
        if not rows:
            self.say('Список пуст.')
            return []

        def _measurement_search(text):
            """Match printed counters and percentages with or without grouping spaces."""
            text = re.sub(r'(?<!\S)/(?=\d)', '', text)
            text = re.sub(r'(?<=\d)\s+(?=\d{3}(?!\d))', '', text)
            text = re.sub(r'(?<=\d),(?=\d)', '.', text)
            return re.sub(r'(?<=\d)\s+%', '%', text)

        entries = []
        measurement = duration is not None and (not multiple or pair)
        for position, row in enumerate(rows):
            caption = label(row)
            searchable = caption + ' ' + search_alias(row) if search_alias else caption
            if registrations:
                searchable += ' ' + ' '.join(discovery.starter_names(row, registrations))
            if measurement:
                searchable = _measurement_search(searchable)
                if isinstance(row, dict) and row.get('thread_role') == 'worker':
                    searchable += ' исполнитель'
            searchable = searchable.casefold()
            if search_alias:
                searchable = searchable.replace('ё', 'е')
            entries.append((position, row, caption, searchable))
        marked = {}
        recent = self.recent_draft() if allow_paste else None
        bulk_enabled = multiple and search_alias is not None
        if bulk_enabled:
            self.say('Чтобы выбрать базы списком, введите :список.')
        exact_address = None
        address_choice = None
        phrase = None
        topic = None
        file_choice = None
        query, page, size = self.measurement_query if elapsed_ms else '', 0, 10
        operations = {}
        if posting_key and (self.posting_operation or any(row and posting_key(row) for row in rows)):
            from .bsp_posting import DOCUMENTS, ACTIONS
            operations[''] = 'Все операции'
            for document, name in DOCUMENTS.items():
                operations[document] = name + ' · обе команды'
                for command, label_text in ACTIONS.items():
                    operations[document + '.' + command] = name + ' · ' + label_text
        dates = {}
        if displayed_day:
            for index, row, _, _ in entries:
                if row:
                    date = displayed_day(row)
                    if re.fullmatch(r'[0-9]{2}\.[0-9]{2}\.[0-9]{4}', date):
                        dates[index] = date
        days = sorted(set(dates.values()), key=lambda day: day[6:] + day[3:5] + day[:2], reverse=True)
        earlier = bool(elapsed_ms and not entries[-1][1])
        if multiple:
            self.say('Номера через запятую выбирают строки сразу. Для выбора в разных списках введите +номер, чтобы отметить, или -номер, чтобы снять отметку.')
        self.say('Для поиска по числу введите / и число, например /042.')
        while True:
            words = query.split()
            if earlier and self.measurement_pages_left:
                self.measurement_pages_left -= 1
                return [entries[-1][1]]
            if exact_address is None:
                matches = [entry for entry in entries if (earlier and not entry[1]) or all(word in entry[3] for word in words)]
            elif exact_address[0] == 'invalid':
                matches = []
            else:
                matches = [entry for entry in entries if discovery.lookup_address(search_alias(entry[1])) == exact_address]
            if not matches and not marked and file_choice:
                return file_choice
            if elapsed_ms is not None:
                if operations:
                    if self.posting_operation:
                        key = self.posting_operation
                        matches = [entry for entry in matches if not entry[1]
                                   or posting_key(entry[1]) == key
                                   or posting_key(entry[1]).startswith(key + '.')]
                        self.say('Отбор по проведению · ' + operations[key])
                    self.say('Введите :команда, чтобы выбрать документ и действие или показать все операции.')
                if self.measurement_day:
                    matches = [entry for entry in matches if not entry[1] or dates.get(entry[0]) == self.measurement_day]
                    self.say(f'День в списке — {self.measurement_day}.')
                if len(days) > 1 or self.measurement_day or (earlier and days):
                    self.say('Введите :день, чтобы выбрать дату или вернуться ко всем дням.')
                if earlier:
                    self.say('Загружена часть истории. В конце списка можно добавить более ранние замеры.')
                # The last choice loads an earlier page. Keep it even when no loaded row meets the floor.
                if self.minimum_minutes:
                    matches = [entry for entry in matches
                               if not entry[1] or self.minimum_minutes * 60_000 <= elapsed_ms(entry[1]) < DEFAULT_UNDER_MINUTES * 60_000]
                    self.say(f'Длительность от {self.minimum_minutes} мин и меньше 20 мин. Введите :от0 для сброса.')
                self.say('Введите :от1 или :от5, чтобы оставить замеры от одной или пяти минут.')
            if duration is not None:
                if self.longest_first:
                    matches.sort(key=lambda entry: duration(entry[1]), reverse=True)
                    self.say('Сначала долгие из загруженных. Введите :новые для возврата к порядку сохранения.')
                else:
                    self.say('Введите :время, чтобы показать сначала долгие из загруженных.')
            shown = matches[page * size:(page + 1) * size]
            if elapsed_ms is not None:
                found = sum(1 for entry in matches if entry[1])
                total = sum(1 for entry in entries if entry[1])
                self.say(f'Найдено {found} из {total}.')
            else:
                self.say(f'Найдено {len(matches)} из {len(entries)}.')
            for index, (position, _, caption, _) in enumerate(shown, 1):
                mark = ' ✓' if position in marked else ''
                self.say(f'  {index}  {caption}{mark}')
            last_page = max(0, (len(matches) - 1) // size)
            if last_page:
                self.say(f'  Страница {page + 1} из {last_page + 1}.    >  Вперёд    <  Назад')
            if marked:
                if pair:
                    for number, selected in enumerate(marked.values()):
                        self.say(('Первый замер · ' if not number else 'Второй замер · ') + label(selected))
                    if len(marked) == 1:
                        self.say('Найдите второй замер по дате или названию и введите его номер.')
                self.say(f'Отмечено {len(marked)}. Enter — принять выбор, 0 — отменить.')
            elif search_alias and len(matches) == 1:
                self.say('Enter — выбрать найденную базу.')
            elif not matches and address_choice:
                self.say('Такой базы нет в списке 1С. Enter — добавить эту базу в портал без подключения.')
            elif not matches and phrase:
                self.say('Enter — искать по этим словам в базе знаний.')
            offer_question = (topic and not matches and not marked and not self.setup.saved
                              and not self.setup.case and not self.setup.materials and not self.setup.changed)
            if offer_question:
                self.say('Введите :вопрос, чтобы подготовить запрос для чата без выбора базы.')
            if recent and not marked:
                self.say('Введите :черновик, чтобы продолжить последнюю настройку без выбора базы.')
            value = self.ask('Номер, текст поиска или 0')
            if allow_paste and value.casefold() == ':ос' and not self.setup.case:
                self.saved_os()
                continue
            if allow_paste and value.casefold() == ':статьи':
                from .terminal_library import browse
                browse(self)
                continue
            if allow_paste and value.casefold() == ':данные':
                self.show_model_context()
                continue
            if recent and not marked and value.casefold() == ':черновик':
                self.continue_draft(recent)
                return []
            if offer_question and value.casefold() == ':вопрос':
                self.show_topic_request(topic)
                topic = None
                continue
            if value:
                topic = None
            if value == '0':
                return []
            if operations and value.casefold() == ':команда':
                selected = self.option('Документ и команда проведения', list(operations.items()), self.posting_operation)
                if selected is not None:
                    self.posting_operation = selected
                    self.measurement_pages_left = 4 if selected and earlier else 0
                    if self.measurement_pages_left:
                        self.say('Проверяю более ранние сохранения с этим отбором…')
                    page = 0
                continue
            if displayed_day and value.casefold() == ':день':
                selected = self.option('Выберите день по дате в списке',
                                       [('', 'Все дни')] + [(day, day) for day in days], self.measurement_day)
                if selected is not None:
                    self.measurement_day = selected
                    self.measurement_pages_left = 4 if selected and earlier else 0
                    if self.measurement_pages_left:
                        self.say('Проверяю более ранние сохранения за этот день…')
                    page = 0
                continue
            if elapsed_ms is not None and value.casefold() in (':от0', ':от1', ':от5'):
                self.minimum_minutes = int(value[-1])
                page = 0
                continue
            if duration is not None and value.casefold() in (':время', ':новые'):
                self.longest_first = value.casefold() == ':время'
                page = 0
                continue
            if bulk_enabled and value.casefold() == ':список':
                self.mark_starter_lines(entries, rows, marked, registrations=registrations)
                continue
            if not value and marked:
                return list(marked.values())
            if not value and search_alias and len(matches) == 1:
                return [matches[0][1]]
            if not value and not matches and address_choice:
                return address_choice
            if not value and not matches and phrase:
                self.show_related_articles(phrase)
                phrase = None
                continue
            if value in ('>', '<'):
                page = max(0, min(last_page, page + (1 if value == '>' else -1)))
                continue
            numbers = re.fullmatch(r'([+-]?)([0-9]{1,3}(?:\s*,\s*[0-9]{1,3})*)', value)
            if not numbers or (measurement and ',' in value and not pair):
                file_choice = _pasted_source(value) if allow_paste and not marked else None
                words = _symptom_words(value)
                phrase = words if allow_paste and not marked and _article_phrase(words, starter=True) else None
                topic = phrase
                query = value[1:] if re.fullmatch(r'/[0-9]+', value) else value.casefold()
                if search_alias:
                    query = query.replace('ё', 'е')
                if measurement:
                    query = _measurement_search(query)
                    if elapsed_ms:
                        self.measurement_query = query
                exact_address = None
                address_choice = None
                literal_path = value.strip('"')
                database_file = (
                    literal_path.casefold().endswith(('/1cv8.1cd', '\\1cv8.1cd'))
                    and (PureWindowsPath(literal_path).is_absolute() or literal_path.startswith('/'))
                )
                if search_alias and (database_file or re.match(r'(?i)^(File|Srvr|Ref|WS)\s*=', value)):
                    exact_address = ('invalid', '')
                    try:
                        address = discovery.manual_connection('unknown', value, 'Поиск')
                        locator = discovery.lookup_address(value)
                        if locator and locator[0] != 'invalid':
                            exact_address = locator
                            if allow_paste and not marked and address['mode'] in ('file', 'server'):
                                address_choice = _AddressChoice(value)
                        elif allow_paste:
                            self.say('Проверьте строку подключения. Для серверной базы укажите Srvr и Ref.')
                    except InputError as error:
                        if allow_paste:
                            self.say(str(error))
                page = 0
                continue
            mode, indices = numbers[1], [int(part.strip()) for part in numbers[2].split(',')]
            if (not multiple and (mode or len(indices) != 1)) or any(not 1 <= i <= len(shown) for i in indices):
                self.say('Выберите номер из показанных строк.')
                continue
            if pair and mode != '-':
                picked = [shown[index - 1] for index in indices]
                combined = {**marked, **{position: row for position, row, _, _ in picked}}
                if len(combined) > 2 or len(indices) != len(set(indices)):
                    self.say('Укажите один номер или два разных номера.')
                    continue
                if len(combined) == 2 and not all(row.get('pairable') for row in combined.values()):
                    self.say('Для сравнения выберите два замера Testpilot с выбранными формами.')
                    continue
            for index in indices:
                position, row, _, _ = shown[index - 1]
                if mode == '-':
                    marked.pop(position, None)
                else:
                    marked[position] = row
            if not mode:
                return list(marked.values())

    def show_topic_request(self, topic):
        from . import portal_observation

        request = portal_observation.initial_topic_request(self.setup.state, topic)
        self.say('Вставьте обе строки в чат с агентом. После смены рабочего места откройте новый чат.')
        self.say(request['text'])

    def show_related_articles(self, phrase, *, from_menu=False):
        from .knowledge import search
        try:
            result = search(phrase, limit=3, excerpt_chars=0)
        except (InputError, OSError):
            self.say('Не удалось открыть встроенные статьи. Можно продолжить поиск базы.')
            return
        if not result['matches']:
            self.say('Статей не найдено. Уточните, что вы делали и что произошло.')
            return
        self.say('Статьи по теме. Код можно передать агенту в чате.')
        for card in result['matches']:
            self.say(f"  {card['title']} · {card['id']}")
        if not from_menu:
            self.say('Чтобы продолжить настройку, введите название базы или её адрес.')

    def mark_starter_lines(self, entries, rows, marked, *, registrations=None):
        self.say('Вставьте по одному названию или адресу в строке. Закончите пустой строкой.')
        lines = []
        size = 0
        too_large = False
        while True:
            value = self.stdin.readline(discovery.MAX_STARTER_LOOKUP_TEXT + 2)
            if not value or not value.strip():
                break
            if value.strip().casefold() == ':назад':
                return
            size += len(value)
            if not too_large and (size > discovery.MAX_STARTER_LOOKUP_TEXT or len(lines) >= discovery.MAX_STARTER_SELECTION):
                self.say('Список слишком велик. Вставьте до 100 названий или адресов.')
                too_large = True
            if not too_large:
                lines.append(value)
        if too_large or not lines:
            return
        try:
            result = discovery.match_starter_lines(rows, ''.join(lines), registrations=registrations)
        except InputError as error:
            self.say(str(error))
            return
        unresolved = [row for row in result if row['status'] != 'matched']
        if unresolved:
            for row in unresolved:
                reason = 'несколько совпадений' if row['status'] == 'ambiguous' else 'совпадений нет'
                self.say(f'Строка {row["line"]} — {reason}.')
            self.say('Уточните строки или отметьте нужные базы по отдельности.')
            return
        indexed = {row['id']: (position, row) for position, row, _, _ in entries}
        additions = dict(indexed[row['id']] for row in result)
        if len(marked.keys() | additions.keys()) > discovery.MAX_STARTER_SELECTION:
            self.say('Можно выбрать до 100 баз. Снимите лишние отметки.')
            return
        marked.update(additions)
        for row in additions.values():
            self.say('  ✓ ' + _base_name(row))

    def show(self):
        view = self.setup.view
        self.say()
        revision = self.setup.saved['revision'] if self.setup.saved else 'новый'
        draft = ' · есть правки' if self.setup.changed else ''
        self.say(f"{_group_name(view['name'], view['bases'])} · профиль {revision}{draft}")
        if self.setup.case:
            case = self.setup.case
            self.say(f"Расследование {case['investigation_id']} · ревизия {case['revision']} · материалов {len(case['attachments'])}")
        names = {base['id']: ('' if base['mode'] == 'unknown' and not base['connection']
                              and base['name'] == UNKNOWN_INFOBASE['name'] else _display_name(base)) for base in view['bases']}
        self.say('ИБ: ' + (', '.join(filter(None, names.values())) or 'пока не указаны'))
        for source in view['sources']:
            identity = source['id']
            label = SOURCE_NAMES[source['type']]
            associated = ', '.join(names[bid] for bid in source['base_ids'] if names[bid]) or 'без привязки к базе'
            status = self.checks.get((identity, None), 'Настроен')
            self.say(f'  {label} · {_source_address(source)} · {associated} · {status}')
            for bid in source['base_ids']:
                if checked := self.checks.get((identity, bid)):
                    self.say(f'    {names[bid]} · {checked}')
        if not view['sources']:
            from . import bsp_posting
            if self.setup.saved and not self.setup.changed and any(bsp_posting.targets(self.setup.saved)):
                self.say('Есть регистрация для замеров БСП. Выберите пункт 11, чтобы подготовить запрос.')
            else:
                self.say('Источники: пока не указаны.')

    def rac_executable(self, current):
        candidates = discovery.rac_paths()
        for index, path in enumerate(candidates, 1):
            self.say(f'  {index}  {path}')
        answer = self.ask('Клиент RAC · номер, путь или Enter для автоматического выбора', current)
        if candidates and answer.isdecimal():
            if len(answer) > 2 or not 1 <= int(answer) <= len(candidates):
                raise InputError('Выберите номер одного из найденных RAC или введите путь.')
            return candidates[int(answer) - 1]
        return answer

    def edit_bases(self):
        action = self.option('Информационные базы', [
            ('starter', 'Из стартера 1С'),
            ('ras', 'Из RAS'),
            ('manual', 'Добавить вручную'),
            ('edit', 'Изменить выбранную ИБ'),
            ('remove', 'Убрать ИБ из профиля'),
            ('properties', 'Прочитать свойства выбранной ИБ'),
            ('merge', 'Объединить совпавшие записи одной ИБ'),
            *([('windows-properties', 'Прочитать свойства через учётную запись Windows')] if sys.platform == 'win32' else []),
            ('link-posting', 'Найти выбранную базу на сервере для замеров проведения'),
        ])
        if action == 'starter':
            default = discovery.default_starter_path()
            path = self.ask('Путь к списку стартера', default, required=True)
            self.say('Читаю список стартера…')
            self.select_bases(discovery.inspect_starter(path))
        elif action == 'ras':
            endpoint = self.ask('Адрес RAS с портом', required=True)
            executable = self.rac_executable('rac')
            container = self.ask('Имя контейнера RAC, если используется') or None
            scope = dict(executable=executable, docker_container=container)
            self.say('Проверяю RAS…')
            clusters = discovery.inspect_ras(endpoint, **scope)['clusters']
            chosen = self.choose(clusters, lambda row: f"{row['name'] or row['host']} · {row['cluster']}")
            if chosen:
                self.say('Читаю список выбранного кластера…')
                self.select_bases(discovery.inspect_ras(endpoint, cluster=chosen[0]['cluster'], **scope))
        elif action == 'manual':
            base = self.base_fields(dict(id=uuid4().hex, name='', mode='unknown', connection=''))
            if base:
                self.setup.add_bases([base])
        elif action in ('edit', 'remove'):
            view = self.setup.view
            selected = self.choose_bases(view['bases'])
            if selected:
                base = selected[0]
                if action == 'remove':
                    self.setup.remove_base(base['id'])
                elif edited := self.base_fields(base):
                    if base['mode'] == 'server' and edited['mode'] != 'server' and any(
                        source['type'] in ('sql', 'rac') and base['id'] in source['base_ids'] for source in view['sources']
                    ):
                        if self.option('Смена типа уберёт связи этой ИБ с RAS и СУБД.', [('yes', 'Изменить тип')]) != 'yes':
                            return
                    self.setup.replace_base(edited)
        elif action == 'link-posting':
            self.ras_properties(registration_only=True)
        elif action in ('properties', 'windows-properties'):
            self.ras_properties(properties_via='windows-com' if action == 'windows-properties' else 'auto')
        elif action == 'merge':
            self.merge_bases()
        self.checks.clear()
        self.check_results.clear()

    def ras_properties(self, *, properties_via='ras', registration_only=False):
        from .registrations import configuration_key

        known = {row['base_id']: row for row in scoped_ras(self.setup.draft) if row['cluster'] and row['infobase']}
        bases = self.setup.view['bases']
        addresses = {base['id']: key for base in bases if base['mode'] == 'server'
                     and (key := configuration_key('server', base['connection'])) and key[0] == 'server'}
        options = [base for base in bases if base['id'] in known or base['id'] in addresses]
        if not options:
            self.say('Для чтения свойств укажите адрес серверной ИБ или выберите её регистрацию в RAS.')
            return
        selected = options if len(options) == 1 and (registration_only or properties_via == 'auto' or options[0]['id'] not in known) else self.choose_bases(options)
        if not selected:
            return
        base = selected[0]
        if base['id'] not in known:
            host = addresses[base['id']][1]
            endpoint = self.ask('Адрес RAS для ' + base['name'], host + ':1545', required=True)
            self.say('Ищу точную регистрацию выбранной ИБ…')
            match = discovery.match_ras_registration(endpoint, base['connection'])
            if match['status'] != 'matched':
                self.say(match['message'])
                return
            self.setup.compose(self.setup.view, base_registrations={base['id']:match['registrations']},
                               discovery_resources=match['resources'])
            known = {row['base_id']: row for row in scoped_ras(self.setup.draft) if row['cluster'] and row['infobase']}
            if base['id'] not in known:
                raise InputError('Проверьте связь выбранной базы с регистрацией RAS.')
        if registration_only:
            from .bsp_posting import targets
            match = next((t for b, t in zip(self.setup.draft['bases'], targets(self.setup.draft))
                          if b['id'] == base['id']), None)
            if match:
                self.say('Регистрация найдена. Сохраните настройки и попросите агента найти замеры проведения в этой базе.')
            else:
                self.say('Для замеров требуется точная регистрация серверной базы через RAS без контейнера.')
            return
        reader = {'windows-com': 'COMConnector', 'ras': 'RAS', 'auto': '1С'}[properties_via]
        if properties_via == 'auto':
            self.say(f"Читаю свойства выбранной ИБ «{base['name']}»…")
        else:
            self.say(f"Читаю свойства {base['name']} через {reader}…")
        try:
            props = self.setup.read_ras_properties(base['id'], properties_via=properties_via)
        except InfobaseAccessDenied as error:
            settings = known[base['id']]['connection'].get('settings', {})
            if properties_via != 'ras' or sys.platform != 'win32' or settings.get('docker_container'):
                raise
            self.say(str(error))
            action = self.option('Свойства этой же базы', [('windows', 'Прочитать через текущую учётную запись Windows')])
            if action != 'windows':
                return
            reader = 'COMConnector'
            self.say('Читаю свойства выбранной ИБ через ' + reader + '…')
            props = self.setup.read_ras_properties(base['id'], properties_via='windows-com')
        sql = [props[key] for key in ('dbms', 'db-server', 'db-name') if props.get(key)]
        self.say(reader + ' сообщает о СУБД: ' + ' · '.join(sql) if sql else reader + ' не вернул параметры СУБД.')
        if sql:
            self.say('Подтвердите порт и имя БД при добавлении источника СУБД.')

    def merge_bases(self):
        if self.setup.draft is None:
            return
        view = self.setup.view
        bases = {base['id']: base for base in view['bases']}
        groups = [row for row in candidate_matches(self.setup.draft)['groups'] if row['status'] == 'candidate']
        selected = self.choose(groups, lambda row: ' / '.join(_base_name(bases[bid]) for bid in row['base_ids']))
        if selected:
            group = selected[0]['base_ids']
            self.say('Выберите запись, название которой нужно сохранить.')
            keep = self.choose_bases([bases[bid] for bid in group])
            if keep:
                bid = keep[0]['id']
                self.setup.compose(view, base_merge=dict(keep_id=bid, remove_ids=[value for value in group if value != bid]))

    def base_fields(self, base):
        name = self.ask('Название ИБ (можно взять из строки подключения)', base['name'])
        mode = self.option('Тип ИБ', [('server', 'Серверная'), ('file', 'Файловая'),
                                     ('unknown', 'Определить по адресу')], base['mode'])
        if mode is None:
            return None
        label = {'server': 'Адрес (Srvr=сервер;Ref=имя)', 'file': 'Путь к каталогу ИБ',
                 'unknown': 'Адрес или строка подключения 1С, если известны'}[mode]
        address = base['connection'] if mode == base['mode'] else ''
        return dict(base, **discovery.manual_connection(mode, self.ask(label, address), name))

    def select_bases(self, found):
        present = {base['id'] for base in self.setup.view['bases']}
        selected = self.choose_bases([base for base in found['bases'] if base['id'] not in present], multiple=True,
                                     registrations=found.get('registrations'))
        if selected:
            self.setup.add_bases(selected, found)

    def edit_source(self, previous=None):
        kind = previous['type'] if previous else self.option('Тип источника', list(SOURCE_NAMES.items()))
        if kind is None:
            return
        view = self.setup.view
        candidates = [base for base in view['bases'] if kind not in ('rac', 'sql') or base['mode'] == 'server']
        unconfirmed = None
        if not candidates:
            if kind in ('rac', 'sql'):
                self.say('Для этого подключения выберите серверную ИБ.')
                return
            if self.option('Расположение источника можно указать до уточнения ИБ.',
                           [('files', 'Продолжить без известной ИБ')]) is None:
                return
            unconfirmed = dict(UNKNOWN_INFOBASE, id=uuid4().hex)
            candidates = [unconfirmed]
        if len(candidates) == 1:
            bases = candidates
        else:
            chosen = self.choose_bases(candidates, multiple=kind != 'client')
            if not chosen:
                return
            bases = chosen
        source = dict(previous or dict(id='source-' + uuid4().hex, type=kind, path='', host='', settings={}))
        source['base_ids'] = [base['id'] for base in bases]
        settings = source['settings'] = dict(source['settings'])
        if kind in ('tj', 'jr'):
            if not self.journal_fields(source, settings):
                return
        elif kind == 'rac':
            shared = self.ras_defaults(source['base_ids']) if previous is None else None
            if shared:
                source['path'] = shared['address']
                settings.update(shared['settings'])
                if shared['credential_ref']:
                    settings['credential_ref'] = shared['credential_ref']
            source['path'] = self.ask('Адрес RAS с портом', source['path'], required=True)
            settings['executable'] = self.rac_executable(settings.get('executable', 'rac'))
            self.read_optional(settings, 'docker_container', 'Контейнер RAC, если используется')
        elif kind == 'sql':
            if not self.sql_fields(source, settings, bases):
                return
        elif kind == 'source':
            source['path'] = self.ask('Каталог исходников или Git', source['path'], required=True)
            layouts = [('catalog', 'Каталог выгрузки · найти src/cf'), ('git', 'Git'),
                       ('literal', 'Использовать указанную папку целиком')]
            layout = self.option('Тип исходников', layouts, settings.get('kind', 'catalog'))
            if layout is None:
                return
            if layout == 'catalog' and (not previous or previous['path'] != source['path'] or settings.get('kind') == 'git'):
                from .profile_files import select_source_folder

                selected = select_source_folder(source['path'])
                source['path'] = selected['path']
                if selected.get('message'):
                    self.say(selected['message'] + ' ' + source['path'])
            settings['kind'] = 'git' if layout == 'git' else 'catalog'
            if layout == 'git':
                settings['ref'] = self.ask('Ревизия Git', settings.get('ref', 'HEAD'))
            else:
                settings.pop('ref', None)
        elif kind == 'client':
            from .client_endpoint import SUPPORTED_BUILDS

            settings['port'] = self.number('Локальный порт подготовленного TestClient', settings.get('port'), 1, 65535)
            settings['python'] = self.ask('Абсолютный путь к Python с Testpilot', settings.get('python'), required=True)
            options = [('unknown', 'Уточнить при проверке'), *((build, build) for build in SUPPORTED_BUILDS)]
            build = self.option('Сборка тонкого клиента', options, settings.get('platform_build', 'unknown'))
            if build is None:
                return
            if build == 'unknown':
                settings.pop('platform_build', None)
            else:
                settings['platform_build'] = build
        elif kind == 'apdex':
            source['path'] = self.ask('Путь к JSON с нормализованными замерами', source['path'], required=True)
            self.read_optional(settings, 'operation', 'Название операции, если известно')
            self.read_optional(settings, 'methodology_revision', 'Ревизия методики, если известна')
            target = self.ask('Согласованное целевое время в секундах, если известно', settings.get('target_seconds'))
            if target:
                try:
                    settings['target_seconds'] = float(target.replace(',', '.'))
                except ValueError:
                    raise InputError('Введите целевое время числом секунд.') from None
        elif kind == 'os':
            transport = self.option('Способ доступа к метрикам', [('local','Локально'), ('ssh','SSH'), ('winrm','WinRM')],
                                    settings.get('transport', 'local'))
            if transport is None:
                return
            if transport != settings.get('transport', 'local'):
                for key in COMMON['os']:
                    settings.pop(key, None)
                source['host'] = ''
            settings['transport'] = transport
            if transport != 'local':
                source['host'] = self.ask('Узел', source['host'], required=True)
                settings['port'] = self.number('Порт', settings.get('port', 22 if transport == 'ssh' else 5985), 1, 65535)
            else:
                source['host'] = ''
            settings['duration_seconds'] = self.number('Длительность (секунды)', settings.get('duration_seconds', 300), 1, 1800)
            settings['interval_seconds'] = self.number('Шаг (секунды)', settings.get('interval_seconds', 1), 1, 60)
        if unconfirmed:
            view['bases'].append(unconfirmed)
            view['sources'].append(source)
            self.setup.compose(view)
        elif previous:
            if not self.update_source(source, previous):
                return
        else:
            binding = ras_connection(self.setup.draft, source['path'], settings) if kind == 'rac' else None
            self.setup.put_source(source, connection_bindings={source['id']: binding} if binding else None)
        self.checks.clear()
        self.check_results.clear()

    def ras_defaults(self, base_ids):
        connections = {row['base_id']: row['connection'] for row in scoped_ras(self.setup.draft)}
        configured = [connections[bid] for bid in base_ids if bid in connections]
        if len(configured) == len(base_ids) and len({row['id'] for row in configured}) == 1:
            return configured[0]
        return None

    def read_optional(self, settings, key, label):
        answer = self.ask(label, settings.get(key))
        if answer:
            settings[key] = answer

    def journal_fields(self, source, settings):
        choice = self.option('Расположение журнала', [('local','Файл или папка, включая общую папку Windows'), ('sftp','SFTP')],
                             settings.get('transport', 'local'))
        if choice is None:
            return False
        if choice == 'sftp':
            settings['transport'] = choice
            source['host'] = self.ask('SSH-адрес узла', source['host'], required=True)
            settings['port'] = self.number('Порт SSH', settings.get('port', 22), 1, 65535)
            settings['known_hosts_file'] = self.ask('Локальный файл known_hosts', settings.get('known_hosts_file'), required=True)
            self.read_optional(settings, 'identity_file', 'Ссылка на файл ключа, если нужен')
        else:
            source['host'] = ''
            for key in ('transport', *profile_ssh.JOURNAL_KEYS):
                settings.pop(key, None)
        if choice == 'local' and source['type'] == 'jr':
            from .profile_files import select_journal_folder

            base_id = source['base_ids'][0] if len(source['base_ids']) == 1 else None
            previous = source['path']
            while True:
                selected = self.ask('Папка 1Cv8Log, папка снимка или srvinfo', previous, required=True)
                decision = select_journal_folder(selected, self.setup.draft, base_id)
                if decision['status'] != 'choose_folder':
                    source['path'] = decision['path']
                    if decision['status'] == 'suggested':
                        self.say(decision['message'])
                        self.say(source['path'])
                    break
                self.say(decision['message'])
                previous = ''
        else:
            source['path'] = self.ask('Путь к журналу', source['path'], required=True)
        version = self.journal_version(source['type'], current=settings.get('platform_version'))
        if version:
            settings['platform_version'] = version
        else:
            settings.pop('platform_version', None)
        self.read_optional(settings, 'utc_offset', 'Смещение UTC журнала, если известно')
        return True

    def sql_fields(self, source, settings, bases):
        if not source['host']:
            base_ids = {base['id'] for base in bases}
            suggestions = [row for row in source_suggestions(self.setup.draft) if base_ids <= set(row['base_ids'])]
            if len(suggestions) == 1:
                suggested = suggestions[0]
                origins = {'reported_windows_com_info': 'COMConnector', 'reported_selected_ras_info': 'RAS'}
                origin = origins.get(suggested['basis'], 'для выбранных ИБ')
                self.say(f'Подставлены известные параметры {origin}. Проверьте адрес и порт.')
                source['host'] = suggested['host']
                settings.update(suggested['settings'])
        previous = settings.get('engine', 'sqlserver')
        engine = self.option('Тип СУБД', [('sqlserver', 'SQL Server'), ('postgresql', 'PostgreSQL')], previous)
        if engine is None:
            return False
        source['host'] = self.ask('Узел СУБД', source['host'], required=True)
        settings['engine'] = engine
        default_port = 1433 if engine == 'sqlserver' else 5432
        default = settings.get('port', default_port) if previous == engine else default_port
        settings['port'] = self.number('Порт', default, 1, 65535)
        names = settings.get('databases', {})
        settings['databases'] = {}
        for base in bases:
            name = self.ask(f"Имя БД СУБД для {base['name']}, если известно", names.get(base['id']))
            if name:
                settings['databases'][base['id']] = name
        self.read_optional(settings, 'user', 'Имя пользователя СУБД, если нужно')
        if engine == 'sqlserver' and not settings.get('docker_container'):
            candidates = discovery.sqlcmd_paths()
            for index, path in enumerate(candidates, 1):
                self.say(f'  {index}  {path}')
            prompt = 'SQLCMD · номер, путь или Enter' if candidates else 'Путь к SQL-клиенту, если нужен'
            answer = self.ask(prompt, settings.get('executable'))
            if candidates and answer.isdecimal():
                if len(answer) > 2 or not 1 <= int(answer) <= len(candidates):
                    raise InputError('Выберите номер одного из найденных SQLCMD или введите путь.')
                answer = candidates[int(answer) - 1]
            if answer:
                settings['executable'] = answer
        else:
            self.read_optional(settings, 'executable', 'Путь к SQL-клиенту, если нужен')
        return True

    def update_source(self, source, previous):
        kind, identifier = source['type'], source['id']
        cid = editor_context(self.setup.draft)['connection_bindings'].get(identifier)
        if kind == 'os' and previous['settings']['transport'] != source['settings']['transport']:
            self.setup.put_source(source, connection_bindings={identifier: None})
            return True
        if kind in COMMON:
            before = _connection_fields(previous)
            after = _connection_fields(source)
            if before != after:
                shared = self.option('Область правки подключения', [
                    ('one', 'Только выбранный источник'), ('all', 'Общее подключение и все его связи'),
                ], 'one')
                if shared is None:
                    return False
                if shared == 'all':
                    self.setup.put_source(source, connection_edits={cid: after})
                    return True
                self.setup.put_source(source, connection_bindings={identifier: None})
                return True
        if kind in ('tj', 'jr') and _journal_connection(previous) != _journal_connection(source):
            self.setup.put_source(source, connection_bindings={identifier: None})
        else:
            self.setup.put_source(source)
        return True

    def query_store_window(self):
        from .profile_sql import saved_query_window
        from .sqlserver_queries import normalize_window

        episode = saved_query_window(self.setup.case)
        if episode:
            self.say('  1  Время обращения · ' + episode['start'] + ' — ' + episode['end'])
        self.say('  5  Последние 5 минут     15  Последние 15 минут     60  Последний час')
        self.say('  0  Свои даты со смещением UTC')
        choice = self.ask('Период Query Store · номер или точное начало', '1' if episode else '5')
        if choice == '1' and episode:
            return episode
        if choice in ('5', '15', '60'):
            end = datetime.now(timezone.utc).replace(microsecond=0)
            start = end - timedelta(minutes=int(choice))
            return {'start': start.isoformat(), 'end': end.isoformat()}
        start = self.ask('Начало периода с часовым поясом', required=True) if choice == '0' else choice
        end = self.ask('Конец периода с часовым поясом', required=True)
        try:
            return normalize_window({'start': start, 'end': end})
        except InputError:
            raise InputError('Укажите две даты со смещением UTC. Окончание должно быть позже начала, период — до 31 дня.') from None

    def sql_choices(self, source, base_id, name):
        options = SQL_CHECKS[source['settings']['engine']]
        saved = self.setup.saved if not self.setup.changed else None
        rows = portal_source_status.read(self.setup.state, saved)
        checks = next((row.get('sql_checks') for row in rows
                       if row.get('source_id') == source['id'] and row.get('base_id') == base_id), None)
        last = {row.get('query'): row for row in checks if isinstance(row, dict)} if isinstance(checks, list) else {}
        self.say(f'СУБД · {name} · права на каждый вид данных проверяются отдельно')
        result = []
        for key, label in options:
            check = last.get(key)
            state = 'Не проверяли' if saved else 'Нет сохранённой проверки'
            if check:
                count = check.get('row_count')
                state = CHECK_REASONS.get(check.get('reason')) or CHECK_STATUS.get(check.get('status'), 'Не подтверждено')
                if check.get('status') == 'observed' and type(count) is int:
                    state = 'Нет записей в выборке' if count == 0 else f'Записей {count}'
                    if check.get('limited'):
                        state += '+'
                    if check.get('partial_visibility'):
                        state += ' · видимость ограничена или неизвестна'
                if key == 'query_store' and isinstance(check.get('window'), dict):
                    period = check['window']
                    state += f" · за период {period.get('start')} — {period.get('end')}"
                    if type(check.get('plan_id_count')) is int:
                        state += f" · идентификаторов планов {check['plan_id_count']} · полнота истории неизвестна"
                state += ' · ' + str(check.get('checked_ui_at', ''))
            result.append((key, f'{label} · {state}'))
        return result

    def archive_preview(self, archive):
        self.say(archive['title'])
        self.say(archive['note'])
        if not archive['members']:
            return
        self.say('Найдите файл по части имени. Для выхода введите 0.')
        picked = self.choose(archive['members'], lambda row: row['label'])
        if not picked:
            return
        member = picked[0]
        if not member['selection']:
            self.say('Этот файл нельзя проверить отдельно в выбранном источнике.')
            return
        if self.setup.changed:
            self.say('Сохраните подключение перед отправкой запроса.')
        self.say('Запрос для чата')
        self.say(archive['request'].replace('{members}', member['selection']))

    def select_journal_part(self):
        from .setup_profile import journal_chat_choices

        journals = [s for s in self.setup.view['sources'] if s['type'] == 'jr'
                    and s['settings'].get('transport') != 'sftp']
        if not journals:
            self.say('Сначала укажите папку журнала регистрации или готовый снимок LGD.')
            return
        selected = journals if len(journals) == 1 else self.choose(journals, _source_address)
        if not selected:
            return
        source = selected[0]
        self.say('Проверяю источник журнала регистрации…')
        result = check_source(self.setup.state, self.setup.draft, source['id'])
        for line in result.get('header_notes', []):
            self.say(line)
        if result.get('archive'):
            self.archive_preview(result['archive'])
            return
        handoff = result.get('journal_choice')
        if not handoff:
            self.say(CHECK_STATUS.get(result['status'], 'Не удалось определить доступные части журнала.'))
            if result.get('format') == 'jr_sequential':
                self.say('Сверьте имена файлов, смещение и версию платформы. Выбор части поддержан для Windows 8.3.27.2074.')
            return
        context = self.setup.case
        investigation = (context['investigation_id'], context['revision']) if context else None
        handoff = journal_chat_choices(self.setup.state, self.setup.saved, self.setup.view, source['id'], handoff,
                                       investigation=investigation)
        self.say(handoff['note'])
        parts = handoff['parts']
        if len(parts) == 1:
            self.say(parts[0]['label'])
        else:
            self.say('Начало части ЖР по имени файла. Можно искать по дате.')
            parts = self.choose(parts, lambda row: row['label'])
        if parts:
            if 'request' in parts[0]:
                self.say('Вставьте запрос целиком в чат с агентом.')
                self.say(parts[0]['request'])
            else:
                self.say('Сохраните источник и проверьте его снова, чтобы получить запрос для чата.')

    def source_action(self, action):
        view = self.setup.view
        names = {base['id']: base['name'] for base in view['bases']}

        def label(row):
            attached = ', '.join(names[bid] for bid in row['base_ids'])
            return f"{SOURCE_NAMES[row['type']]} · {_source_address(row)} · {attached}"

        sources = [source for source in view['sources'] if action != 'sql-check' or source['type'] == 'sql']
        rows = self.choose(sources, label)
        if not rows:
            return
        source = rows[0]
        if action == 'edit':
            self.edit_source(source)
        elif action == 'remove':
            self.setup.remove_source(source['id'])
            self.checks = {key: value for key, value in self.checks.items() if key[0] != source['id']}
            self.check_results = {key: value for key, value in self.check_results.items() if key[0] != source['id']}
        else:
            base_id = None
            if source['type'] == 'sql':
                linked = [base for base in view['bases'] if base['id'] in source['base_ids']]
                chosen = linked if len(linked) == 1 else self.choose_bases(linked)
                if not chosen:
                    return
                base_id = chosen[0]['id']
            query, window, probe_label = None, None, None
            if action == 'sql-check':
                options = self.sql_choices(source, base_id, names[base_id])
                query = self.option('Что проверить', options)
                if query is None:
                    return
                probe_label = dict(options)[query].split(' · ', 1)[0]
                if query == 'query_store':
                    window = self.query_store_window()
                    self.say('Период проверки: ' + window['start'] + ' — ' + window['end'])
            self.say('Проверяю выбранный источник…')
            key = (source['id'], base_id, query or 'capabilities', tuple(sorted(window.items())) if window else None)
            result = check_source(self.setup.state, self.setup.draft, source['id'], base_id=base_id,
                                  query=query, window=window, previous=self.check_results.get(key))
            self.check_results[key] = result
            journal_settings = result.get('journal_settings') or {}
            journal_status = journal_settings.get('status')
            if journal_status == 'suggested':
                self.setup.put_source(dict(source, settings=dict(source['settings'], **journal_settings['settings'])))
                self.say('Формат подставлен по заголовкам. Сохраните изменения.')
            elif journal_status == 'different':
                self.say('Распознанный формат отличается от выбранного. Сверьте путь журнала.')
                choice = self.option('Какой формат сохранить?', [
                    ('keep', 'Оставить указанный в профиле'),
                    ('detected', 'Использовать распознанный по заголовкам'),
                ], 'keep')
                if choice == 'detected':
                    settings = dict(source['settings'], **journal_settings['settings'])
                    settings.pop('placement', None)
                    self.setup.put_source(dict(source, settings=settings))
                    self.say('Формат изменён. Сохраните изменения.')
            elif journal_status == 'unsupported':
                self.say('Для указанной сборки распознанный формат пока не поддерживается.')
            if result.get('transport') == 'smb':
                self.say('Проверена общая папка Windows.')
            if source['type'] == 'sql' and self.setup.saved and not self.setup.changed:
                try:
                    stored = portal_source_status.record(self.setup.state, self.setup.saved, view, source['id'],
                                                         base_id, result, query=query, window=window)
                except (ValueError, OSError):
                    stored = False
                if not stored:
                    self.say('Не удалось сохранить итог проверки в карточке СУБД.')
            for message in result.get('comparison', {}).get('messages', ()):
                self.say(message)
            reason = result.get('reason')
            status = result.get('header_title') or CHECK_REASONS.get(reason) or CHECK_STATUS.get(result['status'], result['status'])
            self.checks[source['id'], base_id] = f'{probe_label} · {status}' if probe_label else status
            self.say(self.checks[source['id'], base_id])
            if reported := certificate_time(result.get('tls_certificate_time')):
                self.say('Время на компьютере по сообщению SQLCMD · ' + reported['client_time'])
                label = 'Конец срока действия' if 'not_after' in reported else 'Начало срока действия'
                self.say(label + ' по сообщению SQLCMD · ' + (reported.get('not_after') or reported['not_before']))
            for line in result.get('header_notes', []):
                self.say(line)
            if result.get('archive'):
                self.archive_preview(result['archive'])
            if result.get('journal_choice'):
                self.say('Чтобы получить запрос для чата по этому журналу, выберите пункт 19 или введите :часть.')
            if result.get('platform_build'):
                self.say('Сборка ' + result['platform_build'])
            if result['status'] == 'winrm_session_verified' and result.get('authentication'):
                self.say('Способ входа — ' + result['authentication'])
            if 'measurement_count' in result:
                self.say(f"Замеров {result['measurement_count']} · операций {result['operation_count']}")
            if capabilities := result.get('capabilities'):
                flag = {True: 'есть', False: 'нет', None: 'неизвестно'}
                if capabilities['engine'] == 'sqlserver':
                    self.say('Права на показатели сервера — ' + flag[capabilities['server_read']])
                    self.say('Права на показатели базы — ' + flag[capabilities['database_read']])
                    self.say('Состояние Query Store — ' + (capabilities['query_store'] or 'неизвестно'))
                else:
                    self.say('Видимость всех сеансов — ' + flag[capabilities['all_stats']])
                    self.say('Отслеживание активности — ' + flag[capabilities['tracks_activity']])
                    self.say('Накопительные счётчики — ' + flag[capabilities['tracks_counts']])
                    self.say('Представление pg_stat_statements — ' + flag[capabilities['statements_visible']])
            if observation := result.get('observation'):
                self.say(f"Получено записей {observation['row_count']}" if observation['row_count']
                         else 'В доступной выборке записей нет')
                if observation['rows_may_be_truncated']:
                    self.say('Достигнут лимит выборки.')
                if observation['visibility'] == 'permission_limited_or_unknown':
                    self.say('Видимость данных ограничена или неизвестна.')
                if observation['temporal_scope'] == 'cumulative_not_event_history':
                    self.say('Счётчики накоплены с момента последнего сброса.')
                if period := observation.get('window'):
                    self.say('Состояние Query Store — ' + (observation['query_store_state'] or 'неизвестно'))
                    self.say(f"Проверяемый период {period['start']} — {period['end']}")
                    self.say('Агрегаты пересекающихся интервалов. Покрытие периода неизвестно.')
                    self.say(f"Идентификаторов планов {observation['plan_id_count']}. Для текста планов нужен отдельный источник.")
            if reason and reason not in CHECK_REASONS:
                self.say(reason)

    def attach(self):
        kind = self.option('Готовый журнал', [('tj', 'Технологический журнал'), ('jr', 'Журнал регистрации')])
        if kind is None:
            return
        label = 'Путь к файлу ТЖ' if kind == 'tj' else 'Путь к каталогу LGF/LGP или файлу LGD'
        path = self.ask(label, required=True)
        settings = self.material_settings(kind, path)
        if settings is None:
            return
        self.say('Сохраняю выбранный журнал в материалах расследования…')
        result = self.setup.attach_journal(kind, path, settings)
        if result['attachment']:
            self.say(f"Добавлен материал {result['attachment']}.")
        else:
            self.say(f"Импорт: {result['attachment_status'] or result['status']}. Запуск: {result['run_id'] or 'не создан'}.")
            if result['stop_reason']:
                self.say(result['stop_reason'])

    def journal_version(self, kind, *, current=None, importing=False):
        builds = journal_builds(kind)
        self.say('Версия платформы, записавшей журнал')
        for index, build in enumerate(builds, 1):
            self.say(f'  {index}  {build}')
        self.say('  0  Сохранить путь, уточнить версию позже' if importing else '  0  Пока неизвестна')
        answer = self.ask('Номер или полная версия', current or '0')
        choices = {str(index): build for index, build in enumerate(builds, 1)}
        return choices.get(answer, '' if answer == '0' else answer)

    def defer_journal(self, kind, path, *, version=None):
        view = self.setup.view
        if any(source['type'] == kind and Path(source['path']) == Path(path)
               and source['settings'].get('transport', 'local') == 'local' for source in view['sources']):
            self.say('Этот путь уже есть в настройках. К импорту можно вернуться позже.')
            return
        unknown = next((base for base in view['bases'] if base['mode'] == 'unknown'
                        and not base['connection'] and base['name'] == UNKNOWN_INFOBASE['name']), None)
        choices = list(view['bases'])
        if unknown is None:
            unknown = dict(UNKNOWN_INFOBASE, id=uuid4().hex)
            choices.append(unknown)
        if len(choices) > 1:
            self.say('Выберите базу журнала или «ИБ пока неизвестна».')
            selected = self.choose_bases(choices)
            if not selected:
                return
        else:
            selected = [unknown]
        if selected[0] == unknown and unknown not in view['bases']:
            view['bases'].append(unknown)
        view['sources'].append(dict(id='source-' + uuid4().hex, type=kind, path=path, host='',
                                    base_ids=[selected[0]['id']], settings={'platform_version': version} if version else {}))
        self.setup.compose(view)
        self.say('Путь добавлен в настройки. Сохраните его в меню. К импорту можно вернуться позже.')

    def hourly_tj_settings(self, path, settings):
        from . import native_tj

        suggestion = native_tj.suggested_file_hour(path)
        if suggestion:
            self.say('По имени файла — ' + suggestion.strftime('%d.%m.%Y %H:00') + '. Сверьте час журнала.')
            self.say('  1  +03:00 (Москва)     2  +00:00 (UTC)')
            caption = 'Номер, другое смещение UTC или полный час со смещением. Enter — отложить импорт'
        else:
            caption = 'Час файла с датой и смещением UTC (например 2026-11-24T12:00:00+03:00), Enter — отложить импорт'
        while answer := self.ask(caption):
            hour = answer
            if suggestion:
                offset = {'1': '+03:00', '2': '+00:00', 'Z': '+00:00'}.get(answer, answer)
                if re.fullmatch(r'[+-][0-9]{2}:[0-9]{2}', offset):
                    hour = suggestion.isoformat() + offset
            declared = dict(settings, rotation_hours=1, file_hour=hour)
            try:
                native_tj.validate_profile(declared, path)
            except ValueError:
                self.say('Проверьте смещение UTC. Если в имени файла указаны дата и час, сверьте их с введёнными.')
                continue
            return declared
        return None

    def material_settings(self, kind, path):
        if kind == 'jr' and Path(path).suffix.lower() == '.lgd':
            if self.option('Для LGD выберите закрытую копию.', [('confirm', 'Добавить копию')]) == 'confirm':
                return dict(consistency='provided_snapshot')
            return None
        version = self.journal_version(kind, importing=True)
        if not version:
            self.defer_journal(kind, path)
            return None
        if version not in journal_builds(kind):
            if not re.fullmatch(r'\d{1,3}(?:\.\d{1,6}){3}', version):
                raise InputError('Введите номер из списка или полную версию, например 8.3.27.2074.')
            self.say(f'Для сборки {version} импорт этого формата пока недоступен.')
            self.defer_journal(kind, path, version=version)
            return None
        if kind == 'jr':
            settings = dict(platform_version=version)
            self.read_optional(settings, 'utc_offset', 'Смещение UTC журнала (например +03:00), Enter — если неизвестно')
            return settings
        if version == native_tj.WINDOWS_SERVER_VERSION:
            sample, = profile_files.inspect(dict(items=[dict(id='selected-tj', kind='tj', path=str(path))]))['items']
            if sample['status'] == 'header_seen' and sample['format'] == 'tj_json_iso':
                self.say('Распознан JSON ТЖ с полной датой.')
                stamp = native_tj.JSON_ISO
            elif sample['status'] == 'header_seen' and sample['format'] == 'tj_minute':
                self.say('Распознан почасовой текстовый ТЖ.')
                stamp = 'minute'
            elif sample['headers_checked']:
                stamp = self.option('Выберите формат ТЖ этой сборки.', [
                    ('minute', 'Почасовой текстовый ТЖ'),
                    (native_tj.JSON_ISO, 'JSON с полной датой'),
                ], 'minute')
            else:
                stamp = 'minute'
        else:
            stamp = self.option('Как выглядит начало записи ТЖ?', [
                ('minute', 'Минута и секунда (00:15.123456)'),
                ('iso', 'Полная дата (2026-11-24T12:15:10.123456)'),
                (native_tj.JSON_ISO, 'JSON с полной датой'),
            ])
        if stamp is None:
            return None
        settings = dict(platform_version=version, format=native_tj.JSON_FORMAT if stamp == native_tj.JSON_ISO else native_tj.FORMAT,
                        encoding='utf-8', placement='folders' if stamp == 'minute' else 'plain',
                        timestamp_format='minute' if stamp == 'minute' else 'iso')
        if stamp == 'minute':
            declared = self.hourly_tj_settings(path, settings)
            if declared:
                return declared
        else:
            offset = self.ask('Смещение UTC журнала (например +03:00), Enter — отложить импорт')
            if offset:
                settings['utc_offset'] = offset
                return settings
        self.defer_journal(kind, path, version=version)
        return None

    def save(self):
        if self.setup.changed and self.setup.saved is not None:
            impact = self.setup.impact()
            view = self.setup.view
            names = {base['id']: base['name'] for base in view['bases']}
            names.update({base['id']: base['name'] for base in effective_profile(self.setup.saved)['bases'] if base['id'] not in names})
            affected = [names[identity] for identity in impact['affected_base_ids'] if identity in names]
            if affected:
                self.say('Затронутые ИБ: ' + ', '.join(affected))
            if self.option('Сохранить изменения профиля?', [('save', 'Сохранить'), ('edit', 'Продолжить настройку')], 'edit') != 'save':
                return None
        return self.setup.save()

    def first_starter(self):
        self.say('Читаю стандартный список баз 1С…')
        found = discovery.inspect_default_starter()
        if found['status'] != 'available':
            self.say(found['message'])
            return None
        self.say('Выберите базу или участников обмена. Вставьте строку подключения для поиска или добавления базы. Введите 0 для ручной настройки.')
        try:
            self.say('Можно вставить путь к папке 1Cv8Log, файлу журнала или замеров вместо названия базы.')
            self.say('Введите :статьи для поиска в базе знаний или :данные, чтобы узнать, что может увидеть ИИ.')
            if not self.setup.case:
                self.say('Введите :ос, чтобы открыть сохранённые метрики ОС.')
            while True:
                chosen = self.choose(found['bases'], _base_name, multiple=True,
                                     search_alias=lambda row: row['connection'], allow_paste=True,
                                     registrations=found.get('registrations'))
                if isinstance(chosen, _AddressChoice):
                    return self.save_pasted_base(chosen.address)
                if not isinstance(chosen, _FileChoice):
                    break
                self.say('Указан путь «' + PureWindowsPath(chosen.path).name + '».')
                if result := self.select_pasted_file(*chosen):
                    return result
            if not chosen:
                return None
            result = self.setup.select_first_base(found, [base['id'] for base in chosen])
        except Back:
            return None
        except (InputError, OSError) as error:
            self.say(str(error))
            return None
        if result['status'] == 'saved':
            names = ', '.join(base['name'] for base in chosen)
            self.say(f'База «{names}» сохранена. Продолжите в исходном чате.' if len(chosen) == 1
                     else f'Сохранено баз: {len(chosen)}. {names}. Продолжите в исходном чате.')
        else:
            self.say('Прочитайте статус сохранённой ревизии в текущем чате перед повтором.')
        return result

    def select_pasted_file(self, path, kinds):
        options = [(kind, SOURCE_NAMES[kind]) for kind in kinds]
        if 'source' in kinds and PureWindowsPath(path).name.casefold() == 'configuration.xml':
            folder = _source_parent(path)
            if not folder:
                self.say('Укажите отдельную папку выгрузки 1С. Адрес не сохранён.')
                return None
            self.say('Папка исходников · ' + folder)
            path = folder
            kind = self.option('Сохранить путь к папке без чтения файлов?', options)
        elif 'jr' in kinds and PureWindowsPath(path).suffix.casefold() in JOURNAL_PARTS:
            # One LGF or LGP file does not describe the journal. Ask for the
            # whole directory explicitly, before composing any profile.
            folder = _source_parent(path)
            if not folder:
                self.say('Укажите отдельную папку 1Cv8Log с файлами LGF и LGP. Адрес не сохранён.')
                return None
            self.say('Для чтения нужны словарь LGF и части LGP в одной папке.')
            self.say('Папка журнала · ' + folder)
            path = folder
            kind = self.option('Сохранить путь ко всей папке без чтения файлов?',
                               [('jr', 'Сохранить папку журнала регистрации')])
        else:
            options.append(('file_base', 'Папка файловой базы 1С'))
            kind = self.option('Что находится по этому пути?', options)
        if kind is None:
            return None
        if kind == 'file_base':
            return self.save_pasted_base(path)
        base = dict(UNKNOWN_INFOBASE, id=uuid4().hex)
        settings = {'kind': 'catalog', 'match_status': 'unknown'} if kind == 'source' else {}
        source = dict(id='source-' + uuid4().hex, type=kind, path=path, host='', base_ids=[base['id']], settings=settings)
        self.setup.compose(dict(schema_version=1, name='Источники без базы', bases=[base], sources=[source]))
        outcome = self.setup.save()
        if outcome['status'] == 'saved':
            self.say(f'Источник «{SOURCE_NAMES[kind]}» сохранён. Адрес ИБ можно уточнить позже.')
        return outcome

    def pasted_base(self, address):
        try:
            base = discovery.manual_connection('unknown', address)
        except discovery.ManualBaseNameRequired:
            name = self.ask('Как назвать базу в списке', required=True)
            base = discovery.manual_connection('unknown', address, name)
        base['id'] = uuid4().hex
        return base

    def save_pasted_base(self, address):
        base = self.pasted_base(address)
        self.setup.compose(dict(schema_version=1, name=base['name'], bases=[base], sources=[]))
        outcome = self.setup.save()
        if outcome['status'] == 'saved':
            self.say(f"База «{base['name']}» сохранена.")
        return outcome

    def saved_postings(self, selection):
        from . import case_prompts, portal_observation
        from .terminal_journal import _duration

        self.reset_measurement_filters()
        files = selection is None
        if files and (self.setup.case or self.setup.changed or not self.setup.saved):
            self.say('Откройте самостоятельный мастер с сохранёнными настройками.')
            return
        state = self.setup.state
        groups = {}
        before = None

        clock = self.measurement_clock

        def caption(editions):
            if not editions:
                return 'Искать среди более ранних замеров'
            row = editions[0]
            milliseconds = row['duration_ms']
            rounded = int(milliseconds + 0.5)
            if rounded and not rounded % 60_000 and milliseconds < rounded:
                elapsed = f'чуть меньше {rounded // 60_000} мин'
            elif milliseconds and not rounded:
                elapsed = 'меньше 1 мс'
            else:
                elapsed = f"{rounded / 1000:.3f} с".replace('.', ',')
                if rounded >= 60_000:
                    elapsed = f"{_duration(rounded)} ({elapsed})"
            stamp = clock(row.get('event_at') or row.get('start_local'))
            count = f' · сохранений {len(editions)}' if len(editions) > 1 else ''
            return f"{row['title']} · {elapsed} · {stamp}{count}"

        empty_search = None
        while True:
            if files:
                page = portal_observation.saved_measurements(state, before, duration_mode='20')
                if before is None:
                    self.say('Замеры из файлов короче 20 минут · все доступные сохранения')
            else:
                page = portal_observation.for_saved_base(state, selection, before=before)
                scope = page['selected_base']
                if before is None:
                    empty_search = page.get('empty_posting_search')
                    self.say(f"Замеры БСП короче 20 минут · {scope['label']}")
            if page['unavailable']:
                self.say('Часть сохранённых замеров недоступна.')
            for row in page['rows']:
                if files:
                    key = row.get('file_row_key') if row.get('origin') == 'measurement_file' else None
                else:
                    key = row.get('episode_key') if (row.get('origin') == 'bsp_register'
                            and row.get('base_scope', {}).get('key') == scope['key']) else None
                if key and 0 <= row['duration_ms'] < DEFAULT_UNDER_MINUTES * 60_000:
                    groups.setdefault(key, []).append(row)
            before = page['before']
            if not groups and not before:
                self.say((empty_search or 'Подходящих замеров не найдено.') + ' Для нового запроса выберите пункт 11.')
                return
            choices = list(groups.values())
            if before:
                choices.append([])
            self.say('Выберите замер для разбора.')
            choice = self.choose(choices, caption, duration=lambda rows: rows[0]['duration_ms'] if rows else -1,
                                 elapsed_ms=lambda rows: rows[0]['duration_ms'],
                                 posting_key=lambda rows: rows[0].get('posting_operation', ''),
                                 displayed_day=lambda rows: clock(rows[0].get('event_at') or rows[0].get('start_local'))[:10])
            if not choice:
                return
            if choice[0]:
                editions = choice[0]
                break

        row = editions[0]
        if len(editions) > 1:
            first, options = {}, []
            same_destination = True
            for number, edition in enumerate(editions, 1):
                key = edition.get('handoff_key')
                valid = isinstance(key, str) and re.fullmatch(r'[a-f0-9]{64}', key)
                same = first.setdefault(key, number) if valid else number
                if same != 1 or not valid:
                    same_destination = False
                suffix = ' · последнее' if number == 1 else ''
                if same != number:
                    suffix = f' · ссылка как у №{same}'
                options.append((number, clock(edition['ended_at']) + suffix))
            if same_destination:
                self.say('Одна и та же ссылка во всех загруженных сохранениях. Выбрано последнее.')
            else:
                selected = self.option('Какое сохранение использовать', options, 1)
                if not selected:
                    return
                row = editions[selected - 1]
        if not files:
            case_prompts.resolve(state, selection)
        request = portal_observation.saved_measurement_request(state, dict(kind=row['kind'], reference=row['reference']))
        self.say('Вставьте запрос целиком в чат с агентом. После смены рабочего места откройте новый чат.')
        self.say(request['text'])

    def saved_os(self):
        from . import portal_observation

        state = self.setup.state
        rows, unavailable = portal_observation.saved_os_rows(state)
        if unavailable:
            self.say('Часть сохранённых замеров недоступна.')
        if not rows:
            self.say('Сохранённых метрик ОС и проверок часов нет.')
            return

        def caption(row):
            timestamp = row['measured_at'] or row['ended_at']
            prefix = 'Начало ' if row['measured_at'] else 'Сохранён '
            return f"{row['title']} · {prefix}{self.measurement_clock(timestamp)}"

        self.say('Метрики ОС и часы Windows')
        chosen = rows if len(rows) == 1 else self.choose(rows, caption)
        if not chosen:
            return
        row = chosen[0]
        reference = row['reference']
        if row['kind'] == portal_observation.CLOCK_KIND:
            clock = portal_observation.saved_clock_measurement(state, reference)
            self.say(clock['title'])
            self.say(clock['status'] + ' · ' + self.measurement_clock(clock['saved_at']))
            self.say(f"Отсчёты и точность · {clock['samples']} · {clock['precision_seconds']:g} с")
            self.say('Часы узла относительно компьютера · ' + (clock['difference'] or 'Диапазон неизвестен'))
            self.say('Смещение UTC по ответу узла · ' + (clock['reported_offset'] or 'Неизвестно'))
            self.say(clock['scope'])
            if self.option('Действия с замером ОС', [('prompt', 'Показать запрос для разбора')]) == 'prompt':
                request = portal_observation.saved_measurement_request(state, dict(kind=row['kind'], reference=reference))
                self.say('Вставьте запрос целиком в чат с агентом.')
                self.say(request['text'])
            return
        page = portal_observation.saved_os_measurement(state, reference)
        self.say(page['title'])
        self.say(' · '.join(value for value in (page['role'], page['scope']) if value))
        hostname = page['hostname']
        if hostname and hostname != page['node']:
            self.say('Имя в данных · ' + hostname)
        for key, label in (('started_at', 'Начало сбора'), ('finished_at', 'Окончание сбора')):
            self.say(f"{label} · " + (self.measurement_clock(page[key]) if page[key] else 'Нет отметки'))
        self.say(f"Шаг по плану · {page['interval_seconds']} с")
        coverage = 'Полное окно' if page['coverage'] == 'complete' else 'Частичное окно'
        self.say(f"{coverage} · {page['covered_plan_points']} из {page['expected_samples']} точек по плану")
        self.say(f"Записано отсчётов · {page['observed_samples']}")

        def reading(value, unit):
            return 'нет показаний' if value is None else format(value, '.9g').replace('.', ',') + ' ' + unit

        position = 0
        while True:
            objects = page['objects']
            if objects:
                selected = objects[position]
                self.say(selected['label'])
                for row in selected['readings']:
                    known = f"{row['known']} с показаниями"
                    unknown = f" · {row['unknown']} без показаний" if row['unknown'] else ''
                    absent = f" · {row['absent']} без счётчика" if row['absent'] else ''
                    mean, peak = reading(row['mean'], row['unit']), reading(row['maximum'], row['unit'])
                    self.say(f"  {row['label']} · среднее {mean} · максимум {peak} · {known}{unknown}{absent}")
            else:
                self.say('В замере нет счётчиков из поддерживаемого набора.')
            options = [('prompt', 'Показать запрос для разбора')]
            options.extend((index, obj['label']) for index, obj in enumerate(objects) if index != position)
            for key, label in (('previous_offset', 'Предыдущие объекты'), ('next_offset', 'Следующие объекты')):
                if page[key] is not None:
                    options.append((key, label))
            action = self.option('Действия с замером ОС', options)
            if action is None:
                return
            if action == 'prompt':
                request = portal_observation.saved_measurement_request(state, dict(kind='os_metrics', reference=reference))
                self.say('Вставьте запрос целиком в чат с агентом.')
                self.say(request['text'])
                return
            if type(action) is int:
                position = action
            else:
                page = portal_observation.saved_os_measurement(state, reference, offset=page[action])
                position = 0

    def case_day(self, label):
        value = self.ask(label + ' — сегодня, вчера, ГГГГ-ММ-ДД или Enter, если неизвестна')
        if value.casefold() in ('сегодня', 'вчера'):
            return (datetime.now().date() - timedelta(days=int(value.casefold() == 'вчера'))).isoformat()
        return value or None

    def add_exchange_peer(self, selected):
        """Create a separate named connection after reviewing both participants."""
        from . import case_prompts, profile_setup
        from .setup_profile import starter_edit

        if self.setup.case or self.setup.changed:
            return None
        state = self.setup.state
        primary = case_prompts.resolve(state, selected)[3]
        kind = self.option('Добавить вторую базу для обмена', [
            ('starter', 'Выбрать из списка 1С'), ('manual', 'Вставить строку подключения или путь к базе')])
        if not kind:
            return None
        target = profile_setup.inspect(state, connection_id='new')['selection']
        if kind == 'starter':
            found = discovery.inspect_default_starter()
            if found['status'] != 'available':
                self.say(found['message'])
                return None
            rows = [row for row in found['bases'] if case_prompts.distinct_pair(primary, row)]
            if not rows:
                self.say('В списке нет другой базы. Можно добавить её по адресу.')
                return None
            chosen = self.choose_bases(rows, registrations=found['registrations'])
            if not chosen:
                return None
            base = chosen[0]
            edit = starter_edit(found, base['id'])
        else:
            base = self.pasted_base(self.ask('Адрес второй базы', required=True))
            if not case_prompts.distinct_pair(primary, base):
                self.say('Для обмена нужны две разные базы. Подключение не добавлено.')
                return None
            edit = dict(view=dict(schema_version=1, name=base['name'], bases=[base], sources=[]))
        plan = profile_setup.preview(state, dict(selection=target, edit=edit))
        self.say('Выбрана база «' + _base_name(primary) + '».')
        if not self.option('Добавить отдельное подключение «' + _base_name(base) + '»?', [('save','Добавить для обмена')]):
            return None
        case_prompts.resolve(state, selected)
        saved = profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
        candidates = case_prompts.participants(state, selected)
        for row in candidates:
            ref = row['selection']['reference']
            if (ref and row['selection']['base_id'] == base['id']
                    and all(ref[key] == saved[key] for key in ('space_id', 'executor', 'connection_id',
                                                               'profile_revision', 'profile_sha256'))):
                self.say('Подключение добавлено. Текущая база сохранена.')
                return row['selection']
        self.say('Подключение добавлено. Состав пары изменился, выберите базы заново.')
        return None

    def repair_exchange_pair(self, pair):
        """Review and save both addresses together against the selected revision."""
        from . import case_prompts, profile_setup, profiles

        state = self.setup.state
        reference = pair[0]['reference']
        if self.setup.case or pair[1]['reference'] != reference:
            raise InputError('Уточните адреса в исходном подключении.')
        inspected = profile_setup.inspect(state, connection_id=reference['connection_id'] if reference else None)
        for selection in pair:
            profile, _, _, _ = case_prompts.resolve(state, selection)
            if inspected['selection']['profile_revision'] != profile['revision']:
                raise InputError('Подключение изменилось. Выберите его заново.')
        editor = inspected['editor']
        view = editor['view']
        bases = view['bases']
        if len(bases) != 2 or {base['id'] for base in bases} != {item['base_id'] for item in pair}:
            raise InputError('Состав пары изменился. Выберите базы заново.')
        for base in bases:
            if not case_prompts.needs_file_path(base):
                continue
            self.say('Файловая база · ' + _base_name(base))
            path = self.ask('Полный путь к папке с 1Cv8.1CD (Enter — отменить)')
            if not path or path == '0':
                return None
            parsed = discovery.manual_connection('file', path, base['name'])
            folder = parsed['connection']
            if (parsed['mode'] != 'file' or case_prompts.needs_file_path(parsed)
                    or not (PureWindowsPath(folder).is_absolute() or folder.startswith('/'))):
                raise InputError('Укажите полный путь к папке файловой базы.')
            base['connection'] = folder
        if not case_prompts.distinct_pair(*bases):
            raise InputError('Для обмена нужны две разные базы. Адреса не сохранены.')
        change = dict(view=view, draft_profile=editor['profile'])
        proposal = profile_setup.preview(state, dict(selection=inspected['selection'], edit=change))
        self.say('Проверьте обе стороны обмена перед сохранением.')
        for base in bases:
            self.say('  ' + _base_name(base))
        if proposal['invalidated_claims']:
            self.say('После изменения адресов потребуется заново проверить связанные источники.')
        if not self.option('Сохранить изменения подключения?', [('save', 'Сохранить и подготовить запрос')]):
            return None
        saved = profile_setup.apply(state, proposal['plan'], expected_sha256=proposal['plan_sha256'])
        revision = saved['profile_revision']
        if reference:
            reference = {key: saved[key] for key in reference}
        else:
            self.setup.saved = self.setup.draft = profiles.load_profile(state, revision=revision)
        self.say('Адреса сохранены. Версия подключения ' + str(revision) + '.')
        return tuple(dict(item, profile_revision=revision, reference=reference) for item in pair)

    def prepare_case_request(self, *, history=False):
        from . import bsp_posting, case_prompts, portal_observation, profile_catalogue

        setup = self.setup
        if not setup.saved or setup.changed:
            self.say('Сначала сохраните настройки подключения.')
            return
        identifier = setup.case['investigation_id'] if setup.case else None
        if history and identifier:
            self.say('Откройте самостоятельный мастер, чтобы выбрать сохранённый замер.')
            return
        ready_ids = {row['id'] for row, target in zip(setup.saved['bases'], bsp_posting.targets(setup.saved))
                     if target} if history else set()
        files = []
        def offer_files(profile, reference):
            for source in effective_profile(profile)['sources']:
                if source['type'] != 'apdex' or not source['base_ids']:
                    continue
                target = dict(profile_revision=profile['revision'], reference=reference, base_id=source['base_ids'][0])
                files.append(dict(file=source['path'], group=profile['name'],
                                  selection=dict(source_id=source['id'], selection=target)))

        if not history:
            offer_files(setup.saved, None)
        pair_ids = {None} if len(setup.view['bases']) == 2 else set()
        options = [dict(base=row, group=setup.saved['name'], selection=dict(
            profile_revision=setup.saved['revision'], reference=None, base_id=row['id']))
            for row in setup.view['bases'] if row.get('connection') and (not history or row['id'] in ready_ids)]
        if not identifier:
            for entry in profile_catalogue.listing(setup.state, for_portal=history)['connections']:
                reference = entry['reference']
                if not history and 'apdex' in entry['source_types']:
                    offer_files(profile_catalogue.resolve(setup.state, reference), reference)
                if len(entry['bases']) == 2:
                    pair_ids.add(reference['connection_id'])
                for row in entry['bases']:
                    if row.get('connection') and (not history or row['id'] in entry['posting_base_ids']):
                        options.append(dict(group=entry['name'], base=row, selection=dict(
                            profile_revision=reference['profile_revision'], reference=reference, base_id=row['id'])))

        if not history:
            by_profile = {}
            for item in options:
                ref = item['selection']['reference']
                by_profile.setdefault(ref['connection_id'] if ref else None, []).append(item)
            for key, pair in by_profile.items():
                if key not in pair_ids or len(pair) != 2:
                    continue
                members = tuple(row['selection'] for row in pair)
                if case_prompts.distinct_pair(pair[0]['base'], pair[1]['base']):
                    options.append(dict(pair=pair, selection=members))
                elif not identifier and any(case_prompts.needs_file_path(row['base']) for row in pair):
                    options.append(dict(pair=pair, selection=dict(repair_pair=members)))

        options.extend(files)
        def label(item):
            if 'file' in item:
                version = item['selection']['selection']['profile_revision']
                return f"Файл замеров · {item['group']} · {item['file']} · версия {version}"
            if 'pair' in item:
                first, second = item['pair']
                title = 'Уточнить адреса для обмена' if isinstance(item['selection'], dict) else 'Обмен между базами'
                return f"{title} · {label(first)} и {label(second)}"
            group = _group_name(item['group'], [item['base']])
            prefix = group + ' · ' if group != _display_name(item['base']) else ''
            return f"{prefix}{_base_name(item['base'])} · версия {item['selection']['profile_revision']}"

        def pick(entries):
            if len(entries) == 1:
                self.say(label(entries[0]))
                return entries[0]['selection']
            selected = self.choose(entries, label)
            return selected[0]['selection'] if selected else None

        if history and not options:
            self.say('Сначала выберите «Настроить ИБ» и найдите базу на сервере для замеров проведения.')
            return
        selected = pick(options)
        if not selected:
            return
        if history:
            return self.saved_postings(selected)
        if isinstance(selected, dict) and 'repair_pair' in selected:
            selected = self.repair_exchange_pair(selected['repair_pair'])
            if not selected:
                return
        if isinstance(selected, dict) and 'source_id' in selected:
            result = case_prompts.file_request(setup.state, selected, identifier)
            if result.get('review_notice'):
                self.say(result['review_notice'])
            self.say('Вставьте запрос целиком в чат с агентом. После смены рабочего места откройте новый чат.')
            self.say(result['text'])
            return
        if isinstance(selected, tuple):
            self.say('Статья в базе знаний · PLAYBOOK-EXCHANGE-TWO-BASES')
            day = self.case_day('Дата сбоя')
            result = case_prompts.prepare(setup.state, dict(topic='exchange', selection=selected[0],
                                                           peer=selected[1], day=day), identifier)
            self.say('Вставьте запрос целиком в чат с агентом. После смены рабочего места откройте новый чат.')
            self.say(result['text'])
            return
        profile, _, position, base = case_prompts.resolve(setup.state, selected, identifier)
        ready = bsp_posting.targets(profile)[position] is not None
        if base['mode'] == 'server' and not ready:
            self.say('Для замеров проведения выберите «Настроить ИБ», затем «Найти выбранную базу на сервере для замеров проведения».')
        choices = [(t['key'], t['title'] + (' · по примеру каждого вида' if t['key'] == 'posting' else ''))
                   for t in case_prompts.topics() if ready or t['key'] != 'posting']
        if ready:
            # Keep the existing seventh shortcut when more topics follow.
            choices.insert(6, ('posting_all', 'Проведение заказов и реализаций · все проведения из выборки в «Замеры»'))
        topic = self.option('Что проверить', choices)
        save_all = topic == 'posting_all'
        if save_all:
            topic = 'posting'
        if not topic:
            return
        guide = {'posting':'PLAYBOOK-SLOW-DOCUMENT-POSTING', 'exchange':'PLAYBOOK-EXCHANGE-TWO-BASES',
                 'item':'PLAYBOOK-SLOW-FORM', 'month':'PLAYBOOK-ERP-MONTH-CLOSE',
                 'access':'PLAYBOOK-ERP-ACCESS-UPDATE', 'locks':'KB-TJ-TLOCK'}.get(topic)
        if guide:
            self.say('Статья в базе знаний · ' + guide)
        if topic == 'posting':
            period = self.option('Период поиска', [('1','Сегодня'), ('7','За 7 дней'), ('21','За 3 недели'),
                                                    ('31','За 31 день'), ('date','Выбрать дату'), ('yesterday','Вчера')], '21')
            if not period:
                return
            query = dict(selected, days=1 if period in ('date', 'yesterday') else int(period))
            if save_all:
                query['save_all'] = True
            if period == 'yesterday':
                query['through_day'] = (datetime.now().date() - timedelta(days=1)).isoformat()
            elif period == 'date':
                query['through_day'] = self.ask('Дата записи в БСП, ГГГГ-ММ-ДД', required=True)
            result = portal_observation.posting_request(setup.state, query, identifier)
        else:
            peer = None
            if topic == 'exchange':
                if case_prompts.needs_file_path(base):
                    self.say('Для обмена нужен полный путь к выбранной файловой базе.')
                    if any('repair_pair' in row['selection'] and selected in row['selection']['repair_pair']
                           for row in options if isinstance(row['selection'], dict)):
                        self.say('В пункте 11 выберите «Уточнить адреса для обмена», чтобы сразу проверить обе базы.')
                    self.say('Для изменения одной базы выберите «Настроить ИБ» и «Изменить выбранную ИБ».')
                    return
                choices = case_prompts.participants(setup.state, selected, identifier)
                if not choices and any(case_prompts.needs_file_path(other) for other in effective_profile(profile)['bases']):
                    self.say('У другой файловой базы в этом подключении неполный путь. Для работы с ней укажите её папку в параметрах базы.')
                if choices:
                    self.say('Вторая база обмена')
                    peer = pick(choices)
                elif identifier:
                    self.say('Сначала добавьте вторую базу в это обращение.')
                    return
                else:
                    peer = self.add_exchange_peer(selected)
                if not peer:
                    return
            day = self.case_day('Дата эпизода')
            while True:
                try:
                    result = case_prompts.prepare(setup.state, dict(topic=topic, selection=selected,
                                                                   peer=peer, day=day), identifier)
                    break
                except case_prompts.PeerChanged as error:
                    self.say(str(error))
                    choices = case_prompts.participants(setup.state, selected, identifier)
                    if not choices:
                        self.say('Вторая база недоступна. Выберите участников обмена заново.')
                        return
                    reviewed = self.choose(choices, label)
                    if not reviewed:
                        return
                    peer = reviewed[0]['selection']
        if result.get('review_notice'):
            self.say(result['review_notice'])
        self.say('Вставьте запрос целиком в чат с агентом. После смены рабочего места откройте новый чат.')
        self.say(result['text'])

    def change_workspace(self):
        from . import state_location

        current = state_location.workspace_status(self.setup.state)
        if not current['available']:
            raise InputError('Рабочее место изменилось. Повторно откройте мастер.')
        options = []
        if current['can_return']:
            options.append(('previous', 'Вернуться в предыдущее место'))
        for row in current['saved']:
            time = datetime.fromisoformat(row['created_at']).astimezone()
            options.append((row['key'], f'Открыть место от {time:%d.%m.%Y, %H:%M:%S}'))
        options.append(('new', 'Создать пустое рабочее место'))
        choice = self.option('Рабочие места. У каждого свои базы, настройки и замеры.', options)
        if not choice:
            return None
        action = choice if choice in ('new', 'previous') else 'open'
        selection = state_location.switch_workspace(self.setup.state, action, expected_revision=current['revision'],
                                                    key=choice if action == 'open' else None)
        self.say('Рабочее место выбрано. Для него запустите мастер заново и откройте новый чат с агентом.')
        return self.setup.result('closed', workspace_revision=selection['revision'], unsaved_changes=False)

    def show_model_context(self):
        from .gui_storage import model_context

        case = self.setup.case
        data = model_context(self.setup.state, case['investigation_id'] if case else None)
        self.say('Данные для ИИ')
        self.say(data['scope_label'])
        if self.setup.changed:
            self.say('Несохранённые изменения в этот обзор не входят.')
        self.say(data['message'])
        if data['limit']:
            self.say(data['limit'])
        for item in data['categories']:
            self.say(f"  {item['title']} · {item['description']}")
        if data['credential_references']:
            self.say('Ссылки на способы доступа доступны в портале в разделе «Данные для ИИ и хранение».')

    def run(self, *, manage_workspaces=False):
        actions = {
            '1': self.attach,
            '2': self.edit_source,
            '3': self.edit_bases,
            '4': lambda: self.source_action('check'),
            '5': lambda: self.source_action('edit'),
            '6': lambda: self.source_action('remove'),
            '7': self.rename,
            '10': lambda: self.source_action('sql-check'),
            '11': self.prepare_case_request,
            '12': lambda: self.prepare_case_request(history=True),
            '13': lambda: self.saved_postings(None),
        }
        from . import portal_handoff
        self.say('Рабочее место · ' + portal_handoff.label(self.setup.state))
        self.say('Введите :назад в любом поле, чтобы вернуться в меню.')
        last_topic = None
        while True:
            self.show()
            view = self.setup.view
            first_base = self.setup.saved is None and not self.setup.changed and not view['bases']
            if first_base:
                self.say('Опишите проблему в 1С для поиска статей. Например, «долго открывается документ».')
                self.say('Для настройки вставьте строку подключения без пароля или полный путь к папке базы либо файлу.')
            self.say('  1  Добавить готовый журнал в расследование')
            self.say('  2  Добавить источник в профиль')
            self.say('  3  Настроить ИБ')
            if view['sources']:
                self.say('  4  Проверить источник')
                self.say('  5  Изменить источник')
                self.say('  6  Убрать источник из профиля')
            if view['bases']:
                self.say('  7  Название профиля')
            if view['bases'] or self.setup.materials:
                self.say('  8  Сохранить и завершить')
            if self.setup.changed:
                self.say('  9  Сохранить черновик и выйти')
            if any(source['type'] == 'sql' for source in view['sources']):
                self.say('  10 Проверки СУБД · соединение, активность, блокировки и статистика')
            if first_base and last_topic:
                self.say('  11 Подготовить вопрос для чата по этой проблеме')
            if self.setup.saved and not self.setup.changed:
                self.say('  11 Подготовить запрос для чата')
                if not self.setup.case:
                    self.say('  12 Открыть замеры БСП выбранной базы')
                    self.say('  13 Открыть замеры из файлов')
            can_switch = manage_workspaces and not (self.setup.case or self.setup.changed or self.setup.materials)
            if can_switch:
                self.say('  14 Сменить рабочее место')
            can_read_measurements = not (self.setup.case or self.setup.changed or self.setup.materials)
            if can_read_measurements:
                self.say('  15 Открыть замеры журнала регистрации')
            recent = self.recent_draft()
            if recent:
                self.say('  16 Продолжить последний черновик настройки')
            self.say('  17 Что может увидеть ИИ')
            self.say('  18 База знаний')
            if any(s['type'] == 'jr' and s['settings'].get('transport') != 'sftp' for s in self.setup.view['sources']):
                self.say('  19 Проверить журнал регистрации и подготовить запрос для чата')
            if can_read_measurements:
                self.say('  20 Открыть замеры клиента 1С · Testpilot и ручные замеры')
                self.say('  21 Открыть метрики ОС и часы Windows')
            self.say('  0  Выйти')
            try:
                action = self.ask('Проблема, адрес базы, путь или номер действия' if first_base else 'Действие')
                if action.casefold() in ('21', ':ос') and can_read_measurements:
                    self.saved_os()
                    continue
                if action.casefold() in ('20', ':клиент') and can_read_measurements:
                    from . import terminal_client
                    terminal_client.show(self)
                    continue
                if action.casefold() in ('19', ':часть'):
                    self.select_journal_part()
                    continue
                if action.casefold() in ('18', ':статьи'):
                    from .terminal_library import browse
                    browse(self)
                    continue
                if action.casefold() in ('17', ':данные'):
                    self.show_model_context()
                    continue
                if recent and action.casefold() in ('16', ':черновик'):
                    self.continue_draft(recent)
                    last_topic = None
                    continue
                previous_topic, last_topic = last_topic, None
                if first_base:
                    if action == '11' and previous_topic and not self.setup.case and not self.setup.materials:
                        self.show_topic_request(previous_topic)
                        continue
                    path = action.strip('"')
                    if re.match(r'(?i)^(File|Srvr|Ref|WS)\s*=', action):
                        return self.save_pasted_base(action)
                    if PureWindowsPath(path).is_absolute() or path.startswith('/'):
                        if file_choice := _pasted_source(action):
                            if result := self.select_pasted_file(*file_choice):
                                return result
                            continue
                        return self.save_pasted_base(action)
                    phrase = _symptom_words(action)
                    if _article_phrase(phrase):
                        self.show_related_articles(phrase, from_menu=True)
                        if not self.setup.case and not self.setup.materials:
                            last_topic = phrase
                        continue
                if action == '0':
                    if self.setup.changed and self.option('Есть несохранённые настройки.', [
                        ('stay', 'Продолжить настройку'), ('leave', 'Выйти без сохранения профиля'),
                    ], 'stay') != 'leave':
                        continue
                    return self.setup.result('closed', unsaved_changes=self.setup.changed)
                if action == '8':
                    if result := self.save():
                        return result
                elif action == '9':
                    result = self.setup.save_draft()
                    if result.get('menu_updated') is False:
                        self.say('Черновик сохранён, но обновить меню не удалось. Для продолжения сохраните команду ниже.')
                    else:
                        self.say('Черновик сохранён. При следующем запуске мастера введите :черновик или выберите пункт 16.')
                    self.say(f"Продолжение черновика: python techexpert.py init --cli --resume {result['draft_id']}")
                    return result
                elif action == '15' and can_read_measurements:
                    from . import terminal_journal
                    terminal_journal.show(self)
                elif action == '14' and can_switch:
                    if result := self.change_workspace():
                        return result
                elif action in actions:
                    actions[action]()
                elif first_base and re.search('[а-яё]', action, re.I):
                    if len(phrase) > 160 or len(phrase.split()) > 16:
                        self.say('Сократите вопрос до 16 слов и 160 знаков. Укажите действие и что произошло.')
                    else:
                        self.say('Опишите проблему по-русски без адресов, имён пользователей и паролей. '
                                 'Например, «Долго проводится заказ». Для подключения выберите добавление базы.')
                else:
                    self.say('Выберите номер действия.')
            except Back:
                continue
            except (InputError, OSError) as error:
                self.say(str(error))

    def rename(self):
        view = self.setup.view
        if not view['bases']:
            self.say('Название профиля можно задать после выбора ИБ.')
            return
        view['name'] = self.ask('Название профиля', view['name'], required=True)
        self.setup.compose(view)


def _journal_connection(source):
    settings = source['settings']
    return source['host'], tuple(settings.get(key) for key in ('transport', *sorted(profile_ssh.JOURNAL_KEYS)))


def _connection_fields(source):
    settings = source['settings']
    return dict(address=source['path'] if source['type'] == 'rac' else source['host'],
                settings={key: settings[key] for key in COMMON[source['type']] if key in settings},
                credential_ref=settings.get('credential_ref', ''))


def run_setup(state, *, investigation_id=None, resume_id=None, entrypoint_sha256=None, stdin=None, output=None,
              manage_workspaces=False):
    from .readiness import check

    output = output if output is not None else sys.stderr
    stdin = stdin if stdin is not None else sys.stdin
    print('Проверяю комплект и хранилище…', file=output, flush=True)
    setup = SetupProfile.resume(state, resume_id, investigation_id=investigation_id) if resume_id else None
    if setup is not None:
        investigation_id = setup.case['investigation_id'] if setup.case else None
    readiness = check(state, investigation_id=investigation_id, entrypoint_sha256=entrypoint_sha256)
    if readiness['status'] in ('blocked', 'state_storage_blocked'):
        return dict(status=readiness['status'], readiness=readiness)
    setup = setup if setup is not None else SetupProfile(state, investigation_id)
    terminal = TerminalSetup(setup, stdin, output)
    try:
        if resume_id is None and setup.saved is None:
            if result := terminal.first_starter():
                return result
        return terminal.run(manage_workspaces=manage_workspaces and not (resume_id or investigation_id or entrypoint_sha256))
    except EOFError:
        return setup.result('closed', unsaved_changes=setup.changed)
    except KeyboardInterrupt:
        return setup.result('cancelled', unsaved_changes=setup.changed)
