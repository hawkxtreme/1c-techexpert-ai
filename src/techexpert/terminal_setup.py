"""Interactive source setup using the existing profile and investigation services."""

from pathlib import Path
import re
import sys
from uuid import uuid4

from . import discovery, profile_ssh
from .inputs import InputError
from .native_tj import PLATFORM_VERSION
from .profile_resources import COMMON, editor_context, effective_profile
from .registrations import candidate_matches, source_suggestions
from .setup_profile import UNKNOWN_INFOBASE, SetupProfile, check_source, ras_connection, scoped_ras


SOURCE_NAMES = {
    'tj': 'Технологический журнал',
    'jr': 'Журнал регистрации',
    'source': 'Исходники 1С',
    'rac': 'Кластер 1С · RAS',
    'sql': 'СУБД',
    'os': 'Метрики узла',
    'client': 'Клиентский сеанс 1С · Testpilot',
    'apdex': 'Готовые измерения APDEX',
}
CHECK_STATUS = {
    'header_seen': 'Заголовок прочитан',
    'recognized': 'Формат распознан',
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
                  ('query_store', 'Статистика Query Store за период')],
    'postgresql': [('activity', 'Текущая активность и ожидания'), ('locks', 'Блокировки'),
                   ('database_stats', 'Счётчики базы'), ('statements', 'Накопленная статистика запросов')],
}
CHECK_REASONS = {
    'connection_unavailable': 'Не удалось подключиться к СУБД по указанному адресу и порту',
    'authentication_refused': 'Сервер отклонил вход с указанной учётной записью',
    'permission_denied': 'Учётной записи не хватает прав для этой проверки',
    'statements_unavailable': 'Представление статистики запросов PostgreSQL недоступно',
    'tls_certificate_name_mismatch': 'Имя SQL-сервера расходится с сертификатом TLS. Укажите DNS-имя из сертификата СУБД.',
}


def _base_name(base):
    address = base['connection']
    return f"{base['name']} · {address}" if address else base['name']


def _source_address(source):
    if source['type'] == 'client':
        return '127.0.0.1:' + str(source['settings']['port'])
    return ' · '.join(part for part in (source['host'], source['path']) if part) or 'локальный узел'


class Back(Exception):
    """Return to the setup menu without applying the current form."""


class TerminalSetup:
    def __init__(self, setup, stdin, output):
        self.setup = setup
        self.stdin = stdin
        self.output = output
        self.checks = {}
        self.check_results = {}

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

    def choose(self, rows, label, *, multiple=False):
        if not rows:
            self.say('Список пуст.')
            return []
        query, page, size = '', 0, 10
        while True:
            matches = [row for row in rows if all(word in label(row).casefold() for word in query.split())]
            start, end = page * size, (page + 1) * size
            shown = matches[start:end]
            self.say(f'Найдено {len(matches)} из {len(rows)}.')
            for index, row in enumerate(shown, 1):
                self.say(f'  {index}  {label(row)}')
            if len(matches) > size:
                self.say('  >  Следующая страница    <  Предыдущая страница')
            hint = 'Номера через запятую, текст поиска или 0' if multiple else 'Номер, текст поиска или 0'
            value = self.ask(hint)
            if value == '0':
                return []
            if value in ('>', '<'):
                page = max(0, min(max(0, (len(matches) - 1) // size), page + (1 if value == '>' else -1)))
                continue
            if re.fullmatch(r'[0-9]{1,3}(?:\s*,\s*[0-9]{1,3})*', value):
                indices = list(dict.fromkeys(int(part.strip()) for part in value.split(',')))
                if (not multiple and len(indices) != 1) or any(not 1 <= i <= len(shown) for i in indices):
                    self.say('Выберите номер из показанных строк.')
                    continue
                return [shown[i - 1] for i in indices]
            query, page = value.casefold(), 0

    def show(self):
        view = self.setup.view
        self.say()
        revision = self.setup.saved['revision'] if self.setup.saved else 'новый'
        draft = ' · есть правки' if self.setup.changed else ''
        self.say(f"{view['name']} · профиль {revision}{draft}")
        if self.setup.case:
            case = self.setup.case
            self.say(f"Расследование {case['investigation_id']} · ревизия {case['revision']} · материалов {len(case['attachments'])}")
        names = {base['id']: base['name'] for base in view['bases']}
        self.say('ИБ: ' + (', '.join(names.values()) or 'пока не указаны'))
        for source in view['sources']:
            identity = source['id']
            label = SOURCE_NAMES[source['type']]
            associated = ', '.join(names[bid] for bid in source['base_ids'])
            status = self.checks.get((identity, None), 'Настроен')
            self.say(f'  {label} · {_source_address(source)} · {associated} · {status}')
            for bid in source['base_ids']:
                if checked := self.checks.get((identity, bid)):
                    self.say(f'    {names[bid]} · {checked}')
        if not view['sources']:
            self.say('Источники: пока не указаны.')

    def edit_bases(self):
        action = self.option('Информационные базы', [
            ('starter', 'Из стартера 1С'),
            ('ras', 'Из RAS'),
            ('manual', 'Добавить вручную'),
            ('edit', 'Изменить выбранную ИБ'),
            ('remove', 'Убрать ИБ из профиля'),
            ('properties', 'Прочитать свойства выбранной ИБ в RAS'),
            ('merge', 'Объединить совпавшие записи одной ИБ'),
            *([('windows-properties', 'Прочитать свойства через учётную запись Windows')] if sys.platform == 'win32' else []),
        ])
        if action == 'starter':
            default = discovery.default_starter_path()
            path = self.ask('Путь к списку стартера', default, required=True)
            self.say('Читаю список стартера…')
            self.select_bases(discovery.inspect_starter(path))
        elif action == 'ras':
            endpoint = self.ask('Адрес RAS с портом', required=True)
            executable = self.ask('Путь к RAC', 'rac')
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
            selected = self.choose(view['bases'], _base_name)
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
        elif action in ('properties', 'windows-properties'):
            self.ras_properties(properties_via='windows-com' if action == 'windows-properties' else 'ras')
        elif action == 'merge':
            self.merge_bases()
        self.checks.clear()
        self.check_results.clear()

    def ras_properties(self, *, properties_via='ras'):
        known = {row['base_id'] for row in scoped_ras(self.setup.draft) if row['cluster'] and row['infobase']}
        if not known:
            self.say('Для чтения свойств сначала выберите ИБ в списке RAS.')
            return
        selected = self.choose([base for base in self.setup.view['bases'] if base['id'] in known], _base_name)
        if not selected:
            return
        base = selected[0]
        reader = 'COMConnector' if properties_via == 'windows-com' else 'RAS'
        self.say(f"Читаю свойства {base['name']} через {reader}…")
        props = self.setup.read_ras_properties(base['id'], properties_via=properties_via)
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
            keep = self.choose([bases[bid] for bid in group], _base_name)
            if keep:
                bid = keep[0]['id']
                self.setup.compose(view, base_merge=dict(keep_id=bid, remove_ids=[value for value in group if value != bid]))

    def base_fields(self, base):
        name = self.ask('Название ИБ', base['name'], required=True)
        mode = self.option('Тип ИБ', [('server', 'Серверная'), ('file', 'Файловая'), ('unknown', 'Уточняется')], base['mode'])
        if mode is None:
            return None
        label = {'server': 'Адрес (Srvr=сервер;Ref=имя)', 'file': 'Путь к каталогу ИБ',
                 'unknown': 'Известный адрес, если есть'}[mode]
        address = base['connection'] if mode == base['mode'] else ''
        return dict(base, name=name, mode=mode, connection=self.ask(label, address))

    def select_bases(self, found):
        present = {base['id'] for base in self.setup.view['bases']}
        selected = self.choose([base for base in found['bases'] if base['id'] not in present], _base_name, multiple=True)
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
            chosen = self.choose(candidates, _base_name, multiple=kind != 'client')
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
            settings['executable'] = self.ask('Путь к RAC', settings.get('executable', 'rac'))
            self.read_optional(settings, 'docker_container', 'Контейнер RAC, если используется')
        elif kind == 'sql':
            if not self.sql_fields(source, settings, bases):
                return
        elif kind == 'source':
            source['path'] = self.ask('Каталог исходников или Git', source['path'], required=True)
            layout = self.option('Тип исходников', [('catalog', 'Каталог'), ('git', 'Git')], settings.get('kind', 'catalog'))
            if layout is None:
                return
            settings['kind'] = layout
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
        choice = self.option('Расположение журнала', [('local','Локальный или выбранный файловый путь'), ('sftp','SFTP')],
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
        source['path'] = self.ask('Путь к журналу', source['path'], required=True)
        self.read_optional(settings, 'platform_version', 'Версия платформы, если известна')
        self.read_optional(settings, 'utc_offset', 'Смещение UTC, если известно')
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
                chosen = linked if len(linked) == 1 else self.choose(linked, _base_name)
                if not chosen:
                    return
                base_id = chosen[0]['id']
            query, window, probe_label = None, None, None
            if action == 'sql-check':
                options = SQL_CHECKS[source['settings']['engine']]
                query = self.option('Что проверить', options)
                if query is None:
                    return
                probe_label = dict(options)[query]
                if query == 'query_store':
                    window = dict(start=self.ask('Начало периода в ISO 8601 с часовым поясом', required=True),
                                  end=self.ask('Конец периода в ISO 8601 с часовым поясом', required=True))
            self.say('Проверяю выбранный источник…')
            key = (source['id'], base_id, query or 'capabilities')
            result = check_source(self.setup.state, self.setup.draft, source['id'], base_id=base_id,
                                  query=query, window=window, previous=self.check_results.get(key))
            self.check_results[key] = result
            for message in result.get('comparison', {}).get('messages', ()):
                self.say(message)
            reason = result.get('reason')
            status = CHECK_REASONS.get(reason) or CHECK_STATUS.get(result['status'], result['status'])
            self.checks[source['id'], base_id] = f'{probe_label} · {status}' if probe_label else status
            self.say(self.checks[source['id'], base_id])
            if result.get('platform_build'):
                self.say('Сборка ' + result['platform_build'])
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

    def material_settings(self, kind, path):
        if kind == 'jr' and Path(path).suffix.lower() == '.lgd':
            if self.option('Для LGD выберите закрытую копию.', [('confirm', 'Добавить копию')]) == 'confirm':
                return dict(consistency='provided_snapshot')
            return None
        version = self.ask('Версия платформы', PLATFORM_VERSION)
        offset = self.setup.case['episode'].get('utc_offset') if self.setup.case else None
        if kind == 'jr':
            return dict(platform_version=version, utc_offset=self.ask('Смещение UTC (например +03:00)', offset, required=True))
        stamp = self.option('Как выглядит начало записи ТЖ?', [
            ('minute', 'Минута и секунда (00:15.123456)'),
            ('iso', 'Полная дата (2026-11-24T12:15:10.123456)'),
            ('json_iso', 'JSON с полной датой'),
        ])
        if stamp is None:
            return None
        settings = dict(platform_version=version, format='1c-tj-json-v1' if stamp == 'json_iso' else '1c-tj-text-v1',
                        encoding='utf-8', placement='folders' if stamp == 'minute' else 'plain',
                        timestamp_format='minute' if stamp == 'minute' else 'iso')
        if stamp == 'minute':
            settings.update(rotation_hours=1, file_hour=self.ask(
                'Час файла с датой и смещением UTC (например 2026-11-24T12:00:00+03:00)', required=True))
        else:
            settings['utc_offset'] = self.ask('Смещение UTC (например +03:00)', offset, required=True)
        return settings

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
            self.say(found['message'] + ' Ручное добавление доступно в настройке ИБ.')
            return None
        self.say('С какой базой работаем? Выберите номер для сохранения в чат или 0 для ручной настройки.')
        try:
            chosen = self.choose(found['bases'], _base_name)
            if not chosen:
                return None
            result = self.setup.select_first_base(found, chosen[0]['id'])
        except Back:
            return None
        except (InputError, OSError) as error:
            self.say(str(error))
            return None
        if result['status'] == 'saved':
            self.say(f"База «{chosen[0]['name']}» сохранена. Продолжите в исходном чате.")
        else:
            self.say('Прочитайте статус сохранённой ревизии в текущем чате перед повтором.')
        return result

    def run(self):
        actions = {
            '1': self.attach,
            '2': self.edit_source,
            '3': self.edit_bases,
            '4': lambda: self.source_action('check'),
            '5': lambda: self.source_action('edit'),
            '6': lambda: self.source_action('remove'),
            '7': self.rename,
            '10': lambda: self.source_action('sql-check'),
        }
        self.say('Введите :назад в любом поле, чтобы вернуться в меню.')
        while True:
            self.show()
            self.say('  1  Добавить готовый журнал в расследование')
            self.say('  2  Добавить источник в профиль')
            self.say('  3  Настроить ИБ')
            self.say('  4  Проверить источник')
            self.say('  5  Изменить источник')
            self.say('  6  Убрать источник из профиля')
            self.say('  7  Название профиля')
            self.say('  8  Сохранить и завершить')
            self.say('  9  Сохранить черновик и выйти')
            if any(source['type'] == 'sql' for source in self.setup.view['sources']):
                self.say('  10 Проверить активность, блокировки или статистику СУБД')
            self.say('  0  Выйти')
            try:
                action = self.ask('Действие')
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
                    self.say(f"Продолжение черновика: python techexpert.py init --cli --resume {result['draft_id']}")
                    return result
                elif action in actions:
                    actions[action]()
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


def run_setup(state, *, investigation_id=None, resume_id=None, entrypoint_sha256=None, stdin=None, output=None):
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
        return terminal.run()
    except EOFError:
        return setup.result('closed', unsaved_changes=setup.changed)
    except KeyboardInterrupt:
        return setup.result('cancelled', unsaved_changes=setup.changed)
