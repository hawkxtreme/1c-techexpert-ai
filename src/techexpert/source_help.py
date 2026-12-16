"""Bundled preparation instructions; loading help never contacts its references."""
from pathlib import Path
from urllib.parse import urlsplit
from .inputs import InputError,json_value,read_snapshot
from .profiles import SOURCE_TYPES


ACCESS_OPERATIONS = {
    'tj': ('source.check', 'case.analyze', 'logcfg.prepare', 'logcfg.rollback_plan',
           'remote.plan', 'remote.inspect', 'remote.capture', 'remote.parse'),
    'jr': ('jr.import', 'jr.events', 'jr.record', 'remote.plan', 'remote.inspect',
           'remote.capture', 'remote.parse'),
    'source': ('source.snapshot', 'source.search', 'source.read'),
    'sql': ('sqlserver.observe', 'postgresql.observe'),
    'rac': ('rac.observe',),
    'os': ('os.collect', 'os.import'),
    'client': ('client.observe', 'client.import'),
    'apdex': ('apdex.prepare', 'apdex.import'),
}

OPERATION_ACCESS = {
    'logcfg.prepare': 'Чтение предоставленной копии XML или явное указание, что файла нет. Для применения проекта администратор проверяет права на конфигурацию и каталог ТЖ отдельно.',
    'logcfg.rollback_plan': 'Чтение текущей копии XML и сохранённого проекта изменения. Вернуть файл может администратор после сверки его контрольной суммы.',
    'remote.plan': 'Чтение явно выбранной привязки и указанного открытого материала доверия к узлу.',
    'remote.inspect': 'Доступ SFTP к списку выбранного каталога и получение атрибутов его файлов.',
    'remote.capture': 'Доступ SFTP на чтение только файлов, выбранных из зафиксированного перечня.',
    'remote.parse': 'Чтение сохранённого локального снимка и его проверенных вложений.',
    'jr.events': 'Чтение сохранённого локального снимка ЖР.',
    'jr.record': 'Чтение зафиксированной записи из сохранённого локального снимка ЖР.',
    'source.search': 'Чтение зафиксированного локального снимка исходников.',
    'source.read': 'Чтение выбранного файла и диапазона строк в зафиксированном снимке.',
    'sqlserver.observe': 'Доступ на подключение к выбранной БД. Видимость чужих сеансов и Query Store проверяется отдельно для версии SQL Server и выбранной операции.',
    'postgresql.observe': 'Доступ на подключение к выбранной БД. Видимость чужих запросов и pg_stat_statements проверяется отдельно в выбранном профиле.',
    'rac.observe': 'Доступ к RAS для выбранной команды. Для свойств ИБ дополнительно нужна разрешённая учётная запись администратора ИБ.',
    'os.import': 'Чтение выбранного файла метрик, в том числе одобренного вложения.',
    'client.import': 'Чтение экспортированного файла клиентского замера.',
}

def catalogue(*,root=None):
    path=Path(root)/'src/techexpert/assets/source-help.json' if root is not None else Path(__file__).parent/'assets/source-help.json'
    result=json_value(read_snapshot(path,128*1024).decode('utf-8'),reject_duplicates=True)
    if result.get('schema_version')!=1 or set(result.get('sources',{}))!=set(SOURCE_TYPES):raise InputError('unsupported source-help catalogue')
    for item in result['sources'].values():
        if 'export_help' in item:
            helper=item['export_help']
            if not isinstance(helper,dict) or set(helper)!={'title','request_in_chat','steps','scope'}:raise InputError('invalid source export help')
            if any(not isinstance(helper[key],str) or not helper[key] or len(helper[key])>2048 for key in ('title','request_in_chat','scope')):raise InputError('invalid source export help text')
            if not isinstance(helper['steps'],list) or not 1<=len(helper['steps'])<=10 or any(not isinstance(x,str) or not x or len(x)>2048 for x in helper['steps']):raise InputError('invalid source export help steps')
        for key in ('purpose','expected_format','example','rights','agent_actions','long_observation','excluded_inputs'):
            if not isinstance(item.get(key),str) or not 1<=len(item[key])<=8192:raise InputError('incomplete source help')
        for key in ('sftp_expected_format','sftp_example'):
            if key in item and (not isinstance(item[key],str) or not 1<=len(item[key])<=8192):raise InputError('invalid SFTP preparation help')
        for key in ('windows_steps','linux_steps'):
            if not isinstance(item.get(key),list) or not 1<=len(item[key])<=10 or any(not isinstance(x,str) or not 1<=len(x)<=8192 for x in item[key]):raise InputError('incomplete preparation steps')
        for link in item.get('links',[]):
            url=urlsplit(link['url'])
            if url.scheme!='https' or not url.hostname or url.username or url.password:raise InputError('invalid source-help reference')
    return result

def journal_builds(kind):
    if kind == 'jr':
        from .native_jr import SEQUENTIAL_PROFILES
        return tuple(SEQUENTIAL_PROFILES)
    if kind == 'tj':
        from .native_tj import PLATFORM_VERSIONS
        return PLATFORM_VERSIONS
    raise InputError('Выберите технологический журнал или журнал регистрации.')


def source_help(kind, *, operations=()):
    from .capabilities import ROUTES

    result = catalogue()
    if kind not in result['sources']:
        raise InputError('unknown source help type')
    item = result['sources'][kind]
    available = ACCESS_OPERATIONS[kind]
    if any(name not in available for name in operations):
        raise InputError('unsupported operation for this source type. Available: ' + ', '.join(available))
    selected = dict.fromkeys(operations or available)
    access = []
    for name in selected:
        route = ROUTES[name]
        row = dict(
            operation=name,
            required_access=OPERATION_ACCESS.get(name, item['rights']),
            required_inputs=list(route['required_sources']),
            impact=route['impact'],
            managed_timeout_seconds=route['timeout_seconds'],
            max_result_bytes=route['max_result_bytes'],
        )
        options = route['input_schema']['properties']
        compatibility = {
            field: list(options[field]['enum'])
            for field in ('platform_version', 'profile', 'transport', 'format')
            if 'enum' in options.get(field, {})
        }
        if name == 'sqlserver.observe':
            from .sqlserver_queries import PROFILES

            compatibility['adapter_profiles'] = list(PROFILES.values())
        if compatibility:
            row['compatibility'] = compatibility
        if 'enum' in options.get('query', {}):
            row['queries'] = list(options['query']['enum'])
        access.append(row)
    header = dict(schema_version=1, revision=result['revision'], type=kind, access_operations=access)
    return header if operations else dict(item, **header)
