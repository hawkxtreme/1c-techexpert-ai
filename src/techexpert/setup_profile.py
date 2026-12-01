"""Profile editing and bounded source checks for the terminal setup."""

import io
import json
import re
from pathlib import Path
from uuid import uuid4

from . import discovery, investigations, native_tj, operation_state as fs, profile_setup, profiles
from .inputs import InputError
from .profile_resources import effective_profile, prepare_editor_profile, resource_impact
from .sqlserver_queries import OPERATIONS as SQLSERVER_QUERIES
from .sqlserver_queries import PERMISSION_FIELDS, normalize_window


UNKNOWN_INFOBASE = dict(name='ИБ пока неизвестна', mode='unknown', connection='')


def starter_edit(found, base_id):
    base = next((row for row in found['bases'] if row['id'] == base_id), None)
    if base is None:
        raise InputError('Выберите базу из показанного списка.')
    view = dict(schema_version=1, name=base['name'], bases=[base], sources=[])
    return dict(view=view, base_registrations={base_id: found['registrations'][base_id]})


class SetupProfile:
    def __init__(self, state, investigation_id=None):
        self.state = fs.safe(state)
        self.case = investigations.read_for_display(self.state, investigation_id) if investigation_id else None
        self.saved = self.case['profile_snapshot'] if self.case else profiles.load_profile(self.state)
        self.draft = self.saved
        self.materials = []

    @classmethod
    def resume(cls, state, draft_id, *, investigation_id=None):
        if not re.fullmatch(r'[a-f0-9]{32}', draft_id):
            raise InputError('Введите идентификатор черновика из команды сохранения.')
        document = fs.read(Path(state) / 'setup-drafts' / (draft_id + '.json'), 2 * 1024**2)
        if not isinstance(document, dict) or document.get('schema_version') != 1:
            raise InputError('Неподдерживаемый формат черновика.')
        case_id = document['investigation_id']
        if investigation_id is not None and case_id != investigation_id:
            raise InputError('Черновик относится к другому расследованию.')
        setup = cls(state, case_id)
        if document['baseline'] != setup.baseline():
            raise InputError('Профиль или расследование изменились после сохранения черновика. '
                             'Откройте актуальные настройки. Черновик сохранён в хранилище.')
        setup.draft = profiles.validate_profile(document['profile'])
        return setup

    def baseline(self):
        return dict(profile_sha256=fs.digest(self.saved),
                    investigation_revision=self.case['revision'] if self.case else None)

    def save_draft(self):
        if not self.changed:
            raise InputError('Измените настройки, чтобы сохранить черновик.')
        draft_id = uuid4().hex
        folder = fs.private(self.state / 'setup-drafts')
        document = dict(schema_version=1, baseline=self.baseline(),
                        investigation_id=self.case['investigation_id'] if self.case else None,
                        profile=profiles.validate_profile(self.draft))
        if len(fs.encode(document)) > 2 * 1024**2:
            raise InputError('Черновик слишком большой. Уменьшите профиль.')
        fs.write(folder / (draft_id + '.json'), document)
        return self.result('draft_saved', draft_id=draft_id)

    @property
    def view(self):
        if self.draft is None:
            return dict(schema_version=1, name='Источники 1С', bases=[], sources=[])
        return effective_profile(self.draft)

    @property
    def changed(self):
        return self.draft != self.saved

    def compose(self, view, **changes):
        result = prepare_editor_profile(self.saved, dict(view=view, draft_profile=self.draft, **changes))
        self.draft = result['profile']
        return result

    def add_bases(self, bases, found=None):
        view = self.view
        present = {base['id'] for base in view['bases']}
        view['bases'].extend(base for base in bases if base['id'] not in present)
        if found is None:
            return self.compose(view)
        registrations = {base['id']: found['registrations'][base['id']] for base in bases}
        return self.compose(view, base_registrations=registrations, discovery_resources=found.get('resources'))

    def select_first_base(self, found, base_id):
        """Name and save one displayed registration in the current setup scope."""
        if self.saved is not None or self.changed:
            raise InputError('Подключение уже настроено. Используйте редактор источников.')
        self.compose(**starter_edit(found, base_id))
        return self.save()

    def replace_base(self, base):
        view = self.view
        base_id = base['id']
        view['bases'] = [base if row['id'] == base_id else row for row in view['bases']]
        return self.compose(view)

    def read_ras_properties(self, base_id, *, properties_via='ras'):
        scope = next((item for item in scoped_ras(self.draft) if item['base_id'] == base_id), None)
        if scope is None or not scope['infobase'] or not scope['cluster']:
            raise InputError('Выберите ИБ с идентификаторами RAS.')
        connection = scope['connection']
        settings = connection['settings']
        method = {} if properties_via == 'ras' else dict(properties_via=properties_via)
        found = discovery.inspect_ras(connection['address'], cluster=scope['cluster'], infobase=scope['infobase'],
                                      executable=settings.get('executable', 'rac'),
                                      docker_container=settings.get('docker_container'), **method)
        records = found['registrations'][found['bases'][0]['id']]
        self.compose(self.view, base_registrations={base_id: records})
        return found['properties']

    def put_source(self, source, *, connection_bindings=None, connection_edits=None):
        view = self.view
        position = next((i for i, row in enumerate(view['sources']) if row['id'] == source['id']), None)
        if position is None:
            view['sources'].append(source)
        else:
            view['sources'][position] = source
        return self.compose(view, connection_bindings=connection_bindings, connection_edits=connection_edits)

    def remove_source(self, source_id):
        view = self.view
        view['sources'] = [row for row in view['sources'] if row['id'] != source_id]
        self.compose(view)

    def remove_base(self, base_id):
        view = self.view
        if any(base_id in source['base_ids'] for source in view['sources']):
            raise InputError('Сначала измените связи источников с этой ИБ.')
        view['bases'] = [base for base in view['bases'] if base['id'] != base_id]
        if view['bases']:
            self.compose(view)
        elif self.saved is None:
            self.draft = None
        else:
            raise InputError('В сохранённом профиле должна остаться хотя бы одна ИБ.')

    def impact(self):
        return resource_impact(self.saved, self.draft)

    def result(self, status, **fields):
        return dict(status=status, profile_revision=self.saved['revision'] if self.saved else None,
                    investigation_id=self.case['investigation_id'] if self.case else None,
                    investigation_revision=self.case['revision'] if self.case else None,
                    materials=list(self.materials),
                    materials_pending=any(item['attachment_status'] != 'attached' for item in self.materials),
                    **fields)

    def save(self):
        if self.draft is None:
            if self.materials:
                complete = all(item['attachment_status'] == 'attached' for item in self.materials)
                return self.result('materials_saved' if complete else 'materials_pending')
            raise InputError('Выберите ИБ для профиля или добавьте готовый журнал.')
        if not self.changed:
            return self.result('unchanged')
        identifier = self.case['investigation_id'] if self.case else None
        selected = profile_setup.inspect(self.state, identifier)
        selection = selected['selection']
        expected_digest = fs.digest(self.saved) if self.saved else None
        if selection['investigation_revision'] != (self.case['revision'] if self.case else None):
            raise InputError('Ревизия расследования изменилась. Откройте актуальные настройки.')
        if selection['profile_sha256'] != expected_digest:
            raise InputError('Ревизия профиля изменилась. Откройте актуальные настройки.')
        planned = profile_setup.preview(self.state, dict(
            selection=selection, edit=dict(view=self.view, draft_profile=self.draft)))
        saved = profile_setup.apply(self.state, planned['plan'], expected_sha256=planned['plan_sha256'])
        if saved['status'] != 'applied':
            return self.result('saved_unbound', saved_profile_revision=saved['profile_revision'],
                               link_status=saved['status'])
        self.saved = self.draft = profiles.load_profile(self.state, revision=saved['profile_revision'])
        if identifier:
            self.case = investigations.read_for_display(self.state, identifier, revision=saved['investigation_revision'])
        return self.result('saved', current_profile_updated=saved['current_profile_updated'])

    def attach_journal(self, kind, path, settings):
        """Import the explicitly selected journal through the protected case intake."""
        from . import context_intake, profile_files

        if kind not in ('tj', 'jr'):
            raise InputError('Выберите технологический журнал или журнал регистрации.')
        if not path or profile_files.credential_address(str(path)):
            raise InputError('Укажите путь к журналу без учётных данных.')
        path = Path(path).absolute()
        if kind == 'tj':
            try:
                native_tj.validate_profile(settings, path)
            except ValueError as error:
                raise InputError(str(error)) from error
        if self.case is None:
            candidate = investigations.create(self.state, {'task': 'Анализ предоставленного журнала'})
            self.case = candidate
            if candidate['profile_snapshot'] != self.saved:
                raise InputError('Ревизия профиля изменилась. Откройте актуальные настройки расследования.')
        key = 'setup-' + uuid4().hex
        if kind == 'jr':
            operation = 'jr.import'
            arguments = dict(path=str(path), **settings)
        else:
            operation = 'case.analyze'
            folder = fs.private(self.state / 'setup-inputs' / key)
            manifest = folder / 'manifest.json'
            fs.write(manifest, dict(schema=2, origin='provided', sources=[dict(path=str(path), **settings)]))
            arguments = dict(manifest=str(manifest))
        request = context_intake.prepare(dict(schema_version=1, operation_key=key, executor_id='terminal-setup',
            operation=operation, arguments=arguments, context=dict(investigation_id=self.case['investigation_id'],
                                                                   expected_revision=self.case['revision'])))
        result = _invoke(self.state, 'context-intake', request)
        attachment = result.get('attachment') or {}
        summary = dict(status=result['status'], run_id=result.get('run_id'), kernel_call_id=result.get('kernel_call_id'),
                       attachment=attachment.get('id'), attachment_status=result.get('attachment_status'),
                       stop_reason=result.get('stop_reason'), operation_key=key)
        self.materials.append(summary)
        if summary['attachment_status'] == 'attached':
            self.case = investigations.read_for_display(self.state, self.case['investigation_id'],
                                                        revision=attachment['revision'])
        return summary


def _invoke(state, action, request, *, limits=None):
    from . import kernel

    call = kernel.invoke(state, action, {'request': 'inline-request.json'}, request_document=request, limits=limits)
    stream = io.StringIO()
    kernel.emit(call, stream)
    return json.loads(stream.getvalue())


def check_source(state, graph, source_id, *, base_id=None, query=None, window=None,
                 executor_id='terminal-setup', previous=None):
    """Observe one selected source without editing the profile."""
    from .operation_state import digest

    if previous is not None and type(previous) is not dict:
        raise InputError('Передайте результат предыдущей проверки источника.')
    view = effective_profile(graph)
    source = next((row for row in view['sources'] if row['id'] == source_id), None)
    if source is None:
        raise InputError('Источник отсутствует в текущих настройках.')
    if source['type'] == 'sql' and query is None:
        query = 'capabilities'
    observed = _check_selected_source(state, graph, source, base_id=base_id,
                                      query=query, window=window, executor_id=executor_id)
    if query == 'query_store':
        window = normalize_window(window)
    bases = sorted((base for base in view['bases'] if base['id'] in source['base_ids']),
                   key=lambda base: base['id'])
    scope = digest(dict(schema_version=1, source=source, bases=bases,
                        base_id=base_id, query=query, window=window))
    result = dict(observed, check_scope_sha256=scope)
    if previous is not None:
        result['comparison'] = _compare_checks(previous, result)
    return result


_CHECK_FIELDS = {'status': 'Исход проверки', 'reason': 'Причина',
                 'platform_build': 'Сборка клиента'}
_CAPABILITY_FIELDS = {'server_read': 'Права на показатели сервера',
                      'database_read': 'Права на показатели базы',
                      'query_store': 'Состояние Query Store',
                      'all_stats': 'Видимость всех сеансов',
                      'tracks_activity': 'Отслеживание активности',
                      'tracks_counts': 'Накопительные счётчики',
                      'statements_visible': 'Представление pg_stat_statements',
                      'version': 'Версия СУБД'}
_SCOPE_MESSAGE = 'Предыдущая проверка относится к другой или неизвестной области.'
_PERMISSIONS = ('server_read', 'database_read', 'all_stats', 'tracks_activity', 'tracks_counts', 'statements_visible')


def _access_fields(report):
    from re import fullmatch

    capabilities = report.get('capabilities')
    capabilities = capabilities if type(capabilities) is dict else {}
    observation = report.get('observation')
    observation = observation if type(observation) is dict else {}
    pairs = {key: report.get(key) for key in _CHECK_FIELDS}
    pairs.update({key: capabilities.get(key) for key in _CAPABILITY_FIELDS})
    pairs['visibility'] = observation.get('visibility')
    for key, value in pairs.items():
        if key in _PERMISSIONS:
            if type(value) is bool:
                yield key, value
        elif key == 'version':
            if type(value) is int:
                yield key, value
        elif type(value) is str and fullmatch(r'[A-Za-z0-9_.-]{1,80}', value):
            yield key, value


def _describe_access_value(value):
    if type(value) is bool:
        return 'есть' if value else 'нет'
    return 'неизвестно' if value is None else str(value)


def _compare_checks(previous, current):
    if previous.get('check_scope_sha256') != current['check_scope_sha256']:
        return dict(status='different_or_unknown_scope', changes=[], messages=[_SCOPE_MESSAGE])
    before, after = dict(_access_fields(previous)), dict(_access_fields(current))
    labels = {**_CHECK_FIELDS, **_CAPABILITY_FIELDS, 'visibility': 'Видимость выборки'}
    changes, messages = [], []
    for field, label in labels.items():
        first, last = before.get(field), after.get(field)
        if type(first) is type(last) and first == last:
            continue
        changes.append(dict(field=field, before=first, after=last))
        messages.append(f'{label} — было «{_describe_access_value(first)}», стало «{_describe_access_value(last)}»')
    if not changes:
        messages.append('Результат совпадает с предыдущей проверкой')
    return dict(status='changed' if changes else 'unchanged', changes=changes, messages=messages,
                baseline='previous_report')


def _check_selected_source(state, graph, source, *, base_id, query, window, executor_id):
    from . import profile_files

    source_id, kind, settings = source['id'], source['type'], source['settings']
    if kind != 'sql' and (base_id is not None or query is not None or window is not None):
        raise InputError('Выбор ИБ и запроса применяется к проверкам СУБД.')
    if kind == 'client':
        from .client_endpoint import describe_endpoint

        try:
            endpoint = describe_endpoint(settings['port'])
        except (OSError, ValueError):
            return dict(status='client_endpoint_unavailable')
        build = endpoint['platform_build']
        if settings.get('platform_build', build) != build:
            return dict(status='client_build_changed', platform_build=build)
        return dict(status='client_endpoint_verified', platform_build=build, endpoint=endpoint['endpoint'])
    if kind == 'apdex':
        arguments = dict(measurements=source['path'], inventory_only=True)
        if settings.get('operation'):
            arguments['operation'] = settings['operation']
        return _observe(state, 'apdex.import', arguments, executor_id=executor_id)
    if kind in ('tj', 'jr', 'source'):
        selected = [item for item in profile_files.from_profile(graph)['items'] if item['id'] == source_id]
        if selected:
            result = _invoke(state, profile_files.ACTION, {'items': selected}, limits={'query_seconds': 20})
            items = (result.get('data') or {}).get('items')
            if items:
                return items[0]
            return dict(status=result.get('stop_reason') or 'check_unavailable')
    if kind == 'rac' and settings.get('credential_ref'):
        return dict(status='credential_reference_unresolved')
    if kind == 'rac':
        arguments = dict(endpoint=source['path'], query='clusters')
        arguments.update({key: settings[key] for key in ('executable', 'docker_container') if settings.get(key)})
        return _observe(state, 'rac.observe', arguments, executor_id=executor_id)
    if kind == 'sql':
        from .postgresql import SELECTS as POSTGRESQL_QUERIES

        if base_id not in source['base_ids']:
            raise InputError('Выберите ИБ для проверки СУБД.')
        engine = settings['engine']
        queries = SQLSERVER_QUERIES if engine == 'sqlserver' else POSTGRESQL_QUERIES
        selected = 'capabilities' if query is None else query
        if type(selected) is not str or selected not in queries:
            raise InputError('Выберите проверку, доступную для этой СУБД.')
        if selected == 'query_store':
            try:
                window = normalize_window(window)
            except InputError:
                raise InputError('Укажите начало и конец периода Query Store в ISO 8601 с часовым поясом. '
                                 'Конец должен быть позже начала. Длительность периода — до 31 дня.') from None
        elif window is not None:
            raise InputError('Период применяется только к проверке Query Store.')
        if settings.get('credential_ref'):
            return dict(status='credential_reference_unresolved')

        database = (settings.get('databases') or {}).get(base_id) or settings.get('database')
        if not source['host'] or not database:
            return dict(status='configuration_required')
        arguments = dict(host=source['host'], database=database, port=settings['port'], query=selected)
        arguments.update({key: settings[key] for key in ('user', 'executable', 'docker_container') if settings.get(key)})
        if engine == 'sqlserver' and 'user' in arguments:
            arguments['auth'] = 'sql'
        if window is not None:
            arguments['window'] = window
        return _observe(state, engine + '.observe', arguments, executor_id=executor_id)
    return next(item for item in profiles.check_profile(graph)['sources'] if item['source_id'] == source_id)


def _observe(state, operation, arguments, *, executor_id):
    request = dict(schema_version=1, executor_id=executor_id, operation_key='setup-' + uuid4().hex,
                   operation=operation, arguments=arguments)
    result = _invoke(state, 'run', request)
    observed = (result.get('data') or {}).get('result') or {}
    status = observed.get('status', result['status'])
    check = dict(status=status, reason=observed.get('reason') or result.get('stop_reason'), run_id=result.get('run_id'))
    if status == 'observed' and operation in ('sqlserver.observe', 'postgresql.observe'):
        query = arguments['query']
        if query == 'capabilities':
            check['capabilities'] = _sql_capabilities(operation, observed)
        else:
            rows = observed['rows']
            observation = dict(query=query, row_count=len(rows),
                rows_may_be_truncated=observed['rows_may_be_truncated'], finished_at=observed['finished_at'],
                temporal_scope=observed['temporal_scope'],
                visibility=observed.get('visibility', 'permission_limited_or_unknown'))
            if query == 'query_store':
                plans = {row['plan_id'] for row in rows if type(row.get('plan_id')) is int}
                observation.update(window=arguments['window'], plan_id_count=len(plans),
                    query_store_state=_sql_capabilities(operation, observed)['query_store'],
                    historical_window_coverage=observed['historical_window_coverage'])
            check['observation'] = observation
    if operation == 'apdex.import' and status in ('inventory', 'empty'):
        check.update(measurement_count=observed['total'], operation_count=observed['operation_count'])
    return check


def _sql_capabilities(operation, observed):
    def flag(value):
        return value if type(value) is bool else None

    if operation == 'sqlserver.observe':
        metadata = observed.get('metadata') or {}
        options = metadata.get('query_store_options') or {}
        state = options.get('actual_state_desc')
        version = metadata.get('product_major_version')
        version = version if type(version) is int else None
        server_permission, database_permission = PERMISSION_FIELDS.get(version, (None, None))
        return dict(engine='sqlserver', version=version,
                    server_read=flag(metadata.get(server_permission)),
                    database_read=flag(metadata.get(database_permission)),
                    query_store=state if state in ('READ_WRITE', 'READ_ONLY', 'OFF', 'ERROR') else None,
                    activity_probe=None, lock_probe=None, history_window_probe=None, plan_probe=None)
    rows = observed.get('rows')
    scope = rows[0] if rows and len(rows) == 1 else {}
    activity, counts = scope.get('track_activities'), scope.get('track_counts')
    version = scope.get('version_num')
    return dict(engine='postgresql', version=version if type(version) is int else None,
                all_stats=flag(scope.get('read_all_stats')),
                tracks_activity=activity == 'on' if activity in ('on', 'off') else None,
                tracks_counts=counts == 'on' if counts in ('on', 'off') else None,
                statements_visible=flag(scope.get('public_statements_view')),
                activity_probe=None, lock_probe=None, history_window_probe=None, plan_probe=None)


def scoped_ras(graph):
    if graph is None or graph.get('schema_version') != 2:
        return []
    clusters = {row['id']: row for row in graph['clusters']}
    connections = {row['id']: row for row in graph['connections'] if row['kind'] == 'rac'}
    result = []
    for base in graph['bases']:
        cluster = clusters.get(base['cluster_id'])
        if base['mode'] == 'server' and cluster and cluster['ras_connection_id'] in connections:
            result.append(dict(base_id=base['id'], cluster=cluster['reported_identity'],
                               infobase=base['reported_identity'], connection=connections[cluster['ras_connection_id']]))
    return result


def ras_connection(graph, endpoint, settings):
    """Reuse a connection selected for discovery when its settings still match."""
    if graph is None:
        return None
    keys = ('executable', 'docker_container')
    defaults = {'executable': 'rac', 'docker_container': ''}
    matches = [row['id'] for row in graph['connections'] if row['kind'] == 'rac' and row['address'] == endpoint
               and row['credential_ref'] == settings.get('credential_ref', '')
               and all((row['settings'].get(key) or defaults[key]) == (settings.get(key) or defaults[key]) for key in keys)]
    return matches[0] if len(matches) == 1 else None
