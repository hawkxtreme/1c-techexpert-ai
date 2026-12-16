"""Review a bounded native journal window and verify its trigger."""

from datetime import datetime
from hashlib import sha256
import io
from pathlib import Path
import re
import socket

from . import investigations, native_tj, observation_jr, observation_settings, operation_state as fs, profile_journals, profiles, tj_capture
from .inputs import InputError
from .profile_resources import effective_profile


_EVENT_NAME = re.compile(native_tj.EVENT_NAME)
_REQUEST = {'investigation_id', 'expected_revision', 'trigger', 'before_seconds', 'after_seconds', 'step_seconds'}
_TRIGGER = {'source_id', 'base_id', 'event'}
_MAX_MATCHES = 50
EXTENDED_FORMAT = 2


def _selected_file(root, member):
    path = Path(root)
    if not path.is_absolute() or '..' in path.parts:
        raise InputError('Укажите абсолютный путь к ТЖ в профиле источника.')
    if member is not None:
        relative = Path(observation_settings._text(member, 1500))
        if relative.anchor or '..' in relative.parts or not relative.parts:
            raise InputError('Выберите файл внутри указанного каталога ТЖ.')
        if path.suffix.casefold() in ('.log', '.txt'):
            raise InputError('В профиле уже указан конкретный файл ТЖ.')
        path /= relative
    if path.suffix.casefold() not in ('.log', '.txt'):
        raise InputError('Выберите конкретный файл нативного ТЖ из настроенного источника.')
    return path


def _trigger_filter(trigger):
    if type(trigger) is not dict or not _TRIGGER <= set(trigger) <= _TRIGGER | {'property', 'member', 'follow_hourly', 'follow_parts'}:
        raise InputError('Укажите выбранный источник, ИБ и имя события.')
    observation_settings._text(trigger['event'], 120)
    if 'member' in trigger:
        observation_settings._text(trigger['member'], 1500)
    for option in ('follow_hourly', 'follow_parts'):
        if option in trigger and type(trigger[option]) is not bool:
            raise InputError('Укажите правило перехода к следующим файлам журнала.')
    if 'property' in trigger:
        row = trigger['property']
        if type(row) is not dict or set(row) != {'name', 'equals'}:
            raise InputError('Для фильтра укажите свойство и точное значение.')
        observation_settings._text(row['name'], 120)
        observation_settings._text(row['equals'], 512)
    return trigger


def bound_source(doc, selected, source_id, base_id):
    if type(source_id) is not str or type(base_id) is not str or source_id not in selected:
        raise InputError('Выберите источник из сохранённого плана этого обращения.')
    source = selected[source_id]
    if base_id not in source['base_ids']:
        raise InputError('Выберите базу, связанную с указанным источником.')
    named = doc.get('profile_connections')
    if named:
        member = next((row for row in named['members'] if source_id in row['sources'].values()), None)
        if member is None or member['reference']['executor'] != socket.gethostname():
            raise InputError('Откройте этот источник на исполнителе сохранённого подключения.')
    return source


def _reader(file, source, window):
    settings = source['settings']
    timestamp = settings.get('timestamp_format')
    selector = profile_journals._timestamp_profile(settings)
    if selector is None and (timestamp == 'minute' or settings.get('platform_version') == native_tj.WINDOWS_SERVER_VERSION):
        selector = profile_journals.HOURLY_MINUTE
    if profile_journals._configuration_status(source, selector) != 'configured':
        raise InputError('Укажите поддерживаемую версию, формат, адрес и смещение UTC источника.')
    if selector == profile_journals.HOURLY_MINUTE:
        spec = profile_journals._hourly_members([file], window, settings['utc_offset']).get(file)
        if spec is None:
            raise InputError('Выбранный час файла ТЖ находится за пределами окна.')
        reader = dict(spec, placement='folders')
    else:
        reader = dict(format=settings.get('format') or native_tj.FORMAT, timestamp_format='iso',
                      placement=settings.get('placement') or 'plain', utc_offset=settings['utc_offset'])
    reader.update(encoding='utf-8', platform_version=settings['platform_version'])
    return native_tj.validate_profile(reader, file)


def _journal_plan(source, trigger, window, max_bytes):
    if source['type'] == 'tj':
        if ('event' in trigger and _EVENT_NAME.fullmatch(trigger['event']) is None) or 'follow_parts' in trigger:
            raise InputError('Укажите точное имя события ТЖ и применимое правило ротации.')
        file = _selected_file(source['path'], trigger.get('member'))
        reader = _reader(file, source, window)
        if (reader['platform_version'] == native_tj.WINDOWS_SERVER_VERSION and reader['format'] == native_tj.JSON_FORMAT
                and trigger.get('member') and file.parent != Path(source['path'])):
            raise InputError('Выберите файл JSON ТЖ непосредственно в указанном каталоге.')
        follow = trigger.get('follow_hourly', False)
        if follow and (not trigger.get('member') or reader['timestamp_format'] != 'minute'):
            raise InputError('Переход по часам доступен для явно выбранного файла в каталоге ТЖ.')
        return dict(schema_version=1, path=str(file), reader=reader, follow_hourly=follow,
                    max_bytes=min(max_bytes, tj_capture.MAX_FILE_BYTES))
    elif source['type'] == 'jr':
        prop = trigger.get('property')
        if 'follow_hourly' in trigger or prop and prop['name'] not in observation_jr.PROPERTIES:
            raise InputError('Укажите поле ЖР и применимое правило перехода к следующей части.')
        file, reader = observation_jr.selection(source, trigger, window)
        return dict(schema_version=EXTENDED_FORMAT, source_kind='jr', path=str(file), reader=reader,
                    follow_parts=trigger.get('follow_parts', False), max_bytes=max_bytes)
    else:
        raise InputError('Выберите событие из настроенного ТЖ или последовательного ЖР.')


def _other_journals(doc, sources, request, window, max_bytes):
    raw = request['journal_sources']
    if type(raw) is not list or not 1 <= len(raw) <= 3:
        raise InputError('Выберите от одного до трёх дополнительных журналов.')
    primary = request['trigger']
    taken = {(primary['source_id'], primary['base_id'])}
    result = []
    for member in raw:
        keys = {'source_id', 'base_id'}
        if type(member) is not dict or not keys <= set(member) <= keys | {'member', 'follow_hourly', 'follow_parts'}:
            raise InputError('Укажите ИБ, источник и выбранный файл дополнительного журнала.')
        _trigger_filter(dict(member, event='OBSERVATION'))
        pair = (member['source_id'], member['base_id'])
        source = bound_source(doc, sources, *pair)
        if pair in taken:
            raise InputError('Каждый журнал для выбранной ИБ должен быть указан один раз.')
        taken.add(pair)
        item = _journal_plan(source, member, window, max_bytes)
        item.pop('schema_version')
        item.update(source_id=pair[0], base_id=pair[1], source_kind=source['type'])
        result.append(item)
    return result


def preview(state, request):
    """Pin a configured window without opening an input or starting collection."""
    from . import observation_signals

    if type(request) is not dict or not _REQUEST <= set(request) <= _REQUEST | {'companions', 'journal_sources'}:
        raise InputError('Укажите обращение, точную ревизию, событие, интервалы до и после и шаг чтения.')
    trigger = request['trigger']
    conditional = type(trigger) is dict and trigger.get('kind') in observation_signals.KINDS
    if conditional:
        if not {'source_id', 'base_id'} <= set(trigger):
            raise InputError('Укажите выбранную ИБ и источник условия.')
    else:
        _trigger_filter(trigger)
    doc = investigations.read_for_display(state, request['investigation_id'])
    if type(request['expected_revision']) is not int or doc['revision'] != request['expected_revision']:
        raise profiles.ProfileRevisionConflict('Ревизия обращения изменилась. Проверьте актуальный план.')
    plan = doc['observation_plan']
    profile = doc['profile_snapshot']
    if plan is None or profile is None or not plan.get('start') or not plan.get('end'):
        raise InputError('Сохраните профиль и план с началом и концом окна наблюдения.')
    start, end = (observation_settings._date(plan[key]) for key in ('start', 'end'))
    duration = int((end - start).total_seconds())
    before = observation_settings._integer(request['before_seconds'], 0, duration, 'Проверьте длительность до события.')
    after = observation_settings._integer(request['after_seconds'], 0, duration, 'Проверьте длительность после события.')
    step = observation_settings._integer(request['step_seconds'], 1, 60, 'Укажите шаг чтения от 1 до 60 секунд.')
    if before + after + step > duration:
        raise InputError('Интервалы и шаг должны укладываться в сохранённое окно наблюдения.')
    wanted = set(plan['sources'])
    graph = effective_profile(profile)
    sources = {row['id']: row for row in graph['sources'] if row['id'] in wanted}
    if sources.keys() != wanted:
        raise InputError('План ссылается на источники вне точной ревизии профиля.')
    source = bound_source(doc, sources, trigger['source_id'], trigger['base_id'])
    window = dict(start=start.isoformat(), end=end.isoformat())
    reviewed = dict(request=request, observation_plan_sha256=fs.digest(plan),
                    profile_sha256=doc['profile_sha256'], profile_revision=profile['revision'],
                    window=window, executor=socket.gethostname())
    if conditional:
        reviewed.update(observation_signals.compile_condition(state, doc, sources, source, request, duration))
        reviewed['max_bytes'] = plan['max_bytes']
    else:
        reviewed.update(_journal_plan(source, trigger, window, plan['max_bytes']))
    if 'journal_sources' in request:
        reviewed['journal_sources'] = _other_journals(doc, sources, request, window, plan['max_bytes'])
        reviewed.update(schema_version=observation_signals.FORMAT, max_bytes=plan['max_bytes'])
    if 'retention_days' in plan:
        reviewed.update(schema_version=max(reviewed['schema_version'], EXTENDED_FORMAT), retention_days=plan['retention_days'])
    if 'companions' in request and not conditional:
        from .observation_companions import compile_jobs

        reviewed['companions'] = compile_jobs(state, doc, sources, request['companions'], duration)
    return dict(status='preview', plan=reviewed, plan_sha256=fs.digest(reviewed), connected=False,
                sources=[{key: row[key] for key in ('id', 'type', 'base_ids')} for row in sources.values()])


def _matches(record, trigger, start, end):
    if record['event'] != trigger['event'] or not start <= datetime.fromisoformat(record['timestamp']) < end:
        return False
    prop = trigger.get('property')
    return prop is None or (prop['name'] not in record['ambiguous_properties']
                            and record['properties'].get(prop['name']) == prop['equals'])


def snapshot(state, plan, *, expected_sha256):
    """Read one fixed prefix of the exact selected local input and locate the configured event."""
    if type(plan) is not dict or fs.digest(plan) != expected_sha256:
        raise InputError('Используйте точный просмотренный план и его хэш.')
    if preview(state, plan.get('request'))['plan'] != plan:
        raise InputError('Источники или параметры плана изменились.')
    if 'signal' in plan:
        raise InputError('Проверка префикса доступна для условия по журналу. Для SQL и ОС запустите согласованное наблюдение.')
    if plan.get('source_kind') == 'jr':
        return _jr_snapshot(plan, expected_sha256)
    extent = min(plan['max_bytes'], tj_capture.MAX_FILE_BYTES)
    reader = plan['reader']
    data, acquisition = tj_capture.read_prefix(Path(plan['path']), extent,
                                               json_lines=reader['format'] == native_tj.JSON_FORMAT)
    trigger = plan['request']['trigger']
    start, end = (datetime.fromisoformat(plan['window'][key]) for key in ('start', 'end'))
    iterator = native_tj.iter_tj(io.BytesIO(data), reader, max_input_bytes=max(1, extent))
    matches, total = [], 0
    for record in iterator:
        if _matches(record, trigger, start, end):
            total += 1
            if len(matches) < _MAX_MATCHES:
                item = {key: record[key] for key in ('event', 'timestamp', 'timestamp_utc', 'duration_us', 'byte_start', 'byte_end')}
                item['sha256'] = sha256(iterator.raw_record).hexdigest()
                matches.append(item)
    return dict(status='matched' if matches else 'no_match_in_prefix', plan_sha256=expected_sha256,
                investigation_id=plan['request']['investigation_id'], source_id=trigger['source_id'],
                base_id=trigger['base_id'], acquisition=acquisition, parsing=iterator.summary,
                observations=matches, additional_matches=total-len(matches),
                runtime_database_identity='not_verified', clock_alignment='not_verified')


def _jr_snapshot(plan, expected_sha256):
    _, capture = observation_jr.sample(plan, dict(path=plan['path'], reader=plan['reader']), None, plan['max_bytes'])
    wanted = ('event', 'timestamp', 'timestamp_utc', 'precision_seconds', 'byte_start', 'byte_end', 'dictionary_sha256')
    matches = [dict({key: row[key] for key in wanted}, sha256=row['record_sha256'])
               for row in capture['records'] if row['matched']]
    request = plan['request']
    return dict(status='matched' if matches else 'no_match_in_prefix', plan_sha256=expected_sha256,
                investigation_id=request['investigation_id'], source_id=request['trigger']['source_id'],
                base_id=request['trigger']['base_id'], acquisition=capture['read'],
                parsing=dict(limits=capture['limitations'], pending_frame_bytes=capture['pending_frame_bytes']),
                observations=matches[:_MAX_MATCHES], additional_matches=max(0, len(matches)-_MAX_MATCHES),
                charged_bytes=capture['charged_bytes'], runtime_database_identity='not_verified', clock_alignment='not_verified')
