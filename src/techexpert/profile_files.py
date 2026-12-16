"""Bounded observations for explicitly selected local files in the setup helper."""
from datetime import datetime
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat

from . import input_files, native_jr, native_tj
from .inputs import InputError


ACTION = 'profile-files'
OPERATION = 'profile.files'
MAX_REQUEST = 128 * 1024
ENTRY_LIMIT = 128
HEADER_LIMIT = 8
PREFIX_BYTES = 4096
BASE_KINDS = {'file_jr', 'file_tj'}
JOURNAL_KINDS = {'tj', 'jr'}
KINDS = {*BASE_KINDS, *JOURNAL_KINDS, 'source'}


class _ObservationError(ValueError):
    pass


def _text(value, maximum, *, empty=False):
    return (type(value) is str and len(value) <= maximum and (empty or bool(value.strip()))
            and all(ord(character) >= 32 and ord(character) != 127 for character in value))


def credential_address(value):
    return bool(re.search(r'(?i)(?:pwd|password|token|secret|authorization)\s*[=:]', value)
                or re.search(r'://[^/]*@', value))


def _journal_registration(profile, base_id):
    """Use only the selected base and its current application and RAC connections."""
    from .profile_resources import editor_context
    from .registrations import configuration_key, ras_connection_signature
    from .setup_profile import scoped_ras

    if profile is None or base_id is None:
        return None
    opened = editor_context(profile)
    graph = opened['profile']
    scope = next((item for item in scoped_ras(graph) if item['base_id'] == base_id), None)
    if scope is None:
        return None
    base = next(row for row in graph['bases'] if row['id'] == base_id)
    address = next(row['connection'] for row in opened['view']['bases'] if row['id'] == base_id)
    signature = ras_connection_signature(scope['connection'])
    address_key = configuration_key('server', address)
    matches = [row for row in base.get('registrations', []) if row['kind'] == 'ras'
               and row['cluster_id'].lower() == scope['cluster'].lower()
               and row['infobase_id'].lower() == scope['infobase'].lower()
               and row['ras_connection_sha256'] == signature
               and (row['connection'] == address or
                    (address_key is not None and configuration_key('server', row['connection']) == address_key))]
    return matches[0] if len(matches) == 1 and matches[0]['cluster_port'] else None


def select_journal_folder(path, profile=None, base_id=None):
    """Resolve standard server directory names lexically. No filesystem or RAC access."""
    from .rac import UUID

    if not _text(path, 2048) or credential_address(path):
        raise InputError('Укажите путь к папке журнала без учётных данных.')
    path = path.strip()
    windows = PureWindowsPath(path)
    folder = windows if windows.drive or '\\' in path else PurePosixPath(path)

    def label(item):
        if not item.name and isinstance(item, PureWindowsPath) and item.drive.startswith('\\\\'):
            return item.drive.rsplit('\\', 1)[-1]
        return item.name

    name, parent, grandparent = (label(item).casefold() for item in (folder, folder.parent, folder.parent.parent))
    registry = re.fullmatch(r'reg_(\d{1,5})', name)
    id_directory = UUID.fullmatch(name) and re.fullmatch(r'reg_(\d{1,5})', parent)
    log_directory = name == '1cv8log' and UUID.fullmatch(parent) and re.fullmatch(r'reg_(\d{1,5})', grandparent)
    selected = dict(status='selected', path=path)
    if name != 'srvinfo' and not (registry or id_directory or log_directory):
        return selected
    if not folder.is_absolute() or '..' in folder.parts or windows.drive.startswith(('\\\\?', '\\\\.')):
        return dict(status='choose_folder', message='Укажите полный обычный путь к папке 1Cv8Log нужной базы.')
    registration = _journal_registration(profile, base_id)
    if registration is None:
        if log_directory:
            return selected
        return dict(status='choose_folder', message='Выберите папку 1Cv8Log нужной базы или папку с её снимком. Для выбора из srvinfo сначала добавьте эту базу из RAS.')

    port = registration['cluster_port']
    identifier = registration['infobase_id'].lower()
    matched_port = registry or id_directory or log_directory
    if matched_port and int(matched_port[1]) != port:
        return dict(status='choose_folder', message=f'В регистрации выбранной базы указан reg_{port}. Выберите папку этого кластера или отдельный снимок.')
    if (id_directory and name != identifier) or (log_directory and parent != identifier):
        return dict(status='choose_folder', message='Идентификатор папки отличается от регистрации выбранной базы. Выберите её папку или отдельный снимок.')
    if log_directory:
        return selected
    if windows.drive.startswith('\\\\'):
        host = windows.drive.split('\\')[2].casefold().rstrip('.')
        if host != registration['cluster_host'].casefold().rstrip('.'):
            return dict(status='choose_folder', message='Узел выбранной папки отличается от узла в RAS. Выберите точную папку 1Cv8Log или папку со снимком.')
    if name == 'srvinfo':
        folder = folder / f'reg_{port}'
    if not id_directory:
        folder = folder / identifier
    target = str(folder / '1Cv8Log')
    if len(target) > 2048:
        raise InputError('Полный путь к журналу превышает допустимую длину.')
    return dict(status='suggested', path=target, message='Путь к папке этой базы подставлен по регистрации RAS. Содержимое можно проверить отдельно.')


def normalize(request):
    if (type(request) is not dict or not {'items'} <= set(request) <= {'items', 'read_windows_share'}
            or type(request['items']) is not list or len(request['items']) > 100
            or type(request.get('read_windows_share', False)) is not bool):
        raise InputError('select up to 100 explicit paths')
    read_share = request.get('read_windows_share', False)
    seen = set()
    items = []
    for item in request['items']:
        if type(item) is not dict or not {'id', 'kind', 'path'} <= item.keys():
            raise InputError('invalid local source selection')
        identifier, kind, path = (item[key] for key in ('id', 'kind', 'path'))
        if not _text(identifier, 80) or identifier in seen or not _text(kind, 16) or kind not in KINDS or not _text(path, 2048):
            raise InputError('invalid local source identity or path')
        if credential_address(path):
            raise InputError('select an address without credentials')
        extras = set(item) - {'id', 'kind', 'path'}
        if kind == 'jr':
            if extras - {'platform_version', 'utc_offset'} or any(not _text(item[key], 64, empty=True) for key in extras):
                raise InputError('invalid local journal settings')
        elif kind == 'source':
            if extras - {'source_kind'} or item.get('source_kind', 'catalog') not in ('catalog', 'git'):
                raise InputError('invalid local source layout')
        elif extras:
            raise InputError('unexpected local source selection fields')
        items.append(dict(item))
        seen.add(identifier)
    if read_share:
        if len(items) != 1 or items[0]['kind'] not in JOURNAL_KINDS:
            raise InputError('select one journal source for the Windows share check')
        return dict(items=items, read_windows_share=True)
    return dict(items=items)


def from_bases(bases, *, kind='file_jr'):
    if kind not in BASE_KINDS or type(bases) is not list or len(bases) > 100:
        raise InputError('select file infobases in the setup helper')
    items = []
    for item in bases:
        if (type(item) is not dict or set(item) != {'id', 'mode', 'connection'}
                or item['mode'] not in ('file', 'server', 'unknown') or not _text(item['id'], 80)
                or not _text(item['connection'], 2048, empty=True)):
            raise InputError('invalid file infobase selection')
        if item['mode'] == 'file' and item['connection'].strip():
            path = item['connection'].strip() if kind == 'file_jr' else item['connection']
            items.append(dict(id=item['id'], kind=kind, path=path))
    return normalize(dict(items=items))


def from_profile(profile, *, find=None):
    from .profile_resources import effective_profile
    from .profiles import validate_profile

    current = effective_profile(validate_profile(profile))
    if find:
        return from_bases([{key: row[key] for key in ('id', 'mode', 'connection')} for row in current['bases']], kind=find)
    rows = []
    for source in current['sources']:
        kind, settings = source['type'], source['settings']
        if kind not in ('tj', 'jr', 'source') or settings.get('transport') == 'sftp':
            continue
        item = dict(id=source['id'], kind=kind, path=source['path'])
        if kind == 'jr':
            item.update({key: settings[key] for key in ('platform_version', 'utc_offset') if key in settings})
        elif kind == 'source':
            item['source_kind'] = settings.get('kind', 'catalog')
        rows.append(item)
    return normalize(dict(items=rows))


def _ordinary_path(value, *, allow_unc=False):
    unc = os.name == 'nt' and allow_unc and value.startswith(('\\\\', '//'))
    if ((value.startswith(('\\', '//')) and not unc) or '://' in value
            or re.match(r'[^/\\]+@[^/\\]+:', value)):
        raise _ObservationError('separate_access_required')
    path = Path(value)
    if not path.is_absolute() or '..' in path.parts:
        raise _ObservationError('absolute_path_required')
    if os.name == 'nt':
        import ctypes

        try:
            if unc:
                input_files.windows_share_path(path)
            else:
                for part in path.parts[1:]:
                    input_files.name_parts(part)
        except ValueError as error:
            raise _ObservationError('unsupported_path') from error
        # Only explicitly selected UNC inputs opt into current Windows access.
        # Other network drive forms have no share-relative input scope here.
        if not unc and ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(path.anchor)) not in (2, 3, 6):
            raise _ObservationError('separate_access_required')
    return path


def _chain(path):
    try:
        return input_files.chain(path)
    except InputError as error:
        raise _ObservationError('linked_path') from error


def _peek(path):
    ancestry = _chain(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise _ObservationError('unsupported_path')
    signature = input_files.signature(before)
    options = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, options), 'rb') as stream:
        if input_files.signature(os.fstat(stream.fileno())) != signature:
            raise _ObservationError('changed_during_check')
        data = stream.read(PREFIX_BYTES)
        if input_files.signature(os.fstat(stream.fileno())) != signature:
            raise _ObservationError('changed_during_check')
    if _chain(path) != ancestry or input_files.signature(path.lstat()) != signature:
        raise _ObservationError('changed_during_check')
    return data


def _entries(directory, limit=ENTRY_LIMIT):
    ancestry = _chain(directory)
    signature = input_files.signature(directory.lstat())
    result = []
    with os.scandir(directory) as entries:
        for entry in entries:
            if len(result) == limit:
                break
            result.append(Path(entry.path))
        else:
            entry = None
    if _chain(directory) != ancestry or input_files.signature(directory.lstat()) != signature:
        raise _ObservationError('changed_during_check')
    return sorted(result, key=lambda path: (path.name.casefold(), path.name)), entry is not None


def _journal_entries(path, limit=ENTRY_LIMIT):
    try:
        return _entries(path, limit)
    except _ObservationError as error:
        if str(error) != 'changed_during_check' or not path.drive.startswith('\\\\'):
            raise
        return _entries(path, limit)


def _file_journal(base):
    if base.name.casefold() == '1cv8.1cd':
        _chain(base)
        if not stat.S_ISREG(base.lstat().st_mode):
            raise _ObservationError('infobase_file_not_found')
        base = base.parent
    items, limited = _entries(base)
    if limited:
        raise _ObservationError('scan_limit')
    files = [path for path in items if path.name.casefold() == '1cv8.1cd']
    folders = [path for path in items if path.name.casefold() == '1cv8log']
    if len(files) > 1 or len(folders) > 1:
        raise _ObservationError('journal_group_ambiguous')
    if not files:
        raise _ObservationError('infobase_file_not_found')
    _chain(files[0])
    if not stat.S_ISREG(files[0].lstat().st_mode):
        raise _ObservationError('infobase_file_not_found')
    if not folders:
        raise _ObservationError('journal_location_unknown')
    _chain(folders[0])
    if not stat.S_ISDIR(folders[0].lstat().st_mode):
        raise _ObservationError('journal_location_unknown')
    return folders[0]


def _read_header(row, path):
    result = _peek(path)
    row['headers_checked'] += 1
    return result


def _jr(path, directory, row, item):
    if directory:
        children, limited = _journal_entries(path)
        if limited:
            raise _ObservationError('scan_limit')
        members = [child for child in children if child.name.casefold() == '1cv8.lgf' or child.suffix.casefold() in ('.lgp', '.lgd')]
    else:
        members = [path] if path.suffix.casefold() == '.lgd' else []
    row['files_observed'] = len(members)
    if not members:
        return 'journal_files_missing'
    if len({member.name.casefold() for member in members}) != len(members):
        return 'journal_group_ambiguous'
    if any(member.suffix.casefold() == '.lgd' for member in members):
        if len(members) != 1:
            return 'journal_group_ambiguous'
        journal = members[0]
        data = _read_header(row, journal)
        if not data.startswith(native_jr.lgd.SQLITE_MAGIC) or len(data) < 100:
            return 'header_unrecognized'
        row.update(format='jr_sqlite', snapshot_confirmation_required=True,
                   time_status='native_utc' if item.get('utc_offset') in (None, '', '+00:00') else 'offset_conflicts_with_utc')
        try:
            native_jr.reject_sidecars(journal)
        except InputError:
            return 'snapshot_required'
        if data[18:20] != b'\x01\x01':
            return 'snapshot_required'
        if item['kind'] == 'file_jr':
            row['candidate_path'] = str(journal)
        return 'header_seen'
    dictionary = next((child for child in members if child.name.casefold() == '1cv8.lgf'), None)
    parts = [child for child in members if child.suffix.casefold() == '.lgp']
    if dictionary is None or not parts:
        return 'journal_group_incomplete'
    matches = [native_jr.HEADER.match(_read_header(row, child)) for child in (dictionary, *parts[:HEADER_LIMIT - 1])]
    if any(match is None for match in matches):
        return 'header_unrecognized'
    if len({match[1].lower() for match in matches}) != 1:
        return 'journal_group_ambiguous'
    version = item.get('platform_version')
    offset = item.get('utc_offset')
    time_status = ('offset_unknown' if not offset else 'declared_offset'
                   if re.fullmatch(r'[+-](?:[01][0-9]|2[0-3]):[0-5][0-9]', offset) and offset != '-00:00' else 'invalid_offset')
    row.update(format='jr_sequential', sampling_limited=len(members) > HEADER_LIMIT,
        version_status=('unknown' if not version else 'declared_supported' if version in native_jr.SEQUENTIAL_PROFILES else 'declared_unsupported'),
        time_status=time_status)
    if item['kind'] == 'file_jr':
        row['candidate_path'] = str(path)
    elif version in (None, '', native_jr.WINDOWS_SERVER_PLATFORM) and time_status != 'invalid_offset':
        # These are names seen in the bounded listing, not timestamps of recorded events.
        # Do not infer the order of a mixed or unrecognised layout.
        names = [part.stem for part in parts]
        if all(re.fullmatch('[0-9]{14}', key) for key in names):
            try:
                for key in names:
                    datetime.strptime(key, '%Y%m%d%H%M%S')
            except ValueError:
                pass
            else:
                row['rotation_names'] = sorted(names, reverse=True)
    return 'select_journal_parts' if len(parts) > 31 else 'header_seen'


def _samples(root, suffixes):
    pending = [(root, 0)]
    chosen = []
    visited = 0
    limited = False
    while pending and visited < ENTRY_LIMIT and len(chosen) < HEADER_LIMIT:
        directory, depth = pending.pop(0)
        children, capped = _entries(directory, ENTRY_LIMIT - visited)
        limited |= capped
        for child in children:
            visited += 1
            if len(chosen) == HEADER_LIMIT:
                limited = True
                break
            if child.name == '.git':
                continue
            info = child.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
                limited = True
                continue
            if stat.S_ISREG(info.st_mode) and child.suffix.casefold() in suffixes:
                chosen.append(child)
            elif stat.S_ISDIR(info.st_mode):
                if depth < 2:
                    pending.append((child, depth + 1))
                else:
                    limited = True
    return chosen, limited or bool(pending)


def _json_header_seen(raw):
    first, newline, _ = raw.partition(b'\n')
    if not newline:
        return False
    try:
        text = first.decode('utf-8-sig')
    except UnicodeDecodeError:
        return False
    return text.lstrip().startswith('{') and native_tj.json_record_seen(text)


def _tj(path, directory, row):
    files, limited = _samples(path, {'.log', '.txt'}) if directory else ([path], False)
    row.update(files_observed=len(files), sampling_limited=limited)
    seen = set()
    recognized = empty = 0
    events, fields = set(), set()
    for member in files:
        raw = _read_header(row, member)
        if raw in (b'', native_tj.BOM):
            empty += 1
            continue
        prefix = raw.decode('utf-8-sig', errors='replace')
        line = next((value for value in prefix.splitlines() if value.strip()), '')
        matches = {name for name, header in native_tj.HEADERS.items() if header.match(line)}
        if not matches and _json_header_seen(raw):
            matches.add(native_tj.JSON_ISO)
        if matches:
            seen.update(matches)
            recognized += 1
            if len(matches) == 1:
                names = native_tj.preview_line_names(raw, next(iter(matches)))
                if names is not None:
                    events.update(names[0])
                    fields.update(names[1])
    row.update(recognized_headers=recognized, empty_files=empty,
               sample_events=sorted(events), sample_fields=sorted(fields))
    if len(seen) == 1:
        row['format'] = 'tj_' + seen.pop()
        return 'header_seen' if recognized == len(files) else 'partial_headers'
    if seen:
        return 'mixed_tj_headers'
    return 'header_unrecognized' if files else 'scan_limit' if limited else 'no_supported_files_seen'


def suggest_tj_settings(row, current):
    """Use consistent observed headers without inferring their version, clock or coverage."""
    settings_by_header = {
        'tj_minute': dict(format=native_tj.FORMAT, timestamp_format='minute'),
        'tj_iso': dict(format=native_tj.FORMAT, timestamp_format='iso'),
        'tj_json_iso': dict(format=native_tj.JSON_FORMAT, timestamp_format='iso'),
    }
    settings = settings_by_header.get(row.get('format'))
    recognized = row.get('recognized_headers', 0)
    if (settings is None or row.get('status') not in ('header_seen', 'partial_headers')
            or recognized == 0 or recognized + row.get('empty_files', 0) != row['headers_checked']):
        return None
    version = current.get('platform_version')
    if (version and version not in native_tj.PLATFORM_VERSIONS
            or version == native_tj.WINDOWS_SERVER_VERSION and row['format'] == 'tj_iso'):
        return dict(status='unsupported', basis='sample_headers')
    if (any(current.get(key) not in (None, '', value) for key, value in settings.items())
            or version == native_tj.WINDOWS_SERVER_VERSION and row['format'] == 'tj_json_iso'
            and current.get('placement') not in (None, '', 'plain')):
        return dict(status='different', basis='sample_headers', settings=settings)
    if all(current.get(key) == value for key, value in settings.items()):
        return None
    return dict(status='suggested', basis='sample_headers', settings=settings)


def select_source_folder(value, *, explain=False):
    """Recognize a local export chosen in setup by ordinary marker filenames only."""
    if not _text(value, 2048) or credential_address(value):
        raise InputError('Укажите обычный путь к исходникам без учётных данных.')
    selected = dict(status='selected', path=value)
    try:
        folder = _ordinary_path(value)
        if explain and not stat.S_ISDIR(_chain(folder)[-1][3]):
            raise _ObservationError('directory_required')
        nested = [folder / 'src' / 'cf']
        if folder.name.casefold() == 'src':
            nested.append(folder / 'cf')
        found = []
        for candidate in (folder, *nested):
            try:
                mode = _chain(candidate / 'Configuration.xml')[-1][3]
            except (FileNotFoundError, NotADirectoryError):
                continue
            if stat.S_ISREG(mode):
                if candidate == folder:
                    if explain:
                        selected['message'] = 'В указанной папке найден Configuration.xml.'
                    return selected
                found.append(candidate)
    except (OSError, _ObservationError):
        if explain:
            selected['message'] = 'Не удалось проверить эту папку. Укажите доступную папку выгрузки.'
        return selected
    if len(found) == 1 and len(str(found[0])) <= 2048:
        relative = found[0].relative_to(folder).as_posix()
        return dict(status='selected', path=str(found[0]), message=f'Найдена выгрузка конфигурации в {relative}. Путь подставлен.')
    if len(found) > 1:
        selected['message'] = 'Найдено несколько выгрузок. Выберите папку нужной конфигурации.'
    elif explain:
        selected['message'] = 'В выбранной папке и стандартных подпапках не найден Configuration.xml. Можно выбрать папку с модулями вручную.'
    return selected


def _source(path, directory, row, source_kind):
    if not directory:
        return 'directory_required'
    if source_kind == 'git':
        for marker in (path / '.git', path / 'HEAD'):
            try:
                _chain(marker)
            except FileNotFoundError:
                continue
            row['format'] = 'git_layout'
            return 'repository_marker_seen'
        return 'no_supported_files_seen'
    files, limited = _samples(path, {'.xml', '.bsl'})
    row.update(files_observed=len(files), sampling_limited=limited)
    if files:
        _read_header(row, files[0])
        row['format'] = 'xml_bsl_files'
        return 'source_files_seen'
    return 'scan_limit' if limited else 'no_supported_files_seen'


def file_base_path(value):
    if re.match(r'(?i)^file\s*=', value):
        from .discovery import describe_connection

        try:
            connection = describe_connection(value)
        except InputError as error:
            raise _ObservationError('invalid_file_connection') from error
        if connection['mode'] != 'file':
            raise _ObservationError('invalid_file_connection')
        value = connection['connection']
    return _ordinary_path(value)


def _file_tj(item, row, *, stop):
    from . import logcfg_discovery, logcfg_observation, logcfg_xml

    info, snapshot = logcfg_discovery.observe_file(item['path'], stop=stop)
    if snapshot is None:
        return info['status']
    try:
        locations = logcfg_observation.declared_locations(snapshot['raw'])
    except logcfg_xml.XmlIssue:
        return 'invalid_or_unsupported_xml'
    row.update(locations, platform_version=info['platform_version'], version_status='observed_client')
    return 'logcfg_locations_found' if row['candidate_paths'] else 'logcfg_location_unknown'


def _observe(item, row, *, stop, read_windows_share=False):
    kind = item['kind']
    if kind == 'file_tj':
        return _file_tj(item, row, stop=stop)
    if kind == 'file_jr':
        path = _file_journal(file_base_path(item['path']))
    else:
        path = _ordinary_path(item['path'], allow_unc=read_windows_share and kind in JOURNAL_KINDS)
    if path.drive.startswith('\\\\'):
        row['transport'] = 'smb'
    _chain(path)
    mode = path.lstat().st_mode
    directory = stat.S_ISDIR(mode)
    if not directory and not stat.S_ISREG(mode):
        return 'unsupported_path'
    if kind in JOURNAL_KINDS and not directory and path.suffix.casefold() == '.zip':
        if _read_header(row, path)[:4] in (b'PK\x03\x04', b'PK\x05\x06'):
            row['format'] = 'zip'
            return 'archive_selection_required'
        return 'header_unrecognized'
    if kind in ('file_jr', 'jr'):
        return _jr(path, directory, row, item)
    if kind == 'tj':
        return _tj(path, directory, row)
    return _source(path, directory, row, item.get('source_kind', 'catalog'))


def local_zip_catalogue(item, *, read_windows_share=False):
    """Inspect an archive within the caller's explicit source scope."""
    import unicodedata
    from . import input_intake

    try:
        if item['kind'] not in JOURNAL_KINDS:
            return 'unsupported_path', None
        path = _ordinary_path(item['path'], allow_unc=read_windows_share)
        if path.suffix.casefold() != '.zip':
            return 'unsupported_path', None
        settings = input_files.normalize([dict(kind='zip', path=str(path))])
        result = input_intake.catalogue(settings)
        for member in result['members']:
            if any(unicodedata.category(c) in ('Cf', 'Cc', 'Zl', 'Zp') for c in member['relative_path']):
                raise InputError('unsupported display character')
        return 'archive_selection_required', result
    except _ObservationError as error:
        return str(error), None
    except FileNotFoundError:
        return 'not_found', None
    except PermissionError as error:
        return ('file_busy' if getattr(error, 'winerror', None) == 32 else 'access_denied'), None
    except (ValueError, OSError, OverflowError):
        return 'archive_preview_unavailable', None


def _header_notes(row):
    """Explain only the bounded local header observation shared by both setup clients."""
    checked = row['headers_checked']
    if not checked or not row['files_observed'] or row['kind'] not in ('tj', 'jr', 'file_jr'):
        return
    notes = []
    if row['kind'] == 'tj':
        if 'recognized_headers' not in row:
            return  # Interrupted sample. No aggregate counts from a partial read.
        recognized, empty = row['recognized_headers'], row['empty_files']
        notes.append(f'Проверено файлов {checked} · распознано {recognized} · пустых {empty} · '
                     f'не распознано {checked - recognized - empty}.')
        if row['sample_events'] or row['sample_fields']:
            if row['sample_events']:
                notes.append('События в первых строках — ' + ', '.join(row['sample_events']) + '.')
            if row['sample_fields']:
                notes.append('Поля в первых строках — ' + ', '.join(row['sample_fields']) + '.')
        else:
            notes.append('События и поля в первых строках не определены.')
        if checked == empty:
            row['header_title'] = 'В проверенных файлах пока нет записей'
            notes.append('Выберите папку с записями за нужное время.')
        elif row['status'] == 'partial_headers' and checked == recognized + empty:
            row['header_title'] = 'Заголовки ТЖ читаются, часть файлов пустая'
        if row.get('format') == 'tj_minute':
            notes.append('Для сверки времени нужны час файла и часовой пояс.')
    else:
        notes.append(f"Проверено заголовков {checked} из {row['files_observed']}. События ЖР ещё не читались.")
    if row['sampling_limited']:
        notes.append('Проверка выборочная. В остальных файлах могут быть другие записи.')
    notes.append('Период, узлы, принадлежность к базе и полноту записей нужно проверить при разборе.')
    row['header_notes'] = notes


def inspect(request, *, stop=lambda: None):
    request = normalize(request)
    rows = []
    for item in request['items']:
        if reason := stop():
            raise TimeoutError(reason)
        row = dict(id=item['id'], kind=item['kind'], format=None, candidate_path=None, version_status='unknown',
                   files_observed=0, headers_checked=0, sampling_limited=False, coverage_verified=False)
        try:
            row['status'] = _observe(item, row, stop=stop, read_windows_share=request.get('read_windows_share', False))
        except _ObservationError as error:
            row['status'] = str(error)
        except FileNotFoundError:
            row['status'] = 'not_found'
        except PermissionError as error:
            row['status'] = 'file_busy' if getattr(error, 'winerror', None) == 32 else 'access_denied'
        except (OSError, ValueError):
            row['status'] = 'check_unavailable'
        _header_notes(row)
        rows.append(row)
    scope = 'local_configuration_and_file_observation' if any(row['kind'] == 'file_tj' for row in rows) else 'local_metadata_and_sample_headers'
    if any(row.get('transport') == 'smb' for row in rows):
        scope = 'selected_filesystem_metadata_and_sample_headers'
    return dict(items=rows, scope=scope, max_header_bytes=PREFIX_BYTES,
                collection_started=False, database_opened=False)
