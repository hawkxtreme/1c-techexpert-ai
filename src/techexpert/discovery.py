"""Explicit bounded discovery of configured registrations, not runtime ownership."""
from collections import Counter
import configparser
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import time
from urllib.parse import urlsplit,urlunsplit

from .inputs import InputError,read_snapshot

PARAMETER=re.compile(r'\s*([A-Za-z][A-Za-z0-9_]*)\s*=\s*(?:"((?:[^"\r\n]|"")*)"|([^;"\r\n]*))\s*(?:;|$)')


def default_starter_path():
    """A suggested location only. Never inspect its existence or follow lists."""
    if os.name=='nt':return Path(os.environ.get('APPDATA',Path.home()/'AppData/Roaming'))/'1C/1CEStart/ibases.v8i'
    if os.name=='posix':return Path.home()/'.1C/1cestart/ibases.v8i'
    return None


def sqlcmd_paths():
    """Find named local client files without running them or opening a SQL connection."""
    directories = list(os.get_exec_path()[:64])
    if os.name == 'nt':
        for key in ('ProgramW6432', 'ProgramFiles', 'ProgramFiles(x86)'):
            if os.environ.get(key):
                root = Path(os.environ[key])
                directories.append(str(root / 'sqlcmd'))
                sdk = root / 'Microsoft SQL Server/Client SDK/ODBC'
                directories.extend(str(sdk / version / 'Tools/Binn') for version in ('180', '170', '130'))
    return _tool_paths('sqlcmd', directories)


def _local_folder(folder, drives):
    if not folder.is_absolute() or '..' in folder.parts or len(str(folder)) > 1500:
        return False
    if os.name != 'nt':
        return True
    if not re.fullmatch(r'[A-Za-z]:', folder.drive):
        return False
    if folder.anchor not in drives:
        import ctypes
        drives[folder.anchor] = ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(folder.anchor)) == 3
    return drives[folder.anchor]


def rac_paths():
    """Find ordinary executables in PATH and versioned local platform installations, in preference order."""
    from itertools import islice
    from . import input_files

    directories = list(os.get_exec_path()[:64])
    if os.name == 'nt':
        roots = dict.fromkeys(Path(os.environ[key]) / '1cv8' for key in ('ProgramW6432','ProgramFiles','ProgramFiles(x86)')
                              if os.environ.get(key))
        versions = []
        drives = {}
        for root in roots:
            if not _local_folder(root, drives):
                continue
            try:
                if input_files.chain(root)[-1][-1] != stat.S_IFDIR:
                    continue
                with os.scandir(root) as contents:
                    entries = list(islice(contents, 129))
                if len(entries) > 128:
                    continue
                for item in entries:
                    if re.fullmatch(r'8\.[0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,6}', item.name):
                        version = tuple(map(int, item.name.split('.')))
                        versions.append((version, str(root / item.name / 'bin')))
            except (OSError, ValueError):
                continue
        directories.extend(folder for _, folder in sorted(versions, key=lambda row: row[0], reverse=True))
    return _tool_paths('rac', directories)


def _tool_paths(tool, directories):
    from . import input_files

    name = tool + '.exe' if os.name == 'nt' else tool
    local_drives = {}
    found = []
    seen = set()
    for directory in directories:
        folder = Path(directory.strip('"'))
        path = folder / name
        if not _local_folder(folder, local_drives) or len(str(path)) > 1500 or path in seen:
            continue
        seen.add(path)
        try:
            if input_files.chain(path)[-1][-1] == stat.S_IFREG and os.access(path, os.X_OK):
                found.append(str(path))
                if len(found) == 12:
                    break
        except (OSError, ValueError):
            continue
    return found


def _text(value,limit=2048,*,empty=False):
    if not isinstance(value,str) or len(value)>limit or any(ord(c)<32 for c in value) or (not empty and not value.strip()):raise InputError('invalid discovery field')
    return value.strip()


def connection_parameters(connection, *, allow_options=True):
    """Parse the whole description; unknown options are never returned as data."""
    connection=_text(connection,16384,empty=True);offset=0;values={}
    while offset<len(connection):
        match=PARAMETER.match(connection,offset)
        if match is None:raise InputError('unsupported or ambiguous connection description')
        key=match[1].lower()
        if key in values:raise InputError('duplicate connection parameter')
        values[key]=match[2].replace('""','"') if match[2] is not None else match[3].strip()
        offset=match.end()
    supported = {'file', 'srvr', 'ref', 'ws'}
    if not allow_options and values.keys() - supported:
        raise InputError('unsupported option in manual connection description')
    return {k:v for k,v in values.items() if k in supported}


def _render(key,value):
    # Keep existing simple Srvr/Ref addresses, quote values with delimiters.
    if re.fullmatch(r'[\w.\[\]:,/-]+',value):return key+'='+value
    return key+'="'+value.replace('"','""')+'"'


def describe_connection(connection):
    return _describe_connection(connection_parameters(connection))


def _describe_connection(params):
    if sum((bool(params.get('file')),bool(params.get('srvr') or params.get('ref')),bool(params.get('ws'))))>1:raise InputError('ambiguous storage/connection description')
    if params.get('file'):return dict(mode='file',connection=_text(params['file']))
    if params.get('ws'):
        try:
            url=urlsplit(params['ws']);host=url.hostname or '';port=url.port
            if url.scheme not in ('http','https') or not host:raise ValueError('unsupported publication URL')
            if ':' in host:host='['+host+']'
            if port is not None:host+=':'+str(port)
            address=urlunsplit((url.scheme,host,url.path,'',''))
        except ValueError as exc:raise InputError('invalid publication URL') from exc
        return dict(mode='unknown',connection=_text(address))
    present=[(key,params[key]) for key in ('srvr','ref') if params.get(key)]
    return dict(mode='server' if len(present)==2 else 'unknown',connection=';'.join(_render('Srvr' if k=='srvr' else 'Ref',_text(v)) for k,v in present))


def _file_infobase_folder(path):
    """Recognize the standard database filename without opening the path."""
    if path.endswith(('/', '\\')):
        return path
    windows = PureWindowsPath(path)
    if windows.is_absolute():
        selected = windows
    elif path.startswith('/'):
        selected = PurePosixPath(path)
    else:
        return path
    return str(selected.parent) if selected.name.casefold() == '1cv8.1cd' else path


class ManualBaseNameRequired(InputError):
    """The address can be used once the employee supplies a display name."""


def manual_connection(mode, address, name=''):
    """Normalize a manually pasted address without probing the infobase."""
    if mode not in ('unknown', 'file', 'server'):
        raise InputError('Выберите тип базы.')
    address = _text(address, 1500, empty=True)
    name = _text(name, 120, empty=True)
    if re.search(r'(?i)(?:^|;)\s*(?:usr|user|pwd|password|token|secret|authorization)\s*=|://[^/]*@', address):
        raise InputError('Вставьте адрес базы без имени пользователя, пароля и токена.')
    suggested = ''
    if re.match(r'(?i)(?:File|Srvr|Ref|WS)\s*=', address):
        try:
            params = connection_parameters(address, allow_options=False)
            parsed = _describe_connection(params)
            if not parsed['connection']:
                raise InputError('empty manual connection')
        except InputError as error:
            raise InputError('Проверьте строку подключения 1С. Укажите File, Srvr и Ref или WS.') from error
        suggested = params.get('ref', '')
    else:
        path = address[1:-1] if len(address) >= 2 and address.startswith('"') and address.endswith('"') else address
        path_parts = PureWindowsPath(path)
        if path_parts.is_absolute() or path.startswith('/'):
            parsed = dict(mode='file', connection=path)
        else:
            parsed = dict(mode=mode, connection=address)
    if parsed['mode'] == 'file':
        parsed['connection'] = _file_infobase_folder(parsed['connection'])
        suggested = PureWindowsPath(parsed['connection']).name
    if mode != 'unknown' and parsed['mode'] not in ('unknown', mode):
        raise InputError('Тип базы расходится со строкой подключения. Выберите определение по адресу или нужный тип.')
    if not name and len(suggested) <= 120:
        name = suggested
    if not name:
        raise ManualBaseNameRequired('Укажите название базы.')
    return dict(name=name, mode=parsed['mode'] if mode == 'unknown' else mode, connection=parsed['connection'])


MAX_STARTER_SELECTION = 100
MAX_STARTER_LOOKUP_TEXT = 65536


def lookup_address(value):
    """Use the same canonical 1C address as manual registration. Preserve case in web and POSIX paths."""
    from .registrations import configuration_key

    value = value.strip()
    if re.match(r'(?i)^(file|srvr|ref|ws)\s*=', value):
        try:
            parts = connection_parameters(value, allow_options=False)
            address = _describe_connection(parts)
        except InputError:
            return ('invalid', '')
        kind, value = address['mode'], parts.get('ws', address['connection'])
        if kind == 'server':
            key = configuration_key(kind, value)
            if key:
                return (*key[:-1], key[-1].casefold())
            return ('server', value.casefold())
        if kind == 'unknown' and 'ws' not in parts:
            return ('invalid', '')
    if re.match(r'(?i)^https?://', value):
        return configuration_key('unknown', value) or ('invalid', '')
    path = value[1:-1] if len(value) >= 2 and value.startswith('"') and value.endswith('"') else value
    if PureWindowsPath(path).is_absolute() or path.startswith('/'):
        return configuration_key('file', _file_infobase_folder(path))
    return None


def starter_names(base, registrations):
    return [r['entry_name'] for r in (registrations or {}).get(base['id'], ())
            if r.get('kind') == 'starter' and r.get('entry_name') and r['entry_name'] != base['name']]


def match_starter_lines(bases, text, *, registrations=None):
    """Resolve each supplied line against registrations already displayed. Never open a source."""
    if type(text) is not str or len(text) > MAX_STARTER_LOOKUP_TEXT:
        raise InputError('Список слишком велик. Вставьте до 100 названий или адресов.')
    lines = [(number, value.strip()) for number, value in enumerate(text.splitlines(), 1) if value.strip()]
    if not 1 <= len(lines) <= MAX_STARTER_SELECTION:
        raise InputError('Вставьте от 1 до 100 непустых строк.')
    index = {}
    for base in bases:
        keys = {('name', base['name'].strip().casefold())}
        keys.update(('name', name.strip().casefold()) for name in starter_names(base, registrations))
        address = base['connection']
        locator = lookup_address(address)
        if locator and locator[0] != 'invalid':
            keys.add(locator)
        if base['mode'] == 'server' and locator and locator[0] == 'server':
            parts = connection_parameters(address)
            keys.update([('name', parts['ref'].casefold()),
                         ('name', (parts['srvr'] + ' / ' + parts['ref']).casefold())])
        for key in keys:
            index.setdefault(key, set()).add(base['id'])
    result = []
    for line, value in lines:
        if len(value) > 1500 or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise InputError(f'Проверьте длину и формат строки {line}.')
        locator = lookup_address(value) or ('name', value.casefold())
        ids = index.get(locator, ())
        if len(ids) == 1:
            result.append(dict(line=line, status='matched', id=next(iter(ids))))
        else:
            result.append(dict(line=line, status='ambiguous' if ids else 'missing'))
    return result


def _starter_sections(text):
    settings = dict(strict=True, interpolation=None, delimiters=('=',))
    parser = configparser.RawConfigParser(**settings)
    try:
        parser.read_string(text)
    except configparser.DuplicateSectionError:
        # Display names may repeat, while options within each registration stay strict.
        names = {}
        lines = []
        for line in text.splitlines(keepends=True):
            header = parser.SECTCRE.match(line.strip())
            if header and header['header'] != parser.default_section:
                identifier = 'registration-' + str(len(names))
                names[identifier] = header['header']
                indent = line[:len(line) - len(line.lstrip())]
                line = indent + '[' + identifier + ']\n'
            lines.append(line)
        parser = configparser.RawConfigParser(**settings)
        parser.read_string(''.join(lines))
        return parser, names
    return parser, {name: name for name in parser.sections()}


def inspect_starter(path):
    """Read exactly the selected list, including explicitly selected shared lists."""
    source=os.path.abspath(os.fspath(path));_text(source)
    data=read_snapshot(path,1024*1024)
    try:text=data.decode('utf-8-sig');encoding='utf-8'
    except UnicodeDecodeError:text=data.decode('cp1251');encoding='cp1251_legacy'
    try:
        parser, names = _starter_sections(text)
    except configparser.Error as exc:
        raise InputError('unsupported or ambiguous starter list') from exc
    counts = Counter(names[section] for section in parser.sections())
    if len(parser.sections())>1000:raise InputError('starter registration count exceeds limit')
    bases=[];registrations={};seen=set();digest=hashlib.sha256(data).hexdigest();captured=datetime.now(timezone.utc).isoformat()
    for section in parser.sections():
        connection=parser.get(section,'Connect',fallback='')
        if not connection:continue
        entry_name = _text(names[section])
        entry_id = _text(parser.get(section,'ID',fallback=''),128,empty=True)
        if counts[names[section]] > 1 and not entry_id:
            raise InputError('ambiguous repeated starter name without registration ID')
        if entry_id and entry_id.casefold() in seen:raise InputError('duplicate or ambiguous starter entry ID')
        if entry_id:seen.add(entry_id.casefold())
        description=describe_connection(connection)
        identity=hashlib.sha256((source+'\0'+('ID='+entry_id.casefold() if entry_id else names[section])).encode()).hexdigest()[:16]
        # Keep the original label in provenance and retain a short, distinguishable profile name.
        name = entry_name
        if len(name) > 120:
            name = f'{entry_name[:68]}…{entry_name[-32:]} [{identity}]'
        bases.append(dict(id=identity,name=name,**description))
        registrations[identity]=[dict(kind='starter',source_path=source,source_sha256=digest,entry_id=entry_id,entry_name=entry_name,
            mode=description['mode'],connection=description['connection'],captured_at=captured)]
    result=dict(schema_version=1,bases=bases,registrations=registrations,encoding=encoding,connections_opened=False,source_files_read=1,
        limitations=['Starter entry IDs are scoped to their selected list; they are not cluster infobase UUIDs.',
                     'No common-list reference, publication, database, log path or source repository was opened.'])
    if len(json.dumps(result,ensure_ascii=False).encode())>8*1024*1024:raise InputError('starter discovery result exceeds limit')
    return result


def inspect_default_starter():
    """Snapshot the executor's standard list for an explicitly opened setup."""
    path = default_starter_path()
    if path is None or not path.is_absolute():
        return dict(status='unavailable', message='Путь к списку стартера неизвестен.', bases=[])
    try:
        found = inspect_starter(path)
    except FileNotFoundError:
        return dict(status='missing', message='Стандартный список баз 1С отсутствует.', bases=[])
    except OSError:
        return dict(status='unreadable', message='Не удалось прочитать стандартный список баз 1С. Проверьте доступ.', bases=[])
    except InputError:
        return dict(status='invalid', message='Стандартный список баз 1С не удалось разобрать.', bases=[])
    bases = [base for base in found['bases'] if base['connection']]
    if not bases:
        return dict(status='empty', message='В стандартном списке нет баз с известным адресом.', bases=[])
    return dict(status='available', message='', bases=bases,
                registrations={base['id']: found['registrations'][base['id']] for base in bases})


def match_ras_registration(endpoint, connection, *, executable='rac', docker_container=None):
    """Match one exact configured server/port/Ref using two explicit, bounded catalogue reads."""
    from .registrations import configuration_key

    if (not isinstance(connection, str) or not 1 <= len(connection) <= 1500
            or set(connection_parameters(connection, allow_options=False)) != {'srvr', 'ref'}):
        raise InputError('Укажите только сервер 1С и имя ИБ в строке подключения.')
    key = configuration_key('server', connection)
    if not key or key[0] != 'server':
        raise InputError('Для точного поиска нужен один сервер 1С с именем ИБ.')
    options = dict(executable=executable, docker_container=docker_container)
    clusters = inspect_ras(endpoint, **options)['clusters']
    matches = [row for row in clusters if row.get('port') == key[2] and
               row.get('host', '').casefold().strip('[]') == key[1].strip('[]')]
    if len(matches) != 1:
        return dict(status='cluster_choice_required',
                    message='По адресу RAS не удалось однозначно определить кластер этой базы. Выберите кластер вручную.')
    found = inspect_ras(endpoint, cluster=matches[0]['cluster'], **options)
    bases = [row for row in found['bases'] if configuration_key(row['mode'], row['connection']) == key]
    if len(bases) != 1:
        return dict(status='registration_choice_required',
                    message='В кластере нет единственной регистрации с этим сервером, портом и именем ИБ. Проверьте адрес базы или выберите регистрацию вручную.')
    base, = bases
    records = found['registrations'][base['id']]
    if (len(records) != 1 or records[0]['kind'] != 'ras'
            or configuration_key('server', records[0]['connection']) != key):
        raise InputError('Регистрация RAS изменилась во время поиска. Повторите поиск.')
    return dict(status='matched', base=base, registrations=records, resources=found['resources'])


def inspect_ras(endpoint,*,executable='rac',docker_container=None,cluster=None,infobase=None,properties_via='ras'):
    """Inspect one explicit RAS scope with a total30s deadline; no SQL contact."""
    from .rac import InfobaseAccessDenied,RacClient,UUID,parse_rows,project_infobase_info
    if Path(executable).name.lower() not in ('rac','rac.exe'):raise InputError('choose the installed rac executable')
    client=RacClient(endpoint,executable=executable,docker_container=docker_container);deadline=time.monotonic()+30
    if cluster is not None:client.command('infobase_info' if infobase else 'infobases',cluster=cluster,infobase=infobase)
    elif infobase is not None:raise InputError('selected infobase requires a cluster UUID')
    if properties_via not in ('ras', 'windows-com', 'auto'):
        raise InputError('Unsupported infobase properties method')
    use_windows = properties_via == 'windows-com'
    if properties_via != 'ras':
        if infobase is None:
            raise InputError('Выберите UUID ИБ для чтения свойств.')
        from . import windows_cluster

    if use_windows:
        host = windows_cluster.require_platform(endpoint, docker_container)
    started=datetime.now(timezone.utc).isoformat()
    def time_left():
        remaining=min(23,deadline-time.monotonic())
        if remaining<=0:raise InputError('RAS discovery time budget exceeded')
        return remaining
    def execute(operation):
        options=dict(timeout_seconds=time_left())
        if operation=='infobase_info':options['infobase']=infobase
        return client.execute(operation,cluster=cluster if operation!='clusters' else None,**options)
    def uid(value):
        if not isinstance(value,str) or not UUID.fullmatch(value):raise InputError('invalid identity in RAS response')
        return value
    def clusters(text):
        rows=parse_rows(text)
        if len(rows)>100:raise InputError('RAS cluster count exceeds limit')
        result=[]
        for row in rows:
            value=dict(cluster=uid(row.get('cluster')),name=_text(row.get('name',''),120,empty=True),host=_text(row.get('host',''),256,empty=True))
            if row.get('port'):
                if not row['port'].isdecimal() or not 1<=int(row['port'])<=65535:raise InputError('invalid cluster port in RAS response')
                value['port']=int(row['port'])
            result.append(value)
        if len({r['cluster'].lower() for r in result})!=len(result):raise InputError('ambiguous duplicate RAS cluster')
        return result
    common=dict(schema_version=1,endpoint=endpoint,bases=[],registrations={},resources=dict(nodes=[],clusters=[],connections=[]),
        temporal_scope='current_snapshot_only',started_at=started,sql_connected=False,rac_client_scope=client.scope)
    if cluster is None:
        return dict(common,clusters=clusters(execute('clusters')),finished_at=datetime.now(timezone.utc).isoformat())
    namespace=dict(endpoint=endpoint,docker_container=docker_container,executable=str(executable))
    def identity(kind,*parts):return 'discovery-'+hashlib.sha256(json.dumps([kind,namespace,*parts],sort_keys=True,ensure_ascii=False).encode()).hexdigest()[:24]
    def base_id(ib):
        key=endpoint+'\0'+cluster+'\0'+ib
        if docker_container:key+='\0docker:'+docker_container
        return hashlib.sha256(key.encode()).hexdigest()[:24]
    def registration(kind,ib,ref,connection,**extra):
        return dict(kind=kind,endpoint=endpoint,cluster_id=cluster,infobase_id=ib,docker_container=docker_container,executable=str(executable),
            entry_name=ref,mode='server',connection=connection,captured_at=datetime.now(timezone.utc).isoformat(),ras_connection_sha256=connection_signature,**extra)
    def locator(ib):return 'RAS='+endpoint+';Cluster='+cluster+';IB='+ib
    rid=identity('ras-connection');cid=identity('cluster',cluster)
    common['resources']['connections']=[dict(id=rid,kind='rac',name=('RAS '+endpoint)[:120],address=endpoint,credential_ref='',
        settings=dict(executable=str(executable),**(dict(docker_container=docker_container) if docker_container else {})))]
    from .registrations import ras_connection_signature
    connection_signature=ras_connection_signature(common['resources']['connections'][0])
    if infobase is not None:
        observation = {}
        if not use_windows:
            try:
                rows, projected = project_infobase_info(execute('infobase_info'), infobase)
            except InfobaseAccessDenied as denial:
                if properties_via != 'auto':
                    raise
                try:
                    host = windows_cluster.require_platform(endpoint, docker_container)
                except InputError:
                    raise denial from None
                use_windows = True
            else:
                properties = rows[0]
                digest = hashlib.sha256(projected.encode()).hexdigest()
                kind = 'ras_info'
        if use_windows:
            properties, proof, digest = windows_cluster.read_properties(execute, time_left, host, cluster, infobase)
            observation = dict(windows_observation=proof)
            kind = 'windows_com_info'
        name=_text(properties.get('name',''),120)
        common['resources']['clusters']=[dict(id=cid,name='Кластер '+cluster,node_ids=[],ras_connection_id=rid,reported_identity=cluster)]
        common['bases']=[dict(id=base_id(infobase),name=name,mode='server',connection=locator(infobase))]
        common['registrations'][base_id(infobase)]=[registration(kind,infobase,name,locator(infobase),properties=properties,snapshot_sha256=digest,**observation)]
        return dict(common,cluster=cluster,properties=properties,finished_at=datetime.now(timezone.utc).isoformat(),
            limitations=['Selected current cluster metadata is not SQL access or historical source ownership.'])
    rows=parse_rows(execute('infobases'))
    if len(rows)>1000:raise InputError('RAS infobase count exceeds limit')
    observed=[]
    for row in rows:observed.append(dict(infobase=uid(row.get('infobase')),name=_text(row.get('name',''),120)))
    if len({r['infobase'].lower() for r in observed})!=len(observed):raise InputError('ambiguous duplicate RAS infobase')
    cluster_row=None;availability=dict(infobases='observed',cluster_properties='unavailable',nodes='unavailable')
    try:
        selected=[row for row in clusters(execute('clusters')) if row['cluster'].lower()==cluster.lower()]
        if len(selected)==1:cluster_row=selected[0];availability['cluster_properties']='observed'
    except (OSError,ValueError):pass
    nodes=None
    try:
        server_rows=parse_rows(execute('servers'))
        if len(server_rows)>200:raise InputError('RAS node count exceeds limit')
        candidate=[]
        for row in server_rows:
            sid=uid(row.get('server'));host=_text(row.get('agent-host') or row.get('host',''),256)
            candidate.append(dict(id=identity('node',cluster,sid),name=host,reported_identity=sid))
        if len({n['id'] for n in candidate})!=len(candidate):raise InputError('ambiguous duplicate RAS node')
        nodes=candidate;availability['nodes']='observed'
    except (OSError,ValueError):pass
    common['resources']['nodes']=nodes or []
    common['resources']['clusters']=[dict(id=cid,name=(cluster_row or {}).get('name') or 'Кластер '+cluster,node_ids=[n['id'] for n in nodes or []],ras_connection_id=rid,reported_identity=cluster)]
    host=(cluster_row or {}).get('host','');port=(cluster_row or {}).get('port')
    if host and ':' in host and not host.startswith('['):host='['+host+']'
    summary_digest=hashlib.sha256(json.dumps(dict(infobases=observed,cluster=cluster_row,nodes=nodes),sort_keys=True,ensure_ascii=False).encode()).hexdigest()
    for row in observed:
        ib=row['infobase'];address=';'.join((_render('Srvr',host+':'+str(port)),_render('Ref',row['name']))) if host and port else locator(ib)
        common['bases'].append(dict(id=base_id(ib),name=row['name'],mode='server',connection=address))
        common['registrations'][base_id(ib)]=[registration('ras',ib,row['name'],address,cluster_host=host,cluster_port=port,snapshot_sha256=summary_digest)]
    result=dict(common,cluster=cluster,availability=availability,node_observations=nodes,finished_at=datetime.now(timezone.utc).isoformat(),
        limitations=['Discovery calls are separate current observations, not one atomic snapshot.',
                     'Missing node/cluster properties remain unknown. Configured links do not prove historical ownership or SQL rights.'])
    if len(json.dumps(result,ensure_ascii=False).encode())>8*1024*1024:raise InputError('RAS discovery result exceeds limit')
    return result
