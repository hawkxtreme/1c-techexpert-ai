"""Local readiness and reusable source configuration; no connection side effects."""
from contextlib import contextmanager
import hashlib
import json
import math
import os
import platform
import re
import shutil
import sys
import uuid
from pathlib import Path, PureWindowsPath

from . import __version__, native_tj
from .inputs import InputError, read_snapshot, json_value
from .storage import write_json, default_state_dir


class ProfileRevisionConflict(InputError):
    """The displayed profile no longer names the revision being edited."""


_CURRENT_PROFILE = object()
SUPPLEMENTAL_SOURCE_TYPES = ('client', 'apdex')
SOURCE_TYPES = ('tj', 'jr', 'source', 'sql', 'os', 'rac', *SUPPLEMENTAL_SOURCE_TYPES)


def doctor(state_dir=None):
    from .client_endpoint import SUPPORTED_BUILDS
    from .client_episode import TESTPILOT_VERSION
    from .native_jr import SEQUENTIAL_PROFILES

    journal_profiles = [f'sequential_lgf_lgp_{version}' for version in SEQUENTIAL_PROFILES]
    journal_profiles.append('standalone_lgd_eventlog_v1')
    installations = []
    if os.name == 'nt':
        for root in (Path(os.environ.get('ProgramFiles', 'C:/Program Files')) / '1cv8',
                     Path(os.environ.get('ProgramFiles(x86)', 'C:/Program Files (x86)')) / '1cv8'):
            if root.is_dir():
                for binary in root.glob('*/bin/1cv8.exe'):
                    installations.append(dict(path=str(binary), directory_version=binary.parent.parent.name,
                                              license='not_checked', compatibility='not_verified'))
    return dict(product_version=__version__, python=sys.version.split()[0], python_executable=sys.executable,
                os=platform.platform(), ai_harness_required=True,
                state_dir=str(default_state_dir() if state_dir is None else Path(state_dir).resolve()),
                onec_installations=installations,
                commands={x: shutil.which(x) for x in ('git', 'rac', 'ras', 'ssh', 'psql', 'sqlcmd')},
                capabilities=dict(sc01_normalized_evidence='ready', synthetic_demo='ready',
                                  source_profile='ready', native_tj='8.3.27.1989, hourly_folder_text_8.3.27.2074, plain_json_8.3.27.2074',
                                  job_correlation='controlled_file_job_markers_8.3.27.1989_only',
                                  native_jr='; '.join(journal_profiles),
                                  order_load='controlled_windows_file_8.3.27.1989_only',
                                  fix_comparison='sc01_order_load_five_pairs_only',
                                  sql=('postgresql_fixed_read_only_catalogue; sqlserver_2019_fixed_read_only_catalogue; '
                                       'sqlserver_2022_fixed_read_only_catalogue'),
                                  local_os_collection='windows_pdh_linux_proc; counters_require_actual_check',
                                  remote_os_collection='ssh_winrm_launchers; existing_access_and_remote_python_required',
                                  apdex='normalized_measurements_only',source_snapshot='bounded_xml_bsl_catalog_or_local_git_commit',
                                  source_export='windows_file_8.3.27.1989_private_copy_editable_main_only',
                                  knowledge='bundled_offline_linked_cards',client_episode='normalized_testpilot_or_manual_import',
                                  testpilot=f"windows_thin_{','.join(SUPPORTED_BUILDS)}_external_{TESTPILOT_VERSION}_environment; endpoint_not_checked"))


def read_starter(path):
    from .discovery import inspect_starter
    return inspect_starter(path)['bases']


def validate_profile(value):
    if isinstance(value,dict) and type(value.get('schema_version')) is int and value['schema_version']==2:
        from .profile_resources import validate
        return validate(value)
    return _validate_legacy_profile(value)


def _validate_legacy_profile(value):
    if not isinstance(value, dict) or value.get('schema_version') != 1:
        raise InputError('profile schema_version=1 required')
    # Never accept arbitrary persisted properties from an HTTP client.
    if set(value) - {'schema_version', 'name', 'bases', 'sources', 'revision', 'capability_status'}:
        raise InputError('unknown profile property')
    def field(obj, key, limit=2048, empty=False):
        val = obj.get(key, '')
        if not isinstance(val, str) or len(val)>limit or (not empty and not val.strip()) or any(ord(c)<32 for c in val):
            raise InputError(f'invalid {key}')
        if re.search(r'(?i)(?:pwd|password|token|secret|authorization)\s*[=:]', val) or re.search(r'://[^/]*@', val):
            raise InputError('credentials must not be saved in profiles')
        return val.strip()
    name = field(value, 'name', 120)
    bases, sources = value.get('bases'), value.get('sources')
    if not isinstance(bases, list) or not 1 <= len(bases) <= 100 or not isinstance(sources, list) or len(sources)>100:
        raise InputError('profile requires 1..100 bases and at most 100 sources')
    clean_bases, clean_sources, ids = [], [], set()
    for base in bases:
        if not isinstance(base, dict) or set(base)-{'id','name','mode','connection'}:
            raise InputError('invalid base properties')
        bid, mode = field(base, 'id', 80), base.get('mode')
        if bid in ids or mode not in ('file','server','unknown'):
            raise InputError('duplicate base id or invalid mode')
        ids.add(bid)
        clean_bases.append(dict(id=bid,name=field(base,'name',120),mode=mode,connection=field(base,'connection',empty=True)))
    source_ids = set()
    for source in sources:
        if not isinstance(source, dict) or set(source)-{'id','type','path','host','base_ids','status','settings'}:
            raise InputError('invalid source properties')
        sid, kind = field(source,'id',80), source.get('type')
        path=field(source,'path',empty=kind in ('os','rac','sql','client'))
        linked = source.get('base_ids')
        if sid in source_ids or kind not in SOURCE_TYPES:
            raise InputError('duplicate source id or unknown type')
        if not isinstance(linked,list) or not linked or any(not isinstance(x,str) or x not in ids for x in linked) or len(set(linked))!=len(linked):
            raise InputError('source must link existing bases')
        if kind in ('sql','rac') and any(base['mode']!='server' for base in clean_bases if base['id'] in linked):
            raise InputError('SQL and RAC apply only to confirmed server databases')
        suffix = Path(path).suffix.lower()
        if kind=='jr' and suffix=='.xml':
            raise InputError('JR requires a native directory or consistent snapshot, not XML')
        if kind=='source' and suffix in ('.zip','.7z','.rar','.tar','.gz','.cf','.cfe'):
            raise InputError('1C sources require a directory or Git repository')
        settings=validate_source_settings(kind,source.get('settings',{}),linked)
        if kind in ('tj','jr') and settings.get('transport')=='sftp':
            from .profile_ssh import journal
            journal(path,field(source,'host',256),settings)
        host = field(source, 'host', 256, empty=True)
        if kind == 'client' and (path or host):
            raise InputError('TestClient uses only the prepared local loopback port.')
        clean_sources.append(dict(id=sid,type=kind,path=path,host=host,base_ids=linked,
                                  status='not_checked',settings=settings))
        source_ids.add(sid)
    return dict(schema_version=1,name=name,bases=clean_bases,sources=clean_sources,capability_status='configured_not_connected')


def validate_source_settings(kind,value,base_ids):
    fields={
        'os':{'transport','duration_seconds','interval_seconds','max_bytes','role','port','python','use_ssl','identity_file','known_hosts_file'},
        'sql':{'engine','port','database','databases','user','credential_ref','executable','docker_container'},
        'rac':{'executable','docker_container','credential_ref'},
        'tj':{'platform_version','utc_offset','placement','timestamp_format','transport','port','identity_file','known_hosts_file',
              'logcfg_path','process_name','format'},
        'jr':{'platform_version','utc_offset','transport','port','identity_file','known_hosts_file'},
        'source':{'kind','ref','match_status'},
        'client':{'port','python','platform_build'},
        'apdex':{'operation','methodology_revision','target_seconds'}}
    if not isinstance(value,dict) or set(value)-fields[kind]:raise InputError('unsupported '+kind+' settings')
    result={}
    for key,item in value.items():
        if key=='databases':
            if (not isinstance(item,dict) or set(item)-set(base_ids)
                or any(not isinstance(v,str) or not re.fullmatch(r'[\w][\w.-]{0,127}',v) for v in item.values())):
                raise InputError('SQL database map requires plain database names for linked bases')
            result[key]=dict(item)
        elif key in ('duration_seconds','interval_seconds','max_bytes','port','use_ssl','target_seconds'):
            result[key]=item
        else:
            if (not isinstance(item,str) or len(item)>2048 or any(ord(c)<32 for c in item)
                or re.search(r'(?i)(?:pwd|password|token|secret|authorization)\s*[=:]',item) or re.search(r'://[^/]*@',item)):
                raise InputError('invalid or secret-bearing source setting')
            result[key]=item
    if kind=='os':
        from .os_metrics import validate_request
        request=validate_request(dict(**result,host='configured-node' if result.get('transport','local')!='local' else ''))
        result={k:v for k,v in request.items() if k not in ('host','node')}
    if kind=='sql':
        result.setdefault('engine','postgresql');result.setdefault('port',5432 if result['engine']=='postgresql' else 1433)
        if result['engine'] not in ('postgresql','sqlserver') or type(result['port']) is not int or not 1<=result['port']<=65535:
            raise InputError('invalid SQL engine or port')
        if result.get('database') and not re.fullmatch(r'[\w][\w.-]{0,127}',result['database']):
            raise InputError('SQL database must be a plain name')
    if kind == 'client':
        from .client_endpoint import SUPPORTED_BUILDS

        if len(base_ids) != 1:
            raise InputError('A prepared TestClient belongs to one selected infobase.')
        port = result.get('port')
        if type(port) is not int or not 1 <= port <= 65535:
            raise InputError('Select the prepared local TestClient port.')
        python = PureWindowsPath(result.get('python', ''))
        if (not python.is_absolute() or python.anchor.startswith('\\\\') or '..' in python.parts
            or python.name.casefold() not in ('python.exe', 'python3.exe')):
            raise InputError('Select the absolute local Windows Python executable for Testpilot.')
        if 'platform_build' in result and result['platform_build'] not in SUPPORTED_BUILDS:
            raise InputError('Select an admitted TestClient build or leave it unspecified.')
    if kind == 'apdex':
        if any(not result[key].strip() or len(result[key]) > 256
               for key in ('operation', 'methodology_revision') if key in result):
            raise InputError('APDEX operation and methodology revision require non-empty labels.')
        target = result.get('target_seconds')
        if 'target_seconds' in result and (type(target) not in (int, float)
                                           or not 0 < target <= 31536000 or not math.isfinite(target)):
            raise InputError('Select a positive APDEX target of at most one year.')
    if kind=='source' and (result.get('kind','catalog') not in ('catalog','git') or result.get('match_status','unknown') not in ('unknown','confirmed','mismatch','partial')):
        raise InputError('invalid source kind or match status')
    if kind == 'tj' and 'format' in result and result['format'] not in native_tj.FORMATS:
        raise InputError('Select a supported representation for the technological journal.')
    if kind in ('tj','jr'):
        from .profile_ssh import JOURNAL_KEYS
        if set(result)&JOURNAL_KEYS and result.get('transport')!='sftp':raise InputError('journal SSH access requires explicit SFTP transport')
    return result


def discover_ras(endpoint, *, executable='rac', docker_container=None, cluster=None, infobase=None,
                 properties_via=None, match_connection=None):
    from .discovery import inspect_ras, match_ras_registration
    from .registrations import same_ras_selection

    if properties_via not in (None, 'ras', 'windows-com', 'auto'):
        raise InputError('Unsupported infobase properties method')
    options = dict(executable=executable, docker_container=docker_container)
    if match_connection is None:
        return inspect_ras(endpoint, cluster=cluster, infobase=infobase, properties_via=properties_via or 'ras', **options)
    if cluster is not None or infobase is not None:
        raise InputError('Выберите один способ поиска ИБ. Укажите строку подключения или UUID кластера и базы.')
    if properties_via == 'windows-com':
        if not isinstance(endpoint, str):
            raise InputError('Укажите адрес RAS.')
        from . import windows_cluster
        windows_cluster.require_platform(endpoint, docker_container)
    match = match_ras_registration(endpoint, match_connection, **options)
    if properties_via is None or match['status'] != 'matched':
        return match
    selected, = match['registrations']
    found = inspect_ras(endpoint, cluster=selected['cluster_id'], infobase=selected['infobase_id'],
                        properties_via=properties_via, **options)
    info, = found['registrations'][match['base']['id']]
    if not same_ras_selection(selected, info):
        raise InputError('Регистрация ИБ изменилась во время чтения свойств. Повторите поиск.')
    return dict(match, registrations=[selected, info], properties=found['properties'],
                temporal_scope=found['temporal_scope'], sql_connected=False,
                started_at=found['started_at'], finished_at=found['finished_at'], limitations=found['limitations'])


def check_profile(value):
    """Validate configuration only, without touching configured paths or endpoints.

    Even filesystem metadata checks can contact UNC shares, mapped drives or remote
    targets behind local links. Actual access belongs to an explicit adapter run.
    """
    from .profile_resources import effective_profile
    clean=effective_profile(validate_profile(value));checks=[]
    for source in clean['sources']:
        kind=source['type']
        if kind in ('tj','jr','source'):
            if kind in ('tj','jr') and source['settings'].get('transport')=='sftp':
                checks.append(dict(source_id=source['id'],type=kind,status='remote_prerequisites_not_checked',detail='Указаны параметры SFTP. Доступ к узлу и файлам ещё не проверен.'))
                continue
            remote_git=kind=='source' and source['settings'].get('kind')=='git' and re.match(r'^(https://|git@|ssh://)',source['path'])
            if remote_git:status='requires_explicit_git_snapshot';detail='Git is configured; no clone/fetch was started.'
            else:status='requires_explicit_path_check';detail='Path configured; existence, access and contents require an explicit adapter run. No filesystem access attempted.'
        elif kind == 'client':
            status = 'requires_explicit_client_endpoint_check'
            detail = 'Указан подготовленный TestClient. Проверить локальный порт можно отдельным действием.'
        elif kind == 'apdex':
            status = 'requires_explicit_apdex_check'
            detail = 'Указан файл замеров. Проверьте вход и состав операций отдельным действием.'
        elif kind=='os':
            status='local_collector_available' if source['settings']['transport']=='local' and platform.system() in ('Windows','Linux') else 'remote_prerequisites_not_checked'
            detail='Plan only: no collection, service installation or permission change.'
        elif kind=='sql':
            status='client_configured_not_checked'
            detail='Client presence, credentials, permissions and database mapping require an explicit connection check. No executable path probed.'
        else:
            status='configured_not_connected';detail='Use explicit RAS discovery to test this endpoint.'
        checks.append(dict(source_id=source['id'],type=kind,status=status,detail=detail))
    return dict(status='local_preflight_only',sources=checks,connected=False,collection_started=False,logcfg_changed=False)


@contextmanager
def profile_writer(folder):
    """Share the existing profile edit guard with a consumer that removes a source."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    lock = folder / 'write.lock'
    try:
        with lock.open('x', encoding='ascii') as stream:
            stream.write(str(os.getpid()))
    except FileExistsError as exc:
        raise InputError('profile is being saved; retry after the current writer completes') from exc
    try:
        yield
    finally:
        lock.unlink()


def require_profile_revision(profile, expected):
    if type(expected) is not int or expected < 0:
        raise InputError('invalid expected profile revision')
    if (profile['revision'] if profile else 0) != expected:
        raise ProfileRevisionConflict('profile revision changed; inspect the displayed profile before saving')


def save_profile(state_dir, profile, *, expected_revision=None, pinned_profile=_CURRENT_PROFILE, make_current=True):
    """Allocate a revision against the displayed baseline under the profile writer."""
    clean = validate_profile(profile)
    folder = Path(state_dir) / 'profiles'
    with profile_writer(folder):
        current = load_profile(state_dir)
        previous = current if pinned_profile is _CURRENT_PROFILE else pinned_profile
        if previous is not None and previous['schema_version'] == 2 and clean['schema_version'] == 1:
            raise ProfileRevisionConflict('profile schema downgrade is not allowed; preserve shared resources')
        if expected_revision is not None or pinned_profile is not _CURRENT_PROFILE:
            require_profile_revision(previous, expected_revision)
        revisions = [int(p.stem) for p in folder.glob('*.json') if p.stem.isdecimal()]
        clean['revision'] = max(revisions, default=0) + 1
        if len((json.dumps(clean,ensure_ascii=False,indent=2)+'\n').encode('utf-8')) > 1024*1024:
            raise InputError('profile exceeds 1 MiB; reduce its size before saving')
        write_json(folder / f"{clean['revision']}.json", clean)
        if make_current and previous == current:
            write_json(folder / 'current.json', clean)
    return clean


def promote_saved_profile(state_dir, saved, *, previous):
    """Publish an already bound revision while its reviewed default still matches."""
    folder = Path(state_dir) / 'profiles'
    with profile_writer(folder):
        if load_profile(state_dir) != previous:
            return False
        if load_profile(state_dir, revision=saved['revision']) != saved:
            raise ProfileRevisionConflict('saved profile changed before default promotion')
        write_json(folder / 'current.json', saved)
    return True


def clear_current_profile(state_dir, *, expected_revision, expected_sha256):
    """Clear the reviewed default selection and retain its stored revision."""
    from . import operation_state as fs

    if type(expected_revision) is not int or expected_revision < 1:
        raise InputError('invalid expected profile revision')
    folder = fs.safe(Path(state_dir) / 'profiles')
    with profile_writer(folder):
        current = load_profile(state_dir)
        if current is not None:
            require_profile_revision(current, expected_revision)
        try:
            snapshot = load_profile(state_dir, revision=expected_revision)
        except FileNotFoundError as error:
            raise ProfileRevisionConflict('saved profile revision is unavailable') from error
        if fs.digest(snapshot) != expected_sha256 or (current is not None and current != snapshot):
            raise ProfileRevisionConflict('profile revision changed; reopen the connection list')
        if current is None:
            return dict(status='archived', replayed=True)
        fs.safe(folder / 'current.json').unlink()
        return dict(status='archived', replayed=False)


def load_profile(state_dir, *, revision=None):
    if revision is not None and (type(revision) is not int or revision < 1):
        raise InputError('invalid environment profile revision')
    path = Path(state_dir) / 'profiles' / ('current.json' if revision is None else f'{revision}.json')
    try:
        raw = read_snapshot(path, 1024*1024, share_delete=revision is None)
    except FileNotFoundError:
        if revision is None:
            return None
        raise
    value = json_value(raw.decode('utf-8'), reject_duplicates=revision is not None)
    validate_profile(value)
    if revision is not None and value.get('revision') != revision:
        raise InputError('profile revision identity mismatch')
    return value


def _matches_work_copy_alias(addresses, target):
    """Compare short, long and mixed spellings using only the known local copy."""
    import ctypes
    from ctypes import wintypes

    get_short_name = ctypes.WinDLL('kernel32', use_last_error=True).GetShortPathNameW
    get_short_name.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD)
    get_short_name.restype = wintypes.DWORD
    buffer = ctypes.create_unicode_buffer(32768)
    size = get_short_name(str(target), buffer, len(buffer))
    if not 0 < size < len(buffer):
        raise InputError('could not verify short names for the selected work copy')
    short = Path(buffer.value)
    if len(short.parts) != len(target.parts):
        raise InputError('unverified short path for the selected work copy')
    parts = [(long.lower(), alias.lower()) for long, alias in zip(target.parts, short.parts)]
    for address in addresses:
        if len(address.parts) in (len(parts), len(parts) - 1):
            if all(name.lower() in pair for name, pair in zip(address.parts, parts)):
                return True
    return False


def require_unconfigured_path(state_dir, target, *, check_work_copy_aliases=False):
    """Check current local addresses without opening any configured source."""
    from .discovery import connection_parameters
    from .operation_state import read
    from .profile_resources import effective_profile

    try:
        saved = read(Path(state_dir) / 'profiles/current.json', 1024**2)
    except FileNotFoundError:
        return
    profile = effective_profile(saved)
    addresses = [source['path'] for source in profile['sources']
                 if source['path'] and source['settings'].get('transport') != 'sftp']
    for base in profile['bases']:
        if base['mode'] != 'file' or not base['connection']:
            continue
        address = base['connection']
        if '=' in address and not Path(address).is_absolute():
            address = connection_parameters(address).get('file')
        if address:
            addresses.append(address)
    addresses = [Path(os.path.normpath(address)) for address in addresses]
    if (any(address in (target, target.parent) for address in addresses)
            or check_work_copy_aliases and addresses and _matches_work_copy_alias(addresses, target)):
        raise InputError('retained file is configured as an active environment source')
