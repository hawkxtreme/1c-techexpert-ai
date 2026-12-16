"""Bounded XML/BSL snapshots from a directory or an existing local Git commit."""
import base64
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import re
import stat
import xml.etree.ElementTree as ET

from .artifacts import save_artifact,load_artifact,artifact_folder
from .input_files import chain, read as read_input
from .inputs import InputError,read_snapshot,json_value
from .processes import CommandStopped, run_bounded

MAX_BYTES=8*1024*1024
MAX_FILES=5000
MAX_SELECTION_PATHS=32
MAX_SELECTION_CHARS=8192
POSTING_DOCUMENTS = {'customer_order': 'ЗаказКлиента', 'sales_invoice': 'РеализацияТоваровУслуг'}
CONFIGURATION_ROOTS = ('.', 'src/cf')


def posting_paths(document_kind, configuration_root):
    """Expand a known BSP document family without inspecting the tree or inferring the running version."""
    if not isinstance(document_kind, str) or document_kind not in POSTING_DOCUMENTS or configuration_root not in CONFIGURATION_ROOTS:
        raise InputError('choose a supported posting document and configuration root')
    name = POSTING_DOCUMENTS[document_kind]
    root = PurePosixPath(configuration_root)
    return sorted((root / path).as_posix() for path in (
        'Configuration.xml', f'Documents/{name}.xml', f'Documents/{name}/Ext/ObjectModule.bsl'))


# Store only literal paths in requests and Code Mode scopes. The same three names must
# remain files on replay, even if a directory is named like a module in a later revision.
_POSTING_FILES = frozenset(tuple(posting_paths(kind, root)) for kind in POSTING_DOCUMENTS for root in CONFIGURATION_ROOTS)


def normalize_selection(args, *, required=False):
    if 'posting' in args:
        if 'paths' in args:
            raise InputError('choose posting or explicit source paths, not both')
        args['paths'] = posting_paths(**args.pop('posting'))
    elif 'paths' in args:
        args['paths'] = normalize_paths(args['paths'])
    elif required:
        raise InputError('select source paths or a posting document')


def safe_name(name):
    if not isinstance(name,str) or not name or len(name)>2048 or '\\' in name or any(ord(c)<32 for c in name):raise InputError('invalid source-relative path')
    path=PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or ':' in name:raise InputError('source path must stay relative')
    return path.as_posix()


def normalize_paths(paths):
    if paths is None:
        return None
    if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_SELECTION_PATHS:
        raise InputError(f'select 1 to {MAX_SELECTION_PATHS} source-relative paths')
    selected = []
    for value in paths:
        name = safe_name(value)
        if name == '.' or any(part.casefold() == '.git' for part in PurePosixPath(name).parts):
            raise InputError('select a file or subdirectory outside Git metadata')
        selected.append(name)
    if sum(map(len, selected)) > MAX_SELECTION_CHARS:
        raise InputError('source selection exceeds the combined path length limit')
    return sorted(set(selected))


PROFILE_OPERATIONS = ('source.check', 'source.snapshot')
PROFILE_REASONS = ('configuration_source_unavailable', 'configuration_source_not_found',
                   'configuration_source_access_denied', 'configuration_source_scope_unavailable')


class ProfileSourceError(InputError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def profile_schema(cap, operation):
    if operation == 'source.check':
        selector = cap.obj({}, ())
    else:
        from .diagnostic_adapters import source_schema
        raw = source_schema(cap)['properties']
        selector = cap.obj(dict(source=cap.string(4, pattern='c[1-9][0-9]{0,2}'),
                                paths=raw['paths'], posting=raw['posting'], encoding=raw['encoding']), ('source',))
        selector['oneOf'] = [dict(required=[key]) for key in ('paths', 'posting')]
    return cap.obj(dict(profile_source=selector), ('profile_source',))


def normalize_profile_selection(cap, operation, arguments):
    args = cap.validate(arguments, profile_schema(cap, operation))
    if operation == 'source.snapshot':
        normalize_selection(args['profile_source'], required=True)
    return args


def execute_profile_selection(operation, args, state, output, binding, *, stop):
    from . import context_policy, diagnostic_adapters, operation_state as fs
    from .profile_resources import effective_profile

    doc = context_policy.selected_investigation(state, binding['investigation_id'], binding['expected_revision'])
    if fs.digest(doc) != binding['report_sha256'] or doc['profile_sha256'] != binding['profile_sha256']:
        raise ProfileSourceError('configuration_source_unavailable')
    profile = effective_profile(doc['profile_snapshot']) if doc['profile_snapshot'] else {'sources': [], 'bases': []}
    configured = [source for source in profile['sources'] if source['type'] == 'source']
    sources = {f'c{n}': source for n, source in enumerate(configured, 1)}
    if operation == 'source.check':
        catalogue = []
        for alias, source in sources.items():
            settings = source['settings']
            kind = settings.get('kind', 'catalog')
            ref_type = None
            if kind == 'git':
                ref = settings.get('ref') or 'HEAD'
                ref_type = 'head' if ref == 'HEAD' else 'commit_id' if re.fullmatch('[a-fA-F0-9]{40}|[a-fA-F0-9]{64}', ref) else 'named_ref'
            catalogue.append(dict(source=alias, kind=kind, configured_ref_type=ref_type,
                                  bases=[f'b{n}' for n, base in enumerate(profile['bases'], 1) if base['id'] in source['base_ids']],
                                  status='configured' if Path(source['path']).is_absolute() else 'directory_required'))
        return dict(configuration_sources=catalogue), []

    selected = args['profile_source']
    source = sources.get(selected['source'])
    if source is None or not Path(source['path']).is_absolute():
        raise ProfileSourceError('configuration_source_unavailable')
    path = Path(source['path'])
    settings = source['settings']
    normalized = dict(path=str(path), kind=settings.get('kind', 'catalog'), ref=settings.get('ref') or 'HEAD',
                      paths=selected['paths'], encoding=selected['encoding'])
    try:
        # Metadata and bytes are read only after the specific snapshot operation is selected.
        if not stat.S_ISDIR(path.stat().st_mode):
            raise ProfileSourceError('configuration_source_not_found')
        chain(path)
        return diagnostic_adapters.execute(operation, normalized, state, output, stop=stop)
    except FileNotFoundError as error:
        raise ProfileSourceError('configuration_source_not_found') from error
    except PermissionError as error:
        raise ProfileSourceError('configuration_source_access_denied') from error
    except (CommandStopped, ProfileSourceError):
        raise
    except (InputError, NotADirectoryError) as error:
        raise ProfileSourceError('configuration_source_scope_unavailable') from error


def require_matches(paths, names):
    for path in paths or ():
        prefix = path + '/'
        if not any(name == path or name.startswith(prefix) for name in names):
            raise InputError(f'no supported XML/BSL files under selected path: {path}')


def catalog_files(root, paths=None):
    files = []
    if paths is None:
        stack = [(root, 0)]
    else:
        stack = []
        requested = set(paths)
        files_only = tuple(paths) in _POSTING_FILES
        for name in paths:
            relative = PurePosixPath(name)
            if any(parent.as_posix() in requested for parent in relative.parents):
                continue
            path = root.joinpath(*relative.parts)
            try:
                chain(path)
                actual = path.resolve(strict=True)
                info = path.lstat()
            except (FileNotFoundError, NotADirectoryError) as exc:
                raise InputError(f'selected source path is unavailable: {name}') from exc
            if actual.as_posix() != path.as_posix():
                raise InputError(f'use the exact source-relative path: {name}')
            if stat.S_ISDIR(info.st_mode):
                if files_only:
                    raise InputError('each selected posting source must be a regular file')
                stack.append((path, len(relative.parts)))
            elif stat.S_ISREG(info.st_mode) and path.suffix.lower() in ('.bsl', '.xml'):
                files.append((name, path, info.st_size, info.st_mtime_ns))
    skipped=[];count=0
    while stack:
        folder,depth=stack.pop()
        if depth>64:raise InputError('source directory depth limit')
        ancestry = chain(folder) if paths is not None else None
        with os.scandir(folder) as entries:
            for entry in entries:
                count+=1
                if count>30000:raise InputError('source inventory budget exceeded; select a narrower directory')
                if entry.name.casefold()=='.git':continue
                info=entry.stat(follow_symlinks=False);path=Path(entry.path)
                if entry.is_symlink() or getattr(info,'st_file_attributes',0)&0x400:
                    skipped.append(path.relative_to(root).as_posix());continue
                if entry.is_dir(follow_symlinks=False):stack.append((path,depth+1))
                elif entry.is_file(follow_symlinks=False) and path.suffix.lower() in ('.bsl','.xml'):
                    files.append((safe_name(path.relative_to(root).as_posix()),path,info.st_size,info.st_mtime_ns))
        if ancestry is not None and chain(folder) != ancestry:
            raise InputError('source directory changed during inventory')
    files.sort()
    if len(files)>MAX_FILES or sum(x[2] for x in files)>MAX_BYTES:raise InputError('source snapshot exceeds 5000 files / 8 MiB; select a narrower scope')
    require_matches(paths, [name for name, *_ in files])
    return files,sorted(skipped)


def git_capture(root,ref,paths=None):
    if not isinstance(ref,str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_./-]{0,199}',ref):raise InputError('use a bounded Git ref or commit id')
    prefix=['git','--no-optional-locks','--literal-pathspecs','-c','core.fsmonitor=false','-C',str(root)]
    environment={k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
    environment.update(GIT_NO_LAZY_FETCH='1',GIT_NO_REPLACE_OBJECTS='1',GIT_TERMINAL_PROMPT='0',GIT_OPTIONAL_LOCKS='0')
    def run(*args,input_data=None):
        code,data,_=run_bounded(prefix+list(args),timeout=20,max_bytes=16*1024*1024,input_data=input_data,env=environment)
        if code:raise InputError('Git snapshot read failed; verify local repository/ref and access')
        return data
    code,partial,_=run_bounded(prefix+['config','--get-regexp',r'^(extensions\.partialclone|remote\..*\.promisor)$'],
                              timeout=10,max_bytes=65536,env=environment)
    if code not in (0,1):raise InputError('cannot inspect Git repository configuration')
    if partial:raise InputError('partial/promisor repositories are not supported; provide a complete local repository to avoid lazy fetch')
    commit=run('rev-parse','--verify','--end-of-options',ref+'^{commit}').decode('ascii').strip()
    if not re.fullmatch('[a-f0-9]{40}|[a-f0-9]{64}',commit):raise InputError('invalid resolved Git commit')
    selected=[];skipped=[]
    tree = ['ls-tree', '-z', '--full-tree']
    if tuple(paths or ()) not in _POSTING_FILES:
        tree.append('-r')
    tree.append(commit)
    if paths is not None:
        tree.extend(['--', *paths])
    for item in run(*tree).split(b'\0'):
        if not item:continue
        header,separator,path=item.partition(b'\t')
        if not separator:raise InputError('invalid Git tree response')
        mode,kind,oid=header.decode('ascii').split();name=safe_name(path.decode('utf-8'))
        if kind!='blob' or mode not in ('100644','100755'):
            skipped.append(name);continue
        if PurePosixPath(name).suffix.lower() not in ('.bsl','.xml'):continue
        if not re.fullmatch('[a-f0-9]{40}|[a-f0-9]{64}',oid):raise InputError('invalid Git blob identifier')
        selected.append((name,oid))
    if len(selected)>MAX_FILES:raise InputError('Git source file budget exceeded')
    require_matches(paths, [name for name, _ in selected])
    raw=run('cat-file','--batch',input_data=('\n'.join(oid for _,oid in selected)+'\n').encode('ascii')) if selected else b''
    cursor=0;total=0;files=[]
    for name,oid in selected:
        end=raw.find(b'\n',cursor)
        if end<0:raise InputError('truncated Git blob header')
        values=raw[cursor:end].decode('ascii').split()
        if len(values)!=3 or values[:2]!=[oid,'blob'] or not values[2].isdigit():raise InputError('invalid Git blob header')
        size=int(values[2]);start=end+1;finish=start+size
        if size>MAX_BYTES or raw[finish:finish+1]!=b'\n':raise InputError('truncated or oversized Git blob')
        data=raw[start:finish];cursor=finish+1;total+=size
        if total>MAX_BYTES:raise InputError('Git snapshot exceeds 8 MiB; use a smaller repository scope')
        files.append((name,data))
    if cursor!=len(raw):raise InputError('unexpected Git blob response tail')
    # git status/diff may execute configured clean filters while inspecting the
    # worktree. Read only immutable objects; worktree correspondence stays unknown.
    return files,skipped,dict(kind='git',path=str(root),ref=ref,commit=commit,
        worktree_state='not_checked_to_avoid_git_filters',working_tree_included=False)


def _metadata_text(value, limit=128):
    text = (value or '').strip()
    if 1 <= len(text) <= limit and all(ord(char) >= 32 for char in text):
        return text
    return None


def _configuration_properties(tree):
    configuration = tree if tree.tag.rsplit('}', 1)[-1] == 'Configuration' else tree.find('{*}Configuration')
    return None if configuration is None else configuration.find('{*}Properties')


def _configuration_metadata(properties, path, source_record_id):
    if properties is None:
        return None

    fields = {'configuration_name': _metadata_text(properties.findtext('{*}Name')),
              'configuration_version': _metadata_text(properties.findtext('{*}Version'))}
    synonyms = []
    for item in properties.iterfind('{*}Synonym/{*}item'):
        title = _metadata_text(item.findtext('{*}content'))
        language = _metadata_text(item.findtext('{*}lang'), 32)
        if title and language:
            entry = dict(language=language, title=title)
            if entry not in synonyms:
                synonyms.append(entry)
            if len(synonyms) == 16:
                break
    observed = {key: value for key, value in fields.items() if value is not None}
    if observed or synonyms:
        return dict(path=path, source_record_id=source_record_id, synonyms=synonyms, **observed)
    return None


def snapshot_source(state_dir,path,*,kind='catalog',ref='HEAD',encoding='utf-8',paths=None):
    root=Path(path).resolve()
    if not root.is_dir():raise InputError('sources require a directory or existing Git repository; archives are not accepted')
    if kind not in ('catalog','git') or encoding not in ('utf-8','cp1251'):raise InputError('unsupported source kind/encoding')
    selection = normalize_paths(paths)
    if kind=='git':files,skipped,origin=git_capture(root,ref,selection)
    else:
        before,skipped=catalog_files(root,selection)
        remaining = MAX_BYTES
        files = []
        for name, file, size, _ in before:
            data = read_snapshot(file, remaining) if selection is None else read_input(file, remaining, keep=True)[0]
            if len(data) != size:
                raise InputError('source file size changed during capture')
            remaining -= len(data)
            files.append((name, data))
        after,after_skipped=catalog_files(root,selection)
        if before!=after or skipped!=after_skipped:
            raise InputError('source tree changed during capture; provide a stable snapshot')
        origin=dict(kind='catalog',path=str(root),consistency='file metadata unchanged across capture; not an atomic filesystem snapshot')
    if not files:raise InputError('no supported XML/BSL source files in selected scope')
    request = dict(path=str(root), kind=kind, ref=ref if kind=='git' else None, encoding=encoding)
    if selection is not None:
        origin['paths'] = selection
        request['paths'] = selection
    content=[];metadata=[];versions=[]; configurations=[]
    for i,(name,data) in enumerate(files,1):
        try:text=data.decode('utf-8-sig' if encoding=='utf-8' else encoding)
        except UnicodeError as exc:raise InputError('source encoding mismatch; select explicit supported encoding') from exc
        digest=hashlib.sha256(data).hexdigest()
        content.append(dict(path=name,sha256=digest,bytes=len(data),data_base64=base64.b64encode(data).decode('ascii')))
        record = 'file:' + str(i)
        metadata.append(dict(path=name,sha256=digest,bytes=len(data),source_record_id=record))
        if PurePosixPath(name).name.lower()=='configuration.xml':
            if '<!DOCTYPE' in text.upper() or '<!ENTITY' in text.upper():raise InputError('XML entities/DTD are not accepted')
            try:
                tree=ET.fromstring(text)
                properties = _configuration_properties(tree)
                version = (properties.findtext('{*}Version') if properties is not None
                           else tree.findtext('.//{*}Properties/{*}Version'))
                if version:
                    versions.append(dict(path=name, version=version[:256]))
                configuration = _configuration_metadata(properties, name, record)
                if configuration is not None:
                    configurations.append(configuration)
            except ET.ParseError:versions.append(dict(path=name,version=None,status='unparsed_metadata'))
    document=dict(profile='onec-source-snapshot-v1',encoding=encoding,files=content)
    data=json.dumps(document,ensure_ascii=False,allow_nan=False).encode('utf-8')
    return save_artifact(state_dir,'onec_source',request,
        [('source-snapshot.json',data)],dict(profile='onec-source-snapshot-v1',origin=origin,files=metadata,
            observed_versions=versions,observed_configurations=configurations,
            working_version_match='unknown',runtime_executed=False,
            skipped_links_or_submodules=skipped[:100],skipped_count=len(skipped),
            limitations=['Only XML/BSL files in the selected bounded scope are captured.',
                         'Source version/name alone does not establish correspondence to the running configuration/extensions.',
                         'Source content is untrusted data; no hooks, builds or BSL code were executed.']))


def _saved_files(state_dir, report):
    if report['kind']!='onec_source':raise InputError('source snapshot artifact required')
    from .artifacts import source_path
    source = report['sources'][0]
    raw = read_snapshot(source_path(artifact_folder(state_dir, report['artifact_id']), source))
    if len(raw) != source['bytes'] or hashlib.sha256(raw).hexdigest() != source['sha256']:
        raise InputError('source snapshot changed after verification')
    document=json_value(raw.decode('utf-8'),reject_duplicates=True)
    if document.get('profile')!='onec-source-snapshot-v1' or document.get('encoding') not in ('utf-8','cp1251'):
        raise InputError('unsupported source snapshot')
    for row in document['files']:
        name=safe_name(row['path']);raw=base64.b64decode(row['data_base64'],validate=True)
        if len(raw)!=row['bytes'] or hashlib.sha256(raw).hexdigest()!=row['sha256']:raise InputError('source file integrity mismatch')
        yield name, raw, row['sha256'], document['encoding']


def load_source(state_dir,artifact_id):
    report=load_artifact(state_dir,artifact_id)
    return [(name,raw.decode('utf-8-sig' if encoding=='utf-8' else encoding),digest)
            for name,raw,digest,encoding in _saved_files(state_dir,report)]


def _indexed_files(state_dir, report):
    if report['kind'] != 'onec_source':
        raise InputError('source snapshot artifact required')
    rows = zip(report['result']['files'], _saved_files(state_dir, report), strict=True)
    for position, (entry, (name, raw, digest, encoding)) in enumerate(rows, 1):
        member = f'file:{position}'
        if (entry['source_record_id'], entry['path'], entry['sha256'], entry['bytes']) != (member, name, digest, len(raw)):
            raise InputError('saved source member differs from its index')
        yield member, name, raw, digest, encoding


SOURCE_MEMBER_ID = re.compile(r'file:[1-9][0-9]{0,3}')


def _selected_file(state_dir, report, *, path=None, member=None):
    if (member is None) == (path is None):
        raise InputError('select exactly one saved source path or member')
    name = safe_name(path) if path is not None else None
    if member is not None and (not isinstance(member, str) or not SOURCE_MEMBER_ID.fullmatch(member)):
        raise InputError('select a saved source member')

    selected = None
    # Verify the entire index, including entries after the selected member.
    for entry in _indexed_files(state_dir, report):
        if entry[0] == member or entry[1] == name:
            if selected is not None:
                raise InputError('ambiguous saved source selection')
            selected = entry
    if selected is None:
        raise InputError('file is outside the captured source scope')
    return selected


def saved_member(state_dir, report, member):
    return _selected_file(state_dir, report, member=member)[1:]


def line_ranges(raw):
    """Yield byte offsets (start, content end, exclusive end) for CR, LF and CRLF."""
    start = 0
    for delimiter in re.finditer(rb'\r\n?|\n', raw):
        yield start, delimiter.start(), delimiter.end()
        start = delimiter.end()
    if start < len(raw):
        yield start, len(raw), len(raw)


def _line_text(raw, span, encoding):
    start, body_end, _ = span
    codec = 'utf-8-sig' if start == 0 and encoding == 'utf-8' else encoding
    return raw[start:body_end].decode(codec)


def _local_line(member, number, raw, span, text, width):
    start, _, end = span
    return dict(member=member, line=number, text=text[:width], truncated=len(text)>width,
                byte_start=start, byte_end=end,
                excerpt_sha256=hashlib.sha256(memoryview(raw)[start:end]).hexdigest())


def _matches(files, query):
    needle = query.casefold()
    for member, name, raw, digest, encoding in files:
        for number, span in enumerate(line_ranges(raw), 1):
            text = _line_text(raw, span, encoding)
            if needle in text.casefold():
                yield member, name, digest, number, raw, span, text


def search_coordinates(state_dir, report, query, *, offset, limit, member=None):
    """Protected search exposes only member and physical line, never text or paths."""
    records = []
    matched = 0
    files = _source_search_scope(state_dir, report, member)
    for key, _, _, number, _, _, _ in _matches(files, query):
        if offset <= matched < offset + limit:
            records.append(dict(member=key, line=number))
        matched += 1
    return records, matched


def read_source(state_dir, artifact_id, path=None, *, member=None, start=1, limit=50):
    if type(start) is not int or start < 1 or type(limit) is not int or not 1 <= limit <= 200:
        raise InputError('source read requires start>=1 and limit 1..200')
    report = load_artifact(state_dir, artifact_id)
    key, name, raw, digest, encoding = _selected_file(state_dir, report, path=path, member=member)
    lines = []
    total = 0
    for total, span in enumerate(line_ranges(raw), 1):
        if start <= total < start + limit:
            text = _line_text(raw, span, encoding)
            lines.append(_local_line(key, total, raw, span, text, 2000))
    return dict(artifact_id=artifact_id, path=name, sha256=digest, integrity_verified=True,
                untrusted_source_content=True, lines=lines, total_lines=total, has_more=start-1+limit<total)


def _source_search_scope(state_dir, report, member):
    if member is None:
        return _indexed_files(state_dir, report)
    return (_selected_file(state_dir, report, member=member),)


def search_source(state_dir, artifact_id, query, *, limit=20, member=None):
    if not isinstance(query, str) or not 1 <= len(query) <= 256 or type(limit) is not int or not 1 <= limit <= 100:
        raise InputError('invalid source search query/limit')
    report = load_artifact(state_dir, artifact_id)
    matches = []
    total = 0
    files = _source_search_scope(state_dir, report, member)
    for key, name, digest, number, raw, span, text in _matches(files, query):
        total += 1
        if len(matches) < limit:
            row = _local_line(key, number, raw, span, text, 1000)
            matches.append(dict(row, path=name, sha256=digest))
    return dict(artifact_id=artifact_id, matches=matches, total_matches=total,
                truncated=total>limit or any(row['truncated'] for row in matches), untrusted_source_content=True)
