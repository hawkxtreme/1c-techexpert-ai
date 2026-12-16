"""Select bounded journals from the exact saved investigation profile."""

from datetime import datetime, timedelta
import os
from pathlib import Path
import re
import stat

from . import context_policy, input_files, logcfg_observation, native_jr, native_tj, os_storage, profile_files, storage, tj_process, tj_reference
from . import operation_state as fs
from .inputs import InputError, MAX_FILE_BYTES, MAX_TOTAL_BYTES
from .investigation_progress import _occurrence_window
from .profile_resources import effective_profile
from .source_coverage import validate_request


PREVIEW = 'source.check'
CAPTURES = {'case.analyze': 'tj', 'jr.import': 'jr'}
OPERATIONS = {PREVIEW, *CAPTURES}
HOURLY_MINUTE = logcfg_observation.HOURLY_MINUTE
TIMESTAMP_FORMATS = logcfg_observation.TIMESTAMP_FORMATS
FIXED_PREFIX = 'fixed_prefix'
PREFIX_PLAN = 'tj_prefix_plan'
PREFIX_FAILURES = dict(source_truncated='journal_prefix_truncated', source_replaced='journal_prefix_replaced',
                       prefix_changed='journal_prefix_changed')
REASONS = ('journal_preview_changed', 'journal_preview_incomplete', 'journal_coverage_limited',
           'journal_parse_failed', 'journal_prefix_bounded', 'logcfg_inspection_incomplete', *PREFIX_FAILURES.values())
MAX_MEMBERS = 32


class PreviewChanged(InputError):
    pass


def journal_aliases(view):
    return {f'j{number}': source for number, source in enumerate(
        (source for source in view['sources'] if source['type'] in ('tj', 'jr')), 1)}


def selection_sha256(profile, alias):
    return fs.digest(dict(profile_sha256=fs.digest(profile), source=alias))


def schema(cap, operation):
    preview = operation == PREVIEW
    selector = dict(source=cap.string(4, pattern='j[1-9][0-9]{0,2}'), window=cap.WINDOW)
    if operation in (PREVIEW, 'jr.import'):
        selector['selection_sha256'] = dict(cap.SHA256,
            description='Match the saved profile and source alias from the copied journal request.')
        selector['rotation'] = cap.string(14, pattern='(?:latest|[0-9]{14})',
            description='Select one Windows 8.3.27.2074 JR rotation by its local filename stem, or latest. '
                        'No UTC offset or incident window is needed to read recorded durations in that part.')
        selector['consistency'] = cap.string(17, enum=['provided_snapshot', 'stopped_writer'],
            description='Declare how the configured standalone LGD snapshot was obtained. '
                        'Use with source only after confirming the copy or stopped writer.')
    if operation != 'jr.import':
        selector['timestamp_profile'] = cap.string(16, enum=list(TIMESTAMP_FORMATS),
            description='Choose the confirmed reader: one-hour native text with short timestamps or native JSON lines.')
        selector['read_mode'] = cap.string(16, enum=[FIXED_PREFIX],
            description='Use a fixed byte boundary per selected TJ file, allowing append-only growth.')
        selector['logcfg_id'] = dict(cap.CASE,
            description='Use the supplied configuration previously read for this TJ and confirmed relevant to this window.')
        selector['file_process_base'] = cap.string(4,pattern='b[1-9][0-9]{0,2}',
            description='Observe the client of this linked Windows file base while capturing a reviewed TJ prefix.')
    if preview:
        selector['logcfg_file'] = dict(cap.FILE,
            description='Read only this absolute local logcfg.xml copy for the selected TJ. Use without window or reader options.')
        selector['logcfg_process_pid'] = dict(type='integer', minimum=1, maximum=0xFFFFFFFF,
            description='Locate logcfg.xml for this selected local Windows 1C client in a file-base investigation. '
                        'Use without a window or other reader/configuration options.')
        selector['logcfg_base'] = cap.string(4, pattern='b[1-9][0-9]{0,2}',
            description='Locate logcfg.xml using an open Windows 1C client of this linked file-base alias. '
                        'Use with source only.')
    fields = dict(profile_journal=cap.obj(selector, () if preview else ('source',)))
    if not preview:
        fields['preview_sha256'] = cap.SHA256
    required = tuple(fields)
    if operation == 'case.analyze':
        fields['preview_id'] = dict(cap.CASE, description='Required for fixed_prefix. Use the ID returned by source.check.')
    return cap.obj(fields, required)


def normalize(cap, operation, arguments):
    result = cap.validate(arguments, schema(cap, operation))
    selected = result['profile_journal']
    if selected and 'source' not in selected:
        raise InputError('select a journal before specifying reader or configuration options')
    for option in logcfg_observation.INSPECTION_SELECTORS & selected.keys():
        if selected.keys() != {'source', option}:
            raise InputError('configuration inspection takes the selected journal and one input')
    if 'logcfg_id' in selected and 'timestamp_profile' in selected:
        raise InputError('choose a retained configuration or a declared timestamp profile')
    if 'file_process_base' in selected and selected.get('read_mode')!=FIXED_PREFIX:
        raise InputError('a file process observation requires fixed-prefix capture')
    if operation == 'case.analyze' and ('preview_id' in result) != (selected.get('read_mode') == FIXED_PREFIX):
        raise InputError('fixed-prefix capture requires the retained preview ID')
    source_fields = {'source'}
    if 'selection_sha256' in selected:
        source_fields.add('selection_sha256')
        if not {'consistency', 'rotation'} & selected.keys():
            raise InputError('a copied journal selection requires its snapshot or rotation')
    if 'consistency' in selected and selected.keys() != source_fields | {'consistency'}:
        raise InputError('select a standalone JR snapshot with its consistency declaration only')
    if 'rotation' in selected:
        if selected.keys() != source_fields | {'rotation'}:
            raise InputError('select a JR rotation on its own')
        if selected['rotation'] != 'latest':
            try:
                datetime.strptime(selected['rotation'], '%Y%m%d%H%M%S')
            except ValueError as error:
                raise InputError('invalid JR rotation timestamp') from error
    if 'window' in selected:
        selected['window'] = validate_request(window=selected['window'])['window']
    return result


def _window(doc, explicit):
    if explicit is not None:
        return explicit, 'explicit_window'
    if doc.get('occurrence') is not None:
        return _occurrence_window(doc['occurrence']), 'saved_occurrence'
    if doc.get('workflow_stage') == 'awaiting_occurrence':
        return None, None
    episode = doc['episode']
    try:
        if any('T' not in episode[key] or episode[key].endswith('-00:00') for key in ('start', 'end')):
            return None, None
        bounds = {key: datetime.fromisoformat(episode[key]) for key in ('start', 'end')}
        declared = episode.get('utc_offset')
        for key, value in bounds.items():
            # Keep any explicit offset in the timestamp and require agreement
            # when the saved episode also provides a separate offset.
            if value.utcoffset() is None:
                bounds[key] = value.replace(tzinfo=native_tj._offset(declared))
            elif declared and value.utcoffset() != native_tj._offset(declared).utcoffset(None):
                return None, None
        return validate_request(window={key: value.isoformat() for key, value in bounds.items()})['window'], 'saved_episode'
    except (KeyError, TypeError, ValueError, OverflowError):
        return None, None


def _timestamp_profile(settings, selected=None):
    if selected is not None:
        return selected
    if settings.get('format') == native_tj.JSON_FORMAT:
        return native_tj.JSON_ISO
    if settings.get('format') == native_tj.FORMAT and settings.get('timestamp_format') == 'minute':
        return HOURLY_MINUTE
    return None


def _configuration_status(source, timestamp_profile=None, *, rotation=False, consistency=None):
    settings = source['settings']
    if settings.get('transport', 'local') != 'local':
        return 'separate_access_required'
    if not source['path']:
        return 'path_required'
    kind = source['type']
    if consistency is not None:
        if kind != 'jr':
            return 'journal_snapshot_source_unsupported'
        if settings.get('utc_offset') not in (None, '', '+00:00'):
            return 'offset_conflicts_with_utc'
        return 'configured'
    if kind == 'jr' and source['path'].casefold().endswith('.lgd'):
        return 'rotation_unsupported' if rotation else 'snapshot_confirmation_required'
    if not settings.get('platform_version'):
        return 'version_required'
    version = settings['platform_version']
    windows_2074 = kind == 'tj' and version == native_tj.WINDOWS_SERVER_VERSION
    timestamp_profile = _timestamp_profile(settings, timestamp_profile)
    if kind == 'jr':
        supported_version = version in native_jr.SEQUENTIAL_PROFILES
    else:
        supported_version = version in native_tj.PLATFORM_VERSIONS
    if not supported_version:
        return 'version_unsupported'
    if rotation:
        if kind != 'jr' or version != native_jr.WINDOWS_SERVER_PLATFORM:
            return 'rotation_unsupported'
        if not settings.get('utc_offset'):
            return 'configured'
    try:
        native_tj._offset(settings.get('utc_offset'))
    except ValueError:
        return 'offset_required'
    if windows_2074 and timestamp_profile not in TIMESTAMP_FORMATS:
        return 'hourly_rotation_required'
    declared = settings.get('timestamp_format')
    if timestamp_profile in TIMESTAMP_FORMATS:
        expected = native_tj.JSON_FORMAT if timestamp_profile == native_tj.JSON_ISO else native_tj.FORMAT
        if (kind != 'tj' or declared not in (None, '', TIMESTAMP_FORMATS[timestamp_profile])
                or settings.get('format') not in (None, '', expected)):
            return 'timestamp_profile_conflict'
        if windows_2074 and timestamp_profile == native_tj.JSON_ISO and settings.get('placement') not in (None, '', 'plain'):
            return 'timestamp_profile_conflict'
    elif kind == 'tj':
        if declared == 'minute':
            return 'hourly_rotation_required'
        if declared not in (None, '', 'iso'):
            return 'timestamp_profile_unsupported'
    return 'configured'


def _files(root, kind, *, directory, sqlite_snapshot=False):
    if not directory:
        suffix = root.suffix.casefold()
        if (kind == 'tj' and suffix in ('.log', '.txt')
                or kind == 'jr' and sqlite_snapshot and suffix == '.lgd'):
            return [root]
        raise InputError('journal_layout_unsupported')
    chosen = []
    visited = 0
    pending = [(root, 0)]
    entries = profile_files._journal_entries if kind == 'jr' else profile_files._entries
    while pending:
        folder, depth = pending.pop()
        limit = input_files.MAX_ENTRIES - visited
        children, capped = entries(folder, limit)
        if capped:
            raise InputError('journal_scan_limit')
        visited += len(children)
        for path in children:
            name = path.name.casefold()
            relevant = (path.suffix.casefold() == '.log' if kind == 'tj' else
                        name == '1cv8.lgf' or path.suffix.casefold() in ('.lgp', '.lgd'))
            info = path.lstat()
            linked = stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400
            if relevant and not stat.S_ISDIR(info.st_mode):
                input_files.name_parts(path.name)
                if linked or not stat.S_ISREG(info.st_mode):
                    raise InputError('linked_or_special_journal')
                chosen.append(path)
            elif kind == 'tj':
                if linked:
                    raise InputError('linked_or_special_journal')
                if stat.S_ISDIR(info.st_mode):
                    if depth == 2:
                        raise InputError('journal_scan_limit')
                    pending.append((path, depth + 1))
    return sorted(chosen, key=lambda p: (p.name.casefold() != '1cv8.lgf', str(p)))


INVENTORY_STATES = frozenset(('journal_layout_unsupported', 'journal_scan_limit', 'journal_inventory_changed',
    'linked_or_special_journal', 'no_journal_files', 'journal_byte_limit', 'hourly_filename_required',
    'hourly_window_unsupported', 'no_hour_files_in_window', 'no_jr_parts_in_window', 'jr_rotation_not_found', 'logcfg_layout_conflict',
    'file_process_base_unavailable', 'snapshot_required'))


def _hourly_members(files, window, offset):
    zone = native_tj._offset(offset)
    try:
        start = datetime.fromisoformat(window['start']).astimezone(zone)
        last = (datetime.fromisoformat(window['end']) - timedelta(microseconds=1)).astimezone(zone)
    except (ValueError, OverflowError) as error:
        raise InputError('hourly_window_unsupported') from error
    if last.year - start.year >= 100:
        raise InputError('hourly_window_unsupported')
    first_hour = start.replace(minute=0, second=0, microsecond=0)
    chosen = {}
    for file in files:
        match = native_tj.HOUR_FILENAME.fullmatch(file.name)
        if match is None:
            raise InputError('hourly_filename_required')
        stamp = match['hour']
        yy, month, day, hour = (int(stamp[index:index + 2]) for index in range(0, 8, 2))
        year = start.year + (yy - start.year) % 100
        try:
            if year > last.year:
                # Check whether the name contains a valid date in some century.
                # A date outside the requested years supplies no absolute year.
                datetime(2000 + yy, month, day, hour)
                continue
            candidate = datetime(year, month, day, hour, tzinfo=zone)
        except ValueError as error:
            raise InputError('hourly_filename_required') from error
        if first_hour <= candidate <= last:
            chosen[file] = dict(format=native_tj.FORMAT, timestamp_format='minute',
                                file_hour=candidate.isoformat(), rotation_hours=1)
    return chosen


def _jr_selected_members(files, settings, window, rotation=None):
    if rotation is None:
        members, basis = _jr_window_members(files, settings, window)
        return members, basis, []
    dictionary = [file for file in files if file.name.casefold() == '1cv8.lgf']
    if len(dictionary) != 1:
        raise InputError('journal_layout_unsupported')
    parts = {}
    for file in files:
        if file == dictionary[0]:
            continue
        key = file.stem
        if (file.suffix.casefold() != '.lgp' or len(key) != 14 or not key.isascii() or not key.isdecimal()
                or file.parent != dictionary[0].parent or key in parts):
            raise InputError('journal_layout_unsupported')
        try:
            datetime.strptime(key, '%Y%m%d%H%M%S')
        except ValueError as error:
            raise InputError('journal_layout_unsupported') from error
        parts[key] = file
    key = max(parts, default=None) if rotation == 'latest' else rotation
    if key not in parts:
        raise InputError('jr_rotation_not_found')
    choices = sorted((stamp for stamp in parts if stamp < key), reverse=True)[:8]
    return [dictionary[0], parts[key]], 'selected_rotation_filename', choices


def _jr_window_members(files, settings, window):
    if settings['platform_version'] != native_jr.WINDOWS_SERVER_PLATFORM:
        return files, None
    dictionary = [file for file in files if file.name.casefold() == '1cv8.lgf']
    if len(dictionary) != 1 or len(files) < 2:
        return files, None
    zone = native_tj._offset(settings['utc_offset'])
    rotations = {}
    for file in files:
        if file == dictionary[0]:
            continue
        stem = file.stem
        if file.suffix.casefold() != '.lgp' or len(stem) != 14 or not stem.isascii() or not stem.isdecimal():
            return files, None
        try:
            boundary = datetime.strptime(stem, '%Y%m%d%H%M%S').replace(tzinfo=zone)
        except ValueError:
            return files, None
        if boundary in rotations:
            raise InputError('journal_layout_unsupported')
        rotations[boundary] = file
    start, end = (datetime.fromisoformat(window[key]) for key in ('start', 'end'))
    preceding = None
    selected = []
    for boundary, file in sorted(rotations.items()):
        if boundary <= start:
            preceding = file
        elif boundary < end:
            selected.append(file)
        else:
            break
    if preceding is not None:
        selected.insert(0, preceding)
    if not selected:
        raise InputError('no_jr_parts_in_window')
    return dictionary + selected, 'rotation_filename'


def _jr_inventory(files, platform_version, *, sqlite_snapshot=False):
    if len(files) > MAX_MEMBERS:
        raise InputError('journal_scan_limit')
    profile = native_jr._profile([file.name for file in files], platform_version=platform_version)
    if (profile == native_jr.lgd.PROFILE) != sqlite_snapshot:
        raise InputError('journal_layout_unsupported')
    if sqlite_snapshot:
        try:
            native_jr.reject_sidecars(files[0])
        except InputError as error:
            raise InputError('snapshot_required') from error
    items = [dict(path=str(path), observation=input_files.observe(path)) for path in files]
    count = sum(item['observation']['bytes'] for item in items)
    identities = {(item['observation']['device'], item['observation']['inode']) for item in items}
    if len(identities) != len(items) or len({input_files.name_key(file.name) for file in files}) != len(files):
        raise InputError('journal_layout_unsupported')
    if count > MAX_TOTAL_BYTES:
        raise InputError('journal_byte_limit')
    for item, path in zip(items, files, strict=True):
        if item['observation']['bytes'] > native_jr.member_byte_limit(profile, path.name):
            raise InputError('journal_byte_limit')
    return items, count


def _tj_review(root, profiles, selection, settings, window, state, manifest_path):
    retained = min(MAX_FILE_BYTES, MAX_TOTAL_BYTES // len(profiles))
    nested = any(path != root and path.parent != root for path in profiles)
    hourly_folder = (root in profiles and profiles[root]['timestamp_format'] == 'minute'
                     and re.fullmatch(r'.+_[0-9]+', root.parent.name)
                     and re.fullmatch(r'[0-9]{8}\.log', root.name, re.IGNORECASE))
    placement = settings.get('placement') or ('folders' if nested or hourly_folder else 'plain')
    if (nested and settings['platform_version'] == native_tj.WINDOWS_SERVER_VERSION
            and any(profile['format'] == native_tj.JSON_FORMAT for profile in profiles.values())):
        raise InputError('journal_layout_unsupported')
    specs = [dict(path=str(path), platform_version=settings['platform_version'],
                  encoding='utf-8', placement=placement, external_window=dict(window, max_retained_bytes=retained),
                  **profile) for path, profile in profiles.items()]
    manifest = dict(schema=2, origin='provided', sources=specs, incident_window=window)
    for spec in specs:
        native_tj.validate_profile(spec, spec['path'])
    raw = fs.encode(manifest)
    share = root if selection.get('transport') == 'smb' else None
    review = tj_reference.build_review(manifest_path, raw, manifest, state, share_root=share)
    # The generated manifest resides in a different private worker directory on
    # each attempt. File identities, declared parser settings and bytes remain bound.
    selection['tj'] = {key: value for key, value in review.items() if key != 'manifest_path'}
    return raw, review


def _journal_path(source, *, sqlite_snapshot=False):
    smb_allowed = (source['type'] == 'tj' or sqlite_snapshot
                   or source['settings'].get('platform_version') == native_jr.WINDOWS_SERVER_PLATFORM)
    return profile_files._ordinary_path(source['path'], allow_unc=smb_allowed)


def _plan(state, output, binding, source, public, window, selection, *, timestamp_profile, logcfg_reference, log_location,
          file_process_path=None):
    kind = source['type']
    consistency = selection.get('consistency')
    sqlite_snapshot = consistency is not None
    root = _journal_path(source, sqlite_snapshot=sqlite_snapshot)
    smb = root.drive.startswith('\\\\')
    if smb and file_process_path is not None:
        raise InputError('file_process_base_unavailable')
    profile_files._chain(root)
    mode = root.lstat().st_mode
    if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
        raise InputError('journal_layout_unsupported')
    files = _files(root, kind, directory=stat.S_ISDIR(mode), sqlite_snapshot=sqlite_snapshot)
    if not files:
        raise InputError('no_journal_files')
    plan = dict(binding=binding, source=public['source'], kind=kind, window=window,
                window_basis=public['window_basis'], root=str(root))
    if smb:
        plan['transport'] = public['transport'] = 'smb'
    # Windows may expand short directory aliases when the generated file is opened.
    manifest_path = (output / 'profile-journal-manifest.json').resolve()
    raw = review = None
    if kind == 'tj':
        settings = source['settings']
        if logcfg_reference is not None:
            plan['logcfg_observation'] = logcfg_reference
            settings = dict(settings, placement=logcfg_reference.get('placement', 'folders'))
        offset = settings['utc_offset']
        if timestamp_profile == HOURLY_MINUTE:
            profiles = _hourly_members(files, window, offset)
            public.update(timestamp_profile=HOURLY_MINUTE, files_outside_window=len(files) - len(profiles),
                          hour_basis='filename_and_requested_year_with_declared_offset')
            if 'timestamp_profile' not in selection and logcfg_reference is None:
                plan['timestamp_profile_basis'] = public['timestamp_profile_basis'] = 'saved_profile'
            if not profiles:
                raise InputError('no_hour_files_in_window')
        else:
            format = native_tj.JSON_FORMAT if timestamp_profile == native_tj.JSON_ISO else native_tj.FORMAT
            profiles = dict.fromkeys(files, dict(format=format, timestamp_format='iso', utc_offset=offset))
            if format == native_tj.JSON_FORMAT:
                public.update(timestamp_profile=timestamp_profile, format=format)
        files = list(profiles)
        if log_location is not None:
            logcfg_observation.check_layout(files, log_location, placement=settings['placement'])
        if len(files) > MAX_MEMBERS:
            raise InputError('journal_scan_limit')
        if sum(file.lstat().st_size for file in files) > native_tj.MAX_REFERENCE_SCAN_BYTES:
            raise InputError('journal_byte_limit')
        raw, review = _tj_review(root, profiles, plan, settings, window, state, manifest_path)
        public.update(capture_scope='recorded_time_window', source_bytes=review['external_bytes'],
                      expected_read_bytes=review['expected_read_bytes'], max_retained_bytes=review['max_retained_bytes'])
        if selection.get('read_mode') == FIXED_PREFIX:
            plan['selector'] = selection
            plan['tj']['method'] = tj_reference.PREFIX_METHOD
            public['capture_scope'] = 'reviewed_prefix_window'
            if file_process_path is not None:
                plan['file_process_path']=file_process_path
                public['file_process_base']=selection['file_process_base']
    else:
        settings = source['settings']
        if sqlite_snapshot:
            plan['jr'], count = _jr_inventory(files, settings.get('platform_version'), sqlite_snapshot=True)
            plan['jr_consistency'] = consistency
            public.update(capture_scope='selected_jr_sqlite_snapshot', format=native_jr.lgd.PROFILE,
                          utc_offset='+00:00', consistency=consistency, consistency_basis='user_declaration_only')
        else:
            rotation = selection.get('rotation')
            files, basis, earlier = _jr_selected_members(files, settings, window, rotation)
            plan['jr'], count = _jr_inventory(files, settings['platform_version'])
            public['capture_scope'] = 'selected_jr_group'
            if basis is not None:
                plan['jr_selection_basis'] = basis
                public.update(selection_basis=basis, rotation_offset=settings.get('utc_offset') or None)
            if rotation is not None:
                plan['jr_rotation'] = rotation
                public.update(capture_scope='selected_jr_rotation', selected_rotation=files[1].stem, earlier_rotations=earlier)
        public.update(source_bytes=count, expected_read_bytes=2 * count, max_retained_bytes=count)
    public.update(status='ready', file_count=len(files), preview_sha256=fs.digest(plan))
    return plan, manifest_path, raw, review


def _capture_lgd(output, plan, settings, stop):
    item, = plan['jr']
    path = Path(item['path'])
    source, result = native_jr._sqlite_snapshot(path, observation=item['observation'])
    if stop():
        raise InputError('journal capture stopped')
    root = Path(plan['root'])
    files = _files(root, 'jr', directory=stat.S_ISDIR(root.lstat().st_mode), sqlite_snapshot=True)
    current, _ = _jr_inventory(files, settings.get('platform_version'), sqlite_snapshot=True)
    if current != plan['jr']:
        raise PreviewChanged('LGD input changed during capture')
    request = dict(path=plan['root'], platform_version=settings.get('platform_version') or None,
                   utc_offset=settings.get('utc_offset') or None, consistency=plan['jr_consistency'])
    return native_jr._save_snapshot(output, request, [source], result)


def _capture_jr(output, plan, settings, stop):
    if 'jr_consistency' in plan:
        return _capture_lgd(output, plan, settings, stop)
    profile = native_jr.SEQUENTIAL_PROFILES[settings['platform_version']]
    sources = []
    for item in plan['jr']:
        if stop():
            raise InputError('journal capture stopped')
        path = Path(item['path'])
        observed = item['observation']
        maximum = native_jr.member_byte_limit(profile, path.name)
        data, checked = input_files.read(path, maximum, keep=True, observed=observed)
        input_files.read(path, maximum, expected=checked, observed=observed)
        sources.append((path.name, data))
    root = Path(plan['root'])
    files, basis, _ = _jr_selected_members(_files(root, 'jr', directory=True), settings, plan['window'], plan.get('jr_rotation'))
    current, _ = _jr_inventory(files, settings['platform_version'])
    if current != plan['jr'] or basis != plan.get('jr_selection_basis'):
        raise PreviewChanged('journal group changed during capture')
    request = dict(path=plan['root'], platform_version=settings['platform_version'],
                   utc_offset=settings.get('utc_offset') or None, consistency='unknown')
    result = native_jr.parse_snapshot(sources, utc_offset=request['utc_offset'],
                                      platform_version=request['platform_version'])
    if 'jr_rotation' in plan:
        result['rotation_selection'] = dict(basis=basis, selected_rotation=files[1].stem, utc_offset=request['utc_offset'])
    elif basis is not None:
        result['rotation_selection'] = dict(basis=basis, window=plan['window'], utc_offset=request['utc_offset'])
    return native_jr._save_snapshot(output, request, sources, result)


def _save_prefix_plan(output, plan, raw, preview):
    from .artifacts import save_artifact

    result = dict(schema_version=1, plan=plan, manifest=raw.decode('utf-8'), preview=preview)
    report = save_artifact(output, PREFIX_PLAN, plan['selector'], [], result)
    return report, [dict(kind='artifacts', id=report['artifact_id'])]


def _checked_prefix_plan(report, identifier, args):
    saved = report.get('result')
    if (report.get('artifact_id') != identifier or report.get('kind') != PREFIX_PLAN or report.get('sources') != []
            or type(saved) is not dict or saved.get('schema_version') != 1 or type(saved.get('plan')) is not dict
            or type(saved.get('manifest')) is not str or type(saved.get('preview')) is not dict):
        raise PreviewChanged('a verified fixed-prefix preview is required')
    plan, preview = saved['plan'], saved['preview']
    selector=args['profile_journal']
    if (plan.get('selector') != selector or preview.get('status') != 'ready'
            or preview.get('capture_scope') != 'reviewed_prefix_window'
            or preview.get('source_bytes_read') is not False or preview.get('preview_sha256') != fs.digest(plan)
            or preview.get('file_process_base')!=selector.get('file_process_base')
            or ('file_process_path' in plan)!=('file_process_base' in selector)
            or ('preview_sha256' in args and preview['preview_sha256'] != args['preview_sha256'])):
        raise PreviewChanged('fixed-prefix preview differs from the approved selection')
    return saved


def _capture_prefix(state, output, binding, source, window, args, stop, logcfg_reference, file_process_path):
    from .artifacts import artifact_folder, load_artifact

    identifier = args['preview_id']
    try:
        fs.inventory(fs.safe(artifact_folder(state, identifier)))
        saved = _checked_prefix_plan(load_artifact(state, identifier), identifier, args)
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        raise PreviewChanged('fixed-prefix preview is unavailable or changed') from error
    plan = saved['plan']
    root = _journal_path(source)
    share = root if root.drive.startswith('\\\\') else None
    if (plan['binding'] != binding or plan['window'] != window or plan['root'] != str(root)
            or plan.get('transport') != ('smb' if share is not None else None)):
        raise PreviewChanged('fixed-prefix preview binds another investigation revision, source or window')
    if plan.get('logcfg_observation') != logcfg_reference:
        raise PreviewChanged('configuration snapshot differs from the reviewed preview')
    if plan.get('file_process_path') != file_process_path:
        raise PreviewChanged('file process scope differs from the reviewed preview')
    if stop():
        raise InputError('journal capture stopped')
    path = output / 'profile-journal-manifest.json'
    with path.open('xb') as stream:
        stream.write(saved['manifest'].encode('utf-8'))
    return storage.investigate(path, output, reference_state=state, reference_sha256=fs.digest(plan['tj']),
        prefix_review=plan['tj'], should_stop=stop, logcfg_observation=logcfg_reference,
        file_process_path=file_process_path, reference_share=share)


def pin_prefix(operation, args, data, add):
    if operation == PREVIEW:
        if data.get('kind') == PREFIX_PLAN:
            identifier = data['artifact_id']
            _checked_prefix_plan(add('artifacts', identifier), identifier, args)
        return
    identifier = args['preview_id']
    saved = _checked_prefix_plan(add('artifacts', identifier), identifier, args)
    plan = saved['plan']
    review = plan['tj']
    selected = plan.get('file_process_path')
    if data.get('reference_plan_sha256') != fs.digest(review) or len(data['sources']) != len(review['sources']):
        raise InputError('fixed-prefix snapshot differs from the retained plan')
    for actual, planned in zip(data['sources'], review['sources']):
        capture = actual.get('reference_capture', {})
        if (actual['id'] != planned['id'] or actual['path'] != planned['path'] or capture.get('method') != tj_reference.PREFIX_METHOD
                or capture.get('original_bytes') != planned['observation']['bytes']
                or capture.get('file_identity') != planned['observation']['identity'] or capture.get('window') != planned['window']):
            raise InputError('captured TJ files differ from the reviewed prefixes')
        if ('file_process' in capture)!=(selected is not None):
            raise InputError('saved file process observation differs from its approved scope')
        if selected is not None:
            tj_process.status(capture)
            if capture['file_process']['base_path_sha256']!=fs.digest(str(Path(selected))):
                raise InputError('file process observation belongs to another base path')


def pin_logcfg(operation, selection, data, add):
    if data.get('kind') == logcfg_observation.KIND:
        add('artifacts', data['artifact_id'])
        return
    identifier = selection.get('logcfg_id')
    if identifier is None:
        return
    prefix = data.get('kind') == PREFIX_PLAN
    reference = (data['result']['plan'] if prefix else data).get('logcfg_observation')
    if reference is None and operation == PREVIEW and not prefix and data['journal_preview']['status'] != 'ready':
        return
    report = add('artifacts', identifier)
    if report['kind'] != logcfg_observation.KIND or reference != logcfg_observation.dependency(report):
        raise InputError('retained configuration disagrees with the reviewed journal settings')


def execute(operation, args, state, output, binding, *, stop):
    doc = context_policy.selected_investigation(state, binding['investigation_id'], binding['expected_revision'])
    if fs.digest(doc) != binding['report_sha256'] or doc['profile_sha256'] != binding['profile_sha256']:
        raise InputError('journal profile binding changed')
    profile = effective_profile(doc['profile_snapshot']) if doc['profile_snapshot'] else {'sources': [], 'bases': []}
    journals = journal_aliases(profile)
    bases = {f'b{number}': base for number, base in enumerate(profile['bases'], 1)}
    selection = args['profile_journal']
    ref = selection.get('source')
    if ref is None:
        aliases = {base['id']: alias for alias, base in bases.items()}
        file_bases = {base['id'] for base in bases.values() if base['mode'] == 'file'}
        return dict(journal_sources=[dict(source=key, kind=source['type'], status=_configuration_status(source),
                                         bases=[aliases[base] for base in source['base_ids']],
                                         file_bases=[aliases[base] for base in source['base_ids'] if base in file_bases])
                                     for key, source in journals.items()]), []
    source = journals.get(ref)
    if 'selection_sha256' in selection and (not source or source['type'] != 'jr'
            or selection['selection_sha256'] != selection_sha256(doc['profile_snapshot'], ref)):
        raise PreviewChanged('saved registration journal selection changed')
    if 'logcfg_file' in selection:
        return logcfg_observation.inspect_copy(output, binding, ref, source, selection['logcfg_file'], stop=stop)
    if logcfg_observation.PROCESS_SELECTORS & selection.keys():
        return logcfg_observation.inspect_process(output, binding, selection, source, bases, stop=stop)
    rotation = selection.get('rotation')
    consistency = selection.get('consistency')
    timestamp_profile = _timestamp_profile((source or {}).get('settings', {}), selection.get('timestamp_profile'))
    logcfg_reference = log_location = None
    logcfg_id = selection.get('logcfg_id')
    if logcfg_id is not None and source and source['type'] == 'tj':
        status, logcfg_reference, log_location, timestamp_profile = logcfg_observation.select(state, binding, ref, logcfg_id)
        if status == 'configured':
            if 'platform_version' in logcfg_reference and not source['settings'].get('platform_version'):
                source = dict(source, settings=dict(source['settings'], platform_version=logcfg_reference['platform_version']))
            status = _configuration_status(source, timestamp_profile)
    elif logcfg_id is not None:
        status = 'logcfg_source_unsupported'
    else:
        status = (_configuration_status(source, timestamp_profile, rotation=rotation is not None, consistency=consistency)
                  if source else 'source_not_configured')
    fixed_prefix = selection.get('read_mode') == FIXED_PREFIX
    if fixed_prefix and status == 'configured' and source['type'] != 'tj':
        status = 'journal_read_mode_unsupported'
    file_process_path = None
    if 'file_process_base' in selection and status=='configured':
        base = bases.get(selection['file_process_base'])
        if os.name!='nt':
            status='file_process_platform_unsupported'
        elif (base is None or base['id'] not in source['base_ids']
                or (file_process_path:=os_storage.file_base_target(base)) is None):
            status='file_process_base_unavailable'
    bounded_input = rotation is not None or consistency is not None
    window, basis = (None, None) if bounded_input else _window(doc, selection.get('window'))
    if status == 'configured' and window is None and not bounded_input:
        status = 'window_required'
    public = dict(source=ref, kind=source['type'] if source else None, status=status, window=window,
                  window_basis=basis, source_bytes_read=False)
    if logcfg_reference is not None:
        public.update(logcfg_id=logcfg_id, timestamp_profile_basis=logcfg_reference.get('basis', 'supplied_logcfg'))
    if fixed_prefix and operation == 'case.analyze':
        if status != 'configured':
            raise PreviewChanged('configured TJ selection is unavailable')
        report = _capture_prefix(state, output, binding, source, window, args, stop, logcfg_reference,file_process_path)
        return report, [dict(kind='cases', id=report['case_id'])]
    if status == 'configured':
        try:
            plan, path, raw, review = _plan(state, output, binding, source, public, window, selection,
                                           timestamp_profile=timestamp_profile, logcfg_reference=logcfg_reference,
                                           log_location=log_location,file_process_path=file_process_path)
        except profile_files._ObservationError as error:
            public['status'] = {'separate_access_required': 'separate_access_required',
                                'absolute_path_required': 'absolute_path_required', 'linked_path': 'linked_or_special_journal',
                                'changed_during_check': 'journal_inventory_changed'}.get(str(error), 'journal_layout_unsupported')
        except (FileNotFoundError, PermissionError) as error:
            public['status'] = 'not_found' if isinstance(error, FileNotFoundError) else 'access_denied'
        except (OSError, ValueError) as error:
            reason = str(error)
            public['status'] = reason if reason in INVENTORY_STATES else 'journal_layout_unsupported'
    if operation == PREVIEW:
        if fixed_prefix and public['status'] == 'ready':
            return _save_prefix_plan(output, plan, raw, public)
        data = dict(journal_preview=public)
        if logcfg_reference is not None:
            data['logcfg_observation'] = logcfg_reference
        return data, []
    if (public['status'] != 'ready' or args['preview_sha256'] != public['preview_sha256']
            or CAPTURES[operation] != public['kind']):
        raise PreviewChanged('a matching preview of this configured journal and window is required')
    if stop():
        raise InputError('journal capture stopped')
    if operation == 'case.analyze':
        with path.open('xb') as stream:
            stream.write(raw)
        share = plan['root'] if plan.get('transport') == 'smb' else None
        report = storage.investigate(path, output, reference_state=state, reference_sha256=fs.digest(review),
                                     should_stop=stop, logcfg_observation=logcfg_reference, reference_share=share)
        return report, [dict(kind='cases', id=report['case_id'])]
    report = _capture_jr(output, plan, source['settings'], stop)
    return report, [dict(kind='artifacts', id=report['artifact_id'])]


def partial_reason(operation, args, data):
    if logcfg_observation.INSPECTION_SELECTORS & args['profile_journal'].keys():
        info = data['result']['observation'] if data.get('kind') == logcfg_observation.KIND else data['logcfg']
        return None if info['status'] == 'matched' else 'logcfg_inspection_incomplete'
    preview = data.get('journal_preview')
    if preview is not None and preview['status'] != 'ready':
        return 'journal_preview_incomplete'
    if operation != 'case.analyze':
        return None
    if args['profile_journal'].get('read_mode') == FIXED_PREFIX:
        if any(capture['unread_appended_bytes'] or capture['incomplete_tail_bytes']
               for capture in (tj_reference.prefix_summary(source) for source in data['sources'])):
            return 'journal_prefix_bounded'
    if data['source_coverage']['status'] == 'observations_available':
        return None
    if args['profile_journal'].get('timestamp_profile') in TIMESTAMP_FORMATS or 'logcfg_observation' in data:
        parse_states = {source['reference_capture']['original_parse_status'] for source in data['sources']}
        if 'invalid' in parse_states and parse_states <= {'invalid', 'empty'}:
            return 'journal_parse_failed'
    return 'journal_coverage_limited'
