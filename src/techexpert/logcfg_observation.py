"""Read one supplied configuration for a selected local TJ without probing other paths."""

import os
from pathlib import Path
import re

from . import artifacts, input_files, logcfg, logcfg_discovery, logcfg_xml, native_tj, profile_files
from . import operation_state as fs
from .inputs import InputError


KIND = 'logcfg_observation'
PROCESS_SELECTORS = {'logcfg_process_pid', 'logcfg_base'}
INSPECTION_SELECTORS = {'logcfg_file', *PROCESS_SELECTORS}
FILE_LOOKUP_CAPABILITY = 10
HOURLY_MINUTE = 'hourly_minute'
TIMESTAMP_FORMATS = {HOURLY_MINUTE: 'minute', native_tj.JSON_ISO: 'iso'}
NS = logcfg_xml.NS + '}'
EVENT_NAMES = {*logcfg.EVENTS, 'VRSREQUEST', 'VRSRESPONSE'}
OPERATORS = {NS + part for part in ('eq', 'ne', 'gt', 'ge', 'lt', 'le', 'like')}
ATTRIBUTES = {'location', 'history', 'format', 'placement', 'rotation', 'rotationperiod', 'rotationsize', 'compress'}
LOCATION_LIMIT = 16


def _number(value):
    return int(value) if value is not None and re.fullmatch(r'[0-9]{1,8}', value) else None


def _location(value):
    if not value or value.startswith(('\\', '//')):
        return None
    try:
        return Path(logcfg._remote_path(value, 'windows' if os.name == 'nt' else 'linux'))
    except InputError:
        return None


def declared_locations(raw):
    """Return explicit local log directory suggestions without visiting them."""
    paths = {}
    unresolved = 0
    limited = False
    for rule in logcfg_xml.inspect(raw)['nodes']:
        if rule['depth'] != 1 or rule['name'] != NS + 'log':
            continue
        value = rule['attrs'].get('location')
        path = _location(value)
        if path is None or profile_files.credential_address(value):
            unresolved += 1
            continue
        try:
            profile_files._ordinary_path(value)
        except profile_files._ObservationError:
            unresolved += 1
            continue
        if path in paths:
            continue
        if len(paths) == LOCATION_LIMIT:
            limited = True
            break
        paths[path] = str(path)
    return dict(candidate_paths=list(paths.values()), unresolved_locations=unresolved, sampling_limited=limited)


def _matching_rule(nodes, target):
    matches, narrower, unresolved = [], False, False
    for rule in nodes:
        if rule['depth'] != 1 or rule['name'] not in (NS + 'log', NS + 'defaultlog'):
            continue
        attrs = rule['attrs']
        default = rule['name'] == NS + 'defaultlog'
        if default and (_number(attrs.get('history')) == 0 or 'location' not in attrs):
            # Implicit account-specific destinations are outside this lexical check.
            continue
        location = _location(attrs.get('location'))
        if location is None:
            unresolved = True
        elif target.is_relative_to(location):
            matches.append((rule, location))
        elif location.is_relative_to(target):
            narrower = True
    if len(matches) > 1 or matches and narrower:
        return 'ambiguous_location', None, None
    if unresolved:
        return 'unresolved_location', None, None
    if not matches:
        return 'narrower_source_required' if narrower else 'unmatched_location', None, None
    rule, location = matches[0]
    if rule['name'] != NS + 'log':
        return 'default_log_unsupported', None, None
    return 'matched', rule, location


def _settings(attrs, known_version):
    defaults = []

    def field(key, allowed, default):
        if key not in attrs and known_version:
            defaults.append(key)
            return default
        value = attrs.get(key)
        return value if value in allowed else None

    def number(key, default):
        if key not in attrs and known_version:
            defaults.append(key)
            return default
        return _number(attrs.get(key)) or None

    settings = dict(format=field('format', ('text', 'json'), 'text'),
                    placement=field('placement', ('folders', 'plain'), 'folders'),
                    rotation=field('rotation', ('period', 'size'), 'period'),
                    compression=field('compress', ('none', 'zip'), 'none'), history_hours=_number(attrs.get('history')))
    if settings['rotation'] == 'period':
        settings['rotation_hours'] = number('rotationperiod', 1)
    elif settings['rotation'] == 'size':
        settings['rotation_megabytes'] = number('rotationsize', 100)
    return settings, defaults


def _filters(nodes, rule):
    children = []
    for node in nodes:
        if not rule['open_end'] <= node['start'] < rule['close_start']:
            continue
        if node['depth'] == 2:
            children.append((node, []))
        else:
            children[-1][1].append(node)
    names, conditional = set(), set()
    branches = opaque = properties = other = 0
    all_properties = False
    for child, nested in children:
        if child['name'] == NS + 'property':
            properties += 1
            all_properties |= child['attrs'] == {'name': 'all'} and not nested
        elif child['name'] == NS + 'event':
            branches += 1
            if child['attrs'] or any(node['depth'] != 3 or node['name'] not in OPERATORS or
                                     node['attrs'].keys() != {'property', 'value'} for node in nested):
                opaque += 1
                continue
            named = {node['attrs']['value'].upper() for node in nested
                     if node['name'] == NS + 'eq' and node['attrs']['property'].casefold() == 'name'} & EVENT_NAMES
            if len(nested) == 1:
                names.update(named)
            else:
                conditional.update(named)
            if not named:
                opaque += 1
        else:
            other += 1
    events = dict(branches=branches, names=sorted(names), conditional_names=sorted(conditional - names),
                  opaque_branches=opaque, unrecognized_children=other)
    fields = dict(rules=properties, mode='all' if all_properties else 'selected' if properties else 'not_declared')
    return events, fields


def _describe(document, source, target, info):
    status, rule, location = _matching_rule(document['nodes'], target)
    info['status'] = status
    if rule is None:
        return None
    configured = source['settings']
    version = configured.get('platform_version')
    known_version = version in native_tj.PLATFORM_VERSIONS
    settings, defaults = _settings(rule['attrs'], known_version)
    events, properties = _filters(document['nodes'], rule)
    unsupported = rule['attrs'].keys() - ATTRIBUTES
    info.update(settings=settings, defaults=defaults, events=events, properties=properties,
                unrecognized_attributes=len(unsupported))
    if not known_version:
        info['reader_status'] = 'version_unsupported' if configured.get('platform_version') else 'version_required'
        return location
    reader = {'text': HOURLY_MINUTE, 'json': native_tj.JSON_ISO}.get(settings['format'])
    placement = 'plain' if version == native_tj.WINDOWS_SERVER_VERSION and reader == native_tj.JSON_ISO else 'folders'
    layout = (settings['placement'], settings['rotation'], settings.get('rotation_hours'), settings['compression'])
    if reader and not unsupported and not events['unrecognized_children'] and layout == (placement, 'period', 1, 'none'):
        format = native_tj.JSON_FORMAT if reader == native_tj.JSON_ISO else native_tj.FORMAT
        if (configured.get('placement') not in (None, '', placement)
                or configured.get('timestamp_format') not in (None, '', TIMESTAMP_FORMATS[reader])
                or configured.get('format') not in (None, '', format)):
            info['reader_status'] = 'logcfg_profile_conflict'
        else:
            info.update(timestamp_profile=reader, reader_status='supported_profile')
            if placement == 'plain':
                info['platform_version'] = version
    return location


def inspect_copy(output, binding, reference, source, supplied, *, stop):
    info = _initial(reference, 'explicit_locations_in_supplied_copy')
    unavailable = _source_status(source, require_path=True)
    if unavailable is not None:
        return dict(logcfg=dict(info, status=unavailable)), []
    if stop():
        raise InputError('configuration inspection stopped')
    try:
        target = profile_files._ordinary_path(source['path'])
        path = profile_files._ordinary_path(supplied)
        observed = input_files.observe(path)
        if observed['bytes'] > logcfg_xml.MAX_BYTES:
            info['status'] = 'xml_byte_limit'
            return dict(logcfg=info), []
        raw, checked = input_files.read(path, logcfg_xml.MAX_BYTES, keep=True, observed=observed)
        input_files.read(path, logcfg_xml.MAX_BYTES, expected=checked, observed=observed)
        document = logcfg_xml.inspect(raw)
    except logcfg_xml.XmlIssue:
        info['status'] = 'invalid_or_unsupported_xml'
    except FileNotFoundError:
        info['status'] = 'config_file_not_found'
    except PermissionError:
        info['status'] = 'access_denied'
    except (OSError, ValueError):
        info['status'] = 'config_file_unavailable'
    else:
        location = _describe(document, source, target, info)
        return _retain(output, binding, info, dict(path=supplied), path, raw, location, stop=stop)
    return dict(logcfg=info), []


def inspect_process(output, binding, selection, source, bases, *, stop):
    info = _initial(selection['source'], logcfg_discovery.BASIS)
    unavailable = _source_status(source, require_path=False)
    if unavailable is not None:
        return dict(logcfg=dict(info, status=unavailable)), []
    linked = {alias: base for alias, base in bases.items() if base['id'] in source['base_ids']}
    alias = selection.get('logcfg_base')
    if alias is not None:
        info['base'] = alias
        if alias not in linked:
            return dict(logcfg=dict(info, status='file_base_not_linked')), []
        if linked[alias]['mode'] != 'file':
            return dict(logcfg=dict(info, status='file_base_required')), []
    elif not any(base['mode'] == 'file' for base in linked.values()):
        return dict(logcfg=dict(info, status='file_base_required')), []
    try:
        target = profile_files._ordinary_path(source['path']) if source['path'] else None
    except profile_files._ObservationError:
        return dict(logcfg=dict(info, status='journal_path_unsupported')), []
    if alias is None:
        pid = selection['logcfg_process_pid']
        found, snapshot = logcfg_discovery.observe(pid, stop=stop)
        info['process_base_association'] = 'caller_selected'
        request = dict(process_pid=pid)
    else:
        found, snapshot = logcfg_discovery.observe_file(linked[alias]['connection'], stop=stop)
        request = dict(base=alias)
    info.update(found)
    if snapshot is None:
        return dict(logcfg=info), []
    raw = snapshot['raw']
    try:
        document = logcfg_xml.inspect(raw)
    except logcfg_xml.XmlIssue:
        return dict(logcfg=dict(info, status='invalid_or_unsupported_xml')), []
    observed = snapshot['process']['platform_version']
    settings = source['settings']
    location = None
    if target is None:
        info['status'] = 'path_required'
        info['declared_log_rules'] = sum(node['depth'] == 1 and node['name'] == NS + 'log'
                                         for node in document['nodes'])
    else:
        effective = dict(source, settings=dict(settings, platform_version=observed))
        location = _describe(document, effective, target, info)
        if settings.get('platform_version') not in (None, '', observed):
            info.update(timestamp_profile=None, reader_status='logcfg_platform_conflict')
    search = dict(client=snapshot['process'], conf_locator=snapshot['locator'])
    if 'file_binding' in snapshot:
        search['file_binding'] = snapshot['file_binding']
    return _retain(output, binding, info, request, snapshot['path'], raw, location,
                   stop=stop, process_search=search)


def _initial(reference, basis):
    return dict(source=reference, journal_bytes_read=False, timestamp_profile=None,
                reader_status='logcfg_reader_unsupported', runtime_applicability='unverified', location_basis=basis)


def _source_status(source, *, require_path):
    if source is None:
        return 'source_not_configured'
    if source['type'] != 'tj':
        return 'logcfg_source_unsupported'
    if require_path and not source['path']:
        return 'path_required'
    if source['settings'].get('transport', 'local') != 'local':
        return 'separate_access_required'
    return None


def _retain(output, binding, info, request, path, raw, location, *, stop, **details):
    if stop():
        raise InputError('configuration inspection stopped')
    report = artifacts.save_artifact(output, KIND, request, [(str(path), raw)],
        dict(observation=info, binding=_scope(binding, info['source']), location=str(location) if location else None,
             **details), source_names=['logcfg.xml'])
    return report, [dict(kind='artifacts', id=report['artifact_id'])]


def _scope(binding, reference):
    return dict(investigation_id=binding['investigation_id'], profile_sha256=binding['profile_sha256'], source=reference)


def dependency(report):
    result = dict(id=report['artifact_id'], report_digest=fs.digest(report))
    info = report['result']['observation']
    if info.get('timestamp_profile') == native_tj.JSON_ISO and info['settings']['placement'] == 'plain':
        result['placement'] = 'plain'
    if 'process_search' in report['result']:
        result.update(platform_version=info['platform_version'],
                      basis=logcfg_discovery.BASIS)
    return result


def select(state, binding, reference, identifier):
    try:
        fs.inventory(fs.safe(artifacts.artifact_folder(state, identifier)))
        report = artifacts.load_artifact(state, identifier)
        if report['kind'] != KIND or report['result']['binding'] != _scope(binding, reference):
            return 'logcfg_scope_mismatch', None, None, None
        info = report['result']['observation']
        reader = info['timestamp_profile']
        if reader not in TIMESTAMP_FORMATS:
            return info['reader_status'], None, None, None
        return 'configured', dependency(report), Path(report['result']['location']), reader
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return 'logcfg_snapshot_unavailable', None, None, None


def check_layout(files, location, *, placement='folders'):
    if placement == 'plain':
        if any(file.parent != location or not re.fullmatch(r'.+_[0-9]+_[0-9]{8}\.log', file.name, re.IGNORECASE)
               for file in files):
            raise InputError('logcfg_layout_conflict')
        return
    for file in files:
        if (file.parent.parent != location or not re.fullmatch(r'.+_[0-9]+', file.parent.name)
                or not re.fullmatch(r'[0-9]{8}\.log', file.name, re.IGNORECASE)):
            raise InputError('logcfg_layout_conflict')
