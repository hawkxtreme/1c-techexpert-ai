"""Typed RAC snapshots and bounded candidates in saved registration journals."""
from datetime import datetime, timedelta
from hashlib import sha256
import re

from . import artifacts, context_coverage, context_fields as fields, native_jr, rac, source_passports
from .inputs import InputError, read_snapshot


VIEW = 'rac-snapshot'
READER_CAPABILITY = 21
VERSION = re.compile(r'[0-9]{1,3}(?:\.[0-9]{1,6}){3}')
REASONS = (
    'command_cancelled', 'command_timeout', 'command_output_limit',
    'command_executable_not_found', 'infobase_admin_required',
    'connection_tool_permission_or_format_error',
)
IDENTIFIERS = {
    'clusters': ('cluster',),
    'infobases': ('infobase',),
    'infobase_info': ('infobase',),
    'servers': ('server',),
    'processes': ('process', 'server'),
    'sessions': ('session', 'infobase', 'connection', 'process'),
    'connections': ('connection', 'infobase', 'process'),
}


def _uuid_alias(aliases, name, value):
    identifier = fields.identifier(value, rac.UUID)
    return aliases('rac_' + name, identifier.lower()) if identifier else None


def _record(row, operation, aliases, source, index):
    identities = {
        key: alias for key in IDENTIFIERS[operation]
        if (alias := _uuid_alias(aliases, key, row.get(key))) is not None
    }
    names = [('host', 'node')]
    if operation in ('sessions', 'connections'):
        names.append(('user-name', 'user'))
    if operation == 'infobase_info':
        names.extend((('db-server', 'database_host'), ('db-name', 'database')))
    for key, name in names:
        if alias := aliases('rac_' + name, row.get(key)):
            identities[name] = alias

    result = dict(aliases=identities, evidence=dict(source=source, row=index))
    if operation == 'infobase_info':
        engine = fields.enum(row.get('dbms'), ('MSSQLServer', 'PostgreSQL'))
        result['database_engine'] = {
            'MSSQLServer': 'sqlserver', 'PostgreSQL': 'postgresql',
        }.get(engine)
    return result


def view(report, aliases, *, offset, limit):
    if report['kind'] != 'rac':
        raise InputError('selected artifact is not a saved RAC observation')
    observed = report['result']
    operation = fields.enum(observed.get('operation'), rac.CATALOGUE, None)
    status = fields.enum(observed.get('status'), ('observed', 'unavailable', 'cancelled'), None)
    rows = observed.get('rows')
    source, = report['sources']
    if (operation is None or status is None
            or (status == 'observed' and type(rows) is not list)
            or (status != 'observed' and rows is not None)):
        raise InputError('saved RAC snapshot has an unsupported result')

    scope = observed.get('connection_scope', {})
    version_status = fields.enum(scope.get('client_version_status'),
                                 ('observed', 'unavailable', 'not_checked'))
    version = fields.identifier(scope.get('client_version'), VERSION) if version_status == 'observed' else None
    if version_status == 'observed' and version is None:
        version_status = 'unknown'

    page = None if rows is None else [
        _record(row, operation, aliases, source['id'], index)
        for index, row in enumerate(rows[offset:offset + limit], offset + 1)
    ]
    total = None if rows is None else len(rows)
    next_offset = offset + len(page) if page and offset + len(page) < total else None
    return dict(
        operation=operation, status=status,
        reason=fields.enum(observed.get('reason'), REASONS, 'unknown') if status != 'observed' else None,
        capture=dict(started_at=fields.timestamp(observed.get('started_at')),
                     finished_at=fields.timestamp(observed.get('finished_at')),
                     transport=fields.enum(scope.get('transport'), ('local_process', 'docker_exec')),
                     client_version=version, client_version_status=version_status),
        scope=dict(endpoint=aliases('ras_endpoint', observed.get('endpoint')),
                   cluster=_uuid_alias(aliases, 'cluster', observed.get('cluster')),
                   infobase=_uuid_alias(aliases, 'infobase', observed.get('infobase'))),
        temporal_scope='current_snapshot_only',
        historical_identity_established=False,
        records=page, offset=offset, matched_count=total, next_offset=next_offset,
    )


JR_SESSION_VIEW = 'jr-rac-session'
JR_SESSION_READER = 37
JR_ADJACENT_START_READER = 39
JR_SESSION_RECORD = re.compile(r's1:[1-9][0-9]{0,8}')
NUMBER = re.compile(r'[0-9]{1,18}')
LOCAL_START = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}')
START = '_$Session$_.Start'
FINISH = '_$Session$_.Finish'
EVENT_KINDS = {
    START: 'session_start',
    FINISH: 'session_finish',
    '_$Session$_.ConfigExtensionApplyError': 'extension_apply_error',
    '_$Transaction$_.Rollback': 'transaction_rollback',
}


def journal_anchor_ref(doc, args):
    item = next((item for item in doc['attachments']
                 if item['id'] == args['anchor_attachment'] and item['kind'] == 'artifact'), None)
    if item is None:
        raise InputError('select a saved RAC session snapshot in this investigation revision')
    return dict(attachment=item['id'], source_id=item['target_id'],
                source_report_sha256=item['report_sha256'], record=args['record'])


def _decimal(value):
    text = fields.identifier(value, NUMBER)
    return (text.lstrip('0') or '0') if text is not None else None


def _session_row(state, report, record):
    result = report['result']
    scope = result.get('connection_scope', {})
    rows = result.get('rows')
    if (report['kind'] != 'rac' or result.get('operation') != 'sessions'
            or result.get('status') != 'observed' or type(rows) is not list
            or scope.get('client_version_status') != 'observed'
            or scope.get('client_version') != native_jr.WINDOWS_SERVER_PLATFORM
            or not fields.identifier(result.get('cluster'), rac.UUID)
            or not fields.identifier(result.get('infobase'), rac.UUID)):
        raise InputError('select a RAC 8.3.27.2074 session snapshot for one cluster and infobase')
    index = int(record.split(':')[1]) - 1
    if index >= len(rows) or len(report['sources']) != 1:
        raise InputError('select an available RAC session row')
    source, = report['sources']
    if source['id'] != 's1' or source['name'] != 'rac-sessions.txt':
        raise InputError('selected RAC artifact lacks its saved session evidence')
    path = artifacts.source_path(artifacts.artifact_folder(state, report['artifact_id']), source, kind='rac')
    raw = read_snapshot(path, source['bytes'])
    if len(raw) != source['bytes'] or sha256(raw).hexdigest() != source['sha256']:
        raise InputError('saved RAC session evidence changed')
    observed = rac.parse_rows(raw.decode('utf-8'))
    if len(observed) != len(rows) or observed[index] != rows[index]:
        raise InputError('saved RAC row differs from its session evidence')
    row = observed[index]
    base = fields.identifier(row.get('infobase'), rac.UUID)
    session = _decimal(row.get('session-id'))
    host = row.get('host')
    app = row.get('app-id')
    start = fields.identifier(row.get('started-at'), LOCAL_START)
    if (not base or base.lower() != result['infobase'].lower() or session in (None, '0')
            or not isinstance(host, str) or not 1 <= len(host) <= 255 or app != '1CV8C'
            or fields.timestamp(start) is None):
        raise InputError('RAC row lacks a scoped thin-client session, host or local start')
    evidence = dict(id=record, source=source['id'], row=index + 1, source_sha256=source['sha256'])
    return session, host.casefold(), app, start, evidence


def _relation(doc, label, rac_label):
    def find(attachment, kind):
        return [entry['passport'] for entry in doc.get('source_bindings', [])
                if entry['attachment'] == attachment and entry['passport']['type'] == kind
                and entry['passport']['access_scope']['record_source'] is None]

    journal, snapshot = find(label, 'jr'), find(rac_label, 'rac')
    result = dict(status='unknown', exact_correlation_allowed=False,
                  reasons=['missing_or_ambiguous_source_passports'])
    if len(journal) != 1 or len(snapshot) != 1:
        return result
    left, right = journal[0], snapshot[0]
    check = source_passports._check(left, right, 'same_infobase', False)
    reasons = list(check['reasons'])
    for fact in ('infobase_identity', 'database_mode'):
        a, b = left['facts'][fact]['value'], right['facts'][fact]['value']
        if a is not None and b is not None and a != b:
            reasons.append('different_' + fact)
    conflict = check['status'] == 'conflict' or any(reason.startswith('different_') for reason in reasons)
    status = 'conflict' if conflict else 'disjoint' if 'applicability_disjoint' in reasons else 'unconfirmed'
    return dict(result, status=status, reasons=reasons)


def _adjacent_seconds(start):
    local = datetime.fromisoformat(start)
    adjacent = {}
    for shift in (-1, 1):
        try:
            adjacent[(local + timedelta(seconds=shift)).isoformat()] = shift
        except OverflowError:
            continue
    return adjacent


def _scan(state, report, session, host, app, start, offset, limit, aliases, *, adjacent_hint=False):
    sources = {source['id']: source['sha256'] for source in report['sources']}
    starts = same_number = count = unmatched_connection = out_of_order = 0
    selected_connection = None
    opened = boundary = None
    boundary_kind = 'not_observed'
    active = False
    records = []
    neighbor_local_times = _adjacent_seconds(start) if adjacent_hint else {}
    neighbor_counts = {-1: 0, 1: 0}

    def observation(row):
        view = fields.jr_event(row, aliases)
        view['record_kind'] = EVENT_KINDS.get(row['event'], 'other')
        view['evidence'].update(sha256=row['sha256'], source_sha256=sources[row['source']])
        return view

    def append(row):
        nonlocal count
        if offset <= count < offset + limit:
            records.append(observation(row))
        count += 1

    def visit(row):
        nonlocal starts, same_number, selected_connection, active, opened, boundary
        nonlocal boundary_kind, unmatched_connection, out_of_order
        if _decimal(row['session']) != session:
            return False
        same_number += 1
        belongs = row['computer'] is not None and row['computer'].casefold() == host and row['application'] == app
        kind = row['event']
        connection = _decimal(row['connection'])
        if kind == START:
            if active:
                active = False
                boundary, boundary_kind = observation(row), 'next_start'
            neighbor = neighbor_local_times.get(row['local_time']) if belongs else None
            if neighbor is not None:
                neighbor_counts[neighbor] += 1
            if belongs and row['local_time'] == start:
                starts += 1
                if starts == 1:
                    opened = observation(row)
                    if connection not in (None, '0'):
                        selected_connection = connection
                        active = True
                        append(row)
            return False
        if not active or not belongs:
            return False
        if row['local_time'] < start:
            out_of_order += 1
            return False
        if kind == FINISH and connection in (selected_connection, '0'):
            append(row)
            active = False
            boundary, boundary_kind = observation(row), 'finish'
        elif connection == selected_connection:
            append(row)
        else:
            unmatched_connection += 1
        return False

    _, scan = native_jr._parse_saved(state, report, select=visit, select_retained=True)
    limited = native_jr.RECORD_LIMIT_ISSUE in {issue['code'] for issue in scan['issues']}
    if starts != 1:
        status = 'multiple_starts' if starts else 'start_not_observed'
        result = dict(status=status, matching_start_count=starts, same_number_records=same_number,
                      matched_count=0, records=[], next_offset=None, epoch=None,
                      coverage=_coverage(scan, limited, unmatched_connection, out_of_order))
        if adjacent_hint and not starts:
            result['adjacent_start_count'] = dict(one_second_before=neighbor_counts[-1], one_second_after=neighbor_counts[1])
        return result
    status = 'candidate' if selected_connection is not None else 'start_connection_unknown'
    return dict(status=status, matching_start_count=starts, same_number_records=same_number,
                matched_count=count, records=records, next_offset=offset + len(records) if records and offset + len(records) < count else None,
                epoch=dict(start=opened, boundary=boundary, boundary_kind=boundary_kind),
                coverage=_coverage(scan, limited, unmatched_connection, out_of_order))


def _coverage(scan, limited, unmatched_connection, out_of_order):
    return dict(parsed_records=scan['event_count'], parse_status=scan['status'], issue_count=len(scan['issues']),
                scan_limit_reached=limited, other_connections_in_epoch=unmatched_connection,
                earlier_local_records_in_epoch=out_of_order)


def journal_view(state, doc, attachment, anchor, args, aliases):
    from .operations import _guard_dependency_paths

    rac_id, journal_id = anchor['source_id'], attachment['target_id']
    _guard_dependency_paths(state, 'artifacts', rac_id)
    _guard_dependency_paths(state, 'artifacts', journal_id)
    rac_ref = dict(kind='artifact', target_id=rac_id, report_sha256=anchor['source_report_sha256'])
    snapshot = context_coverage._pinned_report(state, rac_ref)
    journal = context_coverage._pinned_report(state, attachment)
    if journal['kind'] != 'native-jr' or journal['result'].get('profile') != native_jr.WINDOWS_SERVER_PROFILE:
        raise InputError('select a saved sequential Windows 8.3.27.2074 registration journal')
    session, host, app, start, evidence = _session_row(state, snapshot, anchor['record'])
    relation = _relation(doc, attachment['id'], anchor['attachment'])
    offset = args.get('offset', 0)
    if relation['status'] in ('conflict', 'disjoint'):
        page = dict(status='source_scope_conflict', records=[], matched_count=None, next_offset=None,
                    matching_start_count=None, same_number_records=None, epoch=None, coverage=None)
    else:
        page = _scan(state, journal, session, host, app, start, offset, args.get('limit', 20), aliases,
                     adjacent_hint=args.get('within_seconds') == 1)
    if (context_coverage._pinned_report(state, rac_ref) != snapshot
            or context_coverage._pinned_report(state, attachment) != journal):
        raise InputError('a selected snapshot changed during verification')
    return dict(page, anchor=dict(attachment=anchor['attachment'], start_local=start, application='thin_client',
                                  evidence=evidence), source_relation=relation, offset=offset,
                matching_basis='recorded_local_start_host_application_and_session_number',
                clock_alignment='not_verified', historical_identity_established=False,
                can_establish_absence=False, operation_link_established=False)
