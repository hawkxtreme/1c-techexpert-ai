"""Bounded typed rows for one retained SQL observation."""
from datetime import datetime
import re

from . import context_fields as fields, operation_state as fs
from .inputs import InputError
from .postgresql import oid
from .sqlserver_queries import PERMISSION_FIELDS, PROFILES


VIEW = 'sql-snapshot'
CATEGORY = 'sql'
READER_CAPABILITY = 22
TIME = re.compile(
    r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?'
    r'(?P<zone>Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?'
)
VERSION = re.compile(r'[0-9]{1,3}(?:\.[0-9]{1,6}){1,3}')
REASONS = (
    'authentication_refused', 'connection_unavailable', 'permission_denied', 'statements_unavailable',
    'tls_certificate_name_mismatch', 'tls_certificate_time_invalid', 'credential_profile_unavailable',
    'unsupported_client_profile', 'sqlcmd_not_found', 'sqlcmd_launch_denied',
    'connection_permission_or_capability_error', 'invalid_or_unsupported_response',
    'invalid_or_unsupported_response_or_invocation', 'command_cancelled', 'command_timeout',
    'command_output_limit',
)
METRICS = {
    'sqlserver': {
        'capabilities': (),
        'requests': ('wait_time_ms', 'cpu_time_ms', 'total_elapsed_time_ms', 'reads', 'writes', 'logical_reads'),
        'waits': ('wait_duration_ms',),
        'blockers': ('waiting_tasks',),
        'locks': (),
        'query_store': ('count_executions', 'avg_duration_us', 'min_duration_us', 'max_duration_us', 'avg_cpu_time_us'),
    },
    'postgresql': {
        'capabilities': (),
        'activity': (),
        'locks': (),
        'database_stats': ('numbackends', 'xact_commit', 'xact_rollback', 'blks_read', 'blks_hit',
                           'temp_files', 'temp_bytes', 'deadlocks'),
        'statements': ('calls', 'rows', 'shared_blks_hit', 'shared_blks_read', 'temp_blks_read', 'temp_blks_written'),
    },
}
SQL_WAITS = frozenset('ASYNC_NETWORK_IO CXPACKET CXCONSUMER IO_COMPLETION RESOURCE_SEMAPHORE '
                     'RESOURCE_SEMAPHORE_QUERY_COMPILE SOS_SCHEDULER_YIELD THREADPOOL WRITELOG '
                     'LCK_M_S LCK_M_U LCK_M_X LCK_M_IS LCK_M_IX LCK_M_SCH_S LCK_M_SCH_M '
                     'PAGEIOLATCH_SH PAGEIOLATCH_EX PAGEIOLATCH_UP PAGELATCH_SH PAGELATCH_EX PAGELATCH_UP'.split())
PG_WAITS = frozenset('Activity BufferPin Client Extension IO IPC Lock LWLock Timeout'.split())
PG_STATES = ('active', 'idle', 'idle in transaction', 'idle in transaction (aborted)', 'fastpath function call',
             'disabled')
LOCK_TYPES = ('DATABASE', 'FILE', 'OBJECT', 'PAGE', 'KEY', 'EXTENT', 'RID', 'APPLICATION', 'METADATA',
              'HOBT', 'ALLOCATION_UNIT', 'XACT')
LOCK_MODES = ('NL', 'Sch-S', 'Sch-M', 'S', 'U', 'X', 'IS', 'IU', 'IX', 'SIU', 'SIX', 'UIX', 'BU',
              'RangeS-S', 'RangeS-U', 'RangeI-N', 'RangeI-S', 'RangeI-U', 'RangeI-X', 'RangeX-X')


def _time(value, *, require_zone=False):
    match = TIME.fullmatch(value) if type(value) is str and len(value) <= 35 else None
    if match is None or match['zone'] == '-00:00' or (require_zone and not match['zone']):
        return None
    try:
        # Keep the seventh SQL Server digit in the original ISO coordinate.
        datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None
    return value


def _boolean(value):
    return value if type(value) is bool else None


def _counter(value):
    number = fields.number(value)
    return number if number is not None and number >= 0 else None


def _integer(value):
    return type(value) is int and -(2**63) <= value < 2**63


def _identity(aliases, category, scope, value, *, signed=False):
    if not _integer(value) or value == 0 or (not signed and value < 0):
        return None
    return aliases(category, f'{scope}:{value}')


def _named(aliases, category, scope, value):
    if type(value) is not str or not value or len(value) > 512:
        return None
    return aliases(category, fs.digest([scope, value]))


def _flag(value):
    return {'on': True, 'off': False}.get(fields.enum(value, ('on', 'off'), None))


def _sqlserver_row(row, operation, aliases, target, database):
    if operation == 'query_store':
        ids = {key: _identity(aliases, 'sqlserver_' + name, database, row.get(key))
               for key, name in (('query_id', 'query'), ('plan_id', 'plan'),
                                 ('runtime_stats_interval_id', 'interval'), ('replica_group_id', 'replica'))}
        mode = row.get('execution_type')
        return dict(aliases=ids, execution_type={0: 'regular', 3: 'aborted', 4: 'exception'}.get(mode)
                    if _integer(mode) else None,
                    interval={k: _time(row.get(k), require_zone=True)
                              for k in ('interval_start', 'interval_end', 'first_execution_end_time',
                                        'last_execution_end_time')})
    session = row.get('request_session_id' if operation == 'locks' else 'session_id')
    ids = dict(session=_identity(aliases, 'sqlserver_session', target, session))
    result = dict(aliases=ids, login_time_local=_time(row.get('login_time')))
    if operation in ('requests', 'waits'):
        blocker = row.get('blocking_session_id')
        ids['blocking_session'] = _identity(aliases, 'sqlserver_session', target, blocker)
        result['blocking_session_status'] = ('reported' if ids['blocking_session'] else
                                             'no_blocker_reported' if type(blocker) is int and blocker == 0 else
                                             'special_owner_or_unresolved' if _integer(blocker) and blocker < 0 else
                                             'unknown')
        wait = row.get('wait_type')
        result['wait_type'] = fields.enum(wait, SQL_WAITS, None)
        if result['wait_type'] is None:
            ids['wait_type'] = _named(aliases, 'sqlserver_wait_type', '', wait)
    if operation == 'requests':
        req = row.get('request_id')
        if ids['session'] is not None and _integer(req) and req >= 0:
            ids['request'] = aliases('sqlserver_request', f'{ids["session"]}:{req}')
        ids['login'] = _named(aliases, 'sqlserver_login', target, row.get('login_name'))
        ids['client_node'] = _named(aliases, 'sqlserver_client_node', target, row.get('host_name'))
        ids['application'] = _named(aliases, 'sqlserver_application', target, row.get('program_name'))
        result['started_at_local'] = _time(row.get('start_time'))
        result['request_state'] = fields.enum(row.get('status'),
            ('background', 'running', 'runnable', 'sleeping', 'suspended', 'rollback', 'pending'), None)
    if operation == 'locks':
        result.update(resource_type=fields.enum(row.get('resource_type'), LOCK_TYPES, None),
                      lock_mode=fields.enum(row.get('request_mode'), LOCK_MODES, None),
                      lock_state=fields.enum(row.get('request_status'),
                                             ('GRANTED', 'CONVERT', 'WAIT', 'LOW_PRIORITY_WAIT',
                                              'LOW_PRIORITY_CONVERT', 'ABORT_BLOCKERS'), None))
    return result


def _postgresql_row(row, operation, aliases, target, database):
    if operation == 'capabilities':
        version = row.get('version_num')
        return dict(version_num=version if _integer(version) and 10000 <= version <= 999999 else None,
                    server_started_at=_time(row.get('server_started_at'), require_zone=True),
                    flags={key: _flag(row.get(key)) for key in ('track_activities', 'track_counts', 'track_io_timing',
                                                               'transaction_read_only')},
                    privileges={key: _boolean(row.get(key)) for key in
                                ('read_all_stats', 'superuser', 'public_statements_view')})
    if operation == 'database_stats':
        return dict(stats_reset=_time(row.get('stats_reset'), require_zone=True),
                    block_read_ms=_counter(row.get('blk_read_time')), block_write_ms=_counter(row.get('blk_write_time')),
                    current_io_timing=_flag(row.get('current_track_io_timing')))
    if operation == 'statements':
        return dict(aliases=dict(query=_identity(aliases, 'postgresql_query', database, row.get('queryid'), signed=True),
                                 role=_identity(aliases, 'postgresql_role_oid', target, oid(row.get('userid')))),
                    total_exec_ms=_counter(row.get('total_exec_time')), mean_exec_ms=_counter(row.get('mean_exec_time')),
                    stats_reset=_time(row.get('stats_reset'), require_zone=True),
                    top_level=_boolean(row.get('toplevel')))

    ids = dict(backend=_identity(aliases, 'postgresql_backend', target, row.get('pid')))
    result = dict(aliases=ids, state=fields.enum(row.get('state'), PG_STATES, None),
                  wait_type=fields.enum(row.get('wait_event_type'), PG_WAITS, None),
                  **{key: _time(row.get(key), require_zone=True)
                     for key in ('backend_start', 'query_start', 'xact_start')})
    ids['wait_event'] = _named(aliases, 'postgresql_wait_event', '', row.get('wait_event'))
    if operation == 'activity':
        for name, key in (('role', 'usename'), ('client_address', 'client_addr'), ('application', 'application_name')):
            ids[name] = _named(aliases, 'postgresql_' + name, target, row.get(key))
        result['full_visibility_expected'] = _boolean(row.get('full_visibility_expected'))
    if operation == 'locks':
        blockers = row.get('blocking_pids')
        if type(blockers) is list and all(_integer(pid) and 0 <= pid < 2**31 for pid in blockers):
            result.update(blocker_count=len(blockers), blockers_truncated=len(blockers) > 16,
                          blocking_backends=[_identity(aliases, 'postgresql_backend', target, pid) if pid
                                             else 'prepared_transaction' for pid in blockers[:16]])
        else:
            result.update(blocker_count=None, blockers_truncated=None, blocking_backends=None)
    return result


def _target(report, scope):
    host, port, transport = (scope.get(k) for k in ('host', 'port', 'transport'))
    explicit = (type(host) is str and 0 < len(host) <= 253 and _integer(port) and 0 < port <= 65535
                and transport == 'local_process'
                and host.lower() not in ('localhost', 'libpq_default', 'container_local_socket', '::1')
                and not host.startswith('127.'))
    basis = 'configured_endpoint' if explicit else 'selected_capture'
    selector = [host.lower(), port] if explicit else [report['artifact_id']]
    return fs.digest([report['kind'], basis, selector]), basis


def _sqlserver_metadata(data):
    version = data.get('product_major_version')
    permissions = PERMISSION_FIELDS.get(version) if _integer(version) else None
    options = data.get('query_store_options')
    options = options if type(options) is dict else {}
    return dict(adapter=PROFILES[version] if permissions else None,
                product_version=fields.identifier(data.get('product_version'), VERSION),
                server_read=_boolean(data.get(permissions[0])) if permissions else None,
                database_read=_boolean(data.get(permissions[1])) if permissions else None,
                query_store=fields.enum(options.get('actual_state_desc'),
                                        ('OFF', 'READ_ONLY', 'READ_WRITE', 'ERROR', 'READ_CAPTURE_SECONDARY'), None),
                query_store_interval_minutes=_counter(options.get('interval_length_minutes')))


def view(report, aliases, *, offset, limit):
    engine = report['kind']
    result = report['result']
    operation = fields.enum(result.get('operation'), METRICS.get(engine, ()), None)
    status = fields.enum(result.get('status'), ('observed', 'unavailable', 'cancelled'), None)
    rows = result.get('rows')
    if (operation is None or status is None or (status == 'observed' and type(rows) is not list)
            or (status != 'observed' and rows is not None)):
        raise InputError('selected artifact is not a supported saved SQL observation')

    source = fields.identifier(report['sources'][0]['id'], fields.SOURCE_ID)
    connection = result.get('connection_scope') or {}
    target, basis = _target(report, connection)
    requested = connection.get('database')
    reported = result.get('database')
    reported_alias = _named(aliases, engine + '_database', target, reported)
    database = reported_alias or report['artifact_id']
    project = _sqlserver_row if engine == 'sqlserver' else _postgresql_row
    page = None if rows is None else [
        dict(project(item, operation, aliases, target, database),
             measurements={key: _counter(item.get(key)) for key in METRICS[engine][operation]},
             evidence=dict(source=source, row=index))
        for index, item in enumerate(rows[offset:offset + limit], offset + 1)
    ]
    total = None if rows is None else len(rows)
    next_offset = offset + len(page) if page and offset + len(page) < total else None
    metadata = result.get('metadata') or {}
    selected = result.get('window') or {}
    history = operation == 'query_store'
    temporal = ('query_store_interval_aggregates' if history else 'cumulative_not_event_history'
                if engine == 'postgresql' and operation in ('database_stats', 'statements') else 'current_snapshot_only')
    return dict(
        engine=engine, operation=operation, status=status,
        reason=fields.enum(result.get('reason'), REASONS, 'unknown') if status != 'observed' else None,
        capture=dict(started_at=_time(result.get('started_at'), require_zone=True),
                     finished_at=_time(result.get('finished_at'), require_zone=True),
                     recorded_at=_time(metadata.get('captured_at_utc', result.get('captured_at')), require_zone=True),
                     evidence=dict(source=source)),
        scope=dict(target=aliases(engine + '_target', target), target_basis=basis,
                   requested_database=_named(aliases, engine + '_database', target, requested),
                   reported_database=reported_alias,
                   reported_name_matches_requested=(reported == requested if reported_alias and type(requested) is str
                                                   else None)),
        capabilities=_sqlserver_metadata(metadata) if engine == 'sqlserver' and status == 'observed' else None,
        temporal_scope=temporal, historical_window_coverage=None, individual_history_established=False,
        requested_window={key: _time(selected.get(key), require_zone=True) for key in ('start', 'end')} if history else None,
        rows_may_be_truncated=_boolean(result.get('rows_may_be_truncated')) if status == 'observed' else None,
        clock_alignment='not_verified', records=page, offset=offset, matched_count=total, next_offset=next_offset,
    )
