"""Compare retained cumulative PostgreSQL observations within their evidenced scope."""
from collections import Counter
from datetime import datetime
import re

from . import artifacts, context_fields as fields, context_sql_snapshot as sql, investigations
from .inputs import InputError
from .postgresql import COUNTER_PROFILE, CUMULATIVE, oid


VIEW = 'postgresql-interval'
READER_CAPABILITY = 23
DIGEST = re.compile('[a-f0-9]{64}')
EXTENSION_VERSION = re.compile(r'[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?')
COUNTERS = {
    'statements': ('calls', 'total_exec_time', 'rows', 'shared_blks_hit', 'shared_blks_read',
                   'temp_blks_read', 'temp_blks_written'),
    'database_stats': ('xact_commit', 'xact_rollback', 'blks_read', 'blks_hit',
                       'temp_files', 'temp_bytes', 'deadlocks'),
}


def _time(value):
    normalized = fields.timestamp(value)
    if normalized is None or value.endswith('-00:00'):
        return None
    stamp = datetime.fromisoformat(normalized)
    return stamp if stamp.tzinfo is not None else None


def _int(value, minimum=0, maximum=2**63-1):
    return value if type(value) is int and minimum <= value <= maximum else None


def _load(state, selected):
    from .operations import _guard_dependency_paths

    identifier = selected['source_id']
    _guard_dependency_paths(state, 'artifacts', identifier)
    report = artifacts.load_artifact(state, identifier)
    if investigations._digest(report) != selected['source_report_sha256']:
        raise InputError('selected artifact differs from the pinned report')
    if report['kind'] != 'postgresql' or report['result'].get('operation') not in CUMULATIVE:
        raise InputError('select a retained PostgreSQL counter observation')
    return report


def anchor_ref(doc, args):
    label = args['anchor_attachment']
    item = next((item for item in doc['attachments'] if item['id']==label and item['kind']=='artifact'), None)
    if item is None:
        raise InputError('select an earlier PostgreSQL attachment in this investigation revision')
    return dict(attachment=label, source_id=item['target_id'], source_report_sha256=item['report_sha256'])


def _samples(report, label):
    result = report['result']
    rows = result.get('rows')
    observed = result.get('status') == 'observed'
    if observed and (type(rows) is not list or len(rows) > (100 if result['operation']=='statements' else 1)
                     or any(type(row) is not dict for row in rows)):
        raise InputError('saved PostgreSQL observations exceed their row format')
    source = next((row['id'] for row in report['sources'] if row['name']=='postgresql-response.json'), None)
    recorded = _time(result.get('captured_at'))
    scope = result.get('counter_scope')
    scope = scope if type(scope) is dict and scope.get('profile')==COUNTER_PROFILE else {}
    summary = dict(attachment=label, source=source, recorded_at=recorded.isoformat() if recorded else None,
                   row_count=len(rows) if observed else None, observed=observed,
                   row_limit_reached=result.get('rows_may_be_truncated') if observed else None)
    if result['operation']=='statements':
        summary['full_statement_identity_visibility'] = sql._boolean(scope.get('full_visibility'))
    return summary, scope, rows if observed else None, recorded


def _connection(before, after, left, right, recorded):
    for report, scope, at in zip((before, after), (left, right), recorded):
        result = report['result']
        connection = result.get('connection_scope')
        requested = connection.get('database') if type(connection) is dict else None
        started = _time(scope.get('server_started_at'))
        if not (at and started and started <= at and _int(scope.get('server_version_num'), 100000, 999999)
                and oid(scope.get('database_oid')) and oid(scope.get('observer_oid'))
                and type(scope.get('full_visibility')) is bool and type(scope.get('in_recovery')) is bool
                and type(requested) is str and requested and requested==result.get('database')):
            return 'server_or_database_scope_unverified', None
    if _time(left['server_started_at']) != _time(right['server_started_at']):
        return 'server_lifetime_changed', None
    if left['server_version_num'] != right['server_version_num'] or left['in_recovery'] != right['in_recovery']:
        return 'server_version_or_role_changed', None
    network = [fields.identifier(scope.get('endpoint_fingerprint'), DIGEST) for scope in (left,right)]
    cluster = [fields.identifier(scope.get('cluster_fingerprint'), DIGEST) for scope in (left,right)]
    if network[0] != network[1] or cluster[0] != cluster[1]:
        return 'reported_server_scope_changed', None
    if not any((cluster[0], network[0])):
        return 'server_identity_unverified', None
    if oid(left['database_oid']) != oid(right['database_oid']) or before['result']['database'] != after['result']['database']:
        return 'database_scope_changed', None
    if oid(left['observer_oid']) != oid(right['observer_oid']) or left['full_visibility'] != right['full_visibility']:
        return 'observer_scope_changed', None
    return None, 'server_start_and_reported_' + ('cluster' if cluster[0] else 'endpoint')


def _capture(scope, rows, at, operation):
    start = _time(scope.get('query_started_at'))
    if start is None or not start <= at:
        return None, 'capture_time_unverified'
    if operation == 'database_stats':
        if len(rows) != 1 or 'stats_reset' not in rows[0]:
            return None, 'database_reset_marker_unavailable'
        raw = rows[0]['stats_reset']
        marker = _time(raw)
        if raw is not None and (marker is None or marker > at):
            return None, 'database_reset_marker_unavailable'
        return (start, at, marker, None), None
    marks = scope.get('marks')
    if type(marks) is not list or len(marks)!=2 or any(type(mark) is not dict for mark in marks):
        return None, 'statement_reset_markers_unavailable'
    first, last = [_time(mark.get('recorded_at')) for mark in marks]
    resets = [_time(mark.get('stats_reset')) for mark in marks]
    evictions = [_int(mark.get('dealloc')) for mark in marks]
    if not (first and last and first <= start <= at <= last and all(resets)
            and all(reset <= stamp for reset, stamp in zip(resets, (first,last)))
            and None not in evictions):
        return None, 'statement_reset_markers_unavailable'
    if resets[0]!=resets[1] or evictions[0]!=evictions[1]:
        return None, 'reset_or_eviction_during_capture'
    return (first, last, resets[0], evictions[0]), None


def _tracking(left, right, operation):
    if operation=='database_stats':
        return None if left.get('track_counts')==right.get('track_counts')=='on' else 'database_tracking_unverified'
    for scope in (left, right):
        if (fields.identifier(scope.get('extension_version'), EXTENSION_VERSION) is None
                or scope.get('query_id_mode') not in ('auto', 'on')
                or scope.get('track') not in ('top', 'all')
                or scope.get('track_utility') not in ('on','off')):
            return 'statement_tracking_unverified'
    return ('statement_tracking_changed'
            if any(left[key]!=right[key] for key in ('extension_version','query_id_mode','track','track_utility'))
            else None)


def _key(row, scope, database, operation):
    database_oid = oid(scope['database_oid'])
    if operation=='database_stats':
        return (database_oid,) if oid(row.get('datid'))==database_oid and row.get('datname')==database else None
    role = oid(row.get('userid'))
    query = _int(row.get('queryid'), -(2**63))
    top = row.get('toplevel')
    if oid(row.get('dbid'))==database_oid and role and query and type(top) is bool:
        return database_oid, role, query, top
    return None


def _index(rows, scope, report, operation):
    grouped = {}
    unusable = 0
    for index, row in enumerate(rows, 1):
        key = _key(row, scope, report['result']['database'], operation)
        if key is None:
            unusable += 1
        else:
            grouped.setdefault(key, []).append((index,row))
    return grouped, unusable


def _epoch(left, right, recorded, evictions):
    raw = left.get('stats_since'), right.get('stats_since')
    if raw == (None,None):
        return ('eviction_or_row_reset_unresolved',None) if evictions else (None,'global_markers_only')
    stamps = tuple(map(_time, raw))
    if None in stamps or any(stamp > at for stamp, at in zip(stamps, recorded)):
        return 'row_epoch_unverified', None
    if stamps[0]!=stamps[1]:
        return 'row_epoch_changed', None
    return None, 'row_epoch_checked'


def _deltas(left, right, operation):
    delta = {}
    for key in COUNTERS[operation]:
        check = sql._counter if key=='total_exec_time' else _int
        low, high = check(left.get(key)), check(right.get(key))
        delta['total_exec_ms' if key=='total_exec_time' else key] = high-low if None not in (low,high) else None
    if any(value is not None and value < 0 for value in delta.values()):
        return None, 'counter_decreased'
    if None in tuple(delta.values())[:2]:
        return None, 'required_counter_unavailable'
    if operation=='statements':
        if not delta['calls'] and delta['total_exec_ms']:
            return None, 'inconsistent_statement_counters'
        delta['mean_exec_ms'] = delta['total_exec_ms']/delta['calls'] if delta['calls'] else None
    return delta, None


def _row_aliases(aliases, report, row):
    target, _ = sql._target(report, report['result']['connection_scope'])
    database = sql._named(aliases, 'postgresql_database', target, report['result']['database'])
    return sql._postgresql_row(row, 'statements', aliases, target, database)['aliases']


def _pairs(before, after, samples, scopes, rows, recorded, operation, evictions, aliases):
    left, missing_left = _index(rows[0], scopes[0], before, operation)
    right, missing_right = _index(rows[1], scopes[1], after, operation)
    keys = left.keys() & right.keys()
    rejected = Counter()
    records = []
    for key in sorted(keys):
        if len(left[key])!=1 or len(right[key])!=1:
            rejected['duplicate_counter_key'] += 1
            continue
        (i, one), (j, two) = left[key][0], right[key][0]
        reason, basis = _epoch(one, two, recorded, evictions) if operation=='statements' else (None,'database_reset_markers')
        delta, reason = (None,reason) if reason else _deltas(one,two,operation)
        record = dict(before=dict(source=samples[0]['source'],row=i), after=dict(source=samples[1]['source'],row=j),
                      delta=delta, reason=reason, reset_check=basis)
        if operation=='statements':
            for side, report, row in (('before',before,one),('after',after,two)):
                record[side]['aliases'] = _row_aliases(aliases,report,row)
            record['top_level'] = two['toplevel']
        if reason:
            rejected[reason] += 1
        records.append(record)
    return records, dict(before_only=len(left.keys()-keys), after_only=len(right.keys()-keys),
                         before_without_key=missing_left, after_without_key=missing_right,
                         rejected=dict(rejected), comparable_pairs=sum(row['delta'] is not None for row in records))


def view(state, attachment, anchor, args, aliases):
    after_ref = dict(source_id=attachment['target_id'],source_report_sha256=attachment['report_sha256'])
    before, after = _load(state,anchor), _load(state,after_ref)
    samples, scopes, rows, recorded = map(list,zip(_samples(before,anchor['attachment']),
                                                  _samples(after,attachment['id'])))
    operation = after['result']['operation']
    offset, limit = args.get('offset',0), args.get('limit',20)
    report = dict(operation=operation,status='unavailable',reason=None,before=samples[0],after=samples[1],
                  window=None,server_identity_basis=None,evictions_between=None,reset_marker=None,reset_marker_basis=None,
                  coverage=None,individual_history_established=False,records=None,offset=offset,
                  matched_count=None,next_offset=None)
    if before['artifact_id']==after['artifact_id'] or before['result']['operation']!=operation:
        return dict(report,reason='same_capture_or_different_counter_operations')
    if None in rows or not all(item['source'] for item in samples):
        return dict(report,reason='counter_observation_unavailable')
    if not all(scopes):
        return dict(report,reason='counter_scope_unavailable_in_retained_format')
    reason, identity = _connection(before,after,*scopes,recorded)
    if reason is None:
        reason = _tracking(*scopes,operation)
    if reason:
        return dict(report,reason=reason)
    report['server_identity_basis'] = identity
    intervals = []
    for scope, entries, at in zip(scopes,rows,recorded):
        captured, reason = _capture(scope,entries,at,operation)
        if reason:
            return dict(report,reason=reason)
        intervals.append(captured)
    first, last = intervals
    if recorded[0]>=recorded[1] or first[1]>last[0]:
        return dict(report,reason='captures_out_of_order_or_overlap')
    report['window'] = dict(start=recorded[0].isoformat(),end=recorded[1].isoformat())
    if first[2]!=last[2]:
        return dict(report,reason='statistics_reset_between_captures')
    report['reset_marker'] = first[2].isoformat() if first[2] else None
    report['reset_marker_basis'] = 'recorded' if first[2] else 'unrecorded_in_both'
    if operation=='statements':
        if first[3]>last[3]:
            return dict(report,reason='eviction_counter_regressed')
        report['evictions_between'] = last[3]-first[3]
    records, coverage = _pairs(before,after,samples,scopes,rows,recorded,operation,report['evictions_between'],aliases)
    page = records[offset:offset+limit]
    comparable = coverage['comparable_pairs']
    partial = (comparable!=len(records) or any(val for key,val in coverage.items() if key!='comparable_pairs')
               or any(sample['row_limit_reached'] is not False for sample in samples))
    return dict(report,status=('partial' if partial else 'comparable') if comparable else 'no_comparable_pairs',
                coverage=coverage,records=page,matched_count=len(records),
                next_offset=offset+len(page) if page and offset+len(page)<len(records) else None)
