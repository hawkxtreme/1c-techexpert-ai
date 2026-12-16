"""Compact portal check results scoped to an exact saved profile revision."""
from . import operation_state as fs
from .discovery import connection_parameters
from .inputs import InputError
from .profile_resources import effective_profile
from .profiles import validate_profile
from .sql_text import certificate_time
from .sqlserver_queries import OPERATIONS as SQLSERVER_QUERIES, normalize_window


_MAX_RECEIPT_BYTES = 256 * 1024
_SQL_CHECKS = {
    'sqlserver': SQLSERVER_QUERIES,
    'postgresql': ('capabilities', 'activity', 'locks', 'database_stats', 'statements'),
}


def _receipt_path(state, profile_hash):
    return fs.safe(state / 'portal-source-checks' / (profile_hash + '.json'))


def read_for_hash(state, profile_hash):
    if not profile_hash:
        return []
    try:
        values = fs.read(_receipt_path(state, profile_hash), _MAX_RECEIPT_BYTES)
    except (OSError, ValueError):
        return []
    if not isinstance(values, list):
        return []
    return [row for row in values if isinstance(row, dict) and 'source_id' in row and 'base_id' in row]


def read(state, profile):
    return read_for_hash(state, fs.digest(profile) if profile else None)


def _scope(view, source_id):
    source = next((row for row in view['sources'] if row['id'] == source_id), None)
    if source is None:
        return None
    bases = {row['id']: row for row in view['bases'] if row['id'] in source['base_ids']}
    return source, bases


def _probe(query, window, result, summary):
    """Keep only the outcome of an explicit check, never result rows or SQL text."""
    probe = dict(summary, query=query)
    if query == 'query_store':
        probe['window'] = normalize_window(window)
    observed = result.get('observation')
    if not isinstance(observed, dict) or observed.get('query') != query or result.get('status') != 'observed':
        return probe
    for field in ('row_count', 'plan_id_count'):
        number = observed.get(field)
        if type(number) is int and 0 <= number <= 200 and (field == 'row_count' or query == 'query_store'):
            probe[field] = number
    if observed.get('rows_may_be_truncated'):
        probe['limited'] = True
    if observed.get('visibility') == 'permission_limited_or_unknown':
        probe['partial_visibility'] = True
    return probe


def _bounded_history(rows):
    # fs.encode uses an indented array. Count the exact bytes once per row.
    size = 0
    kept = []
    for row in reversed(rows[-500:]):
        cost = len(fs.encode([row]))
        if not kept and cost > _MAX_RECEIPT_BYTES:
            raise ValueError('Слишком большой результат проверки.')
        size += cost if not kept else cost - 3
        if size > _MAX_RECEIPT_BYTES:
            break
        kept.append(row)
    return list(reversed(kept))


def _comparable_base(base):
    if base['mode'] == 'server':
        try:
            parameters = connection_parameters(base['connection'], allow_options=False)
        except InputError:
            return base
        if set(parameters) == {'srvr', 'ref'} and all(parameters.values()):
            return dict(base, connection=parameters)
    return base


def matching_scope(profile, checked_view, source_id):
    if not profile:
        return None
    saved = _scope(effective_profile(profile), source_id)
    if not saved:
        return None
    checked = _scope(validate_profile(checked_view), source_id)
    if not checked or saved[0] != checked[0]:
        return None
    bases = {key: _comparable_base(base) for key, base in saved[1].items()}
    checked_bases = {key: _comparable_base(base) for key, base in checked[1].items()}
    return saved if bases == checked_bases else None


def record(state, profile, checked_view, source_id, base_id, result, *, query=None, window=None):
    scope = matching_scope(profile, checked_view, source_id)
    if not scope:
        return False
    source, bases = scope
    sql = source['type'] == 'sql'
    if sql:
        if query is None:
            query = 'capabilities'
        allowed = _SQL_CHECKS.get(source['settings'].get('engine'), ())
        if base_id not in bases or query not in allowed or (query == 'query_store') != (window is not None):
            return False
    outcome = {key: result[key] for key in ('status', 'reason')
               if isinstance(result.get(key), str) and len(result[key]) <= 120}
    if 'status' not in outcome:
        return False
    if (sql and source['settings']['engine'] == 'sqlserver' and outcome['status'] == 'unavailable'
            and outcome.get('reason') == 'tls_certificate_time_invalid'):
        reported = certificate_time(result.get('tls_certificate_time'))
        if reported is not None:
            outcome['tls_certificate_time'] = reported
    profile_hash = fs.digest(profile)
    target = _receipt_path(state, profile_hash)
    with fs.writer(fs.private(target.parent)):
        previous = read_for_hash(state, profile_hash)
        kept = []
        checks = []
        for row in previous:
            if (row['source_id'], row['base_id']) != (source_id, base_id):
                kept.append(row)
            elif sql and isinstance(row.get('sql_checks'), list):
                checks = [item for item in row['sql_checks'] if isinstance(item, dict)
                          and item.get('query') in allowed and item['query'] != query]
        outcome['checked_ui_at'] = fs.stamp()
        receipt = dict(outcome, source_id=source_id, base_id=base_id, observation=bool(result.get('observation')))
        if sql:
            # Retain one latest summary per available check, in observation order.
            distinct = {}
            for item in checks:
                distinct.pop(item['query'], None)
                distinct[item['query']] = item
            receipt['sql_checks'] = [*distinct.values(), _probe(query, window, result, outcome)]
        fs.write(target, _bounded_history([*kept, receipt]))
    return True
