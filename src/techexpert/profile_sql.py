"""Read selected SQL settings from one saved investigation revision."""
from . import context_policy, operation_state as fs
from .inputs import InputError
from .postgresql import SELECTS
from .profile_resources import effective_profile
from .sqlserver_queries import OPERATIONS as SQLSERVER_QUERIES, normalize_window


PREVIEW = 'source.check'
QUERIES = {'sqlserver.observe': SQLSERVER_QUERIES, 'postgresql.observe': tuple(SELECTS)}
OPERATIONS = (PREVIEW, *QUERIES)
REASONS = ('sql_source_selection_unavailable', 'sql_source_mode_unverified',
           'credential_reference_unresolved', 'configuration_required')


def saved_query_window(case):
    if not case or not case.get('episode'):
        return None
    from .profile_journals import _window

    period, _ = _window(case, None)
    if period is None:
        return None
    try:
        return normalize_window(period)
    except InputError:
        return None


class SelectionUnavailable(InputError):
    def __init__(self, reason):
        super().__init__('The selected saved SQL connection is unavailable for this investigation.')
        self.reason = reason


def schema(cap, operation):
    if operation == PREVIEW:
        return cap.obj(dict(profile_sql=cap.obj({}, ())), ('profile_sql',))
    selector = cap.obj(dict(source=cap.string(6, pattern='sql[1-9][0-9]{0,2}'),
                            base=cap.string(4, pattern='b[1-9][0-9]{0,2}')), ('source', 'base'))
    props = dict(profile_sql=selector, query=cap.string(32, enum=list(QUERIES[operation])))
    if operation == 'sqlserver.observe':
        props['window'] = cap.WINDOW
    return cap.obj(props, ('profile_sql', 'query'))


def normalize(cap, operation, arguments):
    args = cap.validate(arguments, schema(cap, operation))
    if args.get('query') == 'query_store':
        args['window'] = normalize_window(args.get('window'))
    elif 'window' in args:
        raise InputError('SQL history windows apply to Query Store')
    return args


def connection_arguments(source, base_id):
    settings = source['settings']
    if settings.get('credential_ref'):
        return 'credential_reference_unresolved', {}
    database = (settings.get('databases') or {}).get(base_id) or settings.get('database')
    if not source['host'] or not database:
        return 'configuration_required', {}
    args = dict(host=source['host'], database=database, port=settings['port'])
    args.update({key: settings[key] for key in ('user', 'executable', 'docker_container') if settings.get(key)})
    if settings['engine'] == 'sqlserver' and 'user' in args:
        args['auth'] = 'sql'
    return 'configured', args


def _catalogue(sources, bases):
    items = []
    for alias, source in sources.items():
        linked = []
        for label, base in bases.items():
            if base['id'] not in source['base_ids']:
                continue
            status = connection_arguments(source, base['id'])[0] if base['mode'] == 'server' else 'sql_source_mode_unverified'
            linked.append(dict(base=label, status=status))
        items.append(dict(source=alias, engine=source['settings']['engine'], bases=linked))
    return dict(sql_sources=items)


def execute(operation, args, state, output, binding, *, stop):
    from . import diagnostic_adapters

    doc = context_policy.selected_investigation(state, binding['investigation_id'], binding['expected_revision'])
    if fs.digest(doc) != binding['report_sha256'] or doc['profile_sha256'] != binding['profile_sha256']:
        raise SelectionUnavailable('sql_source_selection_unavailable')
    profile = effective_profile(doc['profile_snapshot']) if doc['profile_snapshot'] else {'sources': [], 'bases': []}
    sources = {f'sql{n}': source for n, source in enumerate(
        (source for source in profile['sources'] if source['type'] == 'sql'), 1)}
    bases = {f'b{n}': base for n, base in enumerate(profile['bases'], 1)}
    if operation == PREVIEW:
        return _catalogue(sources, bases), []

    selected = args['profile_sql']
    source, base = sources.get(selected['source']), bases.get(selected['base'])
    if (source is None or base is None or base['id'] not in source['base_ids']
            or source['settings']['engine'] + '.observe' != operation):
        raise SelectionUnavailable('sql_source_selection_unavailable')
    if base['mode'] != 'server':
        raise SelectionUnavailable('sql_source_mode_unverified')
    status, connection = connection_arguments(source, base['id'])
    if status != 'configured':
        raise SelectionUnavailable(status)
    connection['query'] = args['query']
    if 'window' in args:
        connection['window'] = args['window']
    connection = diagnostic_adapters.normalize(operation, connection)
    return diagnostic_adapters.execute(operation, connection, state, output, stop=stop)
