"""Prepare bounded typed views from verified retained attachments."""
from hashlib import sha256
import json
from pathlib import Path
import re
import time
import uuid

from . import context_coverage, context_excerpt, context_fields as fields, context_journal_match, context_os_window, context_tj_process
from . import context_client_list, context_postgresql_interval, context_rac_snapshot, context_sql_snapshot
from . import apdex_recorded, jr_posting_session, jr_access_update, jr_application_timing, jr_job_runs, jr_recorded_durations, tj_event_durations
from . import context_policy as policy, investigations, lock_waits
from . import operation_state as fs, storage
from .inputs import InputError
from .native_tj import FORMATS as TJ_FORMATS
from .source_code import MAX_BYTES as MAX_SOURCE_BYTES, SOURCE_MEMBER_ID, search_coordinates


FIX_VIEW = 'fix-summary'
APDEX_VIEW = 'apdex-setup'
CLIENT_VIEW = 'client-episode'
SOURCE_MATCH_VIEW = 'source-matches'
SOURCE_MEMBER_READER_CAPABILITY = 40
COMPARISON_LIMITATION = (
    'Recurrence is unknown from the paired runs. A finding of no recurrence requires a separate '
    'observation window and verified coverage. Assess the user goal against its own criterion.'
)
VIEWS = {
    'case-summary': ('case', 'case'),
    lock_waits.VIEW: (lock_waits.CATEGORY, 'case'),
    'tj-events': ('tj', 'case'),
    tj_event_durations.VIEW: ('tj', 'case'),
    'tj-evidence': ('tj', 'case'),
    'jr-events': ('jr', 'artifact'),
    'jr-evidence': ('jr', 'artifact'),
    jr_job_runs.VIEW: ('jr','artifact'),
    jr_job_runs.PAIR_VIEW: ('jr','artifact'),
    jr_job_runs.RANK_VIEW: ('jr', 'artifact'),
    jr_application_timing.VIEW: ('jr', 'artifact'),
    jr_application_timing.JOB_VIEW: ('jr', 'artifact'),
    jr_access_update.VIEW: ('jr', 'artifact'),
    jr_access_update.RECORD_VIEW: ('jr', 'artifact'),
    jr_recorded_durations.VIEW: ('jr', 'artifact'),
    jr_posting_session.VIEW: ('jr', 'artifact'),
    jr_posting_session.SAMPLE_VIEW: ('jr', 'artifact'),
    context_journal_match.VIEW: ('jr', 'artifact'),
    context_tj_process.VIEW: ('os','artifact'),
    'comparison': ('comparison', 'comparison'),
    FIX_VIEW: ('comparison', 'artifact'),
    APDEX_VIEW: ('apdex', 'artifact'),
    apdex_recorded.RANK_VIEW: ('apdex', 'artifact'),
    apdex_recorded.RECORD_VIEW: ('apdex', 'artifact'),
    apdex_recorded.SUMMARY_VIEW: ('apdex', 'artifact'),
    CLIENT_VIEW: ('client', 'artifact'),
    SOURCE_MATCH_VIEW: ('source', 'artifact'),
    context_rac_snapshot.VIEW: ('rac', 'artifact'),
    context_rac_snapshot.JR_SESSION_VIEW: ('jr', 'artifact'),
    context_sql_snapshot.VIEW: (context_sql_snapshot.CATEGORY, 'artifact'),
    context_postgresql_interval.VIEW: (context_sql_snapshot.CATEGORY, 'artifact'),
    context_client_list.VIEW: ('client', 'artifact'),
    context_os_window.VIEW: ('os', 'artifact'),
    context_os_window.PROCESS_VIEW: ('os', 'artifact'),
    context_excerpt.VIEW: (context_excerpt.CATEGORY, 'artifact'),
    **context_coverage.VIEWS,
}
VIEW_READER_CAPABILITIES = dict.fromkeys(context_coverage.VIEWS, context_coverage.READER_CAPABILITY)
VIEW_READER_CAPABILITIES[lock_waits.VIEW] = lock_waits.READER_CAPABILITY
VIEW_READER_CAPABILITIES[FIX_VIEW] = 4
VIEW_READER_CAPABILITIES[APDEX_VIEW] = 5
VIEW_READER_CAPABILITIES[apdex_recorded.RANK_VIEW] = apdex_recorded.READER_CAPABILITY
VIEW_READER_CAPABILITIES[apdex_recorded.RECORD_VIEW] = apdex_recorded.READER_CAPABILITY
VIEW_READER_CAPABILITIES[apdex_recorded.SUMMARY_VIEW] = apdex_recorded.SUMMARY_READER
VIEW_READER_CAPABILITIES[jr_posting_session.VIEW] = jr_posting_session.READER_CAPABILITY
VIEW_READER_CAPABILITIES[jr_posting_session.SAMPLE_VIEW] = jr_posting_session.SAMPLE_READER
VIEW_READER_CAPABILITIES[CLIENT_VIEW] = 11
VIEW_READER_CAPABILITIES[SOURCE_MATCH_VIEW] = 20
VIEW_READER_CAPABILITIES[context_rac_snapshot.VIEW] = context_rac_snapshot.READER_CAPABILITY
VIEW_READER_CAPABILITIES[context_rac_snapshot.JR_SESSION_VIEW] = context_rac_snapshot.JR_SESSION_READER
VIEW_READER_CAPABILITIES[context_sql_snapshot.VIEW] = context_sql_snapshot.READER_CAPABILITY
VIEW_READER_CAPABILITIES[context_postgresql_interval.VIEW] = context_postgresql_interval.READER_CAPABILITY
VIEW_READER_CAPABILITIES[context_client_list.VIEW] = context_client_list.READER_CAPABILITY
VIEW_READER_CAPABILITIES[context_journal_match.VIEW] = context_journal_match.READER_CAPABILITY
VIEW_READER_CAPABILITIES[context_os_window.VIEW] = context_os_window.READER_CAPABILITY
VIEW_READER_CAPABILITIES[context_os_window.PROCESS_VIEW] = context_os_window.PROCESS_READER_CAPABILITY
VIEW_READER_CAPABILITIES[context_tj_process.VIEW] = context_tj_process.READER_CAPABILITY
VIEW_READER_CAPABILITIES.update(jr_job_runs.READER_CAPABILITIES)
VIEW_READER_CAPABILITIES[tj_event_durations.VIEW] = tj_event_durations.READER_CAPABILITY
VIEW_READER_CAPABILITIES[jr_recorded_durations.VIEW] = jr_recorded_durations.READER_CAPABILITY
VIEW_READER_CAPABILITIES[jr_application_timing.VIEW] = jr_application_timing.READER_CAPABILITY
VIEW_READER_CAPABILITIES[jr_application_timing.JOB_VIEW] = jr_application_timing.JOB_READER_CAPABILITY
VIEW_READER_CAPABILITIES[jr_access_update.VIEW] = jr_access_update.READER_CAPABILITY
VIEW_READER_CAPABILITIES[jr_access_update.RECORD_VIEW] = jr_access_update.RECORD_READER_CAPABILITY
ANCHOR_KINDS = {context_journal_match.VIEW: 'case', context_tj_process.VIEW: 'case',
                context_postgresql_interval.VIEW: 'artifact', jr_posting_session.VIEW: 'artifact',
                jr_posting_session.SAMPLE_VIEW: 'artifact', context_rac_snapshot.JR_SESSION_VIEW: 'artifact'}
RANKED_DURATIONS = (jr_job_runs.RANK_VIEW, jr_recorded_durations.VIEW, tj_event_durations.VIEW, apdex_recorded.RANK_VIEW)
DURATION_VIEWS = (*RANKED_DURATIONS, apdex_recorded.RECORD_VIEW, apdex_recorded.SUMMARY_VIEW)
PAGES = ('tj-events', 'jr-events', *RANKED_DURATIONS)
SUMMARY_VIEWS = ('case-summary', 'comparison', FIX_VIEW, APDEX_VIEW, CLIENT_VIEW, context_client_list.VIEW)
MAX_ROWS = 40
MAX_EVENT_OFFSET = 100000
MAX_RECEIPTS = 4096
AUDIT_NAME = re.compile(r'[0-9]{20}-[a-f0-9]{32}\.json')
SUMMARY_REFERENCE = re.compile(r'view:([a-f0-9]{32}):([0-9]{20}-[a-f0-9]{32})')


def default_duration_selection(selection):
    if selection['kind'] in DURATION_VIEWS and 'under_minutes' not in selection:
        return dict(selection, under_minutes=jr_recorded_durations.DEFAULT_UNDER_MINUTES)
    return selection


def reader_capability(selection):
    if selection['kind'] == jr_recorded_durations.VIEW and 'under_minutes' in selection:
        return jr_recorded_durations.DURATION_FILTER_READER
    if selection['kind'] == tj_event_durations.VIEW and 'session_alias' in selection:
        return tj_event_durations.SESSION_FILTER_READER
    if selection['kind'] == context_rac_snapshot.JR_SESSION_VIEW and selection.get('within_seconds') == 1:
        return context_rac_snapshot.JR_ADJACENT_START_READER
    if selection['kind'] == SOURCE_MATCH_VIEW and 'member' in selection:
        return SOURCE_MEMBER_READER_CAPABILITY
    return VIEW_READER_CAPABILITIES.get(selection['kind'])


def allows_view(kind, saved):
    if kind == context_rac_snapshot.JR_SESSION_VIEW:
        return {'jr', 'rac'} <= set(saved['categories'])
    if kind in jr_posting_session.VIEWS:
        return {'apdex', 'jr'} <= set(saved['categories'])
    if ANCHOR_KINDS.get(kind)=='case':
        return {'tj',VIEWS[kind][0]} <= set(saved['categories'])
    return kind == context_excerpt.VIEW or VIEWS[kind][0] in saved['categories']


def anchor_ref(doc, args):
    if args['kind'] == context_rac_snapshot.JR_SESSION_VIEW:
        return context_rac_snapshot.journal_anchor_ref(doc, args)
    if args['kind'] in jr_posting_session.VIEWS:
        return jr_posting_session.anchor_ref(doc, args)
    reader = context_postgresql_interval if args['kind']==context_postgresql_interval.VIEW else context_journal_match
    return reader.anchor_ref(doc, args)


def argument_schema():
    from . import capabilities as cap
    offset = dict(type='integer', minimum=0, maximum=MAX_SOURCE_BYTES)
    limit = dict(type='integer', minimum=1, maximum=MAX_ROWS)
    return cap.obj(dict(
        investigation_id=cap.CASE, revision=cap.integer(1, 1000, 1),
        attachment=cap.string(62, pattern=fields.ATTACHMENT_ID.pattern),
        kind=cap.string(24, enum=list(VIEWS)), record=cap.string(16, pattern=fields.RECORD_ID.pattern),
        event=cap.string(16, enum=list(fields.TJ_NAMES)), source=cap.string(4, pattern=fields.SOURCE_ID.pattern),
        session_alias=cap.string(32, pattern=fields.TJ_SESSION_ALIAS.pattern),
        member=cap.string(9, pattern=SOURCE_MEMBER_ID.pattern),
        offset=offset, limit=limit, query=cap.string(256), under_minutes=jr_recorded_durations.UNDER_MINUTES_SCHEMA,
        window=cap.WINDOW, linked_run=dict(type='boolean'),
        anchor_attachment=cap.string(62, pattern=fields.ATTACHMENT_ID.pattern),
        within_seconds=dict(type='integer', minimum=1, maximum=context_journal_match.MAX_RADIUS),
        metric_group=cap.string(8,enum=list(context_os_window.GROUPS)),
    ), ('investigation_id', 'revision', 'attachment', 'kind'))


def selection_schema():
    schema = argument_schema()
    schema['required'].remove('attachment')
    schema['properties']['attachments'] = dict(
        type='array', minItems=2, maxItems=8, uniqueItems=True, items=schema['properties']['attachment'],
        description='Labels of summary views of one kind in this investigation revision.')
    schema['oneOf'] = [{'required': ['attachment']}, {'required': ['attachments']}]
    return schema


def validate_selection(value):
    from .capabilities import validate

    if type(value) is not dict or 'attachments' not in value:
        return default_duration_selection(validate_request(value))
    schema = selection_schema()
    if set(value) != {*schema['required'], 'attachments'}:
        raise InputError('select only a revision, summary kind and distinct attachment labels for a group')
    args = validate(value, schema)
    if args['kind'] not in SUMMARY_VIEWS:
        raise InputError('select a summary view when reading several attachments together')
    if len(set(args['attachments'])) != len(args['attachments']):
        raise InputError('choose each summary attachment once')
    return args


def validate_request(value):
    from .capabilities import validate
    schema = argument_schema()
    args = validate(value, schema)
    kind = args['kind']
    optional = set()
    if kind == lock_waits.VIEW:
        optional.update(('offset', 'limit'))
    if kind in PAGES:
        optional.update(('offset', 'limit', 'window'))
    if kind in DURATION_VIEWS:
        optional.add('under_minutes')
    if kind == tj_event_durations.VIEW:
        optional.update(('source', 'event', 'session_alias'))
        if 'session_alias' in args and 'source' not in args:
            raise InputError('Select the saved TJ source for the session alias.')
        if args.get('offset', 0) >= tj_event_durations.RANK_LIMIT:
            raise InputError('narrow the TJ time window or select a source to inspect another ranking')
    if kind == apdex_recorded.SUMMARY_VIEW:
        optional.add('window')
        if args.get('under_minutes', 0) > jr_recorded_durations.DEFAULT_UNDER_MINUTES:
            raise InputError('choose up to 20 minutes for the posting summary')
    if kind in (apdex_recorded.RECORD_VIEW, jr_posting_session.VIEW):
        optional.add('record')
        if kind == apdex_recorded.RECORD_VIEW:
            optional.add('window')
        if not re.fullmatch(r's1:r[1-9][0-9]{0,5}', args.get('record', '')):
            raise InputError('select one verified row of the normalized APDEX input')
    if kind == SOURCE_MATCH_VIEW:
        optional.update(('offset', 'limit', 'query', 'member'))
        if 'query' not in args or any(char in args['query'] for char in ('\r', '\n', '\0')):
            raise InputError('select one literal search term within a source line')
    elif args.get('offset', 0) > MAX_EVENT_OFFSET:
        raise InputError('context event offset exceeds the supported limit')
    if kind in (context_rac_snapshot.VIEW, context_sql_snapshot.VIEW, context_postgresql_interval.VIEW):
        optional.update(('offset', 'limit'))
    if kind == 'tj-events':
        optional.update(('event', 'source', 'linked_run'))
    if kind in context_coverage.VIEWS:
        optional.add('window')
    if kind == 'tj-coverage':
        optional.update(('offset', 'limit', 'event'))
    if kind == context_os_window.VIEW:
        optional.update(('offset','limit','window','metric_group'))
    if kind == context_os_window.PROCESS_VIEW:
        optional.add('window')
    if kind in ANCHOR_KINDS:
        optional.add('anchor_attachment')
        if args.get('anchor_attachment') in (None,args['attachment']):
            raise InputError('select a distinct earlier attachment for the comparison')
    if ANCHOR_KINDS.get(kind)=='case':
        optional.add('record')
        if args.get('record') is None or ':r' in args['record']:
            raise InputError('select a distinct TJ attachment and native record')
    if kind == context_rac_snapshot.JR_SESSION_VIEW:
        optional.update(('record', 'offset', 'limit', 'within_seconds'))
        if args.get('within_seconds', 1) != 1:
            raise InputError('choose one adjacent second for the journal start check')
        if not context_rac_snapshot.JR_SESSION_RECORD.fullmatch(args.get('record', '')):
            raise InputError('select a RAC session row coordinate such as s1:1')
    if kind == context_journal_match.VIEW:
        optional.update(('within_seconds','offset','limit'))
        args.setdefault('within_seconds', context_journal_match.DEFAULT_RADIUS)
    if kind == context_tj_process.VIEW:
        optional.add('window')
    if kind in (jr_job_runs.VIEW, jr_job_runs.PAIR_VIEW):
        optional.update(('window','record','offset','limit'))
        if 'record' in args and (':r' not in args['record'] or 'window' in args):
            raise InputError('choose a native JR job marker or a time window')
    if kind == jr_access_update.VIEW:
        optional.update(('window', 'offset', 'limit'))
    application_views = (jr_application_timing.VIEW, jr_application_timing.JOB_VIEW, jr_access_update.RECORD_VIEW)
    if kind.endswith('-evidence') or kind in application_views:
        optional.add('record')
        record = args.get('record')
        native_jr_record = kind in ('jr-evidence', *application_views)
        if record is None or (':r' in record) != native_jr_record:
            raise InputError('select a record identifier for this evidence view')
    if set(args) - set(schema['required']) - optional:
        raise InputError('filters are not available for this context view')
    if (kind in ('jr-events',*DURATION_VIEWS,jr_access_update.VIEW,*jr_job_runs.READER_CAPABILITIES,context_os_window.VIEW,context_os_window.PROCESS_VIEW,context_tj_process.VIEW)
            or kind in context_coverage.VIEWS) and 'window' in args:
        from .source_coverage import validate_request as validate_window
        args['window'] = validate_window(window=args['window'])['window']
    return args


def compact(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(',', ':'), sort_keys=True)


def _blocked(reason, next_step):
    return dict(status='invalid_input', operation='context.read', stop_reason=reason, data=None,
                limitations=[next_step])


def state_access_denied():
    return _blocked('context_state_access_denied',
                    'Check access to the selected state directory and its parents from this harness before retrying.')


def _audit_folder(state, investigation_id):
    if not re.fullmatch('[a-f0-9]{32}', investigation_id):
        raise InputError('invalid context investigation identifier')
    return fs.safe(policy.root(state) / 'history' / investigation_id)


def _audit_paths(folder):
    found = []
    if folder.exists():
        for index, path in enumerate(folder.iterdir()):
            if index >= MAX_RECEIPTS + 16:
                raise InputError('context history directory exceeds its scan limit')
            if AUDIT_NAME.fullmatch(path.name):
                if len(found) >= MAX_RECEIPTS:
                    raise InputError('context history exceeds its record limit')
                found.append(path)
    return found


def history(state, investigation_id, revision, *, offset=0, limit=20):
    if type(offset) is not int or not 0 <= offset <= MAX_RECEIPTS or type(limit) is not int or not 1 <= limit <= 100:
        raise InputError('invalid context history page')
    policy.selected_investigation(state, investigation_id, revision)
    paths = sorted(_audit_paths(_audit_folder(state, investigation_id)), reverse=True)
    entries = []
    for path in paths[offset:offset + limit]:
        entries.append(receipt(state, investigation_id, path.stem))
    return dict(investigation_id=investigation_id, entries=entries, total=len(paths),
                next_offset=offset + limit if offset + limit < len(paths) else None,
                scope='prepared_tool_views_for_this_investigation_not_harness_transmissions')


def receipt(state, investigation_id, receipt_id):
    name = receipt_id + '.json'
    if not AUDIT_NAME.fullmatch(name):
        raise InputError('invalid context receipt identifier')
    document = fs.read(_audit_folder(state, investigation_id) / name, 8192)
    item = document['entry']
    if fs.digest(item) != document['sha256'] or item['investigation_id'] != investigation_id or item['id'] != receipt_id:
        raise InputError('context history integrity check failed')
    return item


def verify_case_summary(state, reference, case):
    """Check a summary citation against its receipt and a verified retained case."""
    match = SUMMARY_REFERENCE.fullmatch(reference)
    if match is None:
        raise InputError('invalid context summary evidence reference')
    investigation, receipt_id = match.groups()
    entry = receipt(state, investigation, receipt_id)
    report_sha256 = investigations._digest(case)
    if (entry['source_id'] != case['case_id'] or entry['source_report_sha256'] != report_sha256
            or (entry['view'], entry['category'], entry['source_kind'], entry['state'])
               != ('case-summary', 'case', 'case', 'prepared')
            or entry.get('reference', reference) != reference):
        raise InputError('context summary evidence does not identify this retained case')
    doc = policy.selected_investigation(state, investigation, entry['investigation_revision'])
    scope, _ = policy.scope(doc)
    target = next((item for item in doc['attachments'] if item['id'] == entry['attachment']), None)
    if (scope != entry['policy_scope_sha256'] or target is None or
            (target['kind'], target['target_id'], target['report_sha256']) != ('case', case['case_id'], report_sha256)):
        raise InputError('context summary evidence differs from the investigation revision')
    binding = dict(investigation_id=investigation, scope_sha256=scope, policy_sha256=entry['policy_sha256'])
    saved = policy.verify_delivery(state, binding)
    if (entry['policy'] != saved or 'case' not in saved['categories'] or
            entry['rule_version'] != saved['rule_version']):
        raise InputError('context summary evidence differs from the reviewed disclosure policy')
    payload = _fit(fields.case_summary(case), saved['max_bytes'])
    if entry['payload_bytes'] != len(payload) or entry['payload_sha256'] != sha256(payload).hexdigest():
        raise InputError('context summary evidence payload does not match the retained case')
    policy.verify_delivery(state, binding)
    return {key: entry[key] for key in ('id', 'investigation_id', 'investigation_revision', 'attachment',
                                        'view', 'source_report_sha256', 'payload_bytes', 'payload_sha256')}


def _page(records, start, matched, **metadata):
    return dict(records=records, offset=start, matched_count=matched,
                next_offset=start + len(records) if start + len(records) < matched else None,
                **metadata)


def _project(state, attachment, args, aliases):
    from .operations import _guard_dependency_paths
    from .artifacts import load_artifact
    from . import native_jr

    target = attachment['target_id']
    kind = args['kind']
    collection = {'case': 'cases', 'artifact': 'artifacts', 'comparison': 'comparisons'}[attachment['kind']]
    _guard_dependency_paths(state, collection, target)
    read_report = {'case': storage.load_case, 'artifact': load_artifact,
                   'comparison': storage.load_comparison}[attachment['kind']]
    report = read_report(state, target)
    if investigations._digest(report) != attachment['report_sha256']:
        raise InputError('selected attachment differs from the pinned report')
    offset = args.get('offset', 0)
    limit = args.get('limit', 20)
    if kind in ('case-summary', lock_waits.VIEW):
        verified = storage.verified_case(state, target)
        if investigations._digest(verified) != attachment['report_sha256']:
            raise InputError('selected case changed during verification')
        if kind == lock_waits.VIEW:
            return lock_waits.view(verified, aliases, offset, limit)
        return fields.case_summary(verified)
    if kind == 'comparison':
        return fields.comparison_summary(report)
    if kind == FIX_VIEW:
        from .fix_verification import KIND
        if report.get('kind') != KIND:
            raise InputError('selected artifact is not a saved fix verification')
        return fields.fix_summary(report['result'])
    if kind == APDEX_VIEW:
        from .apdex_preparation import KIND
        if report['kind'] != KIND:
            raise InputError('selected artifact is not an APDEX preparation')
        return fields.apdex_setup(report['result'])
    if kind == CLIENT_VIEW:
        from .client_episode import PROFILES
        if report['kind'] != 'client_ui' or report['result'].get('profile') not in PROFILES.values():
            raise InputError('selected artifact is not a saved client episode')
        return fields.client_episode(report['result'], aliases)
    if kind == context_client_list.VIEW:
        return context_client_list.view(state, report, aliases)
    if kind == context_rac_snapshot.VIEW:
        return context_rac_snapshot.view(report, aliases, offset=offset, limit=limit)
    if kind == context_sql_snapshot.VIEW:
        return context_sql_snapshot.view(report, aliases, offset=offset, limit=limit)
    if kind == SOURCE_MATCH_VIEW:
        records, matched = search_coordinates(state, report, args['query'], offset=offset, limit=limit,
                                              member=args.get('member'))
        return _page(records, offset, matched)
    if kind == 'tj-events':
        if not any(s['format'] in TJ_FORMATS for s in report['sources']):
            raise InputError('no supported native TJ is present')
        result = storage.list_native_events(state, target, offset=offset, limit=limit,
            source_id=args.get('source'), event=args.get('event'), window=args.get('window'),
            linked_run=args.get('linked_run', False))
        if storage.load_case(state, target) != report:
            raise InputError('selected case changed during verification')
        return _page([fields.tj_event(row, aliases) for row in result['records']],
                     offset, result['matched_count'], selection_basis=result['selection_basis'],
                     job_correlation=fields.enum(result['job_correlation'], ('established', 'not_established')),
                     source_statuses=[dict(source=fields.identifier(item['source'], fields.SOURCE_ID),
                         status=fields.enum(item['status'], fields.PARSE_STATES))
                         for item in result['source_statuses']], clock_alignment='not_verified')
    if kind == 'tj-evidence':
        source_id = args['record'].split(':', 1)[0]
        if not any(s['format'] in TJ_FORMATS and s['id'] == source_id for s in report['sources']):
            raise InputError('selected evidence belongs to a different evidence format')
        result = storage.read_evidence(state, target, args['record'])
        if storage.load_case(state, target) != report:
            raise InputError('selected case changed during verification')
        return dict(proof=fields.proof(result), content_withheld=True)
    if report.get('kind') != 'native-jr':
        raise InputError('selected artifact is not a supported native registration journal')
    if kind == 'jr-events':
        result = native_jr.list_events(state, target, offset=offset, limit=limit, window=args.get('window'))
        view = _page([fields.jr_event(row, aliases) for row in result['records']],
                     offset, result['total_matched'], clock_alignment='not_verified')
        if 'window' in result:
            view.update(window=result['window'], coverage=result['coverage'])
    else:
        result = native_jr.read_record(state, target, args['record'])
        view = dict(record=fields.jr_event(result['record'], aliases))
        if kind == jr_application_timing.VIEW:
            sequential = report['result']['profile'] in native_jr.SEQUENTIAL_PROFILES.values()
            view.update(timing=jr_application_timing.project(result['record'], sequential=sequential),
                        clock_alignment='not_verified')
        elif kind == jr_access_update.RECORD_VIEW:
            row, profile = result['record'], report['result']['profile']
            if profile == native_jr.WINDOWS_SERVER_PROFILE:
                source_hashes = {source['id']: source['sha256'] for source in report['sources']}
                view['record']['evidence'].update(source_sha256=source_hashes[row['source']], sha256=row['sha256'])
            view.update(metrics=jr_access_update.record_metrics(row, profile, aliases),
                        clock_alignment='not_verified', timing_basis='application_reported_elapsed_time')
    if load_artifact(state, target) != report:
        raise InputError('selected registration journal changed during verification')
    return view


def _fit(data, max_bytes):
    # Record dropping is only needed for a large page. Its continuation points
    # to the first undisclosed record, even when the byte and row limits differ.
    data['byte_limit_reached'] = False
    while True:
        payload = compact(data).encode('utf-8')
        if len(payload) <= max_bytes:
            return payload
        rows = data.get('records', data.get('sources') if 'total_sources' in data else None)
        if not rows or len(rows) == 1:
            raise InputError('context view exceeds the approved byte limit')
        rows.pop()
        data['next_offset'] = data['offset'] + len(rows)
        data['byte_limit_reached'] = True


def _lock_notes(data):
    # Only use names visible after policy filtering, pagination and byte fitting.
    # An event-like string in a property or an omitted row must not trigger a hint.
    names = {row['event'] for row in data.get('records', ())}
    for source in data.get('sources', ()):
        if source.get('snapshot_verified'):
            names.update(key for key, count in source.get('observed_event_counts', {}).items() if count)
    notes = []
    if 'TLOCK' in names:
        notes.append('TLOCK фиксирует действие с блокировкой. Само событие не доказывает ожидание или цикл. '
                     'Для поиска владельца сверьте конфликтующие соединения, ресурс и границы транзакций.')
    if 'TTIMEOUT' in names:
        notes.append('TTIMEOUT отмечает истечение времени ожидания. Сверьте попытку операции и вторую сторону. '
                     'Тайм-аут сам по себе не доказывает взаимоблокировку.')
    if 'TDEADLOCK' in names:
        notes.append('TDEADLOCK сообщает о взаимоблокировке. Проверьте принадлежность к операции, пары участников '
                     'и порядок захвата ресурсов. Связь с блокировками СУБД требует отдельного подтверждения.')
    return notes


def _limitations(kind, data):
    if kind == jr_job_runs.RANK_VIEW:
        notes = ['Показана разница отметок ЖР. Время в очереди, полная длительность и результат задания требуют отдельных данных.',
                 'У observed_marker_pair нет подтверждённого начала сеанса. Совпадение названий не доказывает одинаковую нагрузку.']
        if data['status'] == 'time_zone_unknown':
            notes.insert(0, 'Уточните смещение времени ЖР относительно UTC. Без него нельзя выбрать задания за указанный период.')
        elif data['coverage']['scan_limit_reached']:
            notes.insert(0, 'Достигнут предел чтения. Сравнение охватывает только просмотренные записи.')
        return notes
    if kind == lock_waits.VIEW:
        return [lock_waits.LIMITATION]
    if kind == 'comparison':
        return [COMPARISON_LIMITATION]
    if kind == context_rac_snapshot.JR_SESSION_VIEW:
        notes = [
            'Совпадение местного времени начала, узла, приложения и номера выделяет кандидата в прочитанном ЖР.',
            'Проверьте принадлежность журнала базе, часы источников и связь с замером клиента. Причина задержки остаётся открытой.',
        ]
        if 'adjacent_start_count' in data:
            notes.append('Соседние секунды проверены для того же узла, приложения и номера. Для связи нужен независимый общий признак.')
        return notes
    if kind == context_rac_snapshot.VIEW:
        return ['This capture describes the visible RAC rows at the recorded capture time.',
                'Historical identity, full visibility and SQL access require separate evidence.']
    if kind == context_sql_snapshot.VIEW:
        notes = [
            'Aliases label values in the recorded scope. Session lifetime and database identity require separate evidence.',
            'One capture preserves its own visibility and time basis. Historical aggregates do not identify individual executions.',
        ]
        if data['engine'] == 'sqlserver' and data['operation'] in ('waits', 'blockers'):
            notes.append('SQL Server waiting tasks are selected by session. Owning request and database remain unresolved.')
        return notes
    if kind == context_postgresql_interval.VIEW:
        return [
            'Differences describe the matched counters between the two recorded observations. '
            'Counters can include other activity and statistics delivery lag.',
            'Rows outside a bounded or permission-limited result have unknown changes. '
            'Global reset markers alone do not rule out a targeted reset whose counters recovered.',
            'The observed server clock has no confirmed alignment to other sources. '
            'The paired snapshots do not identify individual executions.',
        ]
    if kind == CLIENT_VIEW:
        return ['Readiness refers to the recorded form predicate. Client timing includes observation overhead.',
                'The counters cover the observation window. Units, runtime identity and causal links require separate evidence.']
    if kind == context_client_list.VIEW:
        return ['The cell result describes a single observed instant. Save and refresh timing require separate measurements.',
                'The client alias identifies the checked process instance within this investigation.']
    if kind == SOURCE_MATCH_VIEW:
        return ['Coordinates refer to physical lines in the retained source snapshot.',
                'To read selected lines, prepare their exact local excerpt for review.']
    if kind == jr_application_timing.JOB_VIEW:
        return ['The link uses byte order and the recorded computer, session and connection in one retained journal part.',
                'Stage duration is application-reported. Local boundary offsets do not establish clock alignment, queue time, job execution, outcome or cause.']
    if kind in jr_posting_session.VIEWS:
        notes = [jr_posting_session.LIMITATION,
                 'Учтены видимые строки выбранных файлов. Отсутствие совпадений не исключает проведение или задержку.']
        if kind == jr_posting_session.SAMPLE_VIEW:
            if not data['journal_offset_known']:
                notes.append('Смещение часов журнала неизвестно. Время операций и записей журнала не сравнивалось.')
            if data['ambiguous_dictionary'] or data['unresolved_dictionary']:
                notes.append('В словаре журнала есть неоднозначные или нераспознанные ссылки.')
            if data['shared_candidate_records']:
                notes.append('Некоторые записи подходят к нескольким проведениям. В общем числе записей каждая учтена один раз.')
            if data['scan_limit_reached']:
                notes.append('Сработало ограничение числа проверяемых записей.')
        return notes
    if kind == apdex_recorded.SUMMARY_VIEW:
        return ['Самый долгий замер и признак ошибки относятся к выбранным строкам. '
                'Причину и итог проведения нужно проверять отдельно.',
                'Пустая выборка не исключает задержек. Из выборки самых долгих операций нельзя оценить обычное время или APDEX.']
    if kind in (apdex_recorded.RANK_VIEW, apdex_recorded.RECORD_VIEW):
        return ['Длительность и исход сообщены в сохранённой выборке. Строка проверяется по хэшу файла и номеру элемента.',
                'Для вывода о причине задержки и о результате проведения нужны отдельные данные.']
    if kind == tj_event_durations.VIEW:
        notes = _lock_notes(data) + [
            'Длительность указана в микросекундах для одной записи технологического журнала. '
            'Пользовательское действие может включать несколько вложенных или параллельных событий.',
            'Отбор по времени использует отметку записи. Связь с действием, полнота окна и причина требуют отдельных свидетельств.']
        if 'session_filter' in data:
            notes.append('Сеанс выбран по псевдониму записанного идентификатора в одном файле. '
                         'Длительность жизни сеанса и связь с другими файлами требуют отдельной проверки.')
        return notes
    if kind == jr_recorded_durations.VIEW:
        notes = ['Сравниваются зарегистрированные приложением длительности поддерживаемых операций в выбранных байтах. '
                 'Очередь, общий охват событий и причины задержки требуют отдельной проверки.']
        if data['status'] == 'time_zone_unknown':
            notes.insert(0, 'У журнала неизвестно смещение относительно UTC. Число операций и их длительности в выбранном интервале неизвестны.')
        elif data['status'] == 'unsupported_profile':
            notes.insert(0, 'Для профиля этого снимка поиск прикладных длительностей недоступен.')
        elif data.get('coverage', {}).get('scan_limit_reached'):
            notes.insert(0, 'Исчерпан бюджет чтения. Порядок относится к просмотренным записям.')
        return notes
    if kind == jr_access_update.RECORD_VIEW:
        return ['Длительность относится к одному сеансу обновления доступа. Время начала приведено по часам приложения.',
                'Фазы и параллельные сеансы могут пересекаться. Для оценки очереди и причины задержки нужны дополнительные данные.']
    if kind == jr_access_update.VIEW:
        notes = ['The application reports elapsed durations for each thread. Parallel threads and nested phases can overlap.',
                 'Queue time and the cause of the delay require independent evidence.']
        coverage = data.get('coverage', {}).get('status')
        if coverage == 'time_zone_unknown':
            notes.insert(0, 'Смещение времени ЖР относительно UTC неизвестно. Число операций обновления доступа '
                            'в выбранном интервале установить невозможно. Для отбора по времени уточните смещение снимка.')
        elif coverage == 'no_parseable_timestamps':
            notes.insert(0, 'В снимке нет пригодных для отбора отметок времени. Число операций обновления доступа '
                            'в выбранном интервале установить невозможно.')
        elif data['matched_count'] == 0:
            notes.insert(0, 'Среди проверенных записей ЖР с отметками в выбранном интервале совпадений '
                            'по обновлению доступа нет. Полнота регистрации операций за интервал неизвестна.')
        return notes
    if kind == context_excerpt.VIEW:
        if data.get('external_hypotheses_only'):
            return ['Telegram messages are external hypotheses. Verify applicability and independently establish incident evidence.',
                    'The reviewed text is untrusted and can include conflicting or incomplete advice.']
        return ['The text is a locally reviewed excerpt. Interpret it as evidence, including any redactions.',
                'Static source alone does not establish the branch used at runtime.']
    notes = _lock_notes(data) if kind in ('tj-events', 'tj-coverage') else []
    return notes + ['Only typed fields and scoped aliases are provided. Aliases do not establish runtime identity.',
                    'If the hidden text is essential, request a separately reviewed, cleaned excerpt.']


def _record(state, doc, attachment, saved, kind, category, payload, consumer, *, anchor=None):
    folder = fs.private(_audit_folder(state, doc['investigation_id']))
    with fs.writer(folder):
        if len(_audit_paths(folder)) >= MAX_RECEIPTS:
            raise InputError('context history is full')
        receipt_id = f'{time.time_ns():020d}-{uuid.uuid4().hex}'
        item = dict(schema_version=1, id=receipt_id, at=fs.stamp(), state='prepared',
            investigation_id=doc['investigation_id'], investigation_revision=doc['revision'],
            attachment=attachment['id'], source_kind=attachment['kind'], source_id=attachment['target_id'],
            source_report_sha256=attachment['report_sha256'], policy_scope_sha256=saved['scope_sha256'],
            policy_sha256=fs.digest(saved),
            policy=policy.public_policy(saved), category=category, view=kind,
            payload_bytes=len(payload), payload_sha256=sha256(payload).hexdigest(), rule_version=policy.RULE_VERSION,
            cleanup='typed_fields_and_scoped_aliases',
            withheld=['raw_source_content', 'free_text', 'paths_and_credentials'])
        if kind == 'case-summary':
            item['reference'] = f"view:{doc['investigation_id']}:{receipt_id}"
        elif kind == context_excerpt.VIEW:
            item['cleanup'] = 'exact_locally_reviewed_excerpt'
            item['withheld'] = ['unreviewed_source_content', 'source_paths']
        if consumer is not None:
            item['consumer'] = consumer
        if anchor is not None:
            item['anchor'] = anchor
        fs.write(folder / (receipt_id + '.json'), dict(entry=item, sha256=fs.digest(item)))
    return item


def read(state, request, *, expected_policy_sha256=None, consumer=None):
    args = validate_request(request)
    if consumer is None:
        args = default_duration_selection(args)
    kind = args['kind']
    category, target_kind = VIEWS[kind]
    try:
        doc = policy.selected_investigation(state, args['investigation_id'], args['revision'])
        scope_sha256, _ = policy.scope(doc)
        folder = policy.policy_folder(state, scope_sha256)
        saved = policy.stored_policy(folder, scope_sha256)
    except PermissionError:
        return state_access_denied()
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return _blocked('context_policy_unavailable', 'Verify the saved investigation and its local disclosure policy.')
    if expected_policy_sha256 is not None and (saved is None or fs.digest(saved) != expected_policy_sha256):
        return _blocked('context_policy_changed', 'Use the current disclosure policy for another program.')
    if saved is None:
        message = 'Review and save a context-policy-plan for this saved environment before reading private evidence.'
        if kind in apdex_recorded.VIEWS:
            message = ('Сводки замеров пока не разрешены для чата. Покажите сотруднику план context-policy-plan '
                       'для категории apdex. После отдельного согласия и сохранения повторите context-read '
                       'для той же версии и вложения. Повторно читать базу не нужно.')
        return _blocked('context_policy_required', message)
    if saved['rule_version'] != policy.RULE_VERSION:
        return _blocked('context_policy_review_required', 'Review the changed rules before preparing another context view.')
    if not allows_view(kind, saved):
        return _blocked('context_category_not_allowed', 'Continue with permitted data or obtain separate approval for this category.')
    attachment = next((item for item in doc['attachments'] if item['id'] == args['attachment']), None)
    if attachment is None or attachment['kind'] != target_kind:
        return _blocked('context_attachment_unavailable', 'Choose a compatible attachment in the selected investigation revision.')
    if kind == APDEX_VIEW and attachment.get('scope') != 'apdex_preparation':
        return _blocked('context_attachment_unavailable', 'Choose a saved APDEX preparation in the selected investigation revision.')
    anchor = None
    try:
        if kind == context_excerpt.VIEW:
            data = context_excerpt.read_view(state, doc, attachment, saved)
        else:
            aliases = fields.Aliases(saved['alias_key'], doc['investigation_id'])
            if kind in ANCHOR_KINDS:
                anchor = anchor_ref(doc,args)
            if kind == context_rac_snapshot.JR_SESSION_VIEW:
                data = context_rac_snapshot.journal_view(state, doc, attachment, anchor, args, aliases)
            elif kind in jr_posting_session.VIEWS:
                data = jr_posting_session.view(state, doc, attachment, anchor, args, aliases)
            elif kind == context_postgresql_interval.VIEW:
                data = context_postgresql_interval.view(state,attachment,anchor,args,aliases)
            elif kind in ANCHOR_KINDS:
                reader = context_journal_match if kind==context_journal_match.VIEW else context_tj_process
                data = reader.view(state,doc,attachment,anchor,args,aliases)
            elif kind in (context_os_window.VIEW,context_os_window.PROCESS_VIEW):
                data = context_os_window.view(state,doc,attachment,args,aliases)
            elif kind in jr_job_runs.READER_CAPABILITIES:
                data = jr_job_runs.view(state,doc,attachment,args,aliases)
            elif kind in apdex_recorded.VIEWS:
                data = apdex_recorded.view(state, doc, attachment, args, aliases)
            elif kind == tj_event_durations.VIEW:
                data = tj_event_durations.view(state, doc, attachment, args, aliases)
            elif kind == jr_recorded_durations.VIEW:
                data = jr_recorded_durations.view(state, doc, attachment, args, aliases)
            elif kind == jr_application_timing.JOB_VIEW:
                data = jr_application_timing.job_view(state,attachment,args,aliases)
            elif kind == jr_access_update.VIEW:
                data = jr_access_update.view(state, doc, attachment, args, aliases)
            elif kind in context_coverage.VIEWS:
                data = context_coverage.view(state,doc,attachment,args,aliases)
            else:
                data = _project(state,attachment,args,aliases)
    except context_coverage.WindowRequired:
        return _blocked('context_window_required', 'Select a bounded start and end with a known time zone.')
    except context_excerpt.ApprovalRequired:
        return _blocked('context_excerpt_approval_required', 'Review the exact local excerpt and confirm its digest.')
    except context_excerpt.ApprovalRevoked:
        return _blocked('context_excerpt_revoked', 'The excerpt approval was revoked. Choose available evidence.')
    except PermissionError:
        return state_access_denied()
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return _blocked('context_evidence_unavailable', 'Check the retained evidence, requested record and source format locally.')
    try:
        payload = _fit(data, saved['max_bytes'])
    except InputError:
        return _blocked('context_output_limit', 'Request a smaller page or review the permitted byte limit.')
    try:
        with fs.writer(folder):
            if policy.stored_policy(folder, scope_sha256) != saved:
                return _blocked('context_policy_changed', 'Read the current context policy before retrying.')
            from .investigation_retention import require_available
            require_available(state, doc['investigation_id'])
            entry = _record(state, doc, attachment, saved, kind, category, payload, consumer, anchor=anchor)
    except PermissionError:
        return state_access_denied()
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return _blocked('context_receipt_unavailable', 'Check the local disclosure journal or retry after the current policy update.')
    return dict(status='succeeded', operation='context.read', data=data, disclosure=entry,
                truncated=data['byte_limit_reached'], limitations=_limitations(kind, data))


def read_selection(state, request):
    args = validate_selection(request)
    if 'attachments' not in args:
        return read(state, args)

    labels = args.pop('attachments')
    views = []
    shared = None
    for label in labels:
        expected = shared['policy_sha256'] if shared is not None else None
        result = read(state, dict(args, attachment=label), expected_policy_sha256=expected)
        if result['status'] != 'succeeded':
            return dict(result, blocked_attachment=label)
        entry = result['disclosure']
        if shared is None:
            shared = {key: entry[key] for key in ('view', 'state', 'investigation_id', 'investigation_revision',
                                                'policy_scope_sha256', 'policy_sha256', 'policy')}
        proof = {key: entry[key] for key in ('id', 'source_id', 'source_kind', 'source_report_sha256',
                    'payload_sha256', 'payload_bytes', 'reference') if key in entry}
        views.append(dict(attachment=label, data=result['data'], disclosure=proof))

    data = dict(views=views)
    payload = compact(data).encode('utf-8')
    if len(payload) > shared['policy']['max_bytes']:
        return _blocked('context_output_limit', 'Read fewer summaries within the reviewed disclosure byte limit.')
    shared.update(views_prepared=len(views), payload_bytes=len(payload), payload_sha256=sha256(payload).hexdigest())
    return dict(status='succeeded', operation='context.read', data=data, disclosure=shared,
                truncated=False, limitations=_limitations(args['kind'], data))
