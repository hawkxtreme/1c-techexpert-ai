"""Exchange one exact observation using bounded, case-scoped documents."""

from hashlib import sha256
from itertools import islice
import hmac
import json
from pathlib import Path
import re
import socket
from uuid import uuid4

from . import context_policy, investigations, observation_monitor, observation_runner, observation_settings
from . import operation_state as fs
from .inputs import InputError
from .investigation_retention import require_available, writer
from .profile_resources import effective_profile


STEPS = {
    'prepare': {'request'},
    'approve': {'investigation_id', 'expected_revision', 'offer', 'expected_sha256'},
    'start': {'ticket', 'expected_sha256'},
    'status': {'ticket', 'expected_sha256'},
    'accept': {'investigation_id', 'report', 'expected_sha256'},
    'read': {'investigation_id', 'ticket_sha256'},
}
LIMIT = 64 * 1024
MAX_TRANSFERS = 128
PHASES = ('registered', 'prepared', 'starting', 'scheduled', 'awaiting_event', 'after_event',
          'cancellation_requested', 'ownership_unverified', 'interrupted', 'finalizing',
          *sorted(observation_runner.TERMINAL))
_HASH = re.compile(r'[0-9a-f]{64}')


def _object(cap, **fields):
    return cap.obj(fields, tuple(fields))


def _schemas(cap):
    shape = _object
    version = dict(type='integer', minimum=1, maximum=1)
    revision = dict(type='integer', minimum=1, maximum=1000)
    count = dict(type='integer', minimum=0, maximum=2**31 - 1)
    seconds = dict(type='integer', minimum=0, maximum=observation_settings.MAX_OBSERVATION_SECONDS)
    instant = cap.string(40, pattern=r'[0-9T:.+-]+')
    case = shape(cap, investigation_id=cap.CASE, revision=revision, sha256=cap.SHA256)
    stream = shape(cap, source=cap.SHA256, base=cap.SHA256, node=cap.SHA256,
                   kind=cap.string(4, enum=['tj', 'jr', 'sql', 'os']),
                   role=cap.string(9, enum=['trigger', 'journal', 'companion']))
    offer = shape(cap, schema_version=version, executor_id=cap.CASE, source_case=case,
                  plan_sha256=cap.SHA256, profile_sha256=cap.SHA256, profile_revision=dict(count, minimum=1),
                  window=shape(cap, start=instant, end=instant),
                  intervals=shape(cap, before_seconds=seconds, after_seconds=seconds, step_seconds=seconds),
                  max_bytes=count,
                  streams=dict(type='array', items=stream, minItems=1, maxItems=8))
    ticket = shape(cap, schema_version=version, origin_case=case, offer=offer, offer_sha256=cap.SHA256)
    summary = cap.obj(dict(page_sha256=cap.SHA256, gap_count=count,
                          counts=shape(cap, before=count, event=count, after=count, same_reported_second=count),
                          evidence_scope=cap.string(24, enum=['retained_observation']),
                          episode_id=cap.SHA256, event_time=instant),
                      ('page_sha256', 'gap_count', 'counts', 'evidence_scope'))
    report = cap.obj(dict(schema_version=version, ticket_sha256=cap.SHA256, executor_id=cap.CASE,
                          plan_sha256=cap.SHA256, status=cap.string(24, enum=list(PHASES)),
                          checkpoint=count, reported_at=instant, started_at=instant, last_observed_at=instant,
                          result=summary),
                     ('schema_version', 'ticket_sha256', 'executor_id', 'plan_sha256',
                      'status', 'checkpoint', 'reported_at'))
    return dict(offer=offer, ticket=ticket, report=report)


def selection_schema(cap, request):
    revision = dict(type='integer', minimum=1, maximum=1000)
    return cap.obj(dict(step=cap.string(8, enum=list(STEPS)), request=request, investigation_id=cap.CASE,
                        expected_revision=revision, expected_sha256=cap.SHA256, ticket_sha256=cap.SHA256,
                        **_schemas(cap)), ('step',))


def validate_fields(selection):
    if set(selection) - {'step'} != STEPS[selection['step']]:
        raise InputError('Укажите точные параметры выбранного шага передачи наблюдения.')
    return selection


def _check_doc(field, value):
    from . import capabilities

    return capabilities.validate(value, _schemas(capabilities)[field])


def _root(state):
    return fs.safe(Path(state) / 'observation-handoffs')


def _case_pin(doc):
    return dict(investigation_id=doc['investigation_id'], revision=doc['revision'],
                sha256=investigations._digest(doc))


def _case(state, pin):
    require_available(state, pin['investigation_id'])
    doc = context_policy.selected_investigation(state, pin['investigation_id'], pin['revision'])
    if _case_pin(doc) != pin:
        raise InputError('Квитанция относится к другой ревизии расследования.')
    return doc


def _policy(state, doc):
    scope, _ = context_policy.scope(doc)
    saved = context_policy.stored_policy(context_policy.policy_folder(state, scope), scope)
    if saved is None or saved['rule_version'] != context_policy.RULE_VERSION or 'case' not in saved['categories']:
        raise InputError('Разрешите категорию case в политике данных окружения для передачи сводки.')
    return saved


def _deliver(state, doc, policy, value):
    if _policy(state, doc) != policy:
        raise InputError('Политика данных изменилась, повторите проверку передачи.')
    require_available(state, doc['investigation_id'])
    size = len(json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8'))
    if size > policy['max_bytes']:
        raise InputError('Квитанция превышает разрешённый объём выдачи.')
    return value


def _sealed(value):
    return dict(value=value, sha256=fs.digest(value))


def _load(path, limit=LIMIT, *, optional=False):
    try:
        saved = fs.read(path, limit)
    except FileNotFoundError:
        if optional:
            return None
        raise InputError('Квитанция передачи отсутствует у выбранного исполнителя.') from None
    if type(saved) is not dict or set(saved) != {'value', 'sha256'} or fs.digest(saved['value']) != saved['sha256']:
        raise InputError('Нарушена целостность сохранённой квитанции передачи.')
    return saved['value']


def _executor(state, *, create=False):
    root = _root(state)
    marker = root / 'executor.json'
    if create:
        with fs.writer(fs.private(root)):
            executor = _load(marker, optional=True)
            if executor is None:
                executor = dict(id=uuid4().hex, host=socket.gethostname())
                fs.write(marker, _sealed(executor))
    else:
        executor = _load(marker)
    if executor['host'] != socket.gethostname() or not re.fullmatch(r'[0-9a-f]{32}', executor['id']):
        raise InputError('Откройте исходное хранилище исполнителя, указанного в квитанции.')
    return executor['id']


def _run_folder(state, plan_sha256):
    if not isinstance(plan_sha256, str) or not _HASH.fullmatch(plan_sha256):
        raise InputError('Укажите точный SHA-256 плана.')
    return fs.safe(_root(state) / 'executor' / plan_sha256)


def _origin_folder(state, case):
    investigations.revision_folder(state, case, 1)
    return fs.safe(_root(state) / 'investigations' / case)


def _alias(policy, kind, value):
    payload = fs.encode([kind, value])
    return hmac.new(bytes.fromhex(policy['alias_key']), payload, sha256).hexdigest()


def _streams(doc, plan, policy):
    graph = effective_profile(doc['profile_snapshot'])
    sources = {row['id']: row for row in graph['sources']}
    trigger = plan['request']['trigger']
    rows = [('trigger', trigger), *(('journal', row) for row in plan.get('journal_sources', ()))]
    jobs = plan.get('companions', ())
    rows.extend(('companion', row) for row in jobs[int('signal' in plan):])
    return [dict(role=role, kind=sources[row['source_id']]['type'],
                 source=_alias(policy, 'source', row['source_id']),
                 base=_alias(policy, 'base', row['base_id']),
                 node=_alias(policy, 'node', sources[row['source_id']]['host'] or None))
            for role, row in rows]


def _offer(doc, preview, policy, executor):
    plan = preview['plan']
    intervals = {key: plan['request'][key] for key in ('before_seconds', 'after_seconds', 'step_seconds')}
    return dict(schema_version=1, executor_id=executor, source_case=_case_pin(doc),
                plan_sha256=preview['plan_sha256'], profile_sha256=plan['profile_sha256'],
                profile_revision=plan['profile_revision'], window=plan['window'], intervals=intervals,
                max_bytes=plan['max_bytes'], streams=_streams(doc, plan, policy))


def _window(offer):
    start, end = (observation_settings._date(offer['window'][key]) for key in ('start', 'end'))
    seconds = int((end - start).total_seconds())
    intervals = offer['intervals']
    if (not 1 <= seconds <= observation_settings.MAX_OBSERVATION_SECONDS
            or not 1 <= intervals['step_seconds'] <= 60 or sum(intervals.values()) > seconds
            or not 16384 <= offer['max_bytes'] <= observation_settings.MAX_STORAGE_BYTES
            or [row['role'] for row in offer['streams']].count('trigger') != 1):
        raise InputError('Пределы окна передачи не соответствуют допустимому наблюдению.')
    return start, end


def prepare(state, request):
    preview = observation_monitor.preview(state, request)
    doc = context_policy.selected_investigation(state, request['investigation_id'], request['expected_revision'])
    require_available(state, doc['investigation_id'])
    policy = _policy(state, doc)
    fs.require_free_space(fs.safe(state))
    offer = _check_doc('offer', _offer(doc, preview, policy, _executor(state, create=True)))
    _window(offer)
    payload = _sealed(offer)
    _deliver(state, doc, policy, payload)
    directory = fs.private(_run_folder(state, offer['plan_sha256']))
    record = dict(offer=offer, policy_sha256=fs.digest(policy), plan=preview['plan'])
    with fs.writer(directory):
        previous = _load(directory / 'offer.json', 384 * 1024, optional=True)
        if previous is not None and previous != record:
            raise InputError('Область уже подготовленного плана изменилась, пересоберите план наблюдения.')
        if previous is None:
            fs.write(directory / 'offer.json', _sealed(record))
    return _deliver(state, doc, policy, payload)


def approve(state, investigation_id, expected_revision, offer, expected_sha256):
    if fs.digest(offer) != expected_sha256:
        raise InputError('Нужен SHA-256 точного просмотренного предложения исполнителя.')
    _, deadline = _window(offer)
    with writer(state, investigation_id):
        doc = context_policy.selected_investigation(state, investigation_id, expected_revision)
        policy = _policy(state, doc)
        ticket = dict(schema_version=1, origin_case=_case_pin(doc), offer=offer, offer_sha256=expected_sha256)
        envelope = _sealed(ticket)
        folder = fs.private(_origin_folder(state, investigation_id))
        path = folder / (envelope['sha256'] + '.json')
        stored = _load(path, optional=True)
        _deliver(state, doc, policy, envelope)
        if stored is not None:
            if stored['ticket'] != ticket:
                raise InputError('Квитанция относится к другому предложению.')
        else:
            if (investigations._read_head(state, investigation_id)['revision'] != expected_revision
                    or observation_runner._now() >= deadline):
                raise InputError('Ревизия или окно изменилась, подготовьте новый план передачи.')
            if sum(1 for _ in islice(folder.glob('*.json'), MAX_TRANSFERS)) >= MAX_TRANSFERS:
                raise InputError('Достигнут предел сохранённых передач в расследовании.')
            fs.write(path, _sealed(dict(ticket=ticket, report=None, start_receipt=None)))
        return _deliver(state, doc, policy, envelope)


def _source(state, ticket, expected_sha256):
    offer = ticket['offer']
    if (fs.digest(ticket) != expected_sha256 or fs.digest(offer) != ticket['offer_sha256']
            or _executor(state) != offer['executor_id']):
        raise InputError('Исполнитель или SHA-256 отличаются от согласованной передачи.')
    directory = _run_folder(state, offer['plan_sha256'])
    stored = _load(directory / 'offer.json', 384 * 1024)
    plan = stored['plan']
    if (stored['offer'] != offer or fs.digest(plan) != offer['plan_sha256']
            or plan['executor'] != socket.gethostname()):
        raise InputError('Согласованный план принадлежит другому исполнителю или был изменён.')
    doc = _case(state, offer['source_case'])
    policy = _policy(state, doc)
    if stored['policy_sha256'] != fs.digest(policy):
        raise InputError('Политика выдачи изменена после подготовки плана.')
    return directory, plan, doc, policy


def _report(state, ticket, ticket_sha256):
    offer = ticket['offer']
    directory = observation_runner.folder(state, offer['plan_sha256'])
    report = dict(schema_version=1, ticket_sha256=ticket_sha256, executor_id=offer['executor_id'],
                  plan_sha256=offer['plan_sha256'], status='registered', checkpoint=0, reported_at=fs.stamp())
    try:
        plan = observation_runner._saved_plan(directory)
    except FileNotFoundError:
        return report
    page, sealed = observation_runner._head(directory)
    view = observation_runner._view(directory, plan, (page, sealed))
    report['status'] = view['status']
    if page is not None:
        report['checkpoint'] = page['sequence']
    for field in ('started_at', 'last_observed_at'):
        if view[field] is not None:
            report[field] = view[field]
    if view['status'] in observation_runner.TERMINAL:
        if view['worker_lock'] or view['process_state'] in ('running', 'starting', 'unknown'):
            report['status'] = 'finalizing'
        else:
            result = observation_runner.result(state, offer['plan_sha256'])
            if result['result_reference']['page_sha256'] != sealed:
                raise InputError('Последняя контрольная точка изменилась, перечитайте состояние.')
            counts = {key: result['event_counts'].get(key, 0)
                      for key in ('before', 'event', 'after', 'same_reported_second')}
            report['reported_at'] = page['at']
            report['result'] = dict(page_sha256=sealed, counts=counts, gap_count=result['gap_count'],
                                    evidence_scope='retained_observation')
            if result['trigger'] is not None:
                report['result'].update(episode_id=result['episode_id'],
                                        event_time=result['trigger']['timestamp_utc'])
    return _check_doc('report', report)


def send_status(state, ticket, expected_sha256, *, start):
    directory, plan, doc, policy = _source(state, ticket, expected_sha256)
    path = directory / 'approval.json'
    if start:
        _, deadline = _window(ticket['offer'])
        with fs.writer(directory):
            old = _load(path, optional=True)
            if old is not None and old != ticket:
                raise InputError('Этот запуск уже закреплён за другим расследованием.')
            if old is None:
                if observation_runner._now() >= deadline:
                    raise InputError('Окно согласованного наблюдения уже истекло.')
                if investigations._read_head(state, doc['investigation_id'])['revision'] != doc['revision']:
                    raise InputError('Ревизия источника изменилась до допуска, подготовьте новый план.')
                fs.write(path, _sealed(ticket))
        _deliver(state, doc, policy, {})
        observation_runner.start(state, plan, expected_sha256=ticket['offer']['plan_sha256'])
    elif _load(path) != ticket:
        raise InputError('Запуск закреплён за другим расследованием.')
    report = _report(state, ticket, expected_sha256)
    _validate_report(ticket, expected_sha256, report)
    return _deliver(state, doc, policy, _sealed(report))


def _origin(state, investigation_id, key):
    if not isinstance(key, str) or not _HASH.fullmatch(key):
        raise InputError('Укажите точный SHA-256 квитанции согласования.')
    path = _origin_folder(state, investigation_id) / (key + '.json')
    saved = _load(path)
    ticket = _check_doc('ticket', saved['ticket'])
    if (fs.digest(ticket) != key or fs.digest(ticket['offer']) != ticket['offer_sha256']
            or ticket['origin_case']['investigation_id'] != investigation_id):
        raise InputError('Квитанция согласования принадлежит другому расследованию.')
    if saved['report'] is not None:
        _validate_report(ticket, key, _check_doc('report', saved['report']))
    doc = _case(state, ticket['origin_case'])
    return path, doc, _policy(state, doc), saved


def _validate_report(ticket, key, report):
    offer = ticket['offer']
    start, end = _window(offer)
    result = report.get('result')
    if (report['ticket_sha256'] != key or report['plan_sha256'] != offer['plan_sha256']
            or report['executor_id'] != offer['executor_id']
            or (result is None) != (report['status'] not in observation_runner.TERMINAL)):
        raise InputError('Ответ не принадлежит согласованному исполнителю, плану и расследованию.')
    for field in ('reported_at', 'started_at', 'last_observed_at'):
        if field in report:
            observation_settings._date(report[field])
    if result is not None:
        has_event = 'episode_id' in result
        if (not report['checkpoint'] or has_event != ('event_time' in result)
                or result['counts']['event'] > 1
                or has_event and not start <= observation_settings._date(result['event_time']) < end
                or not has_event and (report['status'] == 'completed' or any(result['counts'].values()))):
            raise InputError('Проверьте контрольную точку, окно и ссылку на сохранённый эпизод.')


def _origin_response(state, doc, policy, record):
    report = record['report']
    return _deliver(state, doc, policy,
        dict(status='awaiting_executor' if report is None else 'report_received',
             ticket_sha256=fs.digest(record['ticket']), ticket=record['ticket'],
             start_receipt=record['start_receipt'],
             last_received_report=_sealed(report) if report is not None else None))


def accept(state, investigation_id, report, expected_sha256):
    if fs.digest(report) != expected_sha256:
        raise InputError('Нужен SHA-256 точного полученного ответа исполнителя.')
    key = report['ticket_sha256']
    with writer(state, investigation_id):
        path, doc, policy, record = _origin(state, investigation_id, key)
        _validate_report(record['ticket'], key, report)
        old = record['report']
        if old is not None:
            if 'result' in old:
                if 'result' in report and old != report:
                    raise InputError('Получен другой результат уже завершённого наблюдения.')
                return _origin_response(state, doc, policy, record)
            if report['checkpoint'] < old['checkpoint']:
                return _origin_response(state, doc, policy, record)
            if ('result' not in report and report['checkpoint'] == old['checkpoint']
                    and observation_settings._date(report['reported_at']) < observation_settings._date(old['reported_at'])):
                return _origin_response(state, doc, policy, record)
        confirmed = record['start_receipt']
        if confirmed is None and 'started_at' in report:
            confirmed = dict(started_at=report['started_at'], report_sha256=expected_sha256)
        updated = dict(record, report=report, start_receipt=confirmed)
        _origin_response(state, doc, policy, updated)
        if updated != record:
            fs.write(path, _sealed(updated))
        return _origin_response(state, doc, policy, updated)


def read(state, investigation_id, ticket_sha256):
    _, doc, policy, record = _origin(state, investigation_id, ticket_sha256)
    return _origin_response(state, doc, policy, record)


def execute(state, selection):
    step = selection['step']
    arguments = {key: value for key, value in selection.items() if key != 'step'}
    if step in ('start', 'status'):
        return send_status(state, **arguments, start=step == 'start')
    actions = dict(prepare=prepare, approve=approve, accept=accept, read=read)
    return actions[step](state, **arguments)
