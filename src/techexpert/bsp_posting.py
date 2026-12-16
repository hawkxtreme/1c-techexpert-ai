"""Bounded read of saved BSP measurements on one registered 1C infobase."""
from base64 import b64decode, b64encode
from collections import Counter
from datetime import date, datetime, timedelta, timezone
import hashlib
import math
import re

from . import apdex, artifacts, context_policy, operation_state as fs
from .discovery import connection_parameters
from .inputs import InputError, json_value
from .profile_resources import effective_profile
from .registrations import configuration_key, ras_connection_signature
from .windows_cluster import CONNECTOR_BUILD


FORMAT = 'windows-bsp-posting-day-v1'
CONFIGURATION_OBSERVATION_READER = 21
OPERATIONS = ('source.check', 'apdex.import')
PER_KEY = 11
UNDER_SECONDS = 1200
TIMEOUT = 130
DOCUMENTS = {'customer_order': 'Заказ клиента', 'sales_invoice': 'Реализация товаров и услуг'}
ACTIONS = {'post': 'Провести', 'post_and_close': 'Провести и закрыть'}
REASONS = ('bsp_base_registration_required', 'bsp_windows_platform_unavailable', 'bsp_scoped_session_unverified',
           'bsp_read_unavailable', 'bsp_operation_keys_ambiguous', 'bsp_measurements_changed',
           'bsp_native_format_unsupported', 'bsp_session_close_unverified')
RAW_LIMIT = 192 * 1024
EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)


class CaptureError(InputError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def schema(cap, operation):
    fingerprint = cap.string(64, pattern='[a-f0-9]{64}')
    if operation == 'source.check':
        selector = cap.obj(dict(registration_sha256=fingerprint), ())
    else:
        selector = cap.obj(dict(base=cap.string(4, pattern='b[1-9][0-9]{0,2}'),
                                registration_sha256=fingerprint,
                                through_day=cap.string(10, pattern='[0-9]{4}-[0-9]{2}-[0-9]{2}'),
                                days=cap.integer(1, 31, 21)), ('base', 'through_day'))
    return cap.obj(dict(profile_bsp=selector), ('profile_bsp',))


def day_window(through, days):
    try:
        last = date.fromisoformat(through)
        if last.isoformat() != through or not 2000 <= last.year <= 2099 or type(days) is not int or not 1 <= days <= 31:
            raise ValueError()
    except (TypeError, ValueError):
        raise InputError('Укажите календарную дату и период от 1 до 31 дня.') from None
    return (last - timedelta(days=days - 1)).isoformat(), (last + timedelta(days=1)).isoformat()


def _registration(base, address, cluster, connection):
    identity = configuration_key(base['mode'], address)
    if not identity or identity[0] != 'server' or not connection or connection['settings'].get('docker_container'):
        return None
    signature = ras_connection_signature(connection)
    records = [r for r in base.get('registrations', []) if r['kind'] == 'ras' and not r['docker_container']
               and r['ras_connection_sha256'] == signature and r['endpoint'].casefold() == connection['address'].casefold()
               and r['cluster_id'].casefold() == cluster['reported_identity'].casefold()
               and r['infobase_id'].casefold() == base['reported_identity'].casefold()
               and configuration_key('server', r['connection']) == identity]
    if len(records) != 1:
        return None
    record = records[0]
    parts = connection_parameters(address, allow_options=False)
    if any(c in parts['ref'] for c in '";\r\n\0') or len(parts['ref']) > 255:
        return None
    return dict(server=parts['srvr'], ref=parts['ref'], endpoint=record['endpoint'],
                cluster=record['cluster_id'], infobase=record['infobase_id'], executable=record['executable'])


def targets(graph):
    if not graph:
        return []
    effective = effective_profile(graph)['bases']
    addresses = {b['id']: b['connection'] for b in effective}
    clusters = {c['id']: c for c in graph.get('clusters', [])}
    connections = {c['id']: c for c in graph.get('connections', [])}
    selected = []
    for base in graph['bases']:
        cluster = clusters.get(base.get('cluster_id'))
        connection = connections.get(cluster['ras_connection_id']) if cluster else None
        selected.append(_registration(base, addresses[base['id']], cluster, connection))
    return selected


def registration_digest(target):
    # Local base IDs can change when a named connection is added to an investigation.
    return fs.digest([FORMAT, target])


def _native_date(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}', value):
        raise CaptureError('bsp_native_format_unsupported')
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        raise CaptureError('bsp_native_format_unsupported') from None


def _operation_names(entries):
    keys = {}
    kinds = set()
    for entry in entries:
        if (type(entry) is not dict or type(entry.get('hash')) is not str or not re.fullmatch('[a-f0-9]{64}', entry['hash'])
                or not isinstance(entry.get('document'), str) or entry['document'] not in DOCUMENTS
                or not isinstance(entry.get('action'), str) or entry['action'] not in ACTIONS):
            raise CaptureError('bsp_native_format_unsupported')
        kind = (entry['document'], entry['action'])
        if entry['hash'] in keys or kind in kinds:
            raise CaptureError('bsp_operation_keys_ambiguous')
        kinds.add(kind)
        keys[entry['hash']] = DOCUMENTS[kind[0]] + ', команда «' + ACTIONS[kind[1]] + '»'
    return keys


def decode_reply(raw):
    if type(raw) is not bytes or len(raw) > RAW_LIMIT:
        raise CaptureError('bsp_native_format_unsupported')
    try:
        packet = json_value(raw.decode('utf-8-sig'), reject_duplicates=True)
    except (ValueError, UnicodeError):
        raise CaptureError('bsp_native_format_unsupported') from None
    if type(packet) is not dict or packet.get('format') != FORMAT:
        raise CaptureError('bsp_native_format_unsupported')
    if packet.get('status') != 'observed':
        reason = packet.get('reason')
        raise CaptureError(reason if isinstance(reason, str) and reason in REASONS else 'bsp_read_unavailable')
    return packet


def configuration_at_read(value):
    """Validate the configuration header of the current, scoped session."""
    fields = ('version', 'observed_at', 'registered_extension_count')
    if type(value) is not dict or set(fields) - value.keys():
        return None
    version, now, registered = (value[key] for key in fields)
    if (not isinstance(version, str) or not re.fullmatch(r'[0-9]{1,6}(?:\.[0-9]{1,6}){1,7}', version)
            or not isinstance(now, str) or not re.fullmatch(
                r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z', now)):
        return None
    try:
        datetime.fromisoformat(now.replace('Z', '+00:00'))
    except ValueError:
        return None
    if type(registered) is not int or not 0 <= registered <= 10_000:
        registered = None
    return dict(version=version, observed_at=now, observed_at_basis='collector_clock_utc',
                registered_extension_count=registered)


def normalize_packet(raw, window, session_id):
    packet = decode_reply(raw)
    if (packet.get('build') != CONNECTOR_BUILD or type(session_id) is not int or not 0 < session_id < 10**15
            or type(packet.get('session')) is not int or packet['session'] != session_id
            or type(packet.get('keys')) is not list or len(packet['keys']) > 4
            or 'selected_day' not in packet or type(packet.get('rows')) is not list or len(packet['rows']) > 4 * PER_KEY):
        raise CaptureError('bsp_native_format_unsupported')
    keys = _operation_names(packet['keys'])
    day = packet['selected_day']
    if day is not None:
        if type(day) is not str or not re.fullmatch('[0-9]{4}-[0-9]{2}-[0-9]{2}', day) or not window[0] <= day < window[1]:
            raise CaptureError('bsp_native_format_unsupported')
        if not packet['rows']:
            raise CaptureError('bsp_measurements_changed')
    digest = hashlib.sha256(raw).hexdigest()
    result = []
    counted = Counter()
    seen = set()
    for index, row in enumerate(packet['rows'], 1):
        if type(row) is not dict or not isinstance(row.get('key'), str) or row['key'] not in keys:
            raise CaptureError('bsp_native_format_unsupported')
        begin, end, seconds = (row.get(k) for k in ('start_ms', 'end_ms', 'seconds'))
        sid = row.get('session')
        logged, local = _native_date(row.get('logged')), _native_date(row.get('local_logged'))
        if (logged.date().isoformat() != day or abs((local - logged).total_seconds()) > 50400
                or type(begin) is not int or type(end) is not int or not 0 <= begin <= end <= 315537897599999
                or end - begin >= UNDER_SECONDS * 1000
                or type(seconds) not in (int, float) or not 0 <= seconds < UNDER_SECONDS or not math.isfinite(seconds)
                or abs((end - begin) / 1000 - seconds) > .001 or type(sid) is not int or not 1 <= sid < 10**15
                or type(row.get('failed')) is not bool):
            raise CaptureError('bsp_native_format_unsupported')
        counted[row['key']] += 1
        identity = (row['key'], sid, begin, end)
        if counted[row['key']] > PER_KEY or identity in seen:
            raise CaptureError('bsp_native_format_unsupported')
        seen.add(identity)
        result.append(dict(id=f'bsp-post-{index:02}', operation=keys[row['key']],
                           started_at=(EPOCH + timedelta(milliseconds=begin)).isoformat(timespec='milliseconds'),
                           duration_seconds=seconds, success=not row['failed'], native_session_number=sid,
                           native_start_ms=begin, native_end_ms=end, native_logged_at=row['logged'],
                           native_local_logged_at=row['local_logged'], native_operation_key_sha256=row['key'],
                           native_capture_sha256=digest, native_platform=CONNECTOR_BUILD))
    summary = dict(format=FORMAT, window_from=window[0], window_end_exclusive=window[1], selected_day=day,
                   key_count=len(keys), sample_count=len(result), maximum_per_key=PER_KEY, under_seconds=UNDER_SECONDS,
                   keys_at_row_cap=sum(count == PER_KEY for count in counted.values()),
                   sampled_by=apdex.BSP_POSTING_EXAMPLES,
                   clock_alignment='not_independently_verified', raw_sha256=digest)
    metadata = configuration_at_read(packet.get('configuration_at_read'))
    if metadata is not None:
        summary['configuration_at_read'] = metadata
    return result, summary


def _verified_sample(state, report, source_sha256):
    """Rebuild the complete bounded native sample, including the valid empty case."""
    report_hash = hashlib.sha256(artifacts.encoded(report, artifacts.MAX_REPORT_BYTES)).hexdigest()
    request = artifacts.read_artifact_request(state, report['artifact_id'], expected_report_sha256=report_hash)
    native = report['result']['native_posting_day']
    receipt, query = request['collection'], request['profile_bsp']
    if (request['native_format'] != FORMAT or receipt['scope_verified'] is not True
            or receipt['server_session_after_close'] != 'absent' or len(report['sources']) != 1
            or report['sources'][0]['sha256'] != source_sha256):
        raise CaptureError('bsp_native_format_unsupported')
    window = day_window(query['through_day'], query.get('days', 21))
    raw = b64decode(request['native_reply_base64'], validate=True)
    records, summary = normalize_packet(raw, window, receipt['numeric_session'])
    if summary != native or hashlib.sha256(artifacts.encoded(records, RAW_LIMIT)).hexdigest() != source_sha256:
        raise CaptureError('bsp_native_format_unsupported')
    return records, request


def _sample_scope(request, investigation):
    if not investigation or investigation.get('profile_sha256') != request['profile_sha256']:
        return None
    # This is the original investigation snapshot. A different active profile cannot rename a historical row.
    from . import investigations
    graph = investigation.get('profile_snapshot')
    if not graph or investigations._digest(graph) != request['profile_sha256']:
        raise CaptureError('bsp_scoped_session_unverified')
    receipt, query = request['collection'], request['profile_bsp']
    selections = {f'b{n}': item for n, item in enumerate(targets(graph), 1)}
    target = selections.get(query.get('base'))
    if (not target or (target['cluster'], target['infobase']) != (receipt['cluster'], receipt['infobase'])
            or 'registration_sha256' in query and registration_digest(target) != query['registration_sha256']):
        raise CaptureError('bsp_scoped_session_unverified')
    return measurement_scope(target)


def verified_sample_scope(state, report, investigation):
    if len(report['sources']) != 1:
        raise CaptureError('bsp_native_format_unsupported')
    records, request = _verified_sample(state, report, report['sources'][0]['sha256'])
    scope = _sample_scope(request, investigation)
    if not scope or request['collection'].get('new_session_verified') is not True:
        raise CaptureError('bsp_scoped_session_unverified')
    return records, scope


def saved_episode_scope(state, report, evidence, *, investigation=None):
    """Match one exact register row across repeat reads, scoped to the pinned base."""
    records, request = _verified_sample(state, report, evidence['source_sha256'])
    receipt = request['collection']
    index = evidence['row_index']
    if type(index) is not int or not 1 <= index <= len(records):
        raise CaptureError('bsp_native_format_unsupported')
    row = records[index - 1]
    # The collector session and row position can differ in another read of this event.
    identity = {key: value for key, value in row.items() if key not in ('id', 'native_capture_sha256')}
    episode = fs.digest([FORMAT, receipt['cluster'], receipt['infobase'], request['profile_sha256'], identity])
    result = dict(episode_key=episode)
    scope = _sample_scope(request, investigation)
    if scope:
        result['base_scope'] = scope
    return result


def measurement_scope(target):
    return dict(key=fs.digest([FORMAT, target['cluster'].lower(), target['infobase'].lower()]),
                label=target['ref'] + ' · ' + target['server'])


def saved_episode_key(state, report, evidence):
    return saved_episode_scope(state, report, evidence)['episode_key']


def posting_attempt(_state, report, digest):
    if 'native_posting_day' in report['result']:
        return report['artifact_id'], digest


def latest_empty_read(state, target, reports):
    """Use a saved empty read only for the same verified registration."""
    fingerprint = registration_digest(target)
    for _, (identifier, report_sha256) in sorted(reports, reverse=True):
        try:
            request = artifacts.read_artifact_request(state, identifier, expected_report_sha256=report_sha256)
            query = request.get('profile_bsp', {})
            if query.get('registration_sha256') != fingerprint:
                continue
            receipt = request['collection']
            if (receipt.get('new_session_verified') is not True
                    or (receipt['cluster'], receipt['infobase']) != (target['cluster'], target['infobase'])):
                continue
            report = artifacts.load_artifact(state, identifier, expected_report_sha256=report_sha256)
            native = report['result']['native_posting_day']
            source, = report['sources']
            _verified_sample(state, report, source['sha256'])
            return None if native['sample_count'] else native
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            continue
    return None


def execute(operation, args, state, output, binding, *, stop):
    from . import bsp_posting_session

    doc = context_policy.selected_investigation(state, binding['investigation_id'], binding['expected_revision'])
    if fs.digest(doc) != binding['report_sha256'] or doc['profile_sha256'] != binding['profile_sha256']:
        raise CaptureError('bsp_base_registration_required')
    query = args['profile_bsp']
    choices = {f'b{n}': item for n, item in enumerate(targets(doc.get('profile_snapshot')), 1)}
    if 'registration_sha256' in query:
        choices = {alias: item for alias, item in choices.items()
                   if item and registration_digest(item) == query['registration_sha256']}
        if len(choices) != 1:
            raise CaptureError('bsp_base_registration_required')
    if operation == 'source.check':
        return dict(bsp_bases=[dict(base=alias, status='registration_saved' if item else 'registered_server_base_required')
                               for alias, item in choices.items()]), []
    selected = choices.get(query['base'])
    if selected is None:
        raise CaptureError('bsp_base_registration_required')
    window = day_window(query['through_day'], query.get('days', 21))
    raw, session = bsp_posting_session.capture(selected, window, output, stop=stop)
    if (session['cluster'] != selected['cluster'] or session['infobase'] != selected['infobase']
            or session['scope_verified'] is not True or session['new_session_verified'] is not True):
        raise CaptureError('bsp_scoped_session_unverified')
    if session['server_session_after_close'] != 'absent':
        raise CaptureError('bsp_session_close_unverified')
    rows, native = normalize_packet(raw, window, session['numeric_session'])
    normalized = artifacts.encoded(rows, RAW_LIMIT)
    result = apdex.inventory(rows)
    result['native_posting_day'] = native
    request = dict(profile_bsp=query, profile_sha256=binding['profile_sha256'], collection=session, inventory_only=True,
                   native_format=FORMAT, native_reply_base64=b64encode(raw).decode('ascii'))
    material = artifacts.save_artifact(output, 'apdex', request, [('bsp-posting-day.json', normalized)], result)
    return material, [dict(kind='artifacts', id=material['artifact_id'])]
