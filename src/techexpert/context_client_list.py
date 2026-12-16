"""Project a verified passive Testpilot cell read into a protected investigation."""
from hashlib import sha256

from . import artifacts, context_fields
from .inputs import InputError, json_value, read_snapshot
from .operation_state import digest
from .testpilot_capture import LIST_CELL_PROFILE, _check_list_cell, normalize_endpoint
from .testpilot_navigation import normalize_list_cell

VIEW = 'client-list-state'
READER_CAPABILITY = 19
MAX_OBSERVATION_BYTES = 4096


def view(state, report, aliases):
    if report['kind'] != 'client_ui':
        raise InputError('select a saved client observation')
    result = report['result']
    if 'list_cell' not in result:
        return dict(status='not_captured')
    if result.get('origin') != 'testpilot' or result.get('session_identity_basis') != 'approved_live_capture':
        raise InputError('unsupported client list observation origin')

    artifact_id = report['artifact_id']
    settings = artifacts.read_artifact_request(state, artifact_id)
    selection = normalize_list_cell(settings.get('list_cell'))
    endpoint = normalize_endpoint(settings.get('endpoint'))
    connection = dict(host='127.0.0.1', **endpoint)
    if digest(connection) != digest(result.get('connection_scope')):
        raise InputError('selected client identity disagrees with the saved observation')

    members = [source for source in report['sources'] if source['name'] == 'list-cell.json']
    if len(members) != 1:
        raise InputError('saved client list observation is missing or ambiguous')
    source, = members
    path = artifacts.source_path(artifacts.artifact_folder(state, artifact_id), source, kind=report['kind'])
    raw = read_snapshot(path, MAX_OBSERVATION_BYTES)
    if len(raw) != source['bytes'] or sha256(raw).hexdigest() != source['sha256']:
        raise InputError('saved client list observation integrity mismatch')
    saved = json_value(raw.decode('utf-8'), reject_duplicates=True)
    if (type(saved) is not dict or saved.get('profile') != LIST_CELL_PROFILE
            or digest(saved) != digest(result['list_cell'])):
        raise InputError('saved list observation disagrees with its report')
    cell = {key: value for key, value in saved.items() if key != 'profile'}
    _check_list_cell(cell, selection, result)
    connected = result.get('testpilot_connection_observed') is True
    if cell['status'] == 'observed' and not connected:
        raise InputError('saved client observation has no verified Testpilot connection')
    if artifacts.load_artifact(state, artifact_id) != report:
        raise InputError('selected client observation changed during verification')

    expected = selection.pop('expected_value_sha256', None)
    return dict(
        profile=LIST_CELL_PROFILE, status=cell['status'], reason=cell['reason'],
        observed_at=context_fields.timestamp(cell['observed_at']),
        background_list=cell['background_list'], value_matches=cell['value_matches'],
        selected_cell=aliases('client_list_cell', digest(selection)),
        expected_state=aliases('client_list_value', expected),
        client_instance=aliases('client_instance', digest(connection)) if connected else None,
        evidence=dict(source=source['id'], sha256=source['sha256'], byte_start=0, byte_end=source['bytes']),
    )
