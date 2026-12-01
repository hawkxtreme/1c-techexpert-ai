"""Named connections referencing immutable environment profile revisions."""

from pathlib import Path
import re
import socket
from uuid import uuid4

from . import operation_state as fs, profiles
from .inputs import InputError
from .profile_resources import effective_profile


SCHEMA_VERSION = 1
MAX_UPDATES = 4096
MAX_CONNECTIONS = 512
MAX_INDEX_BYTES = 2 * 1024**2
MAX_PROFILE_BYTES = 16 * 1024**2
ID = re.compile(r'[a-f0-9]{32}')
HASH = re.compile(r'[a-f0-9]{64}')


def _folder(state):
    return fs.safe(Path(state) / 'profile-catalogue')


def _matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def validate_catalogue(value):
    if (type(value) is not dict or set(value) != {'schema_version', 'space_id', 'updates'}
            or type(value['schema_version']) is not int or value['schema_version'] != SCHEMA_VERSION
            or not _matches(ID, value['space_id']) or type(value['updates']) is not list
            or len(value['updates']) > MAX_UPDATES):
        raise InputError('invalid saved connection catalogue')
    last_revision = 0
    requests, buckets = set(), set()
    for record in value['updates']:
        if (type(record) is not dict or set(record) != {'connection_id', 'executor', 'profile_revision', 'profile_sha256', 'plan_sha256'}
                or not _matches(ID, record['connection_id']) or type(record['profile_revision']) is not int
                or record['profile_revision'] <= last_revision or not _matches(HASH, record['profile_sha256'])
                or not isinstance(record['executor'], str) or not 1 <= len(record['executor']) <= 256
                or any(ord(char) < 32 for char in record['executor'])
                or not _matches(HASH, record['plan_sha256'])
                or record['plan_sha256'] in requests):
            raise InputError('invalid or ambiguous saved connection reference')
        last_revision = record['profile_revision']
        requests.add(record['plan_sha256'])
        buckets.add(record['connection_id'])
    if len(buckets) > MAX_CONNECTIONS:
        raise InputError('connection catalogue exceeds entry limit')
    return value


def _load(state):
    try:
        return validate_catalogue(fs.read(_folder(state) / 'catalogue.json', MAX_INDEX_BYTES))
    except FileNotFoundError:
        return dict(schema_version=SCHEMA_VERSION, space_id=None, updates=[])


def _head_by_connection(catalogue):
    return {item['connection_id']: item for item in catalogue['updates']}


def _read_profile(state, reference):
    number = reference['profile_revision']
    profile = profiles.load_profile(state, revision=number)
    if fs.digest(profile) != reference['profile_sha256']:
        raise InputError('saved connection profile does not match its catalogue reference')
    return profile


def _scope(catalogue, connection_id):
    return dict(space_id=catalogue['space_id'], catalogue_revision=len(catalogue['updates']), connection_id=connection_id)


def _selected(state, catalogue, connection_id):
    if connection_id == 'new':
        return None
    if not _matches(ID, connection_id):
        raise InputError('select a saved connection by its ID, or new')
    head = _head_by_connection(catalogue).get(connection_id)
    if head is None:
        raise InputError('saved connection does not exist in this catalogue')
    return _read_profile(state, head)


def inspect(state, connection_id):
    catalogue = _load(state)
    return _scope(catalogue, connection_id), _selected(state, catalogue, connection_id)


def _public_reference(space_id, record):
    return dict(space_id=space_id, connection_id=record['connection_id'], executor=record['executor'],
                profile_revision=record['profile_revision'], profile_sha256=record['profile_sha256'])


def _description(profile):
    view = effective_profile(profile)
    return dict(name=profile['name'], bases=view['bases'],
                source_types=sorted({source['type'] for source in view['sources']}))


def listing(state):
    """Inspect the local catalogue and the existing default without contacting sources."""
    state = fs.safe(state)
    catalogue = _load(state)
    heads = _head_by_connection(catalogue)
    default = profiles.load_profile(state)
    remaining = MAX_PROFILE_BYTES
    connections = []
    for record in heads.values():
        stored = fs.safe(state / 'profiles' / (str(record['profile_revision']) + '.json'))
        remaining -= stored.stat().st_size
        if remaining < 0:
            raise InputError('connection catalogue exceeds profile display byte budget')
        profile = _read_profile(state, record)
        reference = _public_reference(catalogue['space_id'], record)
        connections.append(dict(reference=reference, **_description(profile)))
    active = None if default is None else dict(profile_revision=default['revision'],
                                                profile_sha256=fs.digest(default), **_description(default))
    return dict(connected=False, executor=socket.gethostname(), space_id=catalogue['space_id'],
                catalogue_revision=len(catalogue['updates']), connections=connections, active_profile=active)


def is_profile_hash(value):
    return _matches(HASH, value)


def validate_reference(reference):
    required = {'space_id', 'connection_id', 'executor', 'profile_revision', 'profile_sha256'}
    if (type(reference) is not dict or set(reference) != required or not _matches(ID, reference['space_id'])
            or not _matches(ID, reference['connection_id']) or type(reference['profile_revision']) is not int
            or reference['profile_revision'] < 1 or not isinstance(reference['executor'], str)
            or not 1 <= len(reference['executor']) <= 256
            or any(ord(char) < 32 for char in reference['executor'])
            or not is_profile_hash(reference['profile_sha256'])):
        raise InputError('use the exact saved connection reference')


def resolve(state, reference):
    """Read an exact revision belonging to a recorded connection in this state."""
    validate_reference(reference)
    catalogue = _load(state)
    for record in catalogue['updates']:
        if _public_reference(catalogue['space_id'], record) == reference:
            return _read_profile(state, record)
    raise InputError('connection revision is outside this catalogue')


def _receipt(catalogue, record, *, replayed=False):
    return dict(status='applied', **_public_reference(catalogue['space_id'], record), replayed=replayed,
                current_profile_updated=False, investigation_id=None, investigation_revision=None, connected=False)


def apply(state, profile, selection, plan_sha256):
    """Publish a new head once the referenced profile snapshot has been saved."""
    state = fs.safe(state)
    folder = fs.private(_folder(state))
    with fs.writer(folder):
        catalogue = _load(state)
        updates = catalogue['updates']
        replay = next((row for row in updates if row['plan_sha256'] == plan_sha256), None)
        if replay is not None:
            _read_profile(state, replay)
            return _receipt(catalogue, replay, replayed=True)

        expected = selection['catalogue']
        connection_id = expected['connection_id']
        if _scope(catalogue, connection_id) != expected:
            raise profiles.ProfileRevisionConflict('connection catalogue changed; review the selection again')
        previous = _selected(state, catalogue, connection_id)
        number = previous['revision'] if previous else 0
        digest = fs.digest(previous) if previous else None
        if (number, digest) != (selection['profile_revision'], selection['profile_sha256']):
            raise profiles.ProfileRevisionConflict('saved connection revision changed; review the selection again')
        if updates:
            _read_profile(state, updates[-1])
        if len(updates) >= MAX_UPDATES:
            raise InputError('connection catalogue update limit reached')
        if connection_id == 'new':
            if len(_head_by_connection(catalogue)) >= MAX_CONNECTIONS:
                raise InputError('connection catalogue entry limit reached')
            connection_id = uuid4().hex
        saved = profiles.save_profile(state, profile, expected_revision=number, pinned_profile=previous, make_current=False)
        record = dict(connection_id=connection_id, executor=socket.gethostname(),
                      profile_revision=saved['revision'], profile_sha256=fs.digest(saved),
                      plan_sha256=plan_sha256)
        if catalogue['space_id'] is None:
            catalogue['space_id'] = uuid4().hex
        updates.append(record)
        if len(fs.encode(catalogue)) > MAX_INDEX_BYTES:
            raise InputError('connection catalogue exceeds byte limit')
        fs.write(folder / 'catalogue.json', catalogue)
        return _receipt(catalogue, record)
