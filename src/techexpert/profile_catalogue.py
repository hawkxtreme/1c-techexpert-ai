"""Named connections referencing immutable environment profile revisions."""

from pathlib import Path
import re
import socket
from uuid import uuid4

from . import operation_state as fs, profiles
from .inputs import InputError
from .profile_resources import effective_profile


ARCHIVE_SCHEMA_VERSION = 2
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
    version = value.get('schema_version') if type(value) is dict else None
    fields = {'schema_version', 'space_id', 'updates'}
    if version == ARCHIVE_SCHEMA_VERSION:
        fields.add('archived_connections')
    if (type(version) is not int or version not in (1, ARCHIVE_SCHEMA_VERSION)
            or set(value) != fields or not _matches(ID, value['space_id']) or type(value['updates']) is not list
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
    archived = value.get('archived_connections', [])
    if (type(archived) is not list or any(not _matches(ID, identifier) or identifier not in buckets
                                          for identifier in archived)
            or len(set(archived)) != len(archived)):
        raise InputError('invalid archived connection reference')
    if len(buckets) - len(archived) > MAX_CONNECTIONS:
        raise InputError('connection catalogue exceeds entry limit')
    return value


def _load(state):
    try:
        return validate_catalogue(fs.read(_folder(state) / 'catalogue.json', MAX_INDEX_BYTES))
    except FileNotFoundError:
        return dict(schema_version=1, space_id=None, updates=[])


def _head_by_connection(catalogue, *, include_archived=False):
    archived = set() if include_archived else set(catalogue.get('archived_connections', ()))
    return {item['connection_id']: item for item in catalogue['updates']
            if item['connection_id'] not in archived}


def _revision(catalogue):
    return len(catalogue['updates']) + len(catalogue.get('archived_connections', ()))


def _read_profile(state, reference):
    number = reference['profile_revision']
    profile = profiles.load_profile(state, revision=number)
    if fs.digest(profile) != reference['profile_sha256']:
        raise InputError('saved connection profile does not match its catalogue reference')
    return profile


def _scope(catalogue, connection_id):
    return dict(space_id=catalogue['space_id'], catalogue_revision=_revision(catalogue), connection_id=connection_id)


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


def _description(profile, *, for_portal=False):
    view = effective_profile(profile)
    entry = dict(name=profile['name'], bases=view['bases'],
                 source_types=sorted({source['type'] for source in view['sources']}))
    if for_portal:
        from . import bsp_posting
        members = [base['id'] for base, target in zip(profile['bases'], bsp_posting.targets(profile)) if target]
        entry.update(posting_registrations=len(members), posting_base_ids=members)
    return entry


def listing(state, *, for_portal=False):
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
        connections.append(dict(reference=reference, **_description(profile, for_portal=for_portal)))
    active = None if default is None else dict(profile_revision=default['revision'],
                                                profile_sha256=fs.digest(default), **_description(default, for_portal=for_portal))
    return dict(connected=False, executor=socket.gethostname(), space_id=catalogue['space_id'],
                catalogue_revision=_revision(catalogue), connections=connections, active_profile=active)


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


def archive(state, reference, *, expected_revision):
    """Hide the displayed connection while retaining every exact revision."""
    validate_reference(reference)
    if type(expected_revision) is not int or expected_revision < 1:
        raise InputError('invalid connection catalogue revision')
    state = fs.safe(state)
    folder = fs.private(_folder(state))
    connection_id = reference['connection_id']
    with fs.writer(folder):
        catalogue = _load(state)
        record = _head_by_connection(catalogue, include_archived=True).get(connection_id)
        if record is None or _public_reference(catalogue['space_id'], record) != reference:
            raise profiles.ProfileRevisionConflict('saved connection revision changed')
        archived = catalogue.get('archived_connections', [])
        _read_profile(state, record)
        if connection_id in archived:
            return dict(status='archived', replayed=True)
        if _revision(catalogue) != expected_revision:
            raise profiles.ProfileRevisionConflict('connection catalogue changed; reopen the connection list')
        updated = dict(catalogue, schema_version=ARCHIVE_SCHEMA_VERSION,
                       archived_connections=[*archived, connection_id])
        if len(fs.encode(updated)) > MAX_INDEX_BYTES:
            raise InputError('connection catalogue exceeds byte limit')
        fs.write(folder / 'catalogue.json', updated)
        return dict(status='archived', replayed=False)


def _receipt(catalogue, record, *, replayed=False):
    return dict(status='applied', **_public_reference(catalogue['space_id'], record), replayed=replayed,
                current_profile_updated=False, investigation_id=None, investigation_revision=None, connected=False)


def apply(state, profile, selection, plan_sha256, *, new_connection_id=None):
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
        if new_connection_id is not None and (connection_id != 'new'
                or not _matches(ID, new_connection_id)
                or new_connection_id in _head_by_connection(catalogue, include_archived=True)):
            raise InputError('the retained profile connection is already reserved')
        if connection_id == 'new':
            if len(_head_by_connection(catalogue)) >= MAX_CONNECTIONS:
                raise InputError('connection catalogue entry limit reached')
            connection_id = new_connection_id or uuid4().hex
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
