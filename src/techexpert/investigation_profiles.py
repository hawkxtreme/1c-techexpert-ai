"""Bind exact revisions of separate connections to one investigation."""

from copy import deepcopy
from hashlib import sha256
import socket

from . import investigations, operation_state as fs, profile_catalogue, profiles
from .inputs import InputError
from .investigation_retention import writer
from .profile_resources import upgrade_profile, validate


MAX_BASES = 100
MAX_PROFILE_BYTES = 1024**2
LINKS = {
    'nodes': {},
    'connections': {},
    'clusters': {'node_ids': 'nodes', 'ras_connection_id': 'connections'},
    'dbms_instances': {'node_id': 'nodes', 'connection_id': 'connections'},
    'bases': {'connection_id': 'connections', 'node_id': 'nodes', 'cluster_id': 'clusters'},
    'database_bindings': {'base_id': 'bases', 'instance_id': 'dbms_instances'},
    'sources': {'base_ids': 'bases', 'node_id': 'nodes', 'cluster_id': 'clusters',
                'connection_id': 'connections', 'dbms_instance_id': 'dbms_instances',
                'database_ids': 'database_bindings'},
}
REQUEST_FIELDS = {'investigation_id', 'expected_revision', 'references'}
PLAN_FIELDS = REQUEST_FIELDS | {'schema_version', 'previous_profile_sha256', 'graph_sha256'}
KEEP_CURRENT_PROFILE = 'keep_current_profile'


def _resource_id(connection_id, kind, identifier):
    value = f'{connection_id}\0{kind}\0{identifier}'.encode()
    return 'named-' + sha256(value).hexdigest()[:32]


def _references(refs):
    if type(refs) is not list or not 1 <= len(refs) <= MAX_BASES:
        raise InputError('select at least one saved connection')
    seen = set()
    for reference in refs:
        profile_catalogue.validate_reference(reference)
        identifier = reference['connection_id']
        if identifier in seen:
            raise InputError('select each connection once, at one exact revision')
        seen.add(identifier)
    if len({(reference['space_id'], reference['executor']) for reference in refs}) != 1:
        raise InputError('select connections from the same catalogue and executor')


def _compose(state, references, *, retained=None):
    if retained is not None:
        retained_ref, retained_profile = retained
        references = [retained_ref, *references]
    _references(references)
    graph = dict(schema_version=2, name='Подключения расследования', **{key: [] for key in LINKS})
    members = []
    remaining = MAX_PROFILE_BYTES
    executor = socket.gethostname()
    for position, reference in enumerate(references):
        if reference['executor'] != executor:
            raise InputError('select connections saved on this executor')
        profile = retained_profile if retained is not None and position == 0 else profile_catalogue.resolve(state, reference)
        remaining -= len(fs.encode(profile))
        if remaining < 0:
            raise InputError('selected connection profiles exceed the byte limit')
        source = upgrade_profile(profile)
        connection_id = reference['connection_id']
        ids = {kind: {row['id']: _resource_id(connection_id, kind, row['id']) for row in source[kind]} for kind in LINKS}
        for kind, links in LINKS.items():
            for row in source[kind]:
                projected = dict(row, id=ids[kind][row['id']])
                for key, target in links.items():
                    value = row[key]
                    if isinstance(value, list):
                        projected[key] = [ids[target][identifier] for identifier in value]
                    elif value is not None:
                        projected[key] = ids[target][value]
                graph[kind].append(projected)
        members.append(dict(reference=reference, name=profile['name'],
                            bases=ids['bases'], sources=ids['sources']))
    if len(members) == 1:
        graph['name'] = members[0]['name']
    return validate(graph), members


def _require_expected(doc, expected_revision):
    if type(expected_revision) is not int or doc['revision'] != expected_revision:
        raise profiles.ProfileRevisionConflict('investigation changed; reload its current revision')
    if expected_revision >= 1000:
        raise InputError('investigation revision limit reached')


def _keep_current(case, request):
    if KEEP_CURRENT_PROFILE not in request:
        return None
    profile = case['profile_snapshot']
    if request[KEEP_CURRENT_PROFILE] is not True or profile is None or case.get('profile_connections'):
        raise InputError('select an existing investigation profile to keep alongside saved connections')
    catalogue = request['references'][0]
    profile_sha256 = case['profile_sha256']
    connection_id = fs.digest(dict(space_id=catalogue['space_id'], retained_profile_sha256=profile_sha256))[:32]
    reference = dict(space_id=catalogue['space_id'], executor=catalogue['executor'],
                     connection_id=connection_id, profile_revision=profile['revision'],
                     profile_sha256=profile_sha256)
    return reference, profile


def _selection(state, case, request):
    references = request['references']
    _references(references)
    retained = _keep_current(case, request)
    if retained is not None:
        retained_ref, profile = retained
        # A previous attempt may already have saved the same profile in the catalogue.
        additions = []
        for reference in references:
            if reference['connection_id'] != retained_ref['connection_id']:
                additions.append(reference)
            else:
                selected = profile_catalogue.resolve(state, reference)
                if upgrade_profile(dict(selected, revision=profile['revision'])) != upgrade_profile(profile):
                    raise InputError('choose either the current profile or the newer saved revision of this connection')
        references = additions
    graph, members = _compose(state, references, retained=retained)
    return graph, members, retained


def preview(state, request):
    if type(request) is not dict or set(request) not in (REQUEST_FIELDS, REQUEST_FIELDS | {KEEP_CURRENT_PROFILE}):
        raise InputError('provide the investigation, exact revision and saved connection references')
    identifier = request['investigation_id']
    case = investigations.read_for_display(state, identifier)
    _require_expected(case, request['expected_revision'])
    graph, members, _ = _selection(state, case, request)
    plan = dict(schema_version=1, **request, previous_profile_sha256=case['profile_sha256'],
                graph_sha256=fs.digest(graph))
    return dict(status='preview', plan=plan, plan_sha256=fs.digest(plan), connections=members,
                base_count=len(graph['bases']), connected=False)


def validate_case_record(doc):
    """Check the saved per-connection associations using the case's sealed snapshot."""
    if 'profile_connections' not in doc:
        raise InputError('saved investigation connection state is missing')
    record = doc['profile_connections']
    if record is None:
        return
    if (type(record) is not dict or set(record) != {'members', 'plan_sha256'}
            or not profile_catalogue.is_profile_hash(record['plan_sha256'])
            or type(record['members']) is not list or not 1 <= len(record['members']) <= MAX_BASES
            or doc['profile_snapshot'] is None):
        raise InputError('invalid investigation connection associations')
    members = record['members']
    references = []
    seen = {'bases': set(), 'sources': set()}
    profile = doc['profile_snapshot']
    for member in members:
        if type(member) is not dict or set(member) != {'reference', 'name', 'bases', 'sources'}:
            raise InputError('invalid investigation connection member')
        reference = member['reference']
        profile_catalogue.validate_reference(reference)
        references.append(reference)
        if type(member['name']) is not str or not 1 <= len(member['name']) <= 120:
            raise InputError('invalid saved connection name')
        for kind in seen:
            mapping = member[kind]
            if type(mapping) is not dict or len(mapping) > MAX_BASES or kind == 'bases' and not mapping:
                raise InputError('invalid per-connection resource mapping')
            for original, identifier in mapping.items():
                if (type(original) is not str or not 1 <= len(original) <= 80
                        or identifier != _resource_id(reference['connection_id'], kind, original)
                        or identifier in seen[kind]):
                    raise InputError('invalid or duplicate mapped source or infobase')
                seen[kind].add(identifier)
        associated = set(member['bases'].values())
        source_ids = set(member['sources'].values())
        for row in profile['sources']:
            if row['id'] in source_ids and not set(row['base_ids']) <= associated:
                raise InputError('source is associated with a different saved connection')
    _references(references)
    if any(seen[kind] != {row['id'] for row in profile[kind]} for kind in seen):
        raise InputError('saved connections do not cover the selected profile')


def _result(doc, *, replayed=False):
    return dict(status='applied', investigation_id=doc['investigation_id'], investigation_revision=doc['revision'],
                profile_revision=doc['profile_snapshot']['revision'], profile_sha256=doc['profile_sha256'],
                connections=doc['profile_connections']['members'], current_profile_updated=False,
                connected=False, replayed=replayed)


def _save_retained_profile(state, retained, member):
    reference, profile = retained
    scope, _ = profile_catalogue.inspect(state, 'new')
    if scope['space_id'] != reference['space_id']:
        raise profiles.ProfileRevisionConflict('connection catalogue changed; review the retained profile again')
    receipt = profile_catalogue.apply(state, profile,
        dict(catalogue=scope, profile_revision=0, profile_sha256=None), fs.digest(reference),
        new_connection_id=reference['connection_id'])
    member['reference'] = {key: receipt[key] for key in reference}


def _remap_observation(observation, member):
    if observation is None:
        return {}
    updated = deepcopy(observation)
    updated['sources'] = [member['sources'].get(source, source) for source in updated['sources']]
    for rule in updated.get('chart_thresholds', []):
        rule['source_id'] = member['sources'][rule['source_id']]
        rule['base_id'] = member['bases'][rule['base_id']]
    return {'observation_plan': updated}


def apply(state, plan, *, expected_sha256):
    if (type(plan) is not dict or set(plan) not in (PLAN_FIELDS, PLAN_FIELDS | {KEEP_CURRENT_PROFILE})
            or type(plan['schema_version']) is not int
            or plan['schema_version'] != 1 or fs.digest(plan) != expected_sha256
            or type(plan['expected_revision']) is not int or not 1 <= plan['expected_revision'] < 1000):
        raise InputError('use the exact reviewed investigation connection plan')
    identifier, revision = plan['investigation_id'], plan['expected_revision']
    with writer(state, identifier):
        case = investigations.read_for_display(state, identifier)
        if case['revision'] > revision:
            committed = investigations.read_for_display(state, identifier, revision=revision+1)
            record = committed.get('profile_connections')
            if record is not None and record['plan_sha256'] == expected_sha256:
                return _result(committed, replayed=True)
        _require_expected(case, revision)
        graph, members, retained = _selection(state, case, plan)
        if case['profile_sha256'] != plan['previous_profile_sha256'] or fs.digest(graph) != plan['graph_sha256']:
            raise InputError('the investigation profile or the composed graph changed; review setup again')
        patch = {}
        if retained is not None:
            patch = _remap_observation(case['observation_plan'], members[0])
            _save_retained_profile(state, retained, members[0])
        previous = case['profile_snapshot']
        saved = profiles.save_profile(state, graph, expected_revision=previous['revision'] if previous else 0,
                                      pinned_profile=previous, make_current=False)
        hashes = (case['profile_sha256'], investigations._digest(saved))
        revised = investigations._revise(state, identifier, dict(patch, profile_revision=saved['revision']),
            expected_revision=revision, expected_profile_hashes=hashes,
            profile_connections=dict(members=members, plan_sha256=expected_sha256))
        return _result(revised)
