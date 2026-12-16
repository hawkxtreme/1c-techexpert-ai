"""Configuration and revision-bound saves for setup without a browser."""

from . import investigations, operation_state as fs, profile_catalogue, profiles
from .inputs import InputError
from .investigation_retention import require_available, writer
from .profile_resources import editor_context, effective_profile, prepare_editor_profile


_SELECTION = {'state_dir', 'investigation_id', 'investigation_revision', 'profile_revision', 'profile_sha256'}
_PLAN = {'schema_version', 'selection', 'scope', 'profile'}
_LINK_ERRORS = (OSError, ValueError, KeyError, TypeError, RecursionError)


def _selection(state, investigation_id, connection_id=None):
    if connection_id is not None:
        if investigation_id is not None:
            raise InputError('edit the named connection before binding it to an investigation')
        catalogue, before = profile_catalogue.inspect(state, connection_id)
        identity = dict(state_dir=str(state), investigation_id=None, investigation_revision=None,
                        profile_revision=before['revision'] if before else 0,
                        profile_sha256=fs.digest(before) if before else None, catalogue=catalogue)
        return identity, None, before, 'catalogue_edit' if before else 'catalogue_new'
    current = profiles.load_profile(state)
    if investigation_id is None:
        context, before = None, current
        scope = 'current_only'
    else:
        require_available(state, investigation_id)
        context = investigations.read_for_display(state, investigation_id)
        before = context['profile_snapshot']
        scope = 'investigation_and_current' if before == current else 'investigation_only'
        if context.get('profile_connections'):
            scope = 'named_connections'
    identity = dict(state_dir=str(state), investigation_id=investigation_id,
                    investigation_revision=context['revision'] if context else None,
                    profile_revision=before['revision'] if before else 0,
                    profile_sha256=fs.digest(before) if before else None)
    return identity, context, before, scope


def inspect(state, investigation_id=None, *, connection_id=None):
    selection, _, before, scope = _selection(fs.safe(state), investigation_id, connection_id)
    return dict(selection=selection, scope=scope,
                editor=editor_context(before) if before and scope != 'named_connections' else None, connected=False)


def _require_selection(state, expected):
    catalogue = expected.get('catalogue')
    actual, context, before, scope = _selection(state, expected['investigation_id'],
                                                catalogue['connection_id'] if catalogue else None)
    if actual != expected:
        raise profiles.ProfileRevisionConflict('profile or investigation revision changed; reload the setup selection')
    return context, before, scope


def _validate_selection(state, selection):
    if type(selection) is not dict or set(selection) not in (_SELECTION, _SELECTION | {'catalogue'}):
        raise InputError('use the exact selection returned by profile-setup inspect')
    if 'catalogue' in selection:
        catalogue = selection['catalogue']
        if (type(catalogue) is not dict or set(catalogue) != {'space_id', 'catalogue_revision', 'connection_id'}
                or not isinstance(catalogue['connection_id'], str)
                or type(catalogue['catalogue_revision']) is not int or catalogue['catalogue_revision'] < 0
                or (catalogue['space_id'] is not None and not isinstance(catalogue['space_id'], str))
                or selection['investigation_id'] is not None or selection['investigation_revision'] is not None):
            raise InputError('use the exact selection for a named connection')
    if selection['state_dir'] != str(state):
        raise InputError('the reviewed setup targets a different service state directory')
    identifier = selection['investigation_id']
    if identifier is not None and type(identifier) is not str:
        raise InputError('invalid setup investigation identifier')
    if type(selection['profile_revision']) is not int:
        raise InputError('invalid selected profile revision')
    if identifier is not None and type(selection['investigation_revision']) is not int:
        raise InputError('invalid selected investigation revision')


def require_current_selection(state, selection):
    state = fs.safe(state)
    _validate_selection(state, selection)
    _require_selection(state, selection)


def preview(state, request):
    state = fs.safe(state)
    if type(request) is not dict or set(request) != {'selection', 'edit'}:
        raise InputError('provide the inspected selection and profile editor changes')
    selection = request['selection']
    _validate_selection(state, selection)
    _, before, scope = _require_selection(state, selection)
    if scope == 'named_connections':
        raise InputError('edit each named connection in the catalogue and bind the saved revisions again')
    prepared = prepare_editor_profile(before, request['edit'])
    profile = prepared['profile']
    plan = dict(schema_version=1, selection=selection, scope=scope, profile=profile)
    return dict(status='preview', plan=plan, plan_sha256=fs.digest(plan), saved=False,
                impact=prepared['impact'], invalidated_claims=prepared['invalidated_claims'],
                matches=prepared['matches'], source_suggestions=prepared['source_suggestions'],
                preflight=profiles.check_profile(profile))


def _result(saved, *, identifier=None, revision=None, current_updated=False, status='applied'):
    return dict(status=status, investigation_id=identifier, investigation_revision=revision,
                profile_revision=saved['revision'], profile_sha256=fs.digest(saved),
                current_profile_updated=current_updated, connected=False)


def _save_investigation(state, plan, selection):
    identifier = selection['investigation_id']
    with writer(state, identifier):
        context, before, scope = _require_selection(state, selection)
        if scope == 'named_connections':
            raise InputError('edit each named connection in the catalogue and bind the saved revisions again')
        if scope != plan['scope']:
            raise InputError('default environment changed; review the setup scope again')
        if context['revision'] >= 1000:
            raise InputError('investigation revision limit reached; retain history and start a linked investigation')
        saved = profiles.save_profile(state, plan['profile'], expected_revision=selection['profile_revision'],
                                      pinned_profile=before, make_current=False)
        number = saved['revision']
        hashes = context['profile_sha256'], investigations._digest(saved)
        try:
            revised = investigations._revise(state, identifier, {'profile_revision': number},
                expected_revision=context['revision'], expected_profile_hashes=hashes)
        except _LINK_ERRORS:
            try:
                observed = investigations.read_for_display(state, identifier)
            except _LINK_ERRORS:
                return _result(saved, identifier=identifier, status='saved_link_unverified')
            if observed['revision'] == context['revision']:
                return _result(saved, identifier=identifier, status='saved_not_linked')
            if observed['revision'] != context['revision'] + 1 or observed['profile_sha256'] != hashes[1]:
                return _result(saved, identifier=identifier, status='saved_link_unverified')
            revised = observed

        updated = False
        if scope == 'investigation_and_current':
            try:
                updated = profiles.promote_saved_profile(state, saved, previous=before)
            except (OSError, InputError):
                updated = None
        return _result(saved, identifier=identifier, revision=revised['revision'], current_updated=updated)


def _verify_plan(state, plan, expected_sha256):
    if type(plan) is not dict or set(plan) != _PLAN or type(plan['schema_version']) is not int or plan['schema_version'] != 1:
        raise InputError('invalid profile setup plan')
    if fs.digest(plan) != expected_sha256:
        raise InputError('profile setup plan changed; review the preview again')
    selection = plan['selection']
    _validate_selection(state, selection)
    return selection


def check(state, plan, *, expected_sha256, source_id, base_id=None, query=None, window=None,
          previous=None):
    """Observe one source from the reviewed preview without saving it."""
    from .setup_profile import check_source, journal_chat_choices

    state = fs.safe(state)
    selection = _verify_plan(state, plan, expected_sha256)
    context, before, scope = _require_selection(state, selection)
    if scope != plan['scope']:
        raise InputError('profile setup scope differs from the review')
    profile = profiles.validate_profile(plan['profile'])
    result = check_source(state, profile, source_id, base_id=base_id, query=query, window=window, previous=previous)
    if choice := result.get('journal_choice'):
        investigation = (context['investigation_id'], context['revision']) if context else None
        result['journal_choice'] = journal_chat_choices(state, before, effective_profile(profile), source_id, choice,
                                                        reference=selection.get('catalogue'), investigation=investigation)
    return dict(result, source_id=source_id, base_id=base_id, saved=False)


def apply(state, plan, *, expected_sha256):
    state = fs.safe(state)
    selection = _verify_plan(state, plan, expected_sha256)
    if 'catalogue' in selection:
        wanted = 'catalogue_new' if selection['catalogue']['connection_id'] == 'new' else 'catalogue_edit'
        if plan['scope'] != wanted:
            raise InputError('profile setup scope differs from the review')
        return profile_catalogue.apply(state, plan['profile'], selection, expected_sha256)
    if selection['investigation_id'] is not None:
        return _save_investigation(state, plan, selection)
    _, _, scope = _require_selection(state, selection)
    if scope != plan['scope']:
        raise InputError('profile setup scope differs from the review')
    saved = profiles.save_profile(state, plan['profile'], expected_revision=selection['profile_revision'])
    return _result(saved, current_updated=True)
