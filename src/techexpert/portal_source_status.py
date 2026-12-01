"""Compact portal check results scoped to an exact saved profile revision."""
from . import operation_state as fs
from .profile_resources import effective_profile
from .profiles import validate_profile


def _receipt_path(state, profile_hash):
    return fs.safe(state / 'portal-source-checks' / (profile_hash + '.json'))


def read_for_hash(state, profile_hash):
    if not profile_hash:
        return []
    try:
        values = fs.read(_receipt_path(state, profile_hash), 256 * 1024)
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


def record(state, profile, checked_view, source_id, base_id, result):
    if not profile or _scope(effective_profile(profile), source_id) != _scope(validate_profile(checked_view), source_id):
        return False
    outcome = {key: result[key] for key in ('status', 'reason')
               if isinstance(result.get(key), str) and len(result[key]) <= 120}
    if not outcome:
        return False
    receipt = dict(outcome, source_id=source_id, base_id=base_id, checked_ui_at=fs.stamp(),
                   observation=bool(result.get('observation')))
    profile_hash = fs.digest(profile)
    target = _receipt_path(state, profile_hash)
    with fs.writer(fs.private(target.parent)):
        previous = read_for_hash(state, profile_hash)
        kept = [row for row in previous if (row['source_id'], row['base_id']) != (source_id, base_id)]
        fs.write(target, [*kept[-499:], receipt])
    return True
