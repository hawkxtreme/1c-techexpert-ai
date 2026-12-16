"""Select the per-user default for new sessions without changing saved investigations."""

from datetime import datetime
import os
from pathlib import Path
import re
import stat
from uuid import uuid4

from . import operation_state as fs
from .inputs import InputError
from .storage import default_state_dir


MAX_SELECTION_BYTES = 8192


class StateLocationError(InputError):
    def __init__(self, reason, message):
        super().__init__(message)
        self.reason = reason

    def response(self):
        return dict(status='invalid_input', stop_reason=self.reason, message=str(self))


def _settings(default):
    return default.with_name('1c-techexpert-ai-settings') / 'state-location.json'


def _absolute(directory):
    path = Path(directory)
    text = str(path)
    text.encode('utf-8')
    if (not path.is_absolute() or '..' in path.parts or text.startswith('\\\\')
            or any(ord(char) < 32 for char in text)):
        raise InputError('Select an absolute local directory for service state.')
    return path


def _load(default):
    try:
        path = fs.safe(_settings(default))
        try:
            info = path.lstat()
        except FileNotFoundError:
            return dict(schema_version=1, revision=0, state_dir=str(default), source='platform_default')
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise InputError('invalid state location file')
        saved = fs.read(path, MAX_SELECTION_BYTES)
        if (type(saved) is not dict or set(saved) != {'schema_version', 'revision', 'state_dir'}
                or type(saved['schema_version']) is not int or saved['schema_version'] != 1
                or type(saved['revision']) is not int or saved['revision'] < 1
                or type(saved['state_dir']) is not str):
            raise InputError('invalid state location properties')
        directory = _absolute(saved['state_dir'])
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise StateLocationError('state_location_invalid',
                                 'Check the saved service state selection. Use --state-dir for the intended investigation.') from exc
    return dict(saved, state_dir=str(directory), source='selected')


def load():
    return _load(default_state_dir().absolute())


def for_process():
    """Resolve the current executor's directory without saving a selection."""
    override = os.environ.get('TECHEXPERT_STATE_DIR')
    if override is None:
        return Path(load()['state_dir'])
    try:
        return _absolute(override)
    except ValueError as error:
        raise StateLocationError('state_location_invalid',
                                 'Set TECHEXPERT_STATE_DIR to an absolute local directory.') from error


def save(directory, *, expected_revision):
    return _save(directory, expected_revision)


def _save(directory, expected_revision, prepare=None):
    if type(expected_revision) is not int or expected_revision < 0:
        raise InputError('Read state-location and pass its revision with --expected-revision.')
    default = default_state_dir().absolute()

    def require_current():
        if _load(default)['revision'] != expected_revision:
            raise StateLocationError('state_location_changed',
                                     'Service state selection changed. Read state-location before saving.')

    # Check the displayed selection before touching its settings folder.
    require_current()
    destination = fs.safe(_absolute(directory))
    fs.require_free_space(destination)
    value = dict(schema_version=1, revision=expected_revision + 1, state_dir=str(destination))
    if len(fs.encode(value)) > MAX_SELECTION_BYTES:
        raise InputError('The selected service state path exceeds the settings size limit.')
    path = _settings(default)
    folder = fs.private(path.parent)
    with fs.writer(folder):
        require_current()
        if prepare is not None:
            prepare()
        fs.write(path, value)
    return dict(value, source='selected')


def _workspace_root():
    return _settings(default_state_dir().absolute()).parent / 'workspaces'


def _workspace_origin(state_dir, *, parent=None):
    directory = Path(state_dir)
    if (directory.name != 'state' or directory.parent.parent != _workspace_root()
            or re.fullmatch(r'[0-9a-f]{32}', directory.parent.name) is None):
        return None
    try:
        value = fs.read(directory.parent / 'origin.json', MAX_SELECTION_BYTES)
        if (type(value) is not dict or set(value) != {'schema_version', 'id', 'created_at', 'previous'}
                or type(value['schema_version']) is not int or value['schema_version'] != 1
                or value['id'] != directory.parent.name or type(value['previous']) is not str
                or datetime.fromisoformat(value['created_at']).utcoffset() is None):
            raise ValueError('invalid workspace origin')
        previous = _absolute(value['previous'])
        if parent is not None and previous != parent:
            return None
        if fs.safe(previous) == directory:
            raise ValueError('invalid workspace origin')
    except (OSError, ValueError, TypeError, RecursionError) as error:
        raise StateLocationError('workspace_origin_invalid', 'Проверьте сохранённую ссылку на предыдущее рабочее место.') from error
    return value


def _saved_workspace(directory, parent):
    # The menu reads only local origin metadata, never a sibling's databases or investigations.
    info = fs.safe(directory).lstat()
    if not stat.S_ISDIR(info.st_mode):
        return None
    origin = _workspace_origin(directory, parent=parent)
    if origin is None:
        return None
    key = fs.digest([origin, info.st_dev, info.st_ino])
    return dict(key=key, created_at=origin['created_at'])


def _saved_workspaces(parent):
    try:
        children = list(fs.safe(_workspace_root()).iterdir())
    except FileNotFoundError:
        return
    for child in children:
        if not re.fullmatch(r'[0-9a-f]{32}', child.name):
            continue
        directory = child / 'state'
        try:
            item = _saved_workspace(directory, parent)
        except (ValueError, OSError):
            # One missing or malformed child must not prevent returning to other workspaces.
            continue
        if item is not None:
            yield directory, item


def workspace_status(state_dir, *, include_saved=True):
    current = load()
    if 'TECHEXPERT_STATE_DIR' in os.environ or Path(current['state_dir']) != Path(state_dir):
        return dict(available=False)
    origin = _workspace_origin(state_dir)
    result = dict(available=True, revision=current['revision'], can_return=origin is not None,
                  created_at=origin['created_at'] if origin else None)
    if include_saved:
        result['saved'] = sorted((item for _, item in _saved_workspaces(Path(state_dir))),
                                 key=lambda item: (item['created_at'], item['key']), reverse=True)
    return result


def switch_workspace(state_dir, action, *, expected_revision, key=None):
    status = workspace_status(state_dir, include_saved=False)
    if (not status['available'] or type(expected_revision) is not int or expected_revision != status['revision']):
        raise StateLocationError('state_location_changed', 'Рабочее место изменилось. Откройте настройки заново.')
    if action == 'open':
        if type(key) is not str or re.fullmatch('[0-9a-f]{64}', key) is None:
            raise InputError('Выберите рабочее место из списка.')
        parent = Path(state_dir)
        message = 'Рабочее место изменилось или недоступно. Откройте список заново.'
        match = next(((p, row) for p, row in _saved_workspaces(parent) if row['key'] == key), None)
        if match is None:
            raise StateLocationError('workspace_unavailable', message)
        selected, shown = match

        def verify():
            try:
                if _saved_workspace(selected, parent) == shown:
                    return
            except (ValueError, OSError):
                pass
            raise StateLocationError('workspace_unavailable', message)

        return _save(selected, expected_revision, verify)
    if key is not None:
        raise InputError('Ключ рабочего места нужен только при открытии из списка.')
    if action == 'previous' and status['can_return']:
        previous = _workspace_origin(state_dir)['previous']
        return save(previous, expected_revision=expected_revision)
    if action != 'new':
        raise InputError('Для этого рабочего места нет сохранённого возврата.')
    identifier = uuid4().hex
    directory = _workspace_root() / identifier
    origin = dict(schema_version=1, id=identifier, created_at=fs.stamp(), previous=str(_absolute(state_dir)))

    if len(fs.encode(origin)) > MAX_SELECTION_BYTES:
        raise InputError('Путь прежнего рабочего места слишком длинный для сохранения возврата.')

    def prepare():
        fs.private(directory.parent)
        fs.safe(directory).mkdir()
        fs.private(directory)
        fs.write(directory / 'origin.json', origin)
        fs.private(directory / 'state')

    return _save(directory / 'state', expected_revision, prepare)
