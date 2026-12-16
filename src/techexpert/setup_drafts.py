"""Private, revision-bound checkpoints of unfinished browser setup."""

from pathlib import Path
import re
from uuid import uuid4

from . import operation_state as fs
from .inputs import InputError
from .profiles import SOURCE_TYPES


ROOT = Path('setup-drafts') / 'gui'
MAX_BYTES = 2 * 1024**2
FORMAT_VERSION = 1
_ID = re.compile(r'[a-f0-9]{32}')
_SECRET = re.compile(r'(?:pwd|password|token|secret|authorization)\s*[=:]|://[^/]*@', re.I)
_BLOCKED_KEYS = {'pwd', 'password', 'token', 'secret', 'authorization', 'access_token',
                 '__proto__', 'prototype', 'constructor'}
_MAPS = {'connection_edits', 'connection_bindings', 'base_registrations', 'discovery_resources',
         'journal_drafts', 'prior_base_labels'}
_INPUTS = {'starter-path', 'ras-endpoint', 'rac-executable', 'rac-container',
           'manual-name', 'manual-mode', 'manual-connection'}
_MODES = {'file', 'server', 'unknown'}


class DraftConflict(InputError):
    """The selected setup or draft changed after it was displayed."""


def _scope(state, investigation_id):
    if investigation_id is not None and (not isinstance(investigation_id, str) or not _ID.fullmatch(investigation_id)):
        raise InputError('Недопустимое расследование для черновика.')
    return fs.safe(Path(state) / ROOT / (investigation_id or 'environment'))


def _plain(value, depth=0):
    if depth > 12:
        raise InputError('Настройки черновика слишком сложны.')
    if isinstance(value, str):
        if len(value) > 4096 or _SECRET.search(value) or any(ord(ch) < 32 for ch in value):
            raise InputError('В черновике допустимы только поля настроек без учётных данных.')
    elif isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str) or key.casefold() in _BLOCKED_KEYS:
                raise InputError('Недопустимое поле черновика.')
            _plain(key, depth + 1)
            _plain(child, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _plain(item, depth + 1)
    elif value is not None and type(value) not in (int, float, bool):
        raise InputError('Недопустимое значение черновика.')


def _form(value):
    if (not isinstance(value, dict) or set(value) != {'step', 'view', 'selected_base_ids', 'editor_profile', 'inputs', *_MAPS}
        or value['step'] not in ('bases', 'sources', 'review')
        or any(not isinstance(value[key], dict) for key in (*_MAPS, 'inputs'))
        or set(value['inputs']) != _INPUTS or any(not isinstance(item, str) for item in value['inputs'].values())):
        raise InputError('Недопустимый состав черновика мастера.')
    _plain(value)
    resources = value['discovery_resources']
    if (value['inputs']['manual-mode'] not in _MODES or set(resources) != {'nodes', 'clusters', 'connections'}
        or any(not isinstance(rows, list) or len(rows) > 200 for rows in resources.values())):
        raise InputError('Недопустимые параметры обнаружения в черновике.')
    view = value['view']
    if (not isinstance(view, dict) or set(view) != {'schema_version', 'name', 'bases', 'sources'}
        or type(view['schema_version']) is not int or view['schema_version'] != 1 or not isinstance(view['name'], str)
        or any(not isinstance(view[key], list) or len(view[key]) > 100 for key in ('bases', 'sources'))):
        raise InputError('Недопустимый список баз или источников черновика.')
    for base in view['bases']:
        if (not isinstance(base, dict) or set(base) != {'id', 'name', 'mode', 'connection'}
            or any(not isinstance(item, str) for item in base.values()) or base['mode'] not in _MODES):
            raise InputError('Недопустимая запись базы в черновике.')
    base_ids = {base['id'] for base in view['bases']}
    ids = value['selected_base_ids']
    if (len(base_ids) != len(view['bases']) or not isinstance(ids, list)
        or any(not isinstance(identifier, str) or identifier not in base_ids for identifier in ids)
        or len(set(ids)) != len(ids) or value['step'] != 'bases' and not ids):
        raise InputError('Недопустимый выбор баз в черновике.')
    for source in view['sources']:
        if (not isinstance(source, dict) or not {'id', 'type', 'path', 'host', 'base_ids', 'settings'} <= set(source)
            or set(source) - {'id', 'type', 'path', 'host', 'base_ids', 'settings', 'status'}
            or any(not isinstance(source[key], str) for key in ('id', 'type', 'path', 'host'))
            or source['type'] not in SOURCE_TYPES or not isinstance(source['settings'], dict)
            or not isinstance(source['base_ids'], list) or any(not isinstance(item, str) for item in source['base_ids'])):
            raise InputError('Недопустимая запись источника в черновике.')
    if value['editor_profile'] is not None:
        from .profile_resources import validate

        validate(value['editor_profile'])
    return value


def read_latest(folder, *, read=fs.read):
    try:
        pointer = read(folder / 'latest.json', 1024)
    except FileNotFoundError:
        return None
    if (not isinstance(pointer, dict) or set(pointer) != {'draft_id', 'sha256'}
        or not isinstance(pointer['draft_id'], str) or not _ID.fullmatch(pointer['draft_id'])):
        raise InputError('Не удалось проверить указатель черновика.')
    draft_id = pointer['draft_id']
    document = read(folder / (draft_id + '.json'), MAX_BYTES)
    if (not isinstance(document, dict) or set(document) != {'schema_version', 'draft_id', 'baseline', 'form'}
        or type(document['schema_version']) is not int or document['schema_version'] != FORMAT_VERSION
        or document['draft_id'] != draft_id or fs.digest(document) != pointer['sha256']):
        raise InputError('Не удалось проверить сохранённый черновик.')
    return document


def state_for_editor(state, investigation_id, baseline):
    document = read_latest(_scope(state, investigation_id))
    if document is None:
        return dict(status='empty')
    if document['baseline'] != baseline:
        return dict(status='stale')
    return dict(status='available', draft_id=document['draft_id'])


def save(state, investigation_id, baseline, form):
    draft_id = uuid4().hex
    document = dict(schema_version=FORMAT_VERSION, draft_id=draft_id, baseline=baseline, form=_form(form))
    if len(fs.encode(document)) > MAX_BYTES:
        raise InputError('Черновик слишком большой. Уменьшите объём настроек.')
    target = _scope(state, investigation_id)
    fs.require_free_space(target)
    folder = fs.private(target)
    with fs.writer(folder):
        fs.write(folder / (draft_id + '.json'), document)
        fs.write(folder / 'latest.json', dict(draft_id=draft_id, sha256=fs.digest(document)))
    return dict(status='available', draft_id=draft_id)


def resume(state, investigation_id, baseline, draft_id):
    document = read_latest(_scope(state, investigation_id))
    if document is None or document['baseline'] != baseline or document['draft_id'] != draft_id:
        raise DraftConflict('Черновик или ревизия настроек изменились. Повторите init в текущем чате.')
    return dict(status='available', draft_id=draft_id, form=_form(document['form']))
