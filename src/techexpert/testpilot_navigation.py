"""Exact form and table selections shared by the controller and Testpilot worker."""

import re

from .inputs import InputError


_NAME = r'[^\W\d]\w{0,99}'
_CATALOG = re.compile(rf'(?:Справочник|Catalog)\.{_NAME}')
_LIST_LINK = re.compile(
    rf'e1cib/list/(?:Документ|Справочник|РегистрСведений|Document|Catalog|InformationRegister)\.{_NAME}')
_FORM = re.compile(rf'(?:(?:Форма|Form)\.)?({_NAME})')
_SHA256 = re.compile(r'[a-f0-9]{64}')
SEARCH_BUILD = '8.3.27.2074'
SEARCH_TEXT_LIMIT = 160
SEARCH_MODES = {'prefix': 'По началу строки', 'contains': 'По части строки'}
_SEARCH_ACTIONS = {f'Advanced list search: {mode}': mode for mode in SEARCH_MODES}


def _form_component(form, metadata):
    prefix = metadata + '.'
    if isinstance(form, str) and len(form) <= 300 and form.startswith(prefix):
        match = _FORM.fullmatch(form[len(prefix):])
        if match:
            return match[1]
    raise InputError('ready form must be an exact form of the selected metadata object')


def _search(ready_form, selection):
    if not isinstance(ready_form, str) or len(ready_form) > 300:
        raise InputError('invalid advanced-search list form')
    metadata = '.'.join(ready_form.split('.')[:2])
    if not _CATALOG.fullmatch(metadata):
        raise InputError('advanced search requires an active catalogue list')
    _form_component(ready_form, metadata)
    fields = {'table', 'column', 'command', 'field', 'mode'}
    if type(selection) is not dict or set(selection) not in (fields | {'text'}, fields | {'current_prefix'}):
        raise InputError('select exact search controls and either a search string or a current-row prefix')
    if any(not isinstance(selection[k], str) or not re.fullmatch(_NAME, selection[k])
           for k in ('table', 'column', 'command')):
        raise InputError('search table, column and command must be exact Testpilot names')
    if not selection['command'].startswith(selection['table']):
        raise InputError('the advanced-search command must belong to the selected table')
    field = selection['field']
    if (not isinstance(field, str) or not 1 <= len(field) <= 120 or field != field.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 or 0xd800 <= ord(ch) <= 0xdfff for ch in field)):
        raise InputError('the displayed search field must be bounded text')
    if selection['mode'] not in ('prefix', 'contains'):
        raise InputError('only prefix and substring list searches are supported')
    if 'text' in selection:
        text = selection['text']
        if (not isinstance(text, str) or not 1 <= len(text) <= SEARCH_TEXT_LIMIT or not text.strip()
                or any(ord(ch) < 32 or ord(ch) == 127 or 0xd800 <= ord(ch) <= 0xdfff for ch in text)):
            raise InputError('the search string must be bounded nonempty text')
    elif type(selection['current_prefix']) is not int or not 1 <= selection['current_prefix'] <= SEARCH_TEXT_LIMIT:
        raise InputError('current-row prefix length is out of bounds')
    return dict(advanced_search=dict(selection), ready_form=ready_form)


def normalize(navigation):
    if type(navigation) is not dict:
        raise InputError('exact TestClient navigation selection required')
    if set(navigation) == {'link', 'ready_form'}:
        link = navigation['link']
        if not isinstance(link, str) or not _LIST_LINK.fullmatch(link):
            raise InputError('only a single local infobase list link can be used here')
        _form_component(navigation['ready_form'], link.removeprefix('e1cib/list/'))
        return dict(navigation)
    if set(navigation) == {'advanced_search', 'ready_form'}:
        return _search(navigation['ready_form'], navigation['advanced_search'])
    if set(navigation) != {'current_row', 'ready_form'}:
        raise InputError('choose one list link, current row or advanced search with its exact ready form')
    row = navigation['current_row']
    if type(row) is not dict or set(row) != {'list_form', 'table', 'column'}:
        raise InputError('exact catalogue list form, table and column required')
    list_form = row['list_form']
    if not isinstance(list_form, str) or len(list_form) > 300:
        raise InputError('invalid catalogue list form')
    metadata = '.'.join(list_form.split('.')[:2])
    if not _CATALOG.fullmatch(metadata):
        raise InputError('opening the current row requires a catalogue list')
    if _form_component(list_form, metadata) == _form_component(navigation['ready_form'], metadata):
        raise InputError('the item form must differ from the initial list form')
    if any(not isinstance(row[key], str) or not re.fullmatch(_NAME, row[key]) for key in ('table', 'column')):
        raise InputError('table and column must be exact Testpilot element names')
    return dict(current_row=dict(row), ready_form=navigation['ready_form'])


def normalize_list_cell(selection):
    required = {'list_form', 'table', 'row_column', 'row_sha256', 'value_column'}
    if type(selection) is not dict or not required <= set(selection) <= required | {'expected_value_sha256'}:
        raise InputError('exact TestClient list, current row and value column required')
    form = selection['list_form']
    if not isinstance(form, str) or not 1 <= len(form) <= 300:
        raise InputError('invalid selected list form')
    metadata = '.'.join(form.split('.')[:2])
    if not _LIST_LINK.fullmatch('e1cib/list/' + metadata):
        raise InputError('select a local document, catalogue or information register list form')
    _form_component(form, metadata)
    for field in ('table', 'row_column', 'value_column'):
        if not isinstance(selection[field], str) or not re.fullmatch(_NAME, selection[field]):
            raise InputError('list table and columns must have exact Testpilot names')
    for field in ('row_sha256', 'expected_value_sha256'):
        if field in selection and (not isinstance(selection[field], str) or not _SHA256.fullmatch(selection[field])):
            raise InputError('expected list row and cell values require exact UTF-8 SHA-256 digests')
    return dict(selection)


def operation_reader(settings):
    if 'list_cell' in settings:
        return 4
    if settings.get('form_inventory'):
        return 3
    navigation = settings.get('navigation', {})
    if 'advanced_search' in navigation:
        return 5
    if ('platform_build' in settings or 'current_row' in navigation
        or navigation.get('ready_form', '').count('.') > 2):
        return 2
    return 1


def describe_recorded_action(action, before):
    """Recognize the worker's exact navigation label against the selected forms."""
    label = action['label']
    criterion = action['ready_criterion']
    source_form = (before or {}).get('form_name')
    mode = _SEARCH_ACTIONS.get(label)
    if mode and source_form == criterion:
        metadata = '.'.join(criterion.split('.')[:2])
        if _CATALOG.fullmatch(metadata):
            try:
                _form_component(criterion, metadata)
            except InputError:
                return None
            return dict(navigation_kind='search',
                        display_title=f'Поиск · {metadata.split(".", 1)[1]} · {SEARCH_MODES[mode].lower()}')
    if _LIST_LINK.fullmatch(label):
        metadata = label.removeprefix('e1cib/list/')
        kind = 'list'
    else:
        if not source_form:
            return None
        prefix = f'Open current row in {source_form}, table '
        if not label.startswith(prefix) or not re.fullmatch(_NAME, label[len(prefix):]):
            return None
        metadata = '.'.join(source_form.split('.')[:2])
        if not _CATALOG.fullmatch(metadata):
            return None
        kind = 'card'
    try:
        target = _form_component(criterion, metadata)
        if kind == 'card' and _form_component(source_form, metadata) == target:
            return None
    except InputError:
        return None
    subject = metadata.split('.', 1)[1]
    description = 'Открытие списка' if kind == 'list' else 'Открытие карточки'
    return dict(navigation_kind=kind, display_title=f'{description} · {subject}')


def action_label(navigation):
    if 'link' in navigation:
        return navigation['link']
    if 'advanced_search' in navigation:
        return f'Advanced list search: {navigation["advanced_search"]["mode"]}'
    row = navigation['current_row']
    return f'Open current row in {row["list_form"]}, table {row["table"]}'
