"""Exact navigation selections shared by the controller and Testpilot worker."""

import re

from .inputs import InputError


_NAME = r'[^\W\d]\w{0,99}'
_CATALOG = re.compile(rf'(?:Справочник|Catalog)\.{_NAME}')
_LIST_LINK = re.compile(
    rf'e1cib/list/(?:Документ|Справочник|РегистрСведений|Document|Catalog|InformationRegister)\.{_NAME}')
_FORM = re.compile(rf'(?:(?:Форма|Form)\.)?({_NAME})')


def _form_component(form, metadata):
    prefix = metadata + '.'
    if isinstance(form, str) and len(form) <= 300 and form.startswith(prefix):
        match = _FORM.fullmatch(form[len(prefix):])
        if match:
            return match[1]
    raise InputError('ready form must be an exact form of the selected metadata object')


def normalize(navigation):
    if type(navigation) is not dict:
        raise InputError('exact TestClient navigation selection required')
    if set(navigation) == {'link', 'ready_form'}:
        link = navigation['link']
        if not isinstance(link, str) or not _LIST_LINK.fullmatch(link):
            raise InputError('only a single local infobase list link can be used here')
        _form_component(navigation['ready_form'], link.removeprefix('e1cib/list/'))
        return dict(navigation)
    if set(navigation) != {'current_row', 'ready_form'}:
        raise InputError('choose one list link or one current row, with its exact ready form')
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


def operation_reader(settings):
    if settings.get('form_inventory'):
        return 3
    navigation = settings.get('navigation', {})
    if ('platform_build' in settings or 'current_row' in navigation
        or navigation.get('ready_form', '').count('.') > 2):
        return 2
    return 1


def action_label(navigation):
    if 'link' in navigation:
        return navigation['link']
    row = navigation['current_row']
    return f'Open current row in {row["list_form"]}, table {row["table"]}'
