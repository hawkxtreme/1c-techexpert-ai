"""Internal subprocess projection using the separately installed vendor Python API."""
from datetime import datetime,timezone
from hashlib import sha256
from importlib import metadata
import json
import os
from pathlib import Path
import sys
import time

if __name__=='__main__':
    # Isolated Python does not add this shipped script's checkout to sys.path.
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]))
from src.techexpert.client_endpoint import BUILD,verify_connection
from src.techexpert.client_episode import MAX_FORMS,empty_form_observation
from src.techexpert.inputs import InputError
from src.techexpert.testpilot_capture import normalize,unavailable_list_cell
from src.techexpert.testpilot_navigation import SEARCH_MODES,action_label,normalize as normalize_navigation


DRIVER='1.9.2'
READY_READS=4
MAX_WINDOWS=16
MAX_WINDOW_CHILDREN=128


def stamp():
    return datetime.now(timezone.utc).isoformat()


def emit(stage,episode,cell=None):
    frame=dict(stage=stage,episode=episode)
    if cell is not None:
        frame['list_cell']=cell
    data=(json.dumps(frame,ensure_ascii=False,allow_nan=False)+'\n').encode('utf-8')
    if len(data)>128*1024:
        raise ValueError('worker projection exceeds line budget')
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def _text(value,maximum):
    if (type(value) is str and value.strip() and len(value)<=maximum and
        not any(ord(ch)<32 or ord(ch)==127 or 0xd800<=ord(ch)<=0xdfff for ch in value)):
        return value
    return None


def _active_form(read, window):
    if not window or window.get('ok') is not True:
        return {}
    key=_text(window.get('key'),2000)
    children=read('get_child_objects',key=key) if key else None
    objects=children.get('children') if children and children.get('ok') is True else None
    if isinstance(objects,list):
        forms=[item for item in objects if isinstance(item,dict) and _text(item.get('form_name'),300)]
        if len(forms)==1:
            return forms[0]
    # The window may return its own form name without exposing an element address.
    # That is useful for readiness, while locating a table still needs the form key.
    return {field:window.get(field) for field in ('form_name','title')}


def _list_table(read, form_key, name):
    found=read('find_objects',name=name,cls='Table',root_key=form_key,limit=2)
    objects=found.get('objects') if found and found.get('ok') is True else None
    if not isinstance(objects,list) or len(objects)!=1 or found.get('has_more'):
        return None
    table=objects[0]
    key=_text(table.get('key'),2000) if isinstance(table,dict) else None
    handle=_text(table.get('handle'),120) if isinstance(table,dict) else None
    if (not key or not key.startswith(form_key+'.') or not handle
        or table.get('class')!='Table' or table.get('name')!=name):
        return None
    return dict(key=key,handle=handle)


def _row_target(read, form, selection):
    form_key=_text(form.get('key'),2000)
    if not form_key or form.get('form_name')!=selection['list_form']:
        return None,'selected_list_form_unavailable'
    target=_list_table(read,form_key,selection['table'])
    if target is None:
        return None,'selected_list_table_unavailable'
    visibility=read('is_visible',**target)
    if not visibility or visibility.get('ok') is not True or visibility.get('visible') is not True:
        return None,'selected_list_table_hidden_or_unverified'
    return target,None


def _cell(read, target, column):
    result=read('get_cell_text',column=column,**target)
    return _text(result.get('text'),4096) if result and result.get('ok') is True else None


def _opened_windows(read):
    reply=read('get_child_objects',scope='application')
    windows=reply.get('children') if reply and reply.get('ok') is True and reply.get('parent') is None else None
    if not isinstance(windows,list):
        return None,False
    keys=[]
    complete=len(windows)<=MAX_WINDOWS
    for row in windows[:MAX_WINDOWS]:
        key=_text(row.get('key'),2000) if isinstance(row,dict) else None
        if key and key not in keys:
            keys.append(key)
        else:
            complete=False
    return keys,complete


def _managed_forms(read):
    windows,complete=_opened_windows(read)
    if windows is None:
        return None,False
    names={}
    for key in windows:
        reply=read('get_child_objects',key=key)
        children=reply.get('children') if reply and reply.get('ok') is True and reply.get('parent')==key else None
        if not isinstance(children,list):
            complete=False
            continue
        complete=complete and len(children)<=MAX_WINDOW_CHILDREN
        for child in children[:MAX_WINDOW_CHILDREN]:
            if not isinstance(child,dict):
                complete=False
                continue
            if child.get('class')!='ManagedForm':
                continue
            address=_text(child.get('key'),2000)
            name=_text(child.get('form_name'),300)
            if (not address or not address.startswith(key+'.') or not name
                or address in names or len(names)==MAX_FORMS):
                complete=False
                continue
            names[address]=name
    if complete:
        confirmed,valid=_opened_windows(read)
        complete=valid and set(windows)==set(confirmed)
    return names,complete


def _form_inventory(names,complete):
    if names is None:
        return empty_form_observation(stamp())
    items=[dict(slot=f'f{index}',form_name=names[address])
           for index,address in enumerate(sorted(names),1)]
    return dict(baseline=dict(at=stamp(),status='observed' if complete else 'partial',
                              items=items,settings_sha256=None),selection=[],ready=[])


def _active_address(read,window):
    key=_text(window.get('key'),2000) if window else None
    child=_text(_active_form(read,window).get('key'),2000)
    return child if key and child and child.startswith(key+'.') else None


def _cell_digest(read,target,column,*,require_value=False):
    reply=read('get_cell_text',column=column,**target)
    value=reply.get('text') if reply and reply.get('ok') is True else None
    if type(value) is not str or len(value)>4096 or (require_value and not value.strip()):
        return None
    try:
        return sha256(value.encode('utf-8')).hexdigest()
    except UnicodeError:
        return None


def _observe_list_cell(read,selection,baseline,names,complete):
    active=_active_address(read,baseline)
    if not active:
        return unavailable_list_cell('active_form_unavailable')
    if not complete or active not in names:
        return unavailable_list_cell('form_inventory_incomplete')
    selected=[key for key,form_name in names.items() if form_name==selection['list_form']]
    if len(selected)!=1:
        return unavailable_list_cell('selected_list_form_unavailable')
    address=selected[0]
    target=_list_table(read,address,selection['table'])
    if target is None:
        return unavailable_list_cell('selected_list_table_unavailable')
    row_column=selection['row_column']
    expected=selection['row_sha256']
    if _cell_digest(read,target,row_column,require_value=True)!=expected:
        return unavailable_list_cell('row_unverified')
    value=_cell_digest(read,target,selection['value_column'])
    observed_at=stamp()
    if value is None:
        return unavailable_list_cell('value_unavailable')
    if (_cell_digest(read,target,row_column,require_value=True)!=expected or
        _active_address(read,read('get_active_window'))!=active or
        _list_table(read,address,selection['table'])!=target):
        return unavailable_list_cell('observation_scope_changed')
    matches=value==selection['expected_value_sha256'] if 'expected_value_sha256' in selection else None
    return dict(status='observed',observed_at=observed_at,background_list=address!=active,
                value_matches=matches,reason=None)


def _measure_action(execute,counters,episode,navigation,parameters,command,read_ready,*,private_caption=False):
    criterion=navigation['ready_form']
    episode['action']=dict(label=action_label(navigation),started_at=stamp(),status='outcome_unknown',returned_ns=None,
                           ready_criterion=criterion,ready=None)
    episode['finished_at']=stamp()
    emit('pending',episode)
    begin=time.perf_counter_ns()
    result=execute(command,**parameters)
    returned=time.perf_counter_ns()-begin
    if result is None:
        episode['issues'].append('navigation_outcome_unknown')
        return
    if result.get('ok') is not True:
        episode['action'].update(status='returned_error',returned_ns=returned)
        episode['issues'].append('navigation_returned_error')
        return
    episode['action'].update(status='returned_ok',returned_ns=returned)
    form={}
    for attempt in range(READY_READS):
        current,ready=read_ready()
        if current is not None:
            form=current
        if ready:
            episode['action']['ready']=dict(at=stamp(),elapsed_ns=time.perf_counter_ns()-begin,form_name=criterion)
            break
        if attempt+1<READY_READS:
            time.sleep(.20)
    if episode['action']['ready'] is None:
        issue='search_first_row_unverified' if 'advanced_search' in navigation else 'ready_form_not_observed'
        episode['issues'].append(issue)
    indicators=counters()
    episode['after']=dict(at=stamp(),form_name=_text(form.get('form_name'),300),
                         caption=None if private_caption else _text(form.get('title'),500),counters=indicators)


def _search_control(read,objects,root,name,kind,element_type):
    matches=[item for item in objects if type(item) is dict and item.get('name')==name
             and item.get('class')==kind and item.get('type')==element_type]
    if len(matches)!=1:
        return None
    item=matches[0]
    key=_text(item.get('key'),2000)
    handle=_text(item.get('handle'),120)
    if not key or not key.startswith(root+'.') or not handle:
        return None
    target=dict(key=key,handle=handle)
    shown=read('is_visible',**target)
    if shown and shown.get('ok') is True and shown.get('visible') is True:
        return target
    return None


def _search_fields(read,dialog):
    result=read('find_objects',root_key=dialog,limit=48)
    fields=result.get('objects') if result and result.get('ok') is True else None
    if not isinstance(fields,list) or len(fields)>48 or result.get('has_more'):
        return None
    selectors={
        'column':('FieldSelector','EditField','InputField'),
        'text':('Pattern','EditField','InputField'),
        'mode':('CompareType','EditField','RadioButtonField'),
        'submit':('Find','Button','CommandBarButton'),
    }
    controls={key:_search_control(read,fields,dialog,*selector) for key,selector in selectors.items()}
    return controls if all(controls.values()) else None


def _search_value(read,target):
    reply=read('get_text',**target)
    return reply.get('text') if reply and reply.get('ok') is True else None


def _write_search_selection(read,change,controls,search,text):
    def apply(command,target,**values):
        result=change(command,**target,**values)
        return bool(result and result.get('ok') is True)

    field=controls['column']
    mode=SEARCH_MODES[search['mode']]
    if _search_value(read,field)!=search['field'] and not (
            apply('open_drop_list',field) and apply('choose_from_drop_list',field,value=search['field'])):
        return False
    if _search_value(read,controls['mode'])!=mode and not apply('select_option',controls['mode'],value=mode):
        return False
    return (apply('input_text',controls['text'],text=text,finish=True)
            and _search_value(read,field)==search['field'] and _search_value(read,controls['mode'])==mode
            and _search_value(read,controls['text'])==text)


def _advanced_search(read,change,counters,episode,navigation,baseline,form):
    search=navigation['advanced_search']
    list_form=navigation['ready_form']
    target,issue=_row_target(read,form,dict(list_form=list_form,table=search['table']))
    if issue:
        episode['issues'].append(issue)
        return
    window_key=baseline.get('key')
    form_key=form['key']
    text=search.get('text')
    initial_row=None
    if text is None:
        initial_row=_cell(read,target,search['column'])
        group=read('can_be_expanded',**target)
        length=search['current_prefix']
        if not initial_row or len(initial_row)<length or not group or group.get('ok') is not True or group.get('can_expand') is not False:
            episode['issues'].append('search_current_value_unavailable')
            return
        text=initial_row[:length]
        if not text.strip():
            episode['issues'].append('search_current_value_unavailable')
            return
    found=read('find_objects',root_key=form_key,name=search['command'],cls='Button',limit=2)
    items=found.get('objects') if found and found.get('ok') is True else None
    if (not isinstance(items,list) or len(items)!=1 or found.get('has_more')
            or type(items[0]) is not dict or items[0].get('title')!='Расширенный поиск'):
        episode['issues'].append('search_command_unverified')
        return
    command=_search_control(read,items,form_key,search['command'],'Button','CommandBarButton')
    active=_active_form(read,read('get_active_window'))
    if (not command or active.get('key')!=form_key or active.get('form_name')!=list_form
            or initial_row is not None and _cell(read,target,search['column'])!=initial_row):
        episode['issues'].append('search_scope_changed')
        return
    opened=change('click',**command)
    current=read('get_active_window')
    dialog=_text((current or {}).get('key'),2000)
    if not opened or opened.get('ok') is not True or not dialog or dialog==window_key or current.get('title')!='Найти':
        episode['issues'].append('search_dialog_unverified')
        return
    try:
        controls=_search_fields(read,dialog)
        if not controls or not _write_search_selection(read,change,controls,search,text):
            episode['issues'].append('search_selection_unverified')
            return
        active=read('get_active_window')
        if not active or active.get('key')!=dialog or active.get('title')!='Найти':
            episode['issues'].append('search_scope_changed')
            return

        def read_ready():
            current_window=read('get_active_window')
            current=_active_form(read,current_window)
            if (not current_window or current_window.get('key')!=window_key
                    or current.get('key')!=form_key or current.get('form_name')!=list_form):
                return current,False
            target,_=_row_target(read,current,dict(list_form=list_form,table=search['table']))
            first=change('goto_first_row',**target) if target else None
            value=_cell(read,target,search['column']) if first and first.get('ok') is True else None
            if value is None:
                return current,False
            active=read('get_active_window')
            if not active or active.get('key')!=window_key or _active_form(read,active).get('key')!=form_key:
                return {},False
            needle=text.casefold()
            value=value.casefold()
            matches=value.startswith(needle) if search['mode']=='prefix' else needle in value
            return current,matches

        _measure_action(change,counters,episode,navigation,controls['submit'],'click',read_ready,private_caption=True)
    finally:
        if episode['action'] is None:
            current=read('get_active_window')
            if current and current.get('key')==dialog and current.get('title')=='Найти':
                closed=change('close_window',key=dialog)
                if not closed or closed.get('ok') is not True:
                    episode['issues'].append('search_dialog_close_unverified')


def attached(client,episode,options):
    navigation=normalize_navigation(options['navigation']) if 'navigation' in options else None
    row=navigation.get('current_row') if navigation else None
    search=bool(navigation and 'advanced_search' in navigation)
    build=options.get('platform_build',BUILD)
    endpoint=options['endpoint']
    port=endpoint['port']
    connection=client.call('connect',host='127.0.0.1',port=port,version=build,check=False)
    session=client.connection_id
    if (not _text(session,120) or type(connection) is not dict or connection.get('ok') is not True
        or connection.get('connection_id')!=session):
        episode['issues'].append('testclient_connection_unavailable')
        return
    try:
        verify_connection(endpoint,os.getpid())
    except (OSError,ValueError):
        episode['issues'].append('testclient_connection_owner_unverified')
        return
    episode['session']=dict(id=session,platform_build=build,client_type='thin',database_mode=options['database_mode'])

    def read(action,**params):
        reply=client.call(action,check=False,**params)
        if type(reply) is not dict or reply.get('connection_id')!=session or client.connection_id!=session:
            return None
        return reply

    def change(action,**params):
        try:
            verify_connection(endpoint,os.getpid())
        except (OSError,ValueError):
            episode['issues'].append('testclient_connection_owner_unverified')
            return None
        return read(action,**params)

    def counters():
        reply=read('get_performance',clear=False)
        if not reply or reply.get('ok') is not True or reply.get('cleared') is not False:
            episode['issues'].append('client_counters_unavailable')
            return None
        value=reply.get('indicators')
        if (type(value) is not dict or len(value)>32 or
            any(not _text(k,120) or type(v) not in (int,float) or not 0<=v<=2**63-1 for k,v in value.items())):
            episode['issues'].append('client_counters_unavailable')
            return None
        return value

    baseline=read('get_active_window')
    if baseline and baseline.get('platform_version') not in (None,build):
        episode['session']=None
        episode['issues'].append('testclient_platform_mismatch')
        return
    if not baseline or baseline.get('ok') is not True:
        episode['issues'].append('active_window_unavailable')
        baseline={}
    list_cell=options.get('list_cell')
    form=_active_form(read,baseline) if row or search else baseline
    indicators=counters()
    episode['before']=dict(at=stamp(),form_name=_text(form.get('form_name'),300),
                          caption=None if row or search or list_cell else _text(baseline.get('title'),500),counters=indicators)
    if options.get('form_inventory') or list_cell:
        names,complete=_managed_forms(read)
        if options.get('form_inventory'):
            episode.update(schema_version=2,form_observation=_form_inventory(names,complete))
        if list_cell:
            return _observe_list_cell(read,list_cell,baseline,names,complete)
    if not navigation:
        return
    if not baseline:
        episode['issues'].append('navigation_baseline_missing')
        return
    if search:
        _advanced_search(read,change,counters,episode,navigation,baseline,form)
        return
    criterion=navigation['ready_form']
    if row:
        target,issue=_row_target(read,form,row)
        if issue:
            episode['issues'].append(issue)
            return
        group=read('can_be_expanded',**target)
        cell=_cell(read,target,row['column'])
        if (group and group.get('can_expand') is True) or cell is None:
            episode['issues'].append('selected_list_row_unavailable')
            return
        current=_active_form(read,read('get_active_window'))
        if (current.get('key')!=form['key'] or current.get('form_name')!=row['list_form']
            or _cell(read,target,row['column'])!=cell):
            episode['issues'].append('selected_list_row_changed')
            return
        command,parameters='choose_row',target
    else:
        command,parameters='execute_command',dict(command=navigation['link'])
    try:
        verify_connection(endpoint,os.getpid())
    except (OSError,ValueError):
        episode['issues'].append('testclient_connection_owner_unverified')
        return

    def read_ready():
        if row:
            form=_active_form(read,read('get_active_window'))
        else:
            response=read('get_context',result_mode='full',include_tables=False,include_commands=False,visible_only=True)
            data=response.get('form') if response and response.get('ok') is True else None
            form=data if type(data) is dict else None
        return form,bool(form and form.get('form_name')==criterion)

    _measure_action(read,counters,episode,navigation,parameters,command,read_ready,private_caption=bool(row))


def main():
    episode=dict(schema_version=1,origin='testpilot',driver_version=DRIVER,started_at=stamp(),finished_at=None,
                 session=None,before=None,after=None,action=None,issues=[])
    cell=None
    try:
        raw=sys.stdin.buffer.read(4097)
        if len(raw)>4096:
            raise InputError('worker settings exceed size limit')
        options=json.loads(raw)
        if type(options) is not dict or 'python' in options:
            raise InputError('invalid worker settings')
        options=normalize(dict(options,python=sys.executable))
        if options.get('form_inventory'):
            episode.update(schema_version=2,form_observation=empty_form_observation(episode['started_at']))
        if 'list_cell' in options:
            cell=unavailable_list_cell()
        if metadata.version('1c-testpilot')!=DRIVER:
            episode['issues'].append('testpilot_version_unsupported')
        else:
            from testpilot import Client
            with Client() as client:
                observed=attached(client,episode,options)
                if observed is not None:
                    cell=observed
    except InputError:
        episode['issues'].append('testpilot_selection_invalid')
    except (metadata.PackageNotFoundError,ImportError):
        episode['issues'].append('testpilot_dependency_unavailable')
    except Exception:
        # Driver errors can carry UI text and private paths.
        episode['issues'].append('testpilot_worker_did_not_finish_cleanly')
    episode['finished_at']=stamp()
    episode['issues']=list(dict.fromkeys(episode['issues']))
    emit('result',episode,cell)


if __name__=='__main__':
    main()
