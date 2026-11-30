"""Internal subprocess projection using the separately installed vendor Python API."""
from datetime import datetime,timezone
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
from src.techexpert.testpilot_capture import normalize
from src.techexpert.testpilot_navigation import action_label,normalize as normalize_navigation


DRIVER='1.9.2'
READY_READS=4
MAX_WINDOWS=16
MAX_WINDOW_CHILDREN=128


def stamp():
    return datetime.now(timezone.utc).isoformat()


def emit(stage,episode):
    data=(json.dumps(dict(stage=stage,episode=episode),ensure_ascii=False,allow_nan=False)+'\n').encode('utf-8')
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


def _row_target(read, form, selection):
    form_key=_text(form.get('key'),2000)
    if not form_key or form.get('form_name')!=selection['list_form']:
        return None,'selected_list_form_unavailable'
    found=read('find_objects',name=selection['table'],cls='Table',root_key=form_key,limit=2)
    objects=found.get('objects') if found and found.get('ok') is True else None
    if not isinstance(objects,list) or len(objects)!=1 or found.get('has_more'):
        return None,'selected_list_table_unavailable'
    table=objects[0]
    key=_text(table.get('key'),2000) if isinstance(table,dict) else None
    handle=_text(table.get('handle'),120) if isinstance(table,dict) else None
    if (not key or not key.startswith(form_key+'.') or not handle
        or table.get('class')!='Table' or table.get('name')!=selection['table']):
        return None,'selected_list_table_unavailable'
    target=dict(key=key,handle=handle)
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


def _form_inventory(read):
    windows,complete=_opened_windows(read)
    if windows is None:
        return empty_form_observation(stamp())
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
    items=[dict(slot=f'f{index}',form_name=names[address])
           for index,address in enumerate(sorted(names),1)]
    return dict(baseline=dict(at=stamp(),status='observed' if complete else 'partial',
                              items=items,settings_sha256=None),selection=[],ready=[])


def attached(client,episode,options):
    navigation=normalize_navigation(options['navigation']) if 'navigation' in options else None
    row=navigation.get('current_row') if navigation else None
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
    form=_active_form(read,baseline) if row else baseline
    indicators=counters()
    episode['before']=dict(at=stamp(),form_name=_text(form.get('form_name'),300),
                          caption=None if row else _text(baseline.get('title'),500),counters=indicators)
    if options.get('form_inventory'):
        episode.update(schema_version=2,form_observation=_form_inventory(read))
    if not navigation:
        return
    if not baseline:
        episode['issues'].append('navigation_baseline_missing')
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
    episode['action']=dict(label=action_label(navigation),started_at=stamp(),status='outcome_unknown',returned_ns=None,
                           ready_criterion=criterion,ready=None)
    episode['finished_at']=stamp()
    emit('pending',episode)
    begin=time.perf_counter_ns()
    action=read(command,**parameters)
    returned=time.perf_counter_ns()-begin
    if action is None:
        episode['issues'].append('navigation_outcome_unknown')
        return
    if action.get('ok') is not True:
        episode['action'].update(status='returned_error',returned_ns=returned)
        episode['issues'].append('navigation_returned_error')
        return
    episode['action'].update(status='returned_ok',returned_ns=returned)
    form={}
    for attempt in range(READY_READS):
        if row:
            data=_active_form(read,read('get_active_window'))
        else:
            response=read('get_context',result_mode='full',include_tables=False,include_commands=False,visible_only=True)
            data=response.get('form') if response and response.get('ok') is True else None
        if type(data) is dict:
            form=data
            if form.get('form_name')==criterion:
                episode['action']['ready']=dict(at=stamp(),elapsed_ns=time.perf_counter_ns()-begin,form_name=criterion)
                break
        if attempt+1<READY_READS:
            time.sleep(.20)
    if episode['action']['ready'] is None:
        episode['issues'].append('ready_form_not_observed')
    indicators=counters()
    episode['after']=dict(at=stamp(),form_name=_text(form.get('form_name'),300),
                         caption=None if row else _text(form.get('title'),500),counters=indicators)


def main():
    episode=dict(schema_version=1,origin='testpilot',driver_version=DRIVER,started_at=stamp(),finished_at=None,
                 session=None,before=None,after=None,action=None,issues=[])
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
        if metadata.version('1c-testpilot')!=DRIVER:
            episode['issues'].append('testpilot_version_unsupported')
        else:
            from testpilot import Client
            with Client() as client:
                attached(client,episode,options)
    except InputError:
        episode['issues'].append('testpilot_selection_invalid')
    except (metadata.PackageNotFoundError,ImportError):
        episode['issues'].append('testpilot_dependency_unavailable')
    except Exception:
        # Driver errors can carry UI text and private paths.
        episode['issues'].append('testpilot_worker_did_not_finish_cleanly')
    episode['finished_at']=stamp()
    episode['issues']=list(dict.fromkeys(episode['issues']))
    emit('result',episode)


if __name__=='__main__':
    main()
