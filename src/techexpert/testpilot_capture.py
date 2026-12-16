"""Finite use of an external Testpilot environment against an existing local client."""
from contextlib import ExitStack
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import re

from . import operation_state
from .artifacts import save_artifact
from .client_endpoint import BUILD,SUPPORTED_BUILDS,inspect_endpoint
from .client_episode import MAX_TRACE_BYTES,TESTPILOT_VERSION,_instant,decode,empty_form_observation,summarize
from .inputs import InputError
from .processes import CommandStopped,run_bounded
from .testpilot_navigation import SEARCH_BUILD,action_label,normalize_list_cell,normalize as normalize_navigation


_SYSTEM_ENV={'SYSTEMROOT','WINDIR','PATH','COMSPEC','PATHEXT','APPDATA','LOCALAPPDATA',
             'USERPROFILE','USERNAME','COMPUTERNAME','TEMP','TMP'}
LIST_CELL_PROFILE='testpilot-list-cell-v1'
_LIST_CELL_UNAVAILABLE={
    'capture_incomplete', 'active_form_unavailable', 'form_inventory_incomplete',
    'selected_list_form_unavailable', 'selected_list_table_unavailable',
    'row_unverified', 'value_unavailable', 'observation_scope_changed',
}


def unavailable_list_cell(reason='capture_incomplete'):
    return dict(status='unavailable', observed_at=None, background_list=None, value_matches=None, reason=reason)


def _check_list_cell(value,selection,summary):
    if type(value) is not dict or set(value)!=set(unavailable_list_cell()):
        raise InputError('invalid Testpilot list cell frame')
    if value['status']=='unavailable':
        reason=value['reason']
        if type(reason) is not str or reason not in _LIST_CELL_UNAVAILABLE or value!=unavailable_list_cell(reason):
            raise InputError('invalid unavailable Testpilot list cell observation')
        return
    if (value['status']!='observed' or not summary['session'] or not summary['before'] or
        value['reason'] is not None or type(value['background_list']) is not bool):
        raise InputError('invalid Testpilot list cell observation')
    comparison_type=bool if 'expected_value_sha256' in selection else type(None)
    if type(value['value_matches']) is not comparison_type:
        raise InputError('Testpilot cell comparison does not match the selected observation')
    observed_at=_instant(value['observed_at'])
    if not _instant(summary['before']['at'])<=observed_at<=_instant(summary['timestamps']['finished_at']):
        raise InputError('Testpilot cell observation is outside the captured interval')


def normalize_endpoint(endpoint):
    if type(endpoint) is not dict or set(endpoint)!={'port','pid','lifetime'}:
        raise InputError('exact TestClient port, PID and lifetime required')
    if type(endpoint['port']) is not int or not 1<=endpoint['port']<=65535:
        raise InputError('invalid TestClient port')
    if type(endpoint['pid']) is not int or not 1<=endpoint['pid']<=2**32-1:
        raise InputError('invalid TestClient PID')
    if type(endpoint['lifetime']) is not str or not re.fullmatch(r'[1-9][0-9]{0,19}',endpoint['lifetime']):
        raise InputError('invalid Windows process creation identity')
    return dict(endpoint)


def normalize(value):
    if type(value) is not dict or not {'endpoint','python'}<=set(value)<={
            'endpoint','python','database_mode','platform_build','navigation','form_inventory','list_cell'}:
        raise InputError('explicit Testpilot environment and endpoint required')
    endpoint=normalize_endpoint(value['endpoint'])
    executable=value['python']
    if type(executable) is not str or not 1<=len(executable)<=2048 or any(ord(ch)<32 for ch in executable):
        raise InputError('explicit absolute Python executable of the external Testpilot environment required')
    path=Path(executable)
    if (not path.is_absolute() or path.anchor.startswith(('\\\\','//')) or '..' in path.parts
        or path.name.casefold() not in ('python.exe','python3.exe')):
        raise InputError('explicit local Python executable of the external Testpilot environment required')
    mode=value.get('database_mode','unknown')
    if mode not in ('file','server','unknown'):
        raise InputError('unsupported reported client database mode')
    result=dict(endpoint=endpoint,python=str(path),database_mode=mode)
    if 'platform_build' in value:
        if value['platform_build'] not in SUPPORTED_BUILDS:
            raise InputError('supported Windows thin TestClient build required')
        result['platform_build']=value['platform_build']
    if 'navigation' in value:
        navigation=normalize_navigation(value['navigation'])
        if 'advanced_search' in navigation and value.get('platform_build')!=SEARCH_BUILD:
            raise InputError(f'advanced search requires the verified Windows TestClient build {SEARCH_BUILD}')
        result['navigation']=navigation
    if 'list_cell' in value:
        if 'navigation' in result:
            raise InputError('a passive list cell read cannot perform navigation')
        result['list_cell']=normalize_list_cell(value['list_cell'])
    if 'form_inventory' in value:
        if value['form_inventory'] is not True:
            raise InputError('form_inventory must be explicitly enabled')
        result['form_inventory']=True
    return result


def _now():
    return datetime.now(timezone.utc).isoformat()


def _matched_frame(data,*,completed,settings):
    """Accept only complete framed projections. Stop tails cannot assert a final result."""
    if not data or len(data)>MAX_TRACE_BYTES:
        return None
    lines=data.split(b'\n')
    if len(lines)>3 or (completed and lines[-1]):
        raise InputError('invalid Testpilot worker framing')
    frames=[decode(line) for line in lines[:-1]]
    list_cell=settings.get('list_cell')
    fields={'stage','episode','list_cell'} if list_cell else {'stage','episode'}
    if any(type(f) is not dict or set(f)!=fields for f in frames):
        raise InputError('invalid Testpilot worker frame')
    stages=[f['stage'] for f in frames]
    if stages not in ([],['pending'],['result'],['pending','result']):
        raise InputError('invalid Testpilot worker stage sequence')
    navigation=settings.get('navigation')
    current_row=navigation.get('current_row') if navigation else None
    baseline_form=current_row['list_form'] if current_row else None
    if navigation and 'advanced_search' in navigation:
        baseline_form=navigation['ready_form']
    build=settings.get('platform_build',BUILD)
    accepted={}
    previous=None
    for frame in frames:
        summary=summarize(frame['episode'],basis='approved_live_capture')
        forms=summary.get('form_observation')
        if (bool(forms)!=settings.get('form_inventory',False)
            or forms and (forms['selection'] or forms['baseline']['settings_sha256'] is not None)):
            raise InputError('Testpilot form observation does not match the live settings')
        session=summary['session']
        if (summary['origin']!='testpilot' or session and
            (not session['id'] or session['client_type']!='thin' or session['platform_build']!=build
             or session['database_mode']!=settings['database_mode'])):
            raise InputError('Testpilot observation session does not match selection')
        stage=frame['stage']
        if list_cell:
            if stage!='result' or summary['action']:
                raise InputError('a passive list cell read cannot have an application action')
            _check_list_cell(frame['list_cell'],list_cell,summary)
        action=summary['action']
        if action and (not navigation or not session or not summary['before']
                       or action['label']!=action_label(navigation) or action['ready_criterion']!=navigation['ready_form']
                       or baseline_form and summary['before']['form_name']!=baseline_form):
            raise InputError('Testpilot observation action does not match approval')
        if stage=='pending':
            if not action or action['status']!='outcome_unknown' or summary['after']:
                raise InputError('invalid pending Testpilot action')
            previous=summary
        elif bool(action)!=bool(previous) or previous and (
            previous['session']!=session or previous['before']!=summary['before']
            or previous.get('form_observation')!=forms
            or previous['timestamps']['started_at']!=summary['timestamps']['started_at']
            or previous['action']['started_at']!=action['started_at']):
            raise InputError('Testpilot action or session changed between frames')
        accepted[stage]=(frame['episode'],frame['list_cell']) if list_cell else frame['episode']
    return accepted.get('result' if completed else 'pending')


def _capture(request,should_stop):
    endpoint=request['endpoint']
    build=request.get('platform_build',BUILD)
    try:
        if inspect_endpoint(endpoint['port'],platform_build=build)!=endpoint:
            raise InputError('selected TestClient process changed')
    except (OSError,ValueError):
        return None,'endpoint_unavailable_or_changed',False,False
    script=str(Path(__file__).with_name('testpilot_worker.py'))
    env={k:v for k,v in os.environ.items() if k.upper() in _SYSTEM_ENV}
    env.update(TC1C_LOGGING='false',TC1C_SCREENSHOTS='false',TC1C_CODE_EXECUTION='false',TC1C_QUERY_EXECUTION='false',
               TC1C_FORM_DETAILS='false',TC1C_FUNCTIONS='false',TC1C_METADATA='false')
    options={k:v for k,v in request.items() if k!='python'}
    cancelled=False
    try:
        code,data,_=run_bounded([request['python'],'-I','-B','-X','utf8',script],
            input_data=json.dumps(options,ensure_ascii=False).encode('utf-8'),
            env=env,max_bytes=MAX_TRACE_BYTES,timeout=36,should_stop=should_stop)
        reason='driver_failed' if code else None
    except CommandStopped as exc:
        cancelled=exc.reason=='cancelled'
        if not exc.process_started:
            return None,exc.reason,False,cancelled
        code,data,reason=1,exc.stdout,exc.reason
    except OSError:
        return None,'driver_unavailable',False,False
    except ValueError:
        return None,'driver_capture_unverified',True,False
    try:
        if inspect_endpoint(endpoint['port'],platform_build=build)!=endpoint:
            raise InputError('endpoint changed after Testpilot capture')
        packet=_matched_frame(data,completed=code==0,settings=request)
    except (OSError,ValueError,RecursionError):
        return None,'endpoint_or_worker_result_unverified',True,cancelled
    if not packet and reason is None:
        reason='worker_result_missing'
    return packet,reason,True,cancelled


def observe(state_dir,*,endpoint,python,database_mode='unknown',platform_build=None,navigation=None,form_inventory=None,
            list_cell=None,should_stop=None,lock_state=None):
    settings=dict(endpoint=endpoint,python=python,database_mode=database_mode)
    if platform_build is not None:
        settings['platform_build']=platform_build
    if navigation is not None:
        settings['navigation']=navigation
    if form_inventory is not None:
        settings['form_inventory']=form_inventory
    if list_cell is not None:
        settings['list_cell']=list_cell
    request=normalize(settings)
    start=_now()
    with ExitStack() as lock:
        try:
            directory=operation_state.private(Path(lock_state or state_dir)/'testpilot-endpoints'/str(endpoint['port']))
            lock.enter_context(operation_state.writer(directory))
        except (OSError,ValueError):
            packet,reason,started,cancelled=None,'testclient_endpoint_busy_or_unavailable',False,False
        else:
            packet,reason,started,cancelled=_capture(request,should_stop)
    cell=None
    if 'list_cell' in request:
        packet,cell=packet if packet is not None else (None,unavailable_list_cell())
    if packet is None:
        packet=dict(schema_version=1,origin='testpilot',driver_version=TESTPILOT_VERSION,started_at=start,finished_at=_now(),
                    session=None,before=None,after=None,action=None,issues=[reason or 'worker_result_missing'])
        if request.get('form_inventory'):
            packet.update(schema_version=2,form_observation=empty_form_observation(start))
    elif reason and reason not in packet['issues']:
        packet=dict(packet,issues=[*packet['issues'][:15],reason])
    result=summarize(packet,basis='approved_live_capture')
    possible=bool(navigation and started and (packet['action'] or reason))
    result.update(connection_scope=dict(host='127.0.0.1',**endpoint),action_may_have_run=possible,
                  testpilot_connection_observed=packet['session'] is not None)
    retained=[('client-episode.json',json.dumps(packet,ensure_ascii=False,allow_nan=False).encode('utf-8'))]
    if cell is not None:
        cell=dict(profile=LIST_CELL_PROFILE,**cell)
        result['list_cell']=cell
        if cell['status']=='unavailable' and result['status']=='observed':
            result['status']='partial'
        result['limitations'].append('A list cell comparison measures a read. It does not time the save, refresh or client action.')
        retained.append(('list-cell.json',json.dumps(cell,ensure_ascii=False,allow_nan=False).encode('utf-8')))
    if 'advanced_search' in request.get('navigation',{}):
        result['limitations'].append('Search readiness is the first matching readable row after Find, not full result coverage or server-side duration.')
    if cancelled:
        result['status']='cancelled'
    result['limitations'].append('The selected listener, process lifetime and established loopback peer are checked. A stopped driver does not stop the external 1C client.')
    return save_artifact(state_dir,'client_ui',request,retained,result)
