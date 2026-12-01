"""Fixed companion measurements for an admitted observation window."""

from datetime import datetime, timezone
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import re
from threading import Event, Thread
import time

from . import operation_state as fs
from .inputs import InputError


MAX_COMPANIONS = 4
MAX_ROUNDS = 16
MAX_ADMISSION_ATTEMPTS = 3
_HEX = re.compile(r'[0-9a-f]{64}')
_SCOPE = {'source_id', 'base_id', 'rounds', 'step_seconds'}
_OS_FIELDS = {'approval_sha256', 'duration_seconds'}


def _compile_sql(source, base, *, blocking=False):
    settings = source['settings']
    engine = settings['engine']
    database = (settings.get('databases') or {}).get(base) or settings.get('database')
    if not source['host'] or not database or engine not in ('sqlserver', 'postgresql'):
        raise InputError('Для сопутствующего снимка нужны сохранённые сервер и БД выбранной ИБ.')
    if settings.get('credential_ref'):
        raise InputError('Для источника СУБД требуется разрешить настроенную ссылку на учётные данные.')
    arguments = dict(host=source['host'], database=database, port=settings['port'])
    arguments.update({key:settings[key] for key in ('user','executable','docker_container') if settings.get(key)})
    if engine=='sqlserver' and 'user' in arguments:
        arguments['auth']='sql'
    if engine == 'sqlserver':
        queries = ('waits', 'blockers')
    else:
        queries = ('locks',) if blocking else ('activity',)
    return [dict(operation=engine+'.observe',arguments=dict(arguments,query=query)) for query in queries]


def _compile_os(state, doc, source, selected, duration):
    from .os_observation import read_ledger

    approval = selected.get('approval_sha256')
    if type(approval) is not str or not _HEX.fullmatch(approval):
        raise InputError('Укажите хэш действующего согласования сборщика ОС.')
    ledger = read_ledger(state, doc['investigation_id'])
    if not ledger or ledger['active'] != approval:
        raise InputError('Согласование сборщика ОС недоступно в текущем расследовании.')
    plan = ledger['approvals'][approval]['plan']
    target = next((row['collector'] for row in plan['targets'] if row['source_id']==source['id']),None)
    if (target is None or plan['base_id']!=selected['base_id'] or plan['profile_sha256']!=doc['profile_sha256']):
        raise InputError('Согласование ОС не относится к выбранной ИБ и ревизии профиля.')
    seconds = selected.get('duration_seconds')
    if (type(seconds) is not int or not target['interval_seconds']<=seconds<=min(45,target['duration_seconds'])
            or seconds*selected['rounds']>min(duration,plan['budgets']['max_seconds'])
            or selected['rounds']>plan['budgets']['max_runs']
            or target['max_bytes']*selected['rounds']>plan['budgets']['max_bytes']
            or selected['step_seconds']<seconds+plan['budgets']['min_gap_seconds']):
        raise InputError('Уточните длительность, число и шаг запусков в пределах согласованного сбора ОС.')
    return [dict(operation='os.collect',arguments=dict(duration_seconds=seconds),
                 observation=dict(source_id=source['id'],approval_sha256=approval))]


def compile_jobs(state, doc, sources, selections, duration, *, blocking_primary=False):
    from . import capabilities
    from .observation_monitor import bound_source
    from .observation_settings import _integer

    if type(selections) is not list or len(selections)>MAX_COMPANIONS:
        raise InputError('Можно выбрать до четырёх сопутствующих источников наблюдения.')
    jobs=[]; used=set()
    for index,selected in enumerate(selections,1):
        if type(selected) is not dict or not _SCOPE<=set(selected)<=_SCOPE|_OS_FIELDS:
            raise InputError('Укажите источник, ИБ, число снимков и шаг.')
        source=bound_source(doc,sources,selected['source_id'],selected['base_id'])
        identifier=(source['id'],selected['base_id'])
        if identifier in used:
            raise InputError('Каждый сопутствующий источник для ИБ выбирается один раз.')
        used.add(identifier)
        rounds=_integer(selected['rounds'],1,MAX_ROUNDS,'Укажите от одного до шестнадцати снимков источника.')
        step=_integer(selected['step_seconds'],1,3600,'Укажите шаг сопутствующего наблюдения в секундах.')
        if (rounds-1)*step>=duration:
            raise InputError('Все запуски источника должны помещаться в окно наблюдения.')
        kind=source['type']
        if kind=='sql' and set(selected)==_SCOPE:
            templates = _compile_sql(source, selected['base_id'], blocking=blocking_primary and index == 1)
        elif kind=='os' and set(selected)==_SCOPE|_OS_FIELDS:
            templates = _compile_os(state,doc,source,selected,duration)
        else:
            raise InputError('Выберите снимок SQL или уже согласованный сборщик ОС.')
        context=dict(investigation_id=doc['investigation_id'],expected_revision=doc['revision'])
        for template in templates:
            capabilities.normalize_request(dict(template,schema_version=1,executor_id='observation-executor',
                operation_key='validate-companion',context=context))
        jobs.append(dict(index=index,source_id=identifier[0],base_id=identifier[1],kind=kind,
                         rounds=rounds,step_seconds=step,templates=templates))
    return jobs


def _key(run_id, job, round_number, sequence):
    return f"observation-{run_id}-{job['index']}-{round_number}-{sequence}"


def _file(directory, job, round_number, sequence):
    return directory/'companions'/f"{job['index']:02d}-{round_number:03d}-{sequence:02d}.json"


def _read(directory, path):
    try:
        envelope=fs.read(path,32768)
    except FileNotFoundError:
        return None
    record=envelope['record']
    if record['run_id']!=directory.name or fs.digest(record)!=envelope['sha256']:
        raise InputError('Нарушена квитанция сопутствующего снимка.')
    return record


def _write(path,record):
    fs.write(path,dict(record=record,sha256=fs.digest(record)))


def _invoke(state, request, stop, deadline):
    from . import kernel

    value = dict(status='interrupted', stop_reason='companion_invocation_unverified')
    attempts = 0
    while attempts < MAX_ADMISSION_ATTEMPTS:
        seconds = min(58, deadline-time.monotonic())
        if seconds < .5 or stop.is_set():
            break
        attempts += 1
        try:
            invocation = kernel.invoke(state, 'run', dict(request='inline-request.json'),
                                       limits=dict(query_seconds=seconds), request_document=request, cancel_event=stop)
            out = StringIO()
            kernel.emit(invocation, out)
            value = json.loads(out.getvalue())
        except (OSError, ValueError, KeyError, TypeError):
            value = dict(status='interrupted', stop_reason='companion_invocation_unverified')
            break
        if value.get('status') != 'invalid_input' or value.get('message') != fs.WRITER_ACTIVE:
            break
        value['stop_reason'] = 'writer_active'
        if attempts < MAX_ADMISSION_ATTEMPTS:
            stop.wait(min(.25, max(0, deadline-time.monotonic())))
    return value, attempts


def _capture(state, directory, job, round_number, sequence, template, stop, deadline, context):

    path=_file(directory,job,round_number,sequence)
    saved=_read(directory,path)
    if saved is not None:
        return saved
    seconds=min(58,deadline-time.monotonic())
    if seconds<.5 or stop.is_set():
        return None
    key = _key(directory.name, job, round_number, sequence)
    approved_time = 25 if job['kind']=='sql' else min(55, template['arguments']['duration_seconds']+10)
    request=dict(template,schema_version=1,operation_key=key,executor_id='observation-executor',context=context,
                 budget=dict(timeout_seconds=approved_time,max_result_bytes=262144))
    started=fs.stamp()
    value, attempts = _invoke(state, request, stop, deadline)
    if not attempts:
        return None
    payload=value.get('data') or {}
    result=payload.get('result') or {}
    record=dict(run_id=directory.name, job=job['index'], round=round_number, sequence=sequence,
                source_id=job['source_id'],base_id=job['base_id'],operation=template['operation'],
                query=template['arguments'].get('query'),operation_key=key,operation_run_id=value.get('run_id'),
                status=value['status'],source_status=result.get('status') or result.get('collection_status'),
                reason=result.get('reason') or value.get('stop_reason'),
                artifact_id=payload.get('artifact_id'),started_at=started,finished_at=fs.stamp(),admission_attempts=attempts)
    _write(path,record)
    return record


def read_capture(directory, job, round_number, sequence):
    return _read(directory, _file(directory, job, round_number, sequence))


def verified_capture(state, plan, run_id, job, receipt):
    from . import artifacts, investigations, operations

    if (job is None or receipt['run_id'] != run_id or receipt['job'] != job['index']
            or (receipt['source_id'],receipt['base_id']) != (job['source_id'],job['base_id'])
            or not 1 <= receipt['round'] <= job['rounds']
            or not 1 <= receipt['sequence'] <= len(job['templates'])):
        raise InputError('Снимок относится к другому источнику или запуску.')
    template = job['templates'][receipt['sequence']-1]
    key = _key(run_id, job, receipt['round'], receipt['sequence'])
    if (receipt['operation_key'] != key or receipt['operation'] != template['operation']
            or receipt['query'] != template['arguments'].get('query')):
        raise InputError('Снимок не совпадает с согласованной операцией.')
    op_run = receipt['operation_run_id']
    artifact_id = receipt['artifact_id']
    reference = dict(attachment_id=None, profile_source_id=job['source_id'], base_id=job['base_id'],
                     operation_run_id=op_run, artifact_id=artifact_id)
    if artifact_id is None:
        return reference, None
    if op_run != sha256(key.encode('utf-8')).hexdigest():
        raise InputError('Идентификатор управляемого снимка не совпадает с ключом наблюдения.')
    request = fs.plan(fs.folder(state, op_run))['request']
    context = {name: plan['request'][name] for name in ('investigation_id', 'expected_revision')}
    if (request['context'] != context or request['operation'] != template['operation']
            or request.get('observation') != template.get('observation')
            or any(request['arguments'].get(k) != v for k,v in template['arguments'].items())):
        raise InputError('Сохранённая операция отличается от согласованных параметров источника.')
    response = operations.result(state, op_run)
    if (response.get('data') or {}).get('artifact_id') != artifact_id:
        raise InputError('Артефакт не подтверждён квитанцией этой операции.')
    expected_kind = 'os_metrics' if job['kind'] == 'os' else template['operation'].split('.')[0]
    artifact = artifacts.load_artifact(state, artifact_id)
    if artifact['kind'] != expected_kind:
        raise InputError('Сохранённый снимок использует другой тип данных.')
    return dict(reference, sha256=investigations._digest(artifact)), artifact


def records(directory, plan):
    output=[]
    for job in plan.get('companions', ()):
        for round_number in range(1,job['rounds']+1):
            for seq in range(1,len(job['templates'])+1):
                record = read_capture(directory, job, round_number, seq)
                if record is not None:
                    output.append(record)
    return output


class Collection:
    def __init__(self,state,directory,plan):
        self.stop=Event()
        self.threads=[]
        if not plan.get('companions'):
            return
        fs.private(directory/'companions')
        start,end=(datetime.fromisoformat(plan['window'][k]) for k in ('start','end'))
        deadline=time.monotonic()+max(0,(end-datetime.now(timezone.utc)).total_seconds())
        context=dict(investigation_id=plan['request']['investigation_id'],expected_revision=plan['request']['expected_revision'])
        for job in plan['companions']:
            if self.stop.is_set():
                break
            thread=Thread(target=self._job,args=(state,directory,job,start,deadline,context),daemon=True)
            self.threads.append(thread)
            thread.start()

    def _job(self,state,directory,job,start,deadline,context):
        if self.stop.wait(max(0,(start-datetime.now(timezone.utc)).total_seconds())):
            return
        for round_number in range(1,job['rounds']+1):
            tick=time.monotonic()
            if self.stop.is_set() or tick>=deadline:
                break
            for sequence,template in enumerate(job['templates'],1):
                value=_capture(state,directory,job,round_number,sequence,template,self.stop,deadline,context)
                if value is None or value['status'] in ('interrupted','cancelled','busy'):
                    return
            if round_number<job['rounds'] and self.stop.wait(max(0,min(deadline,tick+job['step_seconds'])-time.monotonic())):
                return

    def close(self):
        self.stop.set()
        deadline=time.monotonic()+2
        for thread in self.threads:
            thread.join(max(0,deadline-time.monotonic()))
        return not any(thread.is_alive() for thread in self.threads)
