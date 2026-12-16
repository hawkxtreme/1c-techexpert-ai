"""Build a shared time axis from a sealed episode and independently pinned source captures."""

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import math
from pathlib import Path

from . import artifacts, investigations, observation_runner, operation_state as fs, os_probe
from .inputs import InputError, json_value, read_snapshot


MAX_ATTACHMENTS = 16
MAX_POINTS = 2400
KINDS = {'sqlserver', 'postgresql', 'os_metrics'}
LABELS = dict(journal='Технологический журнал', sql_wait='Ожидающие сеансы SQL',
              sql_block='Блокирующие сеансы SQL', process_cpu='CPU процесса', disk='Диски')


def _date(raw):
    if type(raw) is not str or not raw or raw.endswith('-00:00'):
        return None
    try:
        value = datetime.fromisoformat(raw)
        return value if value.utcoffset() is not None else None
    except (ValueError, OverflowError):
        return None


def _utc(instant):
    return instant.astimezone(timezone.utc).isoformat() if instant is not None else None


def _range(low, high):
    return dict(start=_utc(low), end=_utc(high))


def _inside(instant, low, high):
    return instant is not None and low <= instant <= high


def _span(start, end, low, high):
    return end is not None and start is not None and start <= end and start <= high and end >= low


def _label(value, bound=120):
    return value[:bound] if isinstance(value,str) else None


def _int(value, minimum=0):
    return value if type(value) is int and minimum <= value < 2**63 else None


def _number(value):
    return value if type(value) in (int,float) and math.isfinite(value) and value >= 0 else None


def _receipt(binding, attachment):
    return dict(attachment_id=attachment['id'], artifact_id=attachment['target_id'],
                sha256=attachment['report_sha256'], binding_id=binding['id'],
                profile_source_id=binding['profile_source_id'], base_id=binding['base_id'])


def _attachments(state, run, case_revision, selected, sources):
    case = investigations.read_for_display(state, run['investigation_id'], revision=case_revision)
    if selected is not None and (not selected or len(selected)>MAX_ATTACHMENTS or len(set(selected))!=len(selected)):
        raise InputError('Выберите до 16 разных приложений текущего расследования.')
    wanted = set(selected) if selected is not None else None
    binding_map = {}
    for binding in case.get('source_bindings', ()):
        if (binding.get('profile_revision') == run['profile_revision'] and binding.get('profile_source_id') in sources
                and binding.get('base_id') in sources[binding['profile_source_id']]['base_ids']):
            binding_map.setdefault(binding['attachment'], []).append(binding)
    found = set()
    pairs=[]
    for attachment in case['attachments']:
        key = attachment['id']
        if attachment['kind']!='artifact' or (wanted is not None and key not in wanted) or key not in binding_map:
            continue
        artifact, _ = artifacts.read_artifact_record(state, attachment['target_id'])
        if artifact['kind'] not in KINDS:
            continue
        artifact = artifacts.load_artifact(state, artifact['artifact_id'])
        if investigations._digest(artifact) != attachment['report_sha256']:
            raise InputError('Приложение изменилось после закрепления за расследованием.')
        expected_kind = 'os' if artifact['kind']=='os_metrics' else 'sql'
        bindings = [item for item in binding_map[key] if sources[item['profile_source_id']]['type']==expected_kind]
        if len(bindings)!=1:
            raise InputError('Уточните привязку снимка к источнику, ИБ и ревизии профиля.')
        found.add(key)
        pairs.append((attachment, bindings[0], artifact))
        if len(pairs)>MAX_ATTACHMENTS:
            raise InputError('Для хронологии выберите до 16 приложений текущего расследования.')
    if wanted is not None and found!=wanted:
        raise InputError('Выберите проверенные приложения SQL или ОС, связанные с источниками этого плана.')
    return case, pairs


def _source_state(result):
    if result.get('status')=='observed':
        if result.get('rows'):
            return 'observed'
        return ('visible_empty' if str(result.get('visibility') or '').endswith('_permission_reported')
                else 'visibility_unknown')
    reason = result.get('reason')
    if reason in ('permission_denied', 'access_denied', 'authentication_failed'):
        return 'access_denied'
    return 'unavailable'


def _sql(artifact, receipt, low, high, *, source=None):
    result = artifact['result']
    engine, query = artifact['kind'], result.get('operation')
    if (engine,query) not in {('sqlserver','waits'),('sqlserver','blockers'),('postgresql','activity'),('postgresql','locks')}:
        return [], 'non_timeline_capture'
    metadata = result.get('metadata') or {}
    native = metadata.get('captured_at_utc') if engine=='sqlserver' else result.get('captured_at')
    instant = _date(native)
    start, end = _date(result.get('started_at')), _date(result.get('finished_at'))
    # The remote timestamp remains its own source observation.
    acquired = _range(start,end)
    clock_offset = None
    if instant is not None and start is not None and end is not None and start <= end:
        clock_offset = dict(minimum_seconds=(instant-end).total_seconds(),
                            maximum_seconds=(instant-start).total_seconds()+.000001,
                            basis='source_clock_minus_executor_for_this_query')
    display = instant or (end if result.get('status')!='observed' else None)
    state = _source_state(result)
    settings = source['settings'] if source else {}
    database = settings.get('databases', {}).get(receipt.get('base_id'))
    scope_verified = bool(database and database == result.get('database') and engine == settings.get('engine'))
    if not _inside(display,low,high):
        return [], 'outside_window' if display is not None else 'unknown_capture_time'
    rows = result.get('rows') or []
    if engine=='sqlserver':
        group = 'sql_wait' if query=='waits' else 'sql_block'
        keys = ('session_id','blocking_session_id','wait_duration_ms') if group=='sql_wait' else ('session_id','waiting_tasks')
        detail = [dict({key:_int(row.get(key), -32768 if key=='blocking_session_id' else 0) for key in keys},
             wait_type=_label(row.get('wait_type')), login_time_reported=_label(row.get('login_time'))) for row in rows]
        blocks = [(group,detail)]
    else:
        by_pid = {row.get('pid'):row for row in rows if type(row.get('pid')) is int}
        waits, blockers = [],set()
        for row in rows:
            waiting = [pid for pid in row.get('blocking_pids',()) if _int(pid,1) is not None] if isinstance(row.get('blocking_pids'),list) else []
            if waiting or row.get('wait_event_type')=='Lock':
                waits.append(dict(session_id=_int(row.get('pid'),1),blocking_sessions=waiting,
                    wait_type=_label(row.get('wait_event')),login_time_reported=_label(row.get('backend_start'))))
                blockers.update(waiting)
        blocks = [('sql_wait',waits),('sql_block',[dict(session_id=pid,
                   login_time_reported=_label(by_pid.get(pid,{}).get('backend_start'))) for pid in sorted(blockers)])]
    return [dict(kind=lane,at=_utc(display),reported_at=_label(native,80),acquired=acquired,
                 clock_basis='sql_reported_utc' if instant else 'executor_response_time', status=state,
                 observed_clock_offset=clock_offset, database=_label(result.get('database')),rows=values, evidence=receipt,
                 engine=engine, scope_verified=scope_verified, visibility_known=str(result.get('visibility') or '').endswith('_permission_reported'),
                 truncated=bool(result.get('rows_may_be_truncated'))) for lane,values in blocks], state


def _read_os(state, artifact):
    meta = artifact['sources'][0]
    saved = artifacts.source_path(artifacts.artifact_folder(state, artifact['artifact_id']), meta, kind=artifact['kind'])
    data = read_snapshot(saved)
    if len(data)!=meta['bytes'] or sha256(data).hexdigest()!=meta['sha256']:
        raise InputError('Изменились сохранённые входные байты измерений ОС.')
    capture = json_value(data.decode('utf-8'),reject_duplicates=True)
    os_probe.summarize(capture)
    return capture


def _same_cpu(old, new):
    return (old.get('status')==new.get('status')=='observed'
            and all(old.get(key)==new.get(key) and new.get(key) is not None for key in ('pid','lifetime','process_started_at'))
            and _int(new.get('total_cpu_ns')) is not None and _int(old.get('total_cpu_ns')) is not None
            and new['total_cpu_ns']>=old['total_cpu_ns'])


def _os(state, artifact, receipt, low, high):
    capture = _read_os(state,artifact)
    node = _label(capture.get('observed_hostname') or capture.get('node'))
    values=[]
    previous = None
    for index,row in enumerate(capture['samples']):
        timestamp = _date(row.get('timestamp'))
        if previous is None:
            previous=row
            continue
        start = _date(previous.get('timestamp'))
        if _span(start, timestamp, low, high):
            elapsed = row['elapsed_seconds']-previous['elapsed_seconds']
            common = dict(at=_utc(timestamp),reported_at=row.get('timestamp'),interval=_range(start,timestamp),
                          interval_seconds=elapsed,clock_basis='os_reported_utc', node=node,
                          evidence=dict(receipt, sample=index, previous_sample=index-1))
            cpu, earlier = (value if type(value) is dict else {} for value in
                            (row.get('process_cpu'), previous.get('process_cpu')))
            known = elapsed>0 and _same_cpu(earlier,cpu)
            info = dict(pid=_int(cpu.get('pid'),1),process_started_at=_label(cpu.get('process_started_at'),80),
                        start_basis=_label(cpu.get('start_basis')),status='known' if known else 'unavailable',
                        value=(cpu['total_cpu_ns']-earlier['total_cpu_ns'])/1000000000 if known else None,
                        unit='cpu_s')
            values.append(dict(common,kind='process_cpu',**info))
            disks = []
            for item in row['metrics']:
                if not item['metric'].startswith('disk.'):
                    continue
                instance = item.get('instance') or item.get('device')
                disks.append(dict(metric=_label(item['metric']), device=_label(item.get('device') or instance),
                                  instance=instance if isinstance(instance, str) and len(instance) <= 120 else None,
                                  value=_number(item.get('value')), unit=_label(item.get('unit')),
                                  status=_label(item.get('status'))))
            has_measurement = any(metric['value'] is not None for metric in disks)
            values.append(dict(common,kind='disk',metrics=disks,status='observed' if has_measurement else 'unavailable'))
        previous=row
    return values, capture['status'] if values else 'no_measurements_in_window'


def _automatic_sources(state, plan, result):
    from .observation_companions import verified_capture

    jobs = {item['index']: item for item in plan.get('companions', ())}
    resolved, missed = [], []
    seen = set()
    for receipt in result.get('companion_captures', ()):
        job = jobs.get(receipt['job'])
        link, artifact = verified_capture(state, plan, result['run_id'], job, receipt)
        seen.add(receipt['job'])
        if artifact is None:
            missed.append(dict(link, kind=receipt['operation'], status=receipt.get('source_status') or receipt['status'], points=0))
        else:
            resolved.append((link, artifact))
    for index, job in jobs.items():
        if index not in seen:
            missed.append(dict(attachment_id=None, profile_source_id=job['source_id'], base_id=job['base_id'],
                               kind=job['kind'], status='not_sampled', points=0))
    return resolved, missed


def _assess(value, limit, *, partial=False, scope_verified=True):
    if value is None:
        state = 'missing'
    elif not scope_verified:
        state = 'unverified'
    elif value > limit:
        state = 'above'
    else:
        state = 'unverified' if partial else 'within'
    return dict(state=state, value=value, limit=limit,
                lower_bound_only=scope_verified and partial and value is not None, scope_verified=scope_verified)


def _annotate_thresholds(rows, rules):
    if not rules:
        return
    limits = {(rule['source_id'], rule['base_id'], rule['metric'], rule.get('instance')): rule['limit']
              for rule in rules}
    metrics = {rule['metric'] for rule in rules}

    def limit_for(point, metric, instance=None):
        scope = point['evidence']
        return limits.get((scope.get('profile_source_id'), scope.get('base_id'), metric, instance))

    for point in rows['sql_block']:
        limit = limit_for(point, 'sql_blocking_sessions')
        if limit is None:
            continue
        identifiers = [row['session_id'] for row in point['rows']]
        valid = {value for value in identifiers if value is not None}
        value = len(valid) if valid or point['status'] == 'visible_empty' else None
        partial = (not point.get('visibility_known') or point.get('truncated') or None in identifiers)
        point['assessment'] = _assess(value, limit, partial=partial, scope_verified=point['scope_verified'])

    if 'sql_wait_seconds' in metrics:
        durations = rows['sql_wait_duration'] = []
        for point in rows['sql_wait']:
            limit = limit_for(point, 'sql_wait_seconds')
            if limit is None or point['engine'] != 'sqlserver':
                continue
            samples = [row.get('wait_duration_ms') for row in point['rows']]
            known = [value for value in samples if value is not None]
            value = max(known)/1000 if known else 0 if point['status'] == 'visible_empty' else None
            partial = not point.get('visibility_known') or point.get('truncated') or None in samples
            durations.append(dict(point, kind='sql_wait_duration', value=value,
                                  assessment=_assess(value, limit, partial=partial, scope_verified=point['scope_verified'])))

    if 'process_cpu_cores' in metrics:
        for point in rows['process_cpu']:
            cpu, elapsed = point['value'], point['interval_seconds']
            value = cpu / elapsed if cpu is not None and elapsed > 0 else None
            point['plot_value'] = _number(value)
            limit = limit_for(point, 'process_cpu_cores')
            if limit is not None:
                point['assessment'] = _assess(point['plot_value'], limit)

    for point in rows['disk']:
        for metric in point['metrics']:
            if metric['metric'] not in ('disk.avg_queue', 'disk.queue') or metric['unit'] != 'requests':
                continue
            limit = limit_for(point, 'disk_queue_requests', metric.get('instance', metric['device']))
            if limit is not None:
                value = metric['value'] if metric['status'] == 'known' else None
                metric['assessment'] = _assess(value, limit)


def build(state, run_id, *, revision=None, attachments=None):
    result = observation_runner.result(state, run_id)
    if result.get('result_reference') is None:
        raise InputError('Хронология доступна после подтверждённого результата наблюдения.')
    plan = observation_runner._saved_plan(observation_runner.folder(state,run_id))
    pinned = investigations.read_for_display(state,result['investigation_id'],revision=result['investigation_revision'])
    if pinned['profile_sha256']!=plan['profile_sha256'] or fs.digest(pinned['observation_plan'])!=plan['observation_plan_sha256']:
        raise InputError('Изменилась исходная ревизия наблюдения.')
    from .profile_resources import effective_profile

    profile = effective_profile(pinned['profile_snapshot'])
    sources = {item['id']:item for item in profile['sources'] if item['id'] in pinned['observation_plan']['sources']}
    base_names = {item['id']:item['name'] for item in profile['bases']}
    case,pairs=_attachments(state,result,revision,attachments,sources)
    low,high = (_date(plan['window'][key]) for key in ('start','end'))
    trigger = _date((result.get('trigger') or {}).get('timestamp_utc'))
    if trigger:
        low=max(low,trigger-timedelta(seconds=plan['request']['before_seconds']))
        high=min(high,trigger+timedelta(seconds=plan['request']['after_seconds']))
    rows={kind:[] for kind in LABELS}
    labels = dict(LABELS)
    jr = result.get('trigger_source', {}).get('kind') == 'jr'
    if 'journal_sources' in plan:
        labels['journal'] = 'Журналы 1С'
    elif jr:
        labels['journal'] = 'Журнал регистрации'
    for item in result.get('records', ()):
        keys = ('page','page_sha256','record_sha256','byte_start','byte_end')
        point = dict(at=item['timestamp_utc'],role=item['role'], event=item['event'],
                     reported_at=item['timestamp'],acquired=item['acquired'],clock_basis='journal_declared_offset',
                     evidence={key:item[key] for key in keys})
        if 'precision_seconds' in item:
            point['precision_seconds'] = item['precision_seconds']
            point['evidence']['dictionary_sha256'] = item['dictionary_sha256']
        origin = item.get('source')
        if origin is not None:
            source = sources.get(origin['source_id'])
            if source is None or origin['base_id'] not in source['base_ids'] or origin['kind'] != source['type']:
                raise InputError('Запись журнала относится к другому профилю источника.')
            point.update(base_name=base_names[origin['base_id']], source_member=item['source_member'],
                         journal_kind=origin['kind'], node=source['host'])
            point['evidence'].update(profile_source_id=origin['source_id'], base_id=origin['base_id'])
        rows['journal'].append(point)
    coverage = [
        dict(profile_source_id=stream['source_id'], base_id=stream['base_id'], kind=stream['kind'],
             status=stream['status'] or 'not_sampled',
             points=sum(row['evidence'].get('profile_source_id')==stream['source_id'] and
                        row['evidence'].get('base_id')==stream['base_id'] for row in rows['journal']))
        for stream in result.get('journal_sources', ())
    ]
    signal = plan.get('signal')
    if signal:
        labels['condition'] = signal['event']
        selected = (result.get('trigger') or {}).get('samples', ())
        numbers = {row['round'] for row in selected}
        rows['condition'] = []
        for decision in result['signal_checks']:
            instant = _date(decision.get('timestamp_utc') or decision['checked_at'])
            if _inside(instant,low,high):
                rows['condition'].append(dict(kind='condition', at=_utc(instant), reported_at=decision.get('reported_at'),
                    acquired=decision.get('interval'), value=decision.get('value'), unit=signal['unit'],
                    minimum=signal['minimum'], instance=signal.get('instance'), node=decision.get('node'),
                    lower_bound_only=decision.get('lower_bound_only',False), status=decision['status'],
                    selected=decision['round'] in numbers, evidence=decision['evidence']))
    resolved=[(_receipt(binding,attachment),artifact) for attachment,binding,artifact in pairs]
    if attachments is None:
        observed,missing=_automatic_sources(state,plan,result)
        selected={(link['artifact_id'],link['profile_source_id'],link['base_id']) for link,_ in resolved}
        resolved.extend((link,artifact) for link,artifact in observed
                        if (link['artifact_id'],link['profile_source_id'],link['base_id']) not in selected)
        coverage.extend(missing)
    included_count=sum(map(len,rows.values()))
    extra_count=result.get('omitted_records',0)
    for link,artifact in resolved:
        if artifact['kind']=='os_metrics':
            values, mark = _os(state,artifact,link,low,high)
        else:
            values, mark = _sql(artifact,link,low,high,source=sources.get(link['profile_source_id']))
        coverage.append(dict(link,kind=artifact['kind'],status=mark,points=len(values)))
        for item in values:
            if included_count<MAX_POINTS:
                rows[item['kind']].append(item)
                included_count+=1
            else:
                extra_count+=1
    _annotate_thresholds(rows, pinned['observation_plan'].get('chart_thresholds', ()))
    if 'sql_wait_duration' in rows:
        ordered = list(labels.items())
        after_wait = list(labels).index('sql_wait') + 1
        ordered.insert(after_wait, ('sql_wait_duration', 'Самое долгое ожидание SQL'))
        labels = dict(ordered)
    return dict(schema_version=1, case_title=pinned['task'],investigation_id=case['investigation_id'],
                source_binding_revision=case['revision'], run_id=run_id, episode_id=result['episode_id'],
                result_reference=result['result_reference'],window=_range(low,high),
                clock_alignment='not_verified', trigger_at=_utc(trigger), gap_count=result['gap_count'],
                gaps=result.get('gaps',[]),source_coverage=coverage,omitted_points=extra_count,retention=result.get('retention'),
                trigger_condition=signal,
                series=[dict(kind=key,title=label,points=sorted(rows[key],key=lambda item:item['at']))
                        for key,label in labels.items()])


def render_html(document, *, nonce=None):
    from secrets import token_hex

    template = Path(__file__).with_name('assets') / 'observation-timeline.html'
    text = template.read_text(encoding='utf-8')
    payload = json.dumps(document, ensure_ascii=False, separators=(',', ':'), allow_nan=False)
    payload = payload.replace('<', chr(92)+'u003c').replace('>', chr(92)+'u003e').replace('&', chr(92)+'u0026')
    return text.replace('__NONCE__', nonce or token_hex(16)).replace('__DATA__', payload).encode('utf-8')


def write_html(document, output):
    output = fs.safe(Path(output))
    if output.suffix.lower() != '.html':
        raise InputError('Укажите отдельный файл хронологии с расширением .html.')
    rendered = render_html(document)
    with output.open('xb') as stream:
        stream.write(rendered)
    return dict(status='written', path=str(output), sha256=sha256(rendered).hexdigest(),
                run_id=document['run_id'], investigation_id=document['investigation_id'])
