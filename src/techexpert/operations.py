"""Durable single-owner SC01 runs. Repeated keys reuse evidence, never repeat work."""
from contextlib import ExitStack, nullcontext
import hashlib
import os
from pathlib import Path
import shutil
import stat
import time

from . import __version__
from . import capabilities,operation_state as fs,operation_process,kernel_context
from . import check_history,context_intake,context_program,os_observation,sql_text
from .inputs import InputError
from .storage import ROOT

TERMINAL={'succeeded','partial','invalid_input','failed','cancelled','interrupted'}
FLOOR=10*1024**3
DISK=256*1024**2
REMOTE_OS_STOP_LIMITATION = 'Remote SSH/WinRM process stop is unknown after an interrupted connection; the remote probe has its own duration bound.'

def _semantic(request):
    result={k:v for k,v in request.items() if k!='executor_id'}
    if request['operation']=='code.execute':
        # Additive empty source lists grant no access. They must not invalidate
        # an old durable key or rewrite its original plan/audit on a new bundle.
        args=dict(result['arguments']);scope=args.get('scope',{})
        args['scope']={k:v for k,v in scope.items() if not (type(v) is list and not v)}
        result['arguments']=args
    return result
def _space(path):
    for parent in (path,*path.parents):
        if parent.exists():
            if shutil.disk_usage(parent).free<FLOOR:raise InputError('not enough free space; managed operations retain a 10 GiB floor; select a local state volume with space')
            return
    raise InputError('operation volume is unavailable')

def _context(state,request):
    if 'context' not in request:return None
    from .investigations import load
    context=request['context']
    if request['operation']==context_program.OPERATION:
        from .context_policy import selected_investigation
        doc=selected_investigation(state,context['investigation_id'],context['expected_revision'])
    else:doc=load(state,context['investigation_id'])
    if doc['revision']!=context['expected_revision']:raise InputError('investigation revision conflict; reload before a new operation')
    return dict(**context,report_sha256=fs.digest(doc),profile_sha256=doc['profile_sha256'])

def _version_observation(previous_plan=None):
    from . import knowledge
    from .readiness import read_inventory

    manifest = read_inventory(ROOT)
    versions = dict(product=__version__, rules_inventory_sha256=fs.digest(manifest),
                    sql_text_projection=sql_text.PROFILE)
    registered = sorted(manifest['components']['knowledge'])
    members = [name.removeprefix('knowledge/') for name in registered if name.startswith('knowledge/')]
    root = ROOT/'knowledge'
    if previous_plan and previous_plan.get('knowledge_members_sha256'):
        pinned = previous_plan['versions']
        if pinned['rules_inventory_sha256'] == versions['rules_inventory_sha256']:
            try:
                legacy, snapshot = knowledge.read_member_digests(root, members)
            except (OSError, ValueError):
                pass
            else:
                if snapshot == previous_plan['knowledge_members_sha256'] and legacy == pinned['knowledge']:
                    label = previous_plan.get('knowledge_catalogue_revision')
                    if isinstance(label, str):
                        return dict(versions, knowledge=legacy), snapshot, label

    library = knowledge.load_library(root, include_member_digest=True)
    # A local library may differ from the installed inventory. Only reuse the
    # manifest's exact member list when the full validator selected that list.
    snapshot = (library['members_sha256']
                if len(members) == len(registered) and members == library['package_members'] else None)
    return dict(versions, knowledge=library['legacy_digest']), snapshot, library['revision']


def _matches_versions(plan):
    versions, snapshot, _ = _version_observation(plan)
    expected_snapshot = plan.get('knowledge_members_sha256')
    return versions == plan['versions'] and (expected_snapshot is None or expected_snapshot == snapshot)

def _snapshot_folder(state,kind,identifier,revision=None):
    if kind not in ('cases','artifacts','comparisons','investigations') or not isinstance(identifier,str) or len(identifier)!=32 or any(c not in 'abcdef0123456789' for c in identifier):
        raise InputError('invalid operation product identity')
    base=fs.safe(Path(state)/kind/identifier)
    if kind=='investigations':
        if type(revision) is not int or not 1<=revision<=1000:raise InputError('immutable investigation revision required')
        return fs.safe(base/'revisions'/str(revision).zfill(6))
    if revision is not None:raise InputError('unexpected snapshot revision')
    return base


def _guard_dependency_paths(state,kind,identifier):
    if kind not in ('cases','artifacts','comparisons'):raise InputError('unsupported investigation dependency')
    base=_snapshot_folder(state,kind,identifier);fs.inventory(base)
    if kind=='comparisons':
        report=fs.read(base/'report.json',2*1024**2)
        if type(report) is not dict or type(report.get('input_reports')) is not list:raise InputError('invalid comparison dependencies')
        seen=set()
        for reference in report['input_reports']:
            if type(reference) is not dict:raise InputError('invalid comparison dependency')
            value=reference.get('case_id')
            case=_snapshot_folder(state,'cases',value)
            if value not in seen:fs.inventory(case);seen.add(value)


def _verify_target(state,kind,identifier,*,inputs=None,revision=None):
    if kind not in ('cases','artifacts','comparisons','investigations') or not isinstance(identifier,str) or len(identifier)!=32 or any(c not in 'abcdef0123456789' for c in identifier):
        raise InputError('invalid operation product identity')
    if kind=='investigations':
        from .investigation_retention import require_available
        require_available(state,identifier)
    base=_snapshot_folder(state,kind,identifier,revision);fs.inventory(base)
    if kind=='investigations':
        from .investigations import load,revision_folder
        fs.safe(Path(state)/kind/identifier/'head.json')
        for number in range(1,revision+1):
            for name in ('report.json','report.md','receipt.json'):fs.safe(revision_folder(state,identifier,number)/name)
        metadata=fs.read(base/'report.json',2*1024**2)
        references=metadata.get('attachments') if type(metadata) is dict else None
        if type(references) is not list or len(references)>16:raise InputError('invalid investigation dependencies')
        kinds=dict(case='cases',artifact='artifacts',comparison='comparisons')
        for reference in references:
            if type(reference) is not dict or reference.get('kind') not in kinds:raise InputError('unsupported investigation dependency')
            _guard_dependency_paths(state,kinds[reference['kind']],reference.get('target_id'))
        return load(state,identifier,revision=revision)
    if kind=='cases':
        from .storage import verified_case
        return verified_case(state,identifier)
    if kind=='artifacts':
        from .artifacts import load_artifact
        return load_artifact(state,identifier,input_state_dir=inputs)
    from .storage import load_comparison
    return load_comparison(state,identifier,input_state_dir=inputs)


def _directory_identity(path):
    info = fs.safe(path).lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
        raise InputError('promotion requires an ordinary owned directory')
    return info.st_dev, info.st_ino


def _require_free_destination(path):
    try:
        fs.safe(path).lstat()
    except FileNotFoundError:
        return
    raise InputError('operation product target already exists; refusing replacement')


def _move_prepared_windows(source, destination, *, verify, stop):
    # Delete sharing on an ordinary reader can block the directory rename. Only
    # retry that move, with the same staged object and checked product identity.
    watched = (source, source.parent, destination.parent)
    identity = tuple(_directory_identity(path) for path in watched)
    pauses = (.04, .08, .16, .32)
    for attempt in range(len(pauses) + 1):
        _require_free_destination(destination)
        try:
            os.rename(source, destination)
            return
        except OSError as exc:
            if getattr(exc, 'winerror', None) not in (5, 32):
                raise
            if attempt == len(pauses) or not all(inode for _, inode in identity) or stop():
                raise InputError(fs.PROMOTION_BLOCKED) from exc
            time.sleep(pauses[attempt])
            if stop():
                raise InputError(fs.PROMOTION_BLOCKED) from exc
            _require_free_destination(destination)
            if tuple(_directory_identity(path) for path in watched) != identity:
                raise InputError('operation product directory identity changed before retry') from exc
            verify()
            if stop():
                raise InputError(fs.PROMOTION_BLOCKED) from exc
            if tuple(_directory_identity(path) for path in watched) != identity:
                raise InputError('operation product directory identity changed before retry') from exc


def _promote(state,folder,worker):
    targets=worker['targets']
    if not isinstance(targets,list) or len(targets)>1:raise InputError('unexpected operation products')
    for target in targets:
        kind=target['kind'];identifier=target['id']
        if kind not in ('cases','artifacts','comparisons'):raise InputError('unexpected managed product kind')
        source=fs.safe(folder/'work-state'/kind/identifier);destination=fs.safe(Path(state)/kind/identifier)
        root=folder/'work-state' if source.exists() else state
        if kind == 'comparisons':
            from .case_retention import case_writers
            guard = case_writers(state, (item['case_id'] for item in worker['data']['input_reports']))
        elif kind=='artifacts' and worker['data'].get('kind') in (capabilities._fix.KIND, capabilities._apdex.KIND):
            from .case_retention import case_writers
            guard = case_writers(state,(item['id'] for item in worker['data']['result']['dependencies'] if item['kind']=='cases'))
        elif kind == 'cases' and 'time_correction' in worker['data']:
            from .case_retention import case_writers
            guard = case_writers(state, (worker['data']['time_correction']['original_case_id'],))
        else:
            guard = nullcontext()
        with guard:
            expected = fs.digest(worker['data'])

            def verify():
                loaded = _verify_target(root, kind, identifier, inputs=state)
                if fs.digest(loaded) != expected:
                    raise InputError('operation product disagrees with sealed worker output')
                if kind == 'cases' and 'time_correction' in loaded:
                    from .tj_time_correction import verify_parent
                    parent = _verify_target(state, 'cases', loaded['time_correction']['original_case_id'])
                    verify_parent(loaded, parent)

            verify()
            if source.exists():
                if destination.exists():raise InputError('operation product target already exists; refusing replacement')
                fs.private(destination.parent)
                if os.name == 'nt':
                    _move_prepared_windows(source, destination, verify=verify,
                                           stop=lambda: (folder/'cancel.json').exists() or kernel_context.stop())
                else:
                    os.rename(source, destination)
                from .windows_native import protect_directory
                protect_directory(destination)
            _verify_target(state,kind,identifier)

def _snapshots(state,operation,args,data,*,output=None):
    if data is None:return []
    references=[]
    def add(kind,identifier,revision=None):
        target_state=output if output is not None and (output/kind/identifier).exists() else state
        report=_verify_target(target_state,kind,identifier,inputs=state,revision=revision)
        reference=dict(kind=kind,id=identifier,report_digest=fs.digest(report))
        if revision is not None:reference['revision']=revision
        base=_snapshot_folder(target_state,kind,identifier,revision)
        reference['receipt_digest']=fs.digest(fs.read(base/'receipt.json',8192))
        if reference not in references:references.append(reference)
        return report
    if operation in capabilities._remote.OPERATIONS:capabilities._remote.pin(state,operation,args,data,add)
    elif operation in capabilities._logcfg.OPERATIONS:capabilities._logcfg.pin(state,operation,args,data,add)
    elif operation=='sample.describe':
        from .sample_description import pin
        pin(state,args,data,add,references)
    elif operation=='source.compare':
        from .source_changes import pin
        pin(state,args,data,add,references)
    elif operation.startswith('case.') and operation!='case.compare':add('cases',data.get('case_id',args.get('case_id')))
    elif operation in ('case.compare','comparison.show'):
        report=add('comparisons',data['comparison_id'])
        for item in report['input_reports']:add('cases',item['case_id'])
    elif operation in ('input.inspect','os.collect','os.import','artifact.show',capabilities._fix.OPERATION,
                       capabilities._apdex.OPERATION):add('artifacts',data['artifact_id'])
    elif operation in capabilities._diagnostics.CREATORS|capabilities._diagnostics.ARTIFACT_READS:
        add('artifacts',data['artifact_id'])
    elif operation=='investigation.sources':
        if data['investigation_id']!=args['investigation_id'] or data['revision']!=args['revision']:raise InputError('source context revision disagrees with request')
        add('investigations',data['investigation_id'],data['revision'])
    elif operation=='code.execute':
        for call in data['calls']:
            for reference in call.get('snapshots',[]):
                add(reference['kind'],reference['id'],reference.get('revision'))
                if reference not in references:raise InputError('CodeMode retained snapshot identity mismatch')
    elif operation==context_program.OPERATION:
        from .investigations import _digest
        for kind,identifier,expected in sorted(context_program.pins(data)):
            if _digest(add(kind,identifier))!=expected:
                raise InputError('retained material disagrees with the protected program view')
    if operation in ('case.analyze','jr.import','os.import','apdex.import') and args.get('input_plan'):
        parent=add('artifacts',args['input_plan'])
        intake=data.get('input_intake') if operation=='case.analyze' else data.get('result',{}).get('input_intake')
        if (type(intake) is not dict or intake.get('artifact_id')!=args['input_plan']
            or intake.get('plan_report_digest')!=fs.digest(parent)):raise InputError('captured input catalogue identity mismatch')
    from . import logcfg_observation, profile_journals
    selector = args.get('profile_journal', {})
    if selector.get('read_mode') == profile_journals.FIXED_PREFIX:
        profile_journals.pin_prefix(operation, args, data, add)
    if 'logcfg_id' in selector or logcfg_observation.INSPECTION_SELECTORS & selector.keys():
        profile_journals.pin_logcfg(operation, selector, data, add)
    if 'retained_tj' in args:
        from .tj_time_correction import pin
        pin(args, data, add)
    return references

def _worker(folder):
    value=fs.read(folder/'worker-result.json');receipt=fs.read(folder/'worker-receipt.json',8192)
    if (not isinstance(value,dict) or value.get('schema_version')!=1 or fs.digest(value)!=receipt.get('sha256')
        or value.get('status') not in TERMINAL or not isinstance(value.get('targets'),list)):
        raise InputError('sealed worker result integrity mismatch')
    return value

def _fit_view(view,budget,*,strict=False):
    view=kernel_context.attach(view)
    if len(fs.encode(view))<=budget:return view
    if strict:raise InputError('output_limit')
    review=view.get('current_knowledge_review',{})
    review_status=review.get('status','not_checked')
    if not isinstance(review_status,str) or len(review_status)>64:review_status='unknown'
    snapshots=view.get('snapshots',[]);evidence=view.get('evidence',[])
    execution_status=view.get('execution_status',view['status'])
    small=dict(schema_version=1,run_id=view['run_id'],operation=view['operation'],
        status='partial' if view['status'] in TERMINAL else view['status'],execution_status=execution_status,
        data=None,data_omitted=True,truncated=True,snapshots=snapshots[:3],evidence=evidence[:3],
        omitted_snapshots=max(0,len(snapshots)-3),omitted_evidence=max(0,len(evidence)-3),
        full_result_retained=bool(view.get('integrity_verified')),integrity_verified=bool(view.get('integrity_verified')),
        replayed=bool(view.get('replayed')),limits=view['limits'],stop_verified=view.get('stop_verified',False),
        cancellation_requested=view.get('cancellation_requested',False),
        current_knowledge_review=dict(status=review_status,review_required=review_status!='unchanged',
            technical_truth_judged=False,truncated=True,scope='bounded presentation only; inspect applicable knowledge before reuse'),
        limitations=['Full current presentation exceeds max_result_bytes. Stored result is unchanged; no processing was repeated. Data and review details are omitted.'])
    for key in ('owner','child','cancel_too_late','current_product_version','recovery_previous_reason','kernel_call_id','kernel_limits'):
        if key in view:small[key]=view[key]
    if len(fs.encode(small))>budget:raise InputError('output_limit')
    return small

def _legacy_sql_evidence(state, artifact_id):
    from .artifacts import read_artifact_record, requires_sql_review

    report, _ = read_artifact_record(state, artifact_id)
    return requires_sql_review(report)


def _protect_sql_presentation(state, plan, view):
    data = view['data']
    if not data or plan['versions'].get('sql_text_projection') == sql_text.PROFILE:
        return
    request = plan['request']
    operation = request['operation']
    kind = data.get('kind')
    if operation in ('artifact.show', 'postgresql.observe', 'sqlserver.observe') and kind in sql_text.PROFILES:
        safe = sql_text.safe_result(data['result'], kind)
        view['data'] = dict(data, result=safe)
        return
    withheld = operation == 'artifact.evidence' and _legacy_sql_evidence(state, request['arguments']['artifact_id'])
    if operation == 'code.execute':
        for call in data.get('calls', ()):
            identifier = call.get('run_id')
            if not identifier or not call.get('output_sha256'):
                continue
            used = call.get('operation')
            if used in ('postgresql.observe', 'sqlserver.observe'):
                adapter = used.split('.', 1)[0]
                if plan['versions'].get('sql_text_projection') != sql_text.PROFILES[adapter]:
                    withheld = True
                    break
            if used in ('artifact.evidence', 'artifact.show'):
                child = fs.plan(fs.folder(state, identifier))['request']
                if _legacy_sql_evidence(state, child['arguments']['artifact_id']):
                    withheld = True
                    break
    if withheld:
        view.update(status='partial', data=None, stop_reason='legacy_sql_output_requires_review',
                    result_availability='review_required')
        view['limitations'] = [*view['limitations'],
            'The verified historical output is retained. Its SQL contents require local review before delivery.']


def _present(state,plan,value,*,replayed,strict=False,recovery_reason=None):
    data=value['data'] or {};request=plan['request']
    if request['operation']==context_program.OPERATION:
        view=dict(context_program.present(value),integrity_verified=True,replayed=replayed,
                  cancellation_requested=value.get('cancellation_requested',False) or
                                         fs.safe(fs.folder(state,value['run_id'])/'cancel.json').exists())
        filtered=_fit_view(view,request['budget']['max_result_bytes'],strict=strict)
        return context_program.withhold(state,view) or filtered
    if context_intake.protects(request):
        view=dict(context_intake.envelope(value, value['data']), integrity_verified=True,replayed=replayed,
                  cancellation_requested=value.get('cancellation_requested',False) or
                                         fs.safe(fs.folder(state,value['run_id'])/'cancel.json').exists())
        return _fit_view(view,request['budget']['max_result_bytes'],strict=strict)
    from . import knowledge_review as knowledge_status
    if request['operation']=='artifact.show' and data.get('kind')=='knowledge_use':
        knowledge_review=knowledge_status.review_use(state,data['artifact_id'])
    else:
        basis=(data if 'knowledge_revision' in data and not request['operation'].startswith('knowledge.')
            else dict(knowledge_revision=plan['versions'].get('knowledge')))
        knowledge_review = _review_legacy_basis(basis, plan)
    view=dict(value,integrity_verified=True,replayed=replayed,current_product_version=__version__,current_knowledge_review=knowledge_review,
        cancellation_requested=value.get('cancellation_requested',False) or fs.safe(fs.folder(state,value['run_id'])/'cancel.json').exists())
    _protect_sql_presentation(state, plan, view)
    if recovery_reason is None:
        recovery_reason=fs.read(fs.folder(state,value['run_id'])/'status.json',64*1024).get('recovery_previous_reason')
    if recovery_reason:
        if not isinstance(recovery_reason,str) or len(recovery_reason)>512:raise InputError('invalid recovery diagnostic')
        view['recovery_previous_reason']=recovery_reason
    return _fit_view(view,request['budget']['max_result_bytes'],strict=strict)

def _review_legacy_basis(basis, plan):
    from . import knowledge_review

    if plan.get('knowledge_catalogue_revision') is not None:
        try:
            versions, _, revision = _version_observation(plan)
        except knowledge_review.ERRORS:
            pass
        else:
            return knowledge_review.compare_legacy_revision(basis, versions['knowledge'], revision)
    return knowledge_review.review_legacy_report(basis)


def _nested_stopped(state,folder,plan,current):
    if plan['request']['operation'] not in capabilities.PROGRAM_EXECUTIONS:return True
    if current.get('process',{}).get('tree_finished') is True and os.name=='nt':return True
    from .code_runtime import nested_observations
    return nested_observations(state,folder.name)['stop_verified']


def _program_guard(state,folder,plan,*,finishing=False,reserve_bytes=0,reserve_files=0):
    if plan['request']['operation'] not in capabilities.PROGRAM_EXECUTIONS:return None
    from .code_runtime import enforce_owned_limit
    return enforce_owned_limit(state,folder.name,require_audit=finishing,reserve_bytes=reserve_bytes,reserve_files=reserve_files)


def _finish(state,folder,plan,current,worker,*,replayed=False,parent_guard=None):
    request=plan['request'];data=worker['data']
    if not _nested_stopped(state,folder,plan,current):raise InputError('nested program jobs are active or unknown; retain evidence')
    _program_guard(state,folder,plan,finishing=True)
    if request['operation'] in capabilities.PROGRAM_EXECUTIONS and data is not None:
        from .code_runtime import verify_audit
        verify_audit(state,folder.name,data)
    snapshots=_snapshots(state,request['operation'],request['arguments'],data,output=folder/'work-state')
    def truncated(value):
        if isinstance(value,dict):return any((v is True and (k=='truncated' or k.endswith('_truncated') or k=='preview_limited')) or (k=='next_offset' and v is not None) or truncated(v) for k,v in value.items())
        return isinstance(value,list) and any(truncated(v) for v in value)
    collection_status=data.get('result',{}).get('collection_status') if isinstance(data,dict) else None
    stop_reason=worker.get('stop_reason') or ('cancelled' if worker['status']=='cancelled' else collection_status if collection_status not in (None,'completed') else None)
    value=dict(schema_version=1,run_id=folder.name,operation=request['operation'],status=worker['status'],data=data,
        executor_id=request['executor_id'],executor_identity_basis='caller_reported',context=plan['context'],versions=plan['versions'],
        snapshots=snapshots,evidence=[dict(kind=s['kind'],id=s['id'],report_digest=s['report_digest'],**({'revision':s['revision']} if 'revision' in s else {})) for s in snapshots],
        limits=request['budget'],metrics=worker['metrics'],process=current.get('process'),stop_reason=stop_reason,
        stop_verified=True,cancellation_requested=(folder/'cancel.json').exists(),truncated=bool(truncated(data)),
        message=worker.get('message'),limitations=[
            'Tool execution and source checks are not AI diagnosis or historical completeness.',
            'Executor ID is caller-reported; this is a local run registry, not an authorization service.',
            'Model/harness resources are unknown. Disk budgets are monitored, not an atomic filesystem quota.',
            ('Managed CLI controller admission/replay/finalization is bounded and measured separately in kernel-call receipts; thin transport remains outside that process quota.' if plan.get('kernel') else 'Direct internal engine: worker limits exclude admission, replay and final control-layer verification/commit.'),
            REMOTE_OS_STOP_LIMITATION,
            'Source-check and knowledge reads retain their bounded output, not an independent full source snapshot.'])
    if context_intake.protects(request):
        value = context_intake.seal(value, data)
        stop_reason = value['stop_reason']
    elif request['operation']==context_program.OPERATION:
        value=context_program.public_state(value)
        stop_reason=value.get('stop_reason')
    if 'os_observation' in plan:
        value['observation_reservation']=plan['os_observation']['reservation']
    prepared_path=folder/'prepared-output.json'
    if prepared_path.exists():
        prepared=fs.read(prepared_path)
        if not isinstance(prepared,dict):raise InputError('prepared output integrity mismatch')
        sealed=prepared.get('value')
        if (prepared.get('schema_version')!=1 or not isinstance(sealed,dict) or type(sealed.get('cancellation_requested')) is not bool
            or prepared.get('sha256')!=fs.digest(sealed) or prepared.get('plan_sha256')!=fs.digest(plan)
            or prepared.get('worker_sha256')!=fs.digest(worker)
            or type(prepared.get('full_reply_bytes')) is not int
            or not 0<prepared['full_reply_bytes']<=request['budget']['max_result_bytes']
            or fs.digest(dict(value,cancellation_requested=sealed['cancellation_requested']))!=fs.digest(sealed)):
            raise InputError('prepared output integrity mismatch')
        value=sealed
        presented=None
    else:
        # Seal the exact first payload only after the entire original view fits.
        # Recovery diagnostics must never grow/rewrite that validated payload.
        presented=_present(state,plan,value,replayed=False,strict=True,recovery_reason='')
        fs.write(prepared_path,dict(schema_version=1,value=value,sha256=fs.digest(value),plan_sha256=fs.digest(plan),
            worker_sha256=fs.digest(worker),full_reply_bytes=len(fs.encode(presented))))
    _program_guard(state,folder,plan,finishing=True)
    recovery_reason=current.get('recovery_previous_reason') or (current.get('stop_reason') if replayed else None)
    if presented is None or replayed:
        presented=_present(state,plan,value,replayed=replayed,recovery_reason=recovery_reason)
    output=folder/'output.json'
    if output.exists() and fs.digest(fs.read(output))!=fs.digest(value):raise InputError('incomplete output disagrees with prepared output; refusing replacement')
    if parent_guard:parent_guard(force=True)
    _promote(state,folder,worker)
    if parent_guard:parent_guard(force=True)
    if _snapshots(state,request['operation'],request['arguments'],data)!=snapshots:raise InputError('promoted snapshot changed before result commit')
    if not output.exists():fs.write(output,value)
    # Leave a bounded64KiB for the receipt and advisory status/journal. Large
    # output/prepared files are measured before any public result receipt.
    _program_guard(state,folder,plan,finishing=True,reserve_bytes=65536,reserve_files=2)
    fs.write(folder/'output-receipt.json',dict(sha256=fs.digest(value)))
    current.update(status=value['status'],finished_at=fs.stamp(),heartbeat_at=fs.stamp(),stop_verified=True,stop_reason=stop_reason)
    if recovery_reason:current['recovery_previous_reason']=recovery_reason
    fs.record(folder,current,'result_verified');return presented

def result(state,run_id):
    folder=fs.folder(state,run_id);plan=fs.plan(folder)
    try:
        return _result(state,run_id,folder,plan)
    except (OSError,ValueError,KeyError,TypeError,RecursionError):
        if context_intake.protects(plan['request']):
            raise InputError('Saved intake material could not be verified.') from None
        if plan['request']['operation']==context_program.OPERATION:
            raise InputError('Saved protected program could not be verified.') from None
        raise


def _result(state,run_id,folder,plan):
    if not (folder/'output.json').exists() or not (folder/'output-receipt.json').exists():return status(state,run_id)
    value=fs.read(folder/'output.json');receipt=fs.read(folder/'output-receipt.json',8192)
    if value.get('run_id')!=run_id or fs.digest(value)!=receipt.get('sha256'):raise InputError('operation output integrity mismatch')
    if plan['request']['operation']==context_program.OPERATION:
        denied=context_program.withhold(state,value)
        if denied is not None:return denied
    if plan['request']['operation'] in capabilities.PROGRAM_EXECUTIONS and value['data'] is not None:
        from .code_runtime import verify_audit
        verify_audit(state,run_id,value['data'])
    _verify_retained_snapshots(state, value)
    return _present(state,plan,value,replayed=True)


def _verify_retained_snapshots(state, value):
    for snapshot in value['snapshots']:
        kind, identifier, revision = snapshot['kind'], snapshot['id'], snapshot.get('revision')
        report = _verify_target(state, kind, identifier, revision=revision)
        receipt_path = _snapshot_folder(state, kind, identifier, revision)/'receipt.json'
        if (fs.digest(report) != snapshot['report_digest']
            or fs.digest(fs.read(receipt_path, 8192)) != snapshot['receipt_digest']):
            raise InputError('operation retained snapshot identity mismatch')

def status(state,run_id):
    folder=fs.folder(state,run_id);plan=fs.plan(folder);current=fs.read(folder/'status.json',64*1024)
    has_output=(folder/'output.json').exists();has_receipt=(folder/'output-receipt.json').exists()
    if current['status'] in TERMINAL and has_output and has_receipt:return result(state,run_id)
    owner=fs.inspect_process(current['owner']);child=fs.inspect_process(current['child']) if current.get('child') else dict(state='not_recorded')
    view=dict(current,operation=plan['request']['operation'],cancellation_requested=(folder/'cancel.json').exists(),
        observed_processes=dict(owner=owner,child=child),stop_verified=current.get('stop_verified',False),data=None,
        snapshots=[],evidence=[],truncated=False,context=plan['context'],limits=plan['request']['budget'],
        limitations=['Heartbeat age alone does not establish process completion. No request is restarted by status.'])
    if view['operation'] == 'os.collect':
        collector = plan.get('os_observation', {}).get('collector', plan['request']['arguments'])
        if collector.get('transport') in ('ssh', 'winrm'):
            view['limitations'].append(REMOTE_OS_STOP_LIMITATION)
    if has_output!=has_receipt:
        view.update(status='partial',execution_status=current['status'],result_availability='incomplete_commit')
    elif current.get('stop_reason')==fs.PROMOTION_BLOCKED and view['stop_verified']:
        view['result_availability'] = 'commit_blocked'
    if context_intake.protects(plan['request']):
        view=context_intake.envelope(view,None)
    elif plan['request']['operation']==context_program.OPERATION:
        view=context_program.public_state(view)
    return _fit_view(view,plan['request']['budget']['max_result_bytes'])

def cancel(state,run_id,*,executor_id):
    capabilities.validate(executor_id,capabilities.string(128,pattern='[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}'))
    folder=fs.folder(state,run_id);current=status(state,run_id)
    if current['status'] in TERMINAL:return _fit_view(dict(current,cancel_too_late=True),current['limits']['max_result_bytes'])
    path=fs.safe(folder/'cancel.json')
    if not path.exists():fs.write(path,dict(requested_at=fs.stamp(),executor_id=executor_id,reason='user_requested'))
    updated=status(state,run_id)
    if updated['status'] in TERMINAL:updated=dict(updated,cancel_too_late=True)
    return _fit_view(updated,updated['limits']['max_result_bytes'])

def run(state,request,*,parent_guard=None,version_plan=None):
    with ExitStack() as admission:
        return _run(state, request, admission, parent_guard=parent_guard, version_plan=version_plan)


def _run(state,request,admission,*,parent_guard=None,version_plan=None):
    original=request;state=fs.safe(state);submitted=capabilities.normalize_request(request)
    request = context_program.default_duration_scope(submitted) if submitted['operation'] == context_program.OPERATION else submitted
    run_id=hashlib.sha256(request['operation_key'].encode()).hexdigest();folder=fs.folder(state,run_id)
    if folder.exists():
        for _ in range(50):
            if (folder/'plan-receipt.json').exists():break
            time.sleep(.01)
        old=fs.plan(folder)
        # A pre-existing key can have an omitted ceiling from a previous release.
        saved_request = _semantic(old['request'])
        if saved_request != _semantic(request) and saved_request != _semantic(submitted):
            raise InputError('operation key conflict; a changed request requires a new key')
        return _fit_view(dict(result(state,run_id),replayed=True),request['budget']['max_result_bytes'])
    from .investigation_retention import request_ids, writer as report_writer
    dependencies=request_ids(state,request)
    for identifier in dependencies:
        admission.enter_context(report_writer(state, identifier))
    context = _context(state,request)
    versions, knowledge_members, knowledge_revision = _version_observation(version_plan)
    history=check_history.binding(state,request,context,versions) if parent_guard is None else None
    if history is not None:
        reason,previous=check_history.previous(state,request,context,history)
        if reason:
            return check_history.declined(request,run_id,reason,previous)
    _space(state)
    observation,ledger=os_observation.prepare_run(state,request,context,run_id)
    fs.private(folder.parent)
    try:folder.mkdir()
    except FileExistsError:
        admission.close()
        return run(state,original,parent_guard=parent_guard,version_plan=version_plan)
    fs.private(folder)
    with fs.writer(folder):
        started=time.monotonic();plan=dict(schema_version=fs.plan_schema(request),request=request,state_dir=str(state),context=context,versions=versions,
            deadline_monotonic=started+request['budget']['timeout_seconds'],created_at=fs.stamp(),investigation_dependencies=dependencies)
        if knowledge_members is not None:
            plan['knowledge_members_sha256'] = knowledge_members
            plan['knowledge_catalogue_revision'] = knowledge_revision
        if history is not None or request['operation']==context_program.OPERATION:
            plan['check_binding']=history
        if observation is not None:
            plan['os_observation']=observation
            plan['deadline_monotonic']=min(plan['deadline_monotonic'],started+observation['collector']['duration_seconds']+30,
                                           started+os_observation.time_left(observation))
        boundary=kernel_context.current()
        if boundary:
            plan['deadline_monotonic']=min(plan['deadline_monotonic'],boundary['deadline'])
            plan['kernel']=dict(call_id=boundary['call_id'],deadline=boundary['deadline'],parent=boundary['parent'])
            if boundary.get('cancel_file'):plan['kernel']['cancel_file']=boundary['cancel_file']
            if boundary.get('cancel_files'):plan['kernel']['cancel_files']=boundary['cancel_files']
            if boundary.get('limits'):plan['kernel']['limits']=boundary['limits']
        fs.write(folder/'plan.json',plan)
        timeout=request['budget']['timeout_seconds'] if observation is None else max(0,plan['deadline_monotonic']-started)
        current=dict(schema_version=1,run_id=run_id,status='preparing',owner=fs.process_identity(os.getpid()),child=None,
            executor_id=request['executor_id'],heartbeat_at=fs.stamp(),started_at=fs.stamp(),timeout_seconds=timeout,stop_verified=False)
        fs.record(folder,current,'claimed');fs.private(folder/'work-state')
        if observation is not None:
            os_observation.commit_reservation(state,context,ledger)
        fs.write(folder/'plan-receipt.json',dict(sha256=fs.digest(plan)))
        admission.close()
        stopping=None;last_check=0;last_heartbeat=started
        def stop_reason():
            if (folder/'cancel.json').exists():return 'cancelled'
            boundary_stop=kernel_context.stop()
            if boundary_stop:return boundary_stop
            if time.monotonic()>=plan['deadline_monotonic']:return 'timeout'
        def guard():
            nonlocal stopping,last_check,last_heartbeat
            if parent_guard:parent_guard()
            now=time.monotonic();reason=stop_reason()
            if current['status']=='starting' and (folder/'worker-started.json').exists():
                observed=fs.read(folder/'worker-started.json',8192)
                if observed.get('child')!=current['child'] or observed.get('plan_sha256')!=fs.digest(plan):raise InputError('worker start acknowledgement disagrees with owned process')
                current.update(status='running',heartbeat_at=fs.stamp());fs.record(folder,current,'execution_started')
            if reason:
                if stopping is None:
                    stopping=now;current.update(status='stopping',stop_reason=reason);fs.record(folder,current,'stop_requested')
                if now-stopping>=2:raise InputError(reason)
            if now-last_check>=.2:
                last_check = now
                _space(folder)
                usage = _program_guard(state, folder, plan)
                if usage is None:
                    usage = fs.inventory(folder)
                if usage['bytes'] > DISK:
                    raise InputError('owned_disk_limit')
                for name in ('stdout.bin','stderr.bin','worker-result.json'):
                    path=folder/name
                    if path.exists() and path.stat().st_size>request['budget']['max_result_bytes']:raise InputError('output_limit')
                current['owned_disk']=usage
            if now-last_heartbeat>=5:
                last_heartbeat=now;current['heartbeat_at']=fs.stamp();fs.record(folder,current,'heartbeat')
        def on_started(pid):
            if _context(state,request)!=context:raise InputError('investigation context changed before launch')
            current.update(status='starting',child=fs.process_identity(pid),heartbeat_at=fs.stamp())
            if current['child']['state']!='running' or not current['child']['lifetime']:raise InputError('worker lifetime identity unknown; execution not permitted')
            fs.record(folder,current,'child_recorded')
            fs.write(folder/'start-permit.json',dict(plan_sha256=fs.digest(plan),child=current['child']))
        try:
            guard()
            reason=stop_reason()
            if reason:
                current.update(status='cancelled' if reason=='cancelled' else 'failed',stop_verified=True,stop_reason=reason,finished_at=fs.stamp())
                fs.record(folder,current,'not_started');return status(state,run_id)
            memory=request['arguments']['resources']['memory_bytes'] if request['operation'] in capabilities.PROGRAM_EXECUTIONS else 1024**3
            process=operation_process.run(folder,guard=guard,on_started=on_started,timeout=timeout+3,memory_bytes=memory)
            current['process']=process;current['stop_verified']=process['tree_finished'] and _nested_stopped(state,folder,plan,current)
            if not process['tree_finished']:raise InputError('owned process tree stop is unknown')
            current['stop_reason']=current.get('stop_reason') or process.get('guard_error') or process.get('stop_reason')
            _program_guard(state,folder,plan)
            # Recovery must retain the controller's observed process metrics as
            # well as the worker payload before any promotion can begin.
            fs.record(folder,current,'worker_stopped')
            if process['exit_code']==0 and (folder/'worker-receipt.json').exists():return _finish(state,folder,plan,current,_worker(folder),parent_guard=parent_guard)
            reason=current['stop_reason'] or stop_reason() or 'worker_failed_before_sealed_result'
            current.update(status='cancelled' if reason=='cancelled' else 'failed',stop_reason=reason,finished_at=fs.stamp())
        except (OSError,ValueError,KeyError,TypeError) as exc:
            current.update(status='failed',stop_reason=current.get('stop_reason') or str(exc)[:512],finished_at=fs.stamp())
        fs.record(folder,current,'execution_stopped')
        return status(state,run_id)

def reconcile(state,run_id):
    folder=fs.folder(state,run_id);plan=fs.plan(folder)
    try:
        return _reconcile(state,run_id,folder,plan)
    except (OSError,ValueError,KeyError,TypeError,RecursionError):
        if context_intake.protects(plan['request']):
            raise InputError('Saved intake could not be recovered. Check the local operation state.') from None
        if plan['request']['operation']==context_program.OPERATION:
            raise InputError('Saved protected program could not be recovered.') from None
        raise


def _reconcile(state,run_id,folder,plan):
    with fs.writer(folder):
        current=fs.read(folder/'status.json',64*1024)
        if current['status'] in TERMINAL and current.get('stop_verified'):
            if (folder/'output.json').exists() and (folder/'output-receipt.json').exists():return result(state,run_id)
            if not (folder/'worker-receipt.json').exists():return status(state,run_id)
        if not _matches_versions(plan):
            raise InputError('operation versions/rules changed; use the compatible bundle or an explicitly reviewed migration')
        for identity in (current['owner'],current.get('child')):
            if identity is None:raise InputError('child state unknown; do not restart this key')
            observed=fs.inspect_process(identity)
            if observed['state'] not in ('not_running','different_lifetime'):raise InputError('owner or child is active/unknown; no takeover')
        if os.name!='nt' and fs.inspect_group(current['child'])['state']!='stopped':
            raise InputError('worker group is active/unknown; leader exit does not verify tree stop')
        if not _nested_stopped(state,folder,plan,current):raise InputError('nested program jobs are active or unknown; no reconciliation')
        if (folder/'worker-receipt.json').exists():
            current.update(stop_verified=True,stop_reason=current.get('stop_reason'))
            return _finish(state,folder,plan,current,_worker(folder),replayed=True)
        current.update(status='interrupted',stop_verified=True,stop_reason='no_sealed_result; retain evidence and use an explicitly reviewed new key',finished_at=fs.stamp())
        fs.record(folder,current,'reconciled_interruption');return status(state,run_id)
