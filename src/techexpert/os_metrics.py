"""OS observation plans, explicit local/SSH/WinRM execution and offline import."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
import time

from . import artifacts, operation_state as fs, os_process, os_storage
from .inputs import InputError,read_snapshot,json_value
from .os_probe import plan,collect,summarize
from .processes import CommandStopped, run_bounded

PROBE=Path(__file__).with_name('os_probe.py')


def validate_request(value, *, bound_process=False):
    allowed={'transport','host','port','duration_seconds','interval_seconds','max_bytes','node','role','python','use_ssl','identity_file','known_hosts_file','storage_path'}
    if bound_process:
        allowed.add('process_target')
    if not isinstance(value,dict) or set(value)-allowed:raise InputError('unsupported collector request field; credentials are not accepted here')
    settings=plan(value.get('duration_seconds',300),value.get('interval_seconds',1),value.get('max_bytes',8388608))
    transport=value.get('transport','local');host=value.get('host','');role=value.get('role','onec')
    if transport not in ('local','ssh','winrm'):raise InputError('transport must be local, SSH or WinRM')
    if role not in ('onec','sql','storage','client','terminal','web','other'):raise InputError('invalid collector role')
    node=value.get('node')
    if node is not None and (not isinstance(node,str) or not 1<=len(node)<=256 or any(ord(c)<32 for c in node)):raise InputError('invalid node label')
    if transport=='ssh':
        if not isinstance(host,str) or not re.fullmatch(r'(?:[A-Za-z_][A-Za-z0-9_.-]{0,63}@)?(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,252}|\[[a-fA-F0-9:]+\])',host):raise InputError('invalid SSH destination')
    elif transport=='winrm':
        if not isinstance(host,str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,252}',host):raise InputError('invalid WinRM hostname')
    elif host:raise InputError('local collection does not accept a remote host')
    use_ssl=value.get('use_ssl',False)
    if type(use_ssl) is not bool:raise InputError('use_ssl must be boolean')
    port=value.get('port',22 if transport=='ssh' else 5986 if use_ssl else 5985)
    if type(port) is not int or not 1<=port<=65535:raise InputError('invalid collector port')
    python=value.get('python','python3' if transport=='ssh' else 'python')
    if not isinstance(python,str) or not re.fullmatch(r'(?:/[A-Za-z0-9_.-]+)*/?python(?:3(?:\.[0-9]{1,2})?)?',python):
        raise InputError('collector Python must be python/python3 or an absolute Unix path ending with it')
    refs={}
    if 'storage_path' in value:
        if transport!='local':
            raise InputError('storage path observations require the local collector')
        refs['storage_path']=os_storage.local_path(value['storage_path'])
    if 'process_target' in value:
        if transport!='local':
            raise InputError('a selected process requires the local collector')
        refs['process_target']=os_process.validate_target(value['process_target'])
    for key in ('identity_file','known_hosts_file'):
        if key in value:
            path=value[key]
            if transport!='ssh' or not isinstance(path,str) or not 1<=len(path)<=2048 or any(ord(c)<32 or c=='"' for c in path):
                raise InputError('invalid SSH file reference')
            refs[key]=path
    return dict(transport=transport,host=host,port=port,role=role,node=node,python=python,use_ssl=use_ssl,**settings,**refs)


def ssh_command(request):
    r=validate_request(request)
    if r['transport']!='ssh':raise InputError('SSH request required')
    # All remote-shell tokens are constants or validated finite numbers/path.
    command=f"{r['python']} - --duration {r['duration_seconds']:g} --interval {r['interval_seconds']:g} --role {r['role']} --max-bytes {r['max_bytes']}"
    options=[]
    if 'identity_file' in r:options+=['-i',r['identity_file'],'-o','IdentitiesOnly=yes']
    if 'known_hosts_file' in r:options+=['-o','UserKnownHostsFile="'+r['known_hosts_file']+'"']
    return ['ssh','-T','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ConnectTimeout=10',*options,
            '-p',str(r['port']),r['host'],command]


def _winrm_address(request, authentication):
    ssl = ' -UseSSL' if request['use_ssl'] else ''
    return f"-ComputerName '{request['host']}' -Port {request['port']} -Authentication {authentication}{ssl}"


def _winrm_open_session(request):
    negotiate = f"$session=New-PSSession {_winrm_address(request, 'Negotiate')} -SessionOption $options"
    host = request['host']
    if host.casefold() == 'localhost' or re.fullmatch(r'\d+(?:\.\d+){3}', host):
        return "$authentication='Negotiate'\n" + negotiate
    kerberos = f"$session=New-PSSession {_winrm_address(request, 'Kerberos')} -SessionOption $options"
    # The first authentication failure occurs before dispatching any collection.
    return f"""$authentication='Negotiate'
try {{
    {negotiate}
}} catch {{
    if ($_.FullyQualifiedErrorId -notlike 'ExplicitCredentialsRequired,*') {{ throw }}
    $authentication='Kerberos'
    {kerberos}
}}"""


def winrm_script(request):
    r = validate_request(request)
    if r['transport'] != 'winrm':
        raise InputError('WinRM request required')
    source = base64.b64encode(PROBE.read_bytes()).decode('ascii')
    cim_source = base64.b64encode(WINRM_CIM_PROBE.encode('utf-8')).decode('ascii')
    return f"""$ErrorActionPreference='Stop'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$OutputEncoding=[Console]::OutputEncoding
$source=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{source}'))
$cimSource=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{cim_source}'))
$options=New-PSSessionOption -OpenTimeout 6000 -OperationTimeout {int((r['duration_seconds'] + 30) * 1000)}
$session=$null
try {{
{_winrm_open_session(r)}
    if ($session.State -ne 'Opened') {{ throw 'Session did not open' }}
    [Console]::Error.WriteLine('techexpert_winrm_authentication=' + $authentication)
    Invoke-Command -Session $session -ScriptBlock {{
        param($code,$cim,$python,$duration,$interval,$role,$byteLimit)
        $ErrorActionPreference='Stop'
        $OutputEncoding=New-Object System.Text.UTF8Encoding($false)
        if ($python -eq 'python') {{
            $program=Get-Command $python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -eq $program -or $program.Source -like '*WindowsApps*') {{
                if ($PSVersionTable.PSVersion -lt [version]'5.1') {{ throw 'Windows CIM requires PowerShell 5.1' }}
                & ([ScriptBlock]::Create($cim)) $duration $interval $role $byteLimit
                return
            }}
            $python=$program.Source
        }}
        $code | & $python - --duration $duration --interval $interval --role $role --max-bytes $byteLimit
        if ($LASTEXITCODE -ne 0) {{ throw 'Remote collector failed' }}
    }} -ArgumentList $source,$cimSource,'{r['python']}',{r['duration_seconds']:g},{r['interval_seconds']:g},'{r['role']}',{r['max_bytes']}
}} finally {{
    if ($null -ne $session) {{ Remove-PSSession -Session $session }}
}}
"""


def _run_winrm(source, *, timeout, max_bytes):
    powershell = Path(os.environ.get('SystemRoot', 'C:/Windows')) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    with tempfile.TemporaryDirectory(prefix='techexpert-winrm-') as temporary:
        script = Path(temporary) / 'winrm.ps1'
        script.write_text(source, encoding='utf-8-sig')
        return run_bounded([str(powershell), '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
                            '-File', str(script)], timeout=timeout, max_bytes=max_bytes)


def _winrm_check_script(request):
    return f"""$ErrorActionPreference='Stop'
$options=New-PSSessionOption -OpenTimeout 6000 -OperationTimeout 3000
$session=$null
try {{
{_winrm_open_session(request)}
    if ($session.State -ne 'Opened') {{ throw 'Session did not open' }}
}} catch {{
    if ($_.FullyQualifiedErrorId -like 'AccessDenied,*') {{
        Write-Output 'winrm_access_denied'
        return
    }}
    $outcome='winrm_session_unavailable'
    if ($_.FullyQualifiedErrorId -like 'ExplicitCredentialsRequired,*') {{
        $outcome='winrm_account_required'
    }}
    # Some client-side WinRM errors occur before the peer is contacted.
    $client=New-Object Net.Sockets.TcpClient
    try {{
        if (-not $client.ConnectAsync('{request['host']}', {request['port']}).Wait(2000)) {{
            $outcome='winrm_port_unavailable'
        }}
    }} catch {{
        $socketError=$_.Exception.GetBaseException()
        $outcome='winrm_port_unavailable'
        if ($socketError -is [Net.Sockets.SocketException] -and
            $socketError.SocketErrorCode -eq [Net.Sockets.SocketError]::ConnectionRefused) {{
            $outcome='winrm_port_refused'
        }}
    }} finally {{
        $client.Dispose()
    }}
    Write-Output $outcome
    return
}} finally {{
    if ($null -ne $session) {{ Remove-PSSession -Session $session }}
}}
Write-Output ('winrm_session_verified ' + $authentication)
"""


def check_winrm(host, *, port, use_ssl):
    """Check one existing remoting session without executing a collector."""
    if not host:
        return dict(status='check_unavailable', reason='winrm_address_required')
    request = validate_request(dict(transport='winrm', host=host, port=port, use_ssl=use_ssl))
    if os.name != 'nt':
        return dict(status='check_unavailable', reason='winrm_windows_required')
    try:
        code, output, _ = _run_winrm(_winrm_check_script(request), timeout=12, max_bytes=4096)
    except CommandStopped as exc:
        reason = 'winrm_check_timeout' if exc.reason == 'timeout' else 'winrm_session_unavailable'
        return dict(status='unavailable', reason=reason)
    except (OSError, InputError):
        return dict(status='check_unavailable', reason='winrm_session_unavailable')
    marker = output.strip() if code == 0 else b''
    verified = re.fullmatch(rb'winrm_session_verified (Negotiate|Kerberos)', marker)
    if verified:
        return dict(status='winrm_session_verified', authentication=verified[1].decode('ascii'))
    if marker == b'winrm_access_denied':
        return dict(status='access_denied', reason='winrm_access_denied')
    reasons = {b'winrm_port_refused', b'winrm_port_unavailable', b'winrm_account_required'}
    reason = marker.decode('ascii') if marker in reasons else 'winrm_session_unavailable'
    return dict(status='unavailable', reason=reason)


def _read_windows_peer_time(host):
    import ctypes
    from ctypes import wintypes

    class TimeOfDay(ctypes.Structure):
        _fields_ = [
            ('seconds_since_epoch', wintypes.DWORD), ('milliseconds_since_reset', wintypes.DWORD),
            ('hour', wintypes.DWORD), ('minute', wintypes.DWORD), ('second', wintypes.DWORD),
            ('hundredth', wintypes.DWORD), ('minutes_west_of_utc', wintypes.LONG),
            ('tick_interval', wintypes.DWORD), ('day', wintypes.DWORD), ('month', wintypes.DWORD),
            ('year', wintypes.DWORD), ('weekday', wintypes.DWORD),
        ]

    api = ctypes.WinDLL(str(Path(os.environ['SystemRoot']) / 'System32' / 'netapi32.dll'))
    query = api.NetRemoteTOD
    query.argtypes = (wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p))
    query.restype = wintypes.DWORD
    release = api.NetApiBufferFree
    release.argtypes = (ctypes.c_void_p,)
    release.restype = wintypes.DWORD
    address = ctypes.c_void_p()
    try:
        code = query('\\\\' + host, ctypes.byref(address))
        if code:
            raise ctypes.WinError(code)
        if not address.value:
            raise OSError('Windows returned no time record.')
        value = ctypes.cast(address, ctypes.POINTER(TimeOfDay)).contents
        west = value.minutes_west_of_utc
        east = -west if -840 <= west <= 840 and west != -1 else None
        return value.seconds_since_epoch, east
    finally:
        if address.value:
            release(address)


def observe_windows_clock(state_dir, host, *, should_stop=None, knowledge_digest=None):
    """Sample current UTC on one selected Windows node within the managed operation."""
    if not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,252}', host):
        raise InputError('Укажите имя одного выбранного узла Windows.')
    raw = []
    code = None
    status = 'observed'
    reason = None
    if os.name != 'nt':
        status = 'unavailable'
        reason = 'windows_clock_requires_windows'
    else:
        for index in range(5):
            if should_stop and should_stop():
                status, reason = 'cancelled', 'cancelled'
                break
            before = time.time_ns()
            begin = time.monotonic_ns()
            try:
                epoch, zone = _read_windows_peer_time(host)
            except OSError as error:
                status = 'partial' if raw else 'unavailable'
                code = getattr(error, 'winerror', None)
                reason = 'windows_clock_access_denied' if code == 5 else 'windows_clock_read_unavailable'
                break
            elapsed = time.monotonic_ns() - begin
            after = time.time_ns()
            plausible = after >= before and abs(after - before - elapsed) < 50_000_000
            second = 1_000_000_000
            difference = dict(lower=epoch * second - after, upper=(epoch + 1) * second - before) if plausible else None
            raw.append(dict(peer_epoch_seconds=epoch, peer_reported_minutes_east=zone,
                            request_utc_ns=before, response_utc_ns=after, call_elapsed_ns=elapsed,
                            peer_minus_local_ns=difference))
            if index < 4:
                time.sleep(.19)
        if status == 'observed' and any(item['peer_minus_local_ns'] is None for item in raw):
            status, reason = 'partial', 'local_clock_changed_during_check'
    comparable = [item['peer_minus_local_ns'] for item in raw if item['peer_minus_local_ns'] is not None]
    offsets = {item['peer_reported_minutes_east'] for item in raw}
    envelope = (
        dict(lower=min(item['lower'] for item in comparable), upper=max(item['upper'] for item in comparable))
        if comparable else None
    )
    result = dict(status=status, reason=reason, host=host, method='Win32 NetRemoteTOD', observed_samples=len(raw),
                  precision_ns=1_000_000_000, peer_reported_minutes_east=next(iter(offsets)) if len(offsets) == 1 else None,
                  observed_peer_minus_local_ns=envelope,
                  scope='reported_clock_at_sampled_requests', historical_alignment_established=False,
                  limitations=['Границы относятся к выполненным запросам и учитывают точность в одну секунду.',
                      'Смещение журнала и связь его событий с операцией определяются по данным этого источника.'])
    if code is not None:
        result['native_return_code'] = code
    capture = fs.encode(dict(schema_version=1, host=host, method=result['method'], samples=raw))
    return artifacts.save_artifact(state_dir, 'os_clock', dict(host=host), [('windows-clock.json', capture)], result,
                                   knowledge_digest=knowledge_digest)


def read_saved_capture(state, report):
    """Recompute a capture summary from the exact retained source bytes."""
    if report.get('kind') != 'os_metrics' or len(report['sources']) != 1:
        raise InputError('select a retained OS metrics capture')
    source, = report['sources']
    folder = artifacts.artifact_folder(state, report['artifact_id'])
    path = artifacts.source_path(folder, source, kind='os_metrics')
    raw = read_snapshot(path, source['bytes'])
    if len(raw) != source['bytes'] or hashlib.sha256(raw).hexdigest() != source['sha256']:
        raise InputError('saved OS metric bytes differ from the capture')
    capture = json_value(raw.decode('utf-8-sig'), reject_duplicates=True)
    try:
        return source, capture, summarize(capture)
    except AttributeError as exc:
        raise InputError('invalid saved OS metric samples') from exc


def import_os(state_dir,path,*,intake=None,expected_sha256=None):
    if expected_sha256 is not None and (not isinstance(expected_sha256,str) or not re.fullmatch('[a-f0-9]{64}',expected_sha256)):
        raise InputError('invalid measurement SHA-256')
    data=read_snapshot(path)
    if expected_sha256 is not None and hashlib.sha256(data).hexdigest()!=expected_sha256:
        raise InputError('measurement SHA-256 mismatch; verify the returned file')
    document=json_value(data.decode('utf-8-sig'),reject_duplicates=True)
    result=summarize(document)
    storage=os_storage.binding(document,origin='reported_input')
    if storage is not None:result['storage_binding']=storage
    process,_=os_process.record(document,origin='reported_input')
    if process is not None:result['process_io']=process
    return artifacts.save_artifact(state_dir,'os_metrics',dict(import_path=str(Path(path).resolve())),
                         [(str(Path(path).resolve()),data)],result,input_intake=intake)


def collect_os(state_dir,request,*,should_stop=None,knowledge_digest=None):
    request=validate_request(request,bound_process=True)
    transport=request['transport']
    if transport=='local':
        selected=request.get('storage_path')
        process_target=request.get('process_target')
        def stopped():return should_stop is not None and should_stop()
        before=os_storage.observe(selected) if selected is not None and not stopped() else None
        options={}
        if process_target is not None:
            options['process_sample']=os_process.sampler(process_target)
        document=collect(request['duration_seconds'],request['interval_seconds'],node=request['node'],
                         role=request['role'],max_bytes=request['max_bytes'],should_stop=should_stop,**options)
        if process_target is not None:
            document['process_observation']=os_process.observation(process_target)
        if before is not None:
            after=(dict(status='stopped',at=fs.stamp(),platform=before['platform']) if stopped()
                   else os_storage.observe(selected))
            document['storage_observation']=dict(schema_version=os_storage.SCHEMA,selected_path_sha256=fs.digest(selected),
                                                 before=before,after=after)
        data=json.dumps(document,ensure_ascii=False,allow_nan=False).encode('utf-8')
        if (before is not None or process_target is not None) and len(data)>request['max_bytes']:
            raise InputError('OS capture including local observations exceeds its byte limit')
    else:
        timeout=request['duration_seconds']+30
        if transport=='ssh':
            code,data,error=run_bounded(ssh_command(request),timeout=timeout,max_bytes=request['max_bytes'],input_data=PROBE.read_bytes())
        else:
            if os.name!='nt':raise InputError('WinRM launcher currently requires Windows PowerShell 5.1 on the local Windows machine')
            code,data,error=_run_winrm(winrm_script(request),timeout=timeout,max_bytes=request['max_bytes'])
        if code:
            if transport == 'winrm':
                if b'AccessDenied,PSSessionStateBroken' in error:
                    raise InputError('WinRM refused the current Windows account (AccessDenied). Choose an authorized endpoint or import operator measurements.')
                if b'ExplicitCredentialsRequired,PSSessionStateBroken' in error:
                    raise InputError('The WinRM client could not use the current credentials (ExplicitCredentialsRequired). Check the selected endpoint and Windows authentication.')
                if b'CannotConnect,PSSessionStateBroken' in error:
                    raise InputError('The WinRM session could not be opened (CannotConnect). Check the selected host, port and WinRM configuration.')
            raise InputError('Remote collection failed; verify the endpoint and its available collector. Remote completion is unknown after a connection failure.')
        document=json_value(data.decode('utf-8-sig'),reject_duplicates=True)
        if document.get('role')!=request['role'] or document.get('plan')!=plan(request['duration_seconds'],request['interval_seconds'],request['max_bytes']):
            raise InputError('remote collector plan does not match requested limits')
    result=summarize(document)
    if transport=='local':
        storage=os_storage.binding(document,origin='local_collector')
        if storage is not None:result['storage_binding']=storage
        process,_=os_process.record(document,origin='local_collector')
        if process is not None:result['process_io']=process
    if request['node']:result['requested_node_label']=request['node']
    probe_digest = hashlib.sha256(PROBE.read_bytes()).hexdigest()
    if transport == 'winrm':
        authentication = re.search(rb'(?m)^techexpert_winrm_authentication=(Negotiate|Kerberos)\r?$', error)
        if authentication:
            result['winrm_authentication'] = authentication[1].decode('ascii')
        if document.get('counter_provider') == 'windows-cim-v1':
            version = document.get('powershell_version')
            if not isinstance(version, str) or not re.fullmatch(r'\d{1,5}(?:\.\d{1,5}){1,3}', version):
                raise InputError('remote CIM collector version is invalid')
            result.update(counter_provider='windows-cim-v1', powershell_version=version)
            probe_digest = hashlib.sha256(WINRM_CIM_PROBE.encode('utf-8')).hexdigest()
    return artifacts.save_artifact(state_dir,'os_metrics',dict(**request,probe_sha256=probe_digest),
                         [('os-metrics.json',data)],result,knowledge_digest=knowledge_digest)


# Fixed Windows PowerShell probe sent after WinRM admission.
WINRM_CIM_PROBE = r"""
param([double]$Duration, [double]$Interval, [string]$Role, [int]$MaxBytes)
$ErrorActionPreference = 'Stop'
$counterErrors = [ordered]@{}
$encoding = [Text.Encoding]::UTF8

function Read-Counters($Class, $Properties, [int]$Limit, $Filter) {
    $query = @{ClassName=$Class; Property=$Properties; OperationTimeoutSec=2}
    if ($Filter) { $query.Filter = $Filter }
    try {
        $items = @(Get-CimInstance @query | Select-Object -First ($Limit + 1))
    } catch {
        $counterErrors[$Class] = 'counter_unavailable'
        return
    }
    if ($items.Count -gt $Limit) {
        $counterErrors[$Class] = 'instance_limit'
        return
    }
    if ($items.Count -eq 0) { $counterErrors[$Class] = 'objects_unavailable' }
    $items
}

function New-Metric($Name, $Instance, $Value, $Unit, $Missing='counter_unavailable') {
    if ($null -eq $Value) {
        return @{metric=$Name; instance=$Instance; value=$null; unit=$Unit; status=$Missing}
    }
    @{
        metric=$Name; instance=$Instance; value=$Value; unit=$Unit; status='known'
    }
}

function Get-Delta($Previous, $Current, $Property) {
    if ($null -eq $Previous -or $null -eq $Previous.$Property -or $null -eq $Current.$Property) { return }
    $change = [decimal]$Current.$Property - [decimal]$Previous.$Property
    if ($change -ge 0) { $change }
}

function Get-Ratio($Numerator, $Denominator) {
    if ($null -ne $Numerator -and $Denominator -gt 0) {
        [double]$Numerator / [double]$Denominator
    }
}

$diskRates = [ordered]@{
    'DiskReadsPersec' = @('disk.read_iops', 'operations/second')
    'DiskWritesPersec' = @('disk.write_iops', 'operations/second')
    'DiskReadBytesPersec' = @('disk.read_bytes_per_second', 'bytes/second')
    'DiskWriteBytesPersec' = @('disk.write_bytes_per_second', 'bytes/second')
}
$diskProperties = @(
    'Name', 'CurrentDiskQueueLength', 'AvgDiskQueueLength',
    'AvgDisksecPerRead', 'AvgDisksecPerRead_Base',
    'AvgDisksecPerWrite', 'AvgDisksecPerWrite_Base',
    'Timestamp_PerfTime', 'Frequency_PerfTime', 'Timestamp_Sys100NS'
) + @($diskRates.Keys)

$plan = @{duration_seconds=$Duration; interval_seconds=$Interval; max_bytes=$MaxBytes}
$samples = [Collections.Generic.List[object]]::new()
$machine = [Environment]::MachineName
$report = [ordered]@{
    schema_version=1
    profile='os-metrics-v1'
    node=$machine
    observed_hostname=$machine
    role=$Role
    scope='windows_host'
    platform=('Windows-' + [Environment]::OSVersion.Version)
    counter_provider='windows-cim-v1'
    powershell_version=$PSVersionTable.PSVersion.ToString()
    container=$false
    plan=$plan
    started_at=[DateTimeOffset]::UtcNow.ToString('o')
    status='completed'
    limitations=@('CIM formatted CPU and network counters use the Windows provider sampling window. Disk rates and latencies use adjacent raw samples.')
}
$clock = [Diagnostics.Stopwatch]::StartNew()
$previousDisks = @{}
$used = 0
$known = 0
$scheduled = 0.0
while ($scheduled -le $Duration) {
    $wait = $scheduled - $clock.Elapsed.TotalSeconds
    if ($wait -gt 0) { Start-Sleep -Milliseconds ([int][Math]::Ceiling($wait * 1000)) }
    $elapsed = $clock.Elapsed.TotalSeconds
    if ($samples.Count -gt 0 -and $elapsed -gt $Duration + $Interval * 0.5) { break }
    $now = [DateTimeOffset]::UtcNow.ToString('o')
    $metrics = [Collections.Generic.List[object]]::new()

    $cpu = Read-Counters 'Win32_PerfFormattedData_PerfOS_Processor' @('Name','PercentProcessorTime') 1 "Name='_Total'"
    $memory = Read-Counters 'Win32_PerfFormattedData_PerfOS_Memory' @('AvailableBytes') 1
    $metrics.Add((New-Metric 'cpu.busy_percent' 'all' $cpu.PercentProcessorTime 'percent'))
    $metrics.Add((New-Metric 'memory.available' 'all' $memory.AvailableBytes 'bytes'))

    $currentDisks = @{}
    foreach ($disk in (Read-Counters 'Win32_PerfRawData_PerfDisk_PhysicalDisk' $diskProperties 64 "Name<>'_Total'")) {
        if (-not $disk.Name -or $currentDisks.ContainsKey($disk.Name)) { continue }
        $currentDisks[$disk.Name] = $disk
        $old = $previousDisks[$disk.Name]
        $missing = 'counter_unavailable'
        if ($null -eq $old) { $missing = 'warmup' }

        # PERF_COUNTER_100NS_QUEUELEN_TYPE uses the native 100 ns time base.
        $queue = Get-Ratio (Get-Delta $old $disk 'AvgDiskQueueLength') (Get-Delta $old $disk 'Timestamp_Sys100NS')
        $metrics.Add((New-Metric 'disk.avg_queue' $disk.Name $queue 'requests' $missing))
        $metrics.Add((New-Metric 'disk.inflight' $disk.Name $disk.CurrentDiskQueueLength 'requests'))

        if ($null -ne $old -and $old.Frequency_PerfTime -ne $disk.Frequency_PerfTime) { $old = $null }
        $seconds = Get-Ratio (Get-Delta $old $disk 'Timestamp_PerfTime') $disk.Frequency_PerfTime
        foreach ($property in $diskRates.Keys) {
            $value = Get-Ratio (Get-Delta $old $disk $property) $seconds
            $definition = $diskRates[$property]
            $metrics.Add((New-Metric $definition[0] $disk.Name $value $definition[1] $missing))
        }

        # PERF_AVERAGE_TIMER converts the total I/O time to seconds before dividing by operations.
        $totalRead = Get-Ratio (Get-Delta $old $disk 'AvgDisksecPerRead') $disk.Frequency_PerfTime
        $totalWrite = Get-Ratio (Get-Delta $old $disk 'AvgDisksecPerWrite') $disk.Frequency_PerfTime
        $read = Get-Ratio $totalRead (Get-Delta $old $disk 'AvgDisksecPerRead_Base')
        $write = Get-Ratio $totalWrite (Get-Delta $old $disk 'AvgDisksecPerWrite_Base')
        $metrics.Add((New-Metric 'disk.read_latency' $disk.Name $read 'seconds' $missing))
        $metrics.Add((New-Metric 'disk.write_latency' $disk.Name $write 'seconds' $missing))
    }
    $previousDisks = $currentDisks

    $interfaces = @{}
    foreach ($nic in (Read-Counters 'Win32_PerfFormattedData_Tcpip_NetworkInterface' @('Name','BytesReceivedPersec','BytesSentPersec') 128)) {
        if (-not $nic.Name -or $interfaces.ContainsKey($nic.Name)) { continue }
        $interfaces[$nic.Name] = $true
        $metrics.Add((New-Metric 'network.rx_bytes_per_second' $nic.Name $nic.BytesReceivedPersec 'bytes/second'))
        $metrics.Add((New-Metric 'network.tx_bytes_per_second' $nic.Name $nic.BytesSentPersec 'bytes/second'))
    }

    $sample = @{elapsed_seconds=$elapsed; timestamp=$now; metrics=$metrics.ToArray()}
    $size = $encoding.GetByteCount((ConvertTo-Json -InputObject $sample -Depth 5 -Compress)) + 2
    if ($used + $size -gt $MaxBytes - 8192) {
        $report.status = 'byte_limit'
        break
    }
    $used += $size
    $samples.Add($sample)
    foreach ($item in $metrics) { if ($item.status -eq 'known') { $known++ } }
    $scheduled += $Interval
}
if ($known -eq 0 -and $report.status -eq 'completed') { $report.status = 'counters_unavailable' }
$report.samples = $samples.ToArray()
$report.counter_errors = @(
    foreach ($class in $counterErrors.Keys) { @{counter=$class; status=$counterErrors[$class]} }
)
$report.finished_at = [DateTimeOffset]::UtcNow.ToString('o')
$report.actual_duration_seconds = $clock.Elapsed.TotalSeconds
$result = ConvertTo-Json -InputObject $report -Depth 6 -Compress
if ($encoding.GetByteCount($result) + 2 -gt $MaxBytes) { throw 'Windows CIM observation exceeds its byte limit' }
$result
"""
