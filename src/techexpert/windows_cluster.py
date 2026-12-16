"""Windows administration read for one registration selected through RAC."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct

from .inputs import InputError, json_value
from .processes import CommandStopped, run_bounded
from .rac import UUID, parse_rows

CONNECTOR_BUILD = '8.3.27.2074'
IDENTITY_BASIS = 'same_scoped_ras_registration_before_and_after_com_read'
HOST = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,252}')
PORT = re.compile(r'[0-9]{1,5}')
PID = re.compile(r'[1-9][0-9]{0,9}')
DBMS = re.compile(r'[A-Za-z][A-Za-z0-9._-]{0,47}')
DB_SERVER = re.compile(r'[A-Za-z0-9_.:(),\\\[\]-]{1,255}')
DB_NAME = re.compile(r'[\w][\w .-]{0,127}')

WINDOWS_PROPERTIES_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.Encoding]::UTF8
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$Connector = $Agent = $Reader = $null
$Failure = 'connector_unavailable'
try {
    $Request = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $Id = (Get-Item -LiteralPath 'Registry::HKEY_CLASSES_ROOT\V83.COMConnector\CLSID').GetValue('')
    if ($Id -notmatch '^\{[a-f0-9-]{36}\}$') { throw 'unrecognized registration' }
    $Library = (Get-Item -LiteralPath ('Registry::HKEY_CLASSES_ROOT\CLSID\' + $Id + '\InprocServer32')).GetValue('')
    $Failure = 'connector_build_unsupported'
    if ([IO.Path]::GetFileName($Library) -ine 'comcntr.dll' -or
        [Diagnostics.FileVersionInfo]::GetVersionInfo($Library).FileVersion -cne $Request.connector_build) {
        throw 'unrecognized connector build'
    }

    $Failure = 'agent_unavailable'
    $Connector = New-Object -ComObject V83.COMConnector
    $Agent = $Connector.ConnectAgent($Request.host + ':' + $Request.agent_port)
    $Failure = 'cluster_selection_changed'
    $Clusters = @($Agent.GetClusters() | Where-Object {
        $_.HostName -ieq $Request.host -and $_.MainPort -eq $Request.cluster_port
    })
    if ($Clusters.Count -ne 1) { throw 'ambiguous cluster' }

    $Failure = 'cluster_read_unavailable'
    $Cluster = $Clusters[0]
    [void]$Agent.Authenticate($Cluster, '', '')
    $Failure = 'infobase_selection_changed'
    $Summary = @($Agent.GetInfoBases($Cluster) | Where-Object { $_.Name -ieq $Request.name })
    if ($Summary.Count -ne 1 -or $Summary[0].Name -cne $Request.name) {
        throw 'ambiguous infobase'
    }

    $Failure = 'working_process_unavailable'
    $Ports = @(
        foreach ($Process in $Agent.GetWorkingProcesses($Cluster)) {
            if ($Process.Running -ne $true) { continue }
            $HostName = if ($Process.HostName) { $Process.HostName } else { $Process.Host }
            $Port = if ($Process.MainPort) { $Process.MainPort } else { $Process.Port }
            if ($HostName -ieq $Request.host -and $Port -in $Request.ports) { [int]$Port }
        }
    )
    if (!$Ports.Count) { throw 'no matching running process' }
    $WorkerPort = $Ports | Sort-Object | Select-Object -First 1
    $Reader = $Connector.ConnectWorkingProcess($Request.host + ':' + $WorkerPort)
    $Failure = 'infobase_selection_changed'
    $Bases = @($Reader.GetInfoBases() | Where-Object { $_.Name -ieq $Request.name })
    if ($Bases.Count -ne 1 -or $Bases[0].Name -cne $Request.name) {
        throw 'ambiguous working process infobase'
    }

    $Failure = 'sql_properties_unavailable'
    $Base = $Bases[0]
    $Result = [ordered]@{status='observed'; worker_port=$WorkerPort; properties=[ordered]@{
        dbms=[string]$Base.DBMS; 'db-server'=[string]$Base.DBServerName; 'db-name'=[string]$Base.DBName
    }}
} catch {
    if ($_.Exception.Message -match 'Недостаточно прав|Отказано в доступе|insufficient rights|not authenticated|access denied') {
        $Failure = 'administrative_access_denied'
    }
    $Result = [ordered]@{status='unavailable'; reason=$Failure}
} finally {
    foreach ($Owned in @($Reader,$Agent,$Connector)) {
        if ($Owned -and [Runtime.InteropServices.Marshal]::IsComObject($Owned)) {
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($Owned)
        }
    }
}
$Result | ConvertTo-Json -Depth 4 -Compress
"""

ERRORS = {
    'connector_unavailable': 'Нужен зарегистрированный Windows COMConnector 1С.',
    'connector_build_unsupported': f'Для этого чтения проверен COMConnector {CONNECTOR_BUILD}.',
    'agent_unavailable': 'Агент выбранного кластера недоступен для COMConnector.',
    'cluster_selection_changed': 'Агент не подтвердил выбранный кластер. Обновите список RAS.',
    'cluster_read_unavailable': 'Не удалось прочитать список ИБ текущей учётной записью Windows.',
    'infobase_selection_changed': 'COMConnector не подтвердил имя выбранной регистрации. Обновите список RAS.',
    'working_process_unavailable': 'Агент не подтвердил работающий процесс на выбранном узле.',
    'sql_properties_unavailable': 'Не удалось прочитать разрешённые поля СУБД выбранной ИБ.',
    'administrative_access_denied': 'Кластер отклонил чтение свойств для текущей учётной записи Windows.',
}


def require_platform(endpoint, docker_container):
    if os.name != 'nt' or struct.calcsize('P') != 8 or docker_container:
        raise InputError('Для COMConnector нужен локальный 64-разрядный исполнитель Windows с RAC.')
    host = endpoint.rsplit(':', 1)[0]
    if not HOST.fullmatch(host):
        raise InputError('Для COMConnector выберите RAS с именем или IPv4 своего основного узла.')
    return host


def _port(value):
    return int(value) if PORT.fullmatch(value) and 1 <= int(value) <= 65535 else None


def _one(rows, predicate, failure):
    matches = [row for row in rows if predicate(row)]
    if len(matches) != 1:
        raise InputError(failure)
    return matches[0]


def _ras_scope(execute, host, cluster, infobase):
    def rows(operation):
        output = parse_rows(execute(operation))
        if len(output) > 1000:
            raise InputError('Список RAS превышает предел чтения свойств одной ИБ.')
        return output

    selected_cluster = _one(rows('clusters'), lambda r: r.get('cluster', '').lower() == cluster.lower(),
                            'RAS не подтвердил выбранный кластер.')
    cluster_port = _port(selected_cluster.get('port', ''))
    if selected_cluster.get('host', '').lower() != host.lower() or cluster_port is None:
        raise InputError('Имя основного узла кластера должно совпадать с выбранным адресом RAS.')

    bases = rows('infobases')
    base = _one(bases, lambda r: r.get('infobase', '').lower() == infobase.lower(),
                'RAS не подтвердил UUID выбранной ИБ.')
    name = base.get('name', '')
    if not name or len(name) > 120 or any(ord(c) < 32 for c in name):
        raise InputError('У выбранной регистрации нет допустимого имени ИБ.')
    _one(bases, lambda r: r.get('name', '').casefold() == name.casefold(),
         'RAS сообщил неоднозначное имя выбранной ИБ в кластере.')

    server = _one(rows('servers'), lambda r: r.get('agent-host', '').lower() == host.lower()
                  and _port(r.get('cluster-port', '')) == cluster_port,
                  'RAS не подтвердил адрес агента выбранного узла.')
    agent = _port(server.get('agent-port', ''))
    if agent is None:
        raise InputError('RAS не сообщил допустимый порт агента.')

    workers = {}
    for row in rows('processes'):
        if row.get('host', '').lower() != host.lower() or row.get('running') != 'yes':
            continue
        port = _port(row.get('port', ''))
        identity, pid = row.get('process', ''), row.get('pid', '')
        started = row.get('started-at', '')
        if (port is None or not UUID.fullmatch(identity) or not PID.fullmatch(pid)
            or int(pid) > 2**32-1 or not 1 <= len(started) <= 80):
            continue
        if port in workers:
            raise InputError('RAS сообщил неоднозначный порт рабочего процесса.')
        workers[port] = dict(id=identity.lower(), pid=int(pid), started_at=started)
    if not workers:
        raise InputError('RAS не подтвердил работающий процесс на выбранном узле.')
    return dict(name=name, cluster_port=cluster_port, agent_port=agent), workers


def _read_com(host, scope, ports, *, timeout):
    request = dict(scope, host=host, ports=sorted(ports), connector_build=CONNECTOR_BUILD)
    exe = Path(os.environ.get('SystemRoot', 'C:/Windows')) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    try:
        code, raw, _ = run_bounded(
            [str(exe), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', WINDOWS_PROPERTIES_SCRIPT],
            input_data=json.dumps(request, ensure_ascii=True).encode('ascii'),
            timeout=timeout, max_bytes=65536,
        )
        packet = None if code else json_value(raw.decode('utf-8-sig'), reject_duplicates=True)
    except CommandStopped as error:
        raise InputError('Истёк лимит чтения свойств через COMConnector.' if error.reason == 'timeout'
                         else 'Чтение свойств через COMConnector прервано.') from None
    except (OSError, ValueError, RecursionError):
        raise InputError('Ответ Windows COMConnector недоступен.') from None
    if type(packet) is dict and packet.get('status') == 'unavailable' and type(packet.get('reason')) is str:
        raise InputError(ERRORS.get(packet['reason'], 'Windows COMConnector не подтвердил свойства ИБ.'))
    if (type(packet) is not dict or set(packet) != {'status', 'worker_port', 'properties'}
        or packet['status'] != 'observed' or type(packet['worker_port']) is not int or packet['worker_port'] not in ports):
        raise InputError('Ответ COMConnector не подтвердил выбранный рабочий процесс.')
    properties = packet['properties']
    formats = {'dbms': DBMS, 'db-server': DB_SERVER, 'db-name': DB_NAME}
    if (type(properties) is not dict or properties.keys() != formats.keys()
        or any(type(properties[key]) is not str or not pattern.fullmatch(properties[key]) for key, pattern in formats.items())):
        raise InputError('COMConnector не вернул допустимые параметры СУБД.')
    return properties, packet['worker_port']


def read_properties(execute, remaining, host, cluster, infobase):
    selected, workers = _ras_scope(execute, host, cluster, infobase)
    properties, port = _read_com(host, selected, workers, timeout=remaining())
    confirmed, current = _ras_scope(execute, host, cluster, infobase)
    worker = workers[port]
    if selected != confirmed or worker != current.get(port):
        raise InputError('Регистрация или рабочий процесс изменились во время чтения. Обновите список RAS.')
    proof = dict(identity_basis=IDENTITY_BASIS, connector_build=CONNECTOR_BUILD,
                 host=host, cluster_port=selected['cluster_port'], agent_port=selected['agent_port'],
                 worker_port=port, worker_id=worker['id'], worker_pid=worker['pid'],
                 worker_started_at=worker['started_at'])
    projection = dict(properties, infobase=infobase, name=selected['name'])
    return projection, proof, _snapshot_digest(cluster, projection, proof)


def _snapshot_digest(cluster, properties, proof):
    observed = json.dumps([cluster, properties, proof], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(observed.encode()).hexdigest()


def validate_observation(record, proof):
    ports = ('agent_port', 'cluster_port', 'worker_port')
    fields = {'host', 'identity_basis', 'connector_build', 'worker_id', 'worker_pid', 'worker_started_at', *ports}
    host = record['endpoint'].rsplit(':', 1)[0]
    if (type(proof) is not dict or set(proof) != fields
        or proof['identity_basis'] != IDENTITY_BASIS or proof['connector_build'] != CONNECTOR_BUILD
        or proof['host'] != host or not HOST.fullmatch(host) or record['docker_container'] is not None
        or any(type(proof[key]) is not int or not 1 <= proof[key] <= 65535 for key in ports)
        or type(proof['worker_id']) is not str or not UUID.fullmatch(proof['worker_id'])
        or type(proof['worker_pid']) is not int or not 1 <= proof['worker_pid'] < 2**32
        or type(proof['worker_started_at']) is not str or not 1 <= len(proof['worker_started_at']) <= 80
        or any(ord(char) < 32 for char in proof['worker_started_at'])):
        raise InputError('invalid COMConnector observation scope')
    if record['snapshot_sha256'] != _snapshot_digest(record['cluster_id'], record['properties'], proof):
        raise InputError('COMConnector metadata differs from its selected observation')
    return dict(proof)
