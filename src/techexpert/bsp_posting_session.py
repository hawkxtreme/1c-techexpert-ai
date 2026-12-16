"""One owned Windows COM connection. Admit queries only after a scoped RAC observation."""
import json
import os
from pathlib import Path
import struct
import tempfile
import time

from . import operation_state as fs
from .bsp_posting import CaptureError, CONNECTOR_BUILD, FORMAT, RAW_LIMIT, decode_reply
from .discovery import rac_paths
from .inputs import InputError
from .processes import CommandStopped, run_bounded
from .rac import RacClient, UUID, parse_rows


def _installed_rac(selected):
    if os.name != 'nt' or struct.calcsize('P') != 8:
        raise CaptureError('bsp_windows_platform_unavailable')
    installed = {Path(os.environ[name]) / '1cv8' / CONNECTOR_BUILD / 'bin/rac.exe'
                 for name in ('ProgramW6432', 'ProgramFiles') if os.environ.get(name)}
    for item in rac_paths():
        if Path(item) in installed and (selected.casefold() in ('rac', 'rac.exe') or Path(selected) == Path(item)):
            return item
    raise CaptureError('bsp_windows_platform_unavailable')


def _sessions(client, target, *, stop, timeout):
    value = client.execute('sessions', target['cluster'], infobase=target['infobase'],
                           timeout_seconds=timeout, should_stop=stop)
    rows = parse_rows(value)
    if any(row.get('infobase', '').lower() != target['infobase'].lower()
           or not row.get('session-id', '').isdigit() or not UUID.fullmatch(row.get('session', ''))
           for row in rows):
        raise CaptureError('bsp_scoped_session_unverified')
    if len({row['session'].lower() for row in rows}) != len(rows):
        raise CaptureError('bsp_scoped_session_unverified')
    return rows


def _observe(client, target, number, *, stop, timeout):
    rows = _sessions(client, target, stop=stop, timeout=timeout)
    own = [row for row in rows if row['session-id'] == str(number)]
    if not own:
        return None
    if len(own) != 1 or own[0].get('app-id', '').casefold() != 'comconnection':
        raise CaptureError('bsp_scoped_session_unverified')
    return own[0]['session'].lower()


def _verify_close(client, target, identity, *, stop):
    for delay in (0, .35, 1):
        time.sleep(delay)
        try:
            rows = _sessions(client, target, stop=stop, timeout=4)
            if all(row['session'].lower() != identity for row in rows):
                return
        except CommandStopped as exc:
            if exc.reason == 'cancelled':
                raise
        except (OSError, InputError):
            break
    raise CaptureError('bsp_session_close_unverified')


def capture(target, window, output, *, stop):
    client = RacClient(target['endpoint'], executable=_installed_rac(target['executable']))
    folder = fs.private(Path(tempfile.mkdtemp(dir=output.parent, prefix='bsp-session-')))
    request = dict(format=FORMAT, build=CONNECTOR_BUILD, folder=str(folder), server=target['server'],
                   ref=target['ref'], first=window[0], end=window[1])
    receipt = dict(infobase=target['infobase'], cluster=target['cluster'], started_at=fs.stamp(),
                   scope_verified=False, server_session_after_close='unknown')
    fs.write(folder / 'scope.json', receipt)
    announcement = folder / 'session-number.json'
    checked = False
    # Numeric session numbers can be reused. Retain no information about other sessions in the receipt.
    try:
        existing = {row['session'].lower() for row in _sessions(client, target, stop=stop, timeout=7)}
    except CommandStopped as exc:
        raise CommandStopped(exc.reason) from None
    except (OSError, InputError):
        raise CaptureError('bsp_scoped_session_unverified') from None

    def stop_or_admit():
        # run_bounded polls this callback on its own thread of control while the connector waits.
        nonlocal checked
        reason = stop() if stop else None
        if reason or checked or not announcement.is_file():
            return reason
        checked = True
        number = fs.read(announcement, 64)
        if type(number) is not int or not 1 <= number < 10**15:
            raise CaptureError('bsp_scoped_session_unverified')
        receipt['numeric_session'] = number
        try:
            identity = _observe(client, target, number, stop=stop, timeout=7)
            if identity is None:
                time.sleep(.4)
                identity = _observe(client, target, number, stop=stop, timeout=5)
        except CommandStopped as exc:
            if exc.reason == 'cancelled':
                raise CommandStopped('cancelled') from None
            return None
        except (InputError, OSError):
            return None
        if identity and identity not in existing:
            receipt.update(session_uuid=identity, scope_verified=True, new_session_verified=True, verified_at=fs.stamp())
            fs.write(folder / 'scope.json', receipt)
            fs.write(folder / 'admitted.json', dict(number=number))
        return None

    executable = Path(os.environ.get('SystemRoot', 'C:/Windows')) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    try:
        code, raw, _ = run_bounded(
            [str(executable), '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', READ_POSTING_DAY],
            input_data=json.dumps(request, ensure_ascii=True).encode('ascii'),
            timeout=95, max_bytes=RAW_LIMIT, should_stop=stop_or_admit)
        with (folder / 'reply.bin').open('xb') as stream:
            stream.write(raw)
    finally:
        if receipt['scope_verified'] and not (stop and stop()):
            _verify_close(client, target, receipt['session_uuid'], stop=stop)
            receipt.update(server_session_after_close='absent', closed_at=fs.stamp())
        fs.write(folder / 'scope.json', receipt)
    if code != 0:
        raise CaptureError('bsp_read_unavailable')
    if not receipt['scope_verified']:
        decode_reply(raw)
        raise CaptureError('bsp_scoped_session_unverified')
    if receipt['server_session_after_close'] != 'absent':
        raise CaptureError('bsp_session_close_unverified')
    return raw, receipt


READ_POSTING_DAY = r"""
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Text.Encoding]::UTF8
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$owned = [Collections.Generic.List[object]]::new()
$operations = [Collections.Generic.List[object]]::new()
$references = [Collections.Generic.List[object]]::new()
$samples = [Collections.Generic.List[object]]::new()
$hasher = [Security.Cryptography.SHA256]::Create()
$culture = [Globalization.CultureInfo]::InvariantCulture

function Keep-ComReference([object]$Value) {
    if ($null -eq $Value -or -not [Runtime.InteropServices.Marshal]::IsComObject($Value)) { throw 'com' }
    $owned.Add($Value)
    return ,$Value
}
function Invoke-PlatformMethod([object]$Target, [string]$Name, [object[]]$Arguments) {
    $value = $Target.GetType().InvokeMember($Name, [Reflection.BindingFlags]::InvokeMethod, $null, $Target, $Arguments)
    return ,$value
}
function Read-PlatformProperty([object]$Target, [string]$Name) {
    $value = $Target.GetType().InvokeMember($Name, [Reflection.BindingFlags]::GetProperty, $null, $Target, $null)
    return ,$value
}
function Read-NextRow([object]$Cursor) {
    $next = Invoke-PlatformMethod $Cursor 'Next' @()
    if ($next -isnot [bool]) { throw 'cursor' }
    return $next
}
function Get-OperationHash([string]$Name) {
    $bytes = $hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($Name))
    return [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}
function Read-IntegerProperty([object]$Target, [string]$Name) {
    $value = Read-PlatformProperty $Target $Name
    if ($null -eq $value -or $value -is [bool] -or [long]$value -ne $value) { throw 'integer' }
    return [long]$value
}
function Read-QueryResult([object]$Query) {
    $result = Keep-ComReference (Invoke-PlatformMethod $Query 'Execute' @())
    return ,(Keep-ComReference (Invoke-PlatformMethod $result 'Select' @()))
}
function New-MeasurementQuery([datetime]$First, [datetime]$Until, [bool]$Latest) {
    $fields = '1 З.ДатаЗаписи КАК ДатаЗаписи'
    $order = 'ДатаЗаписи УБЫВ'
    if (-not $Latest) {
        $fields = '11 З.КлючеваяОперация.Имя КАК ИмяОперации,
 З.ДатаЗаписи КАК ДатаЗаписи, З.ДатаЗаписиЛокальная КАК ДатаЗаписиЛокальная,
 ВЫРАЗИТЬ(З.НомерСеанса КАК ЧИСЛО(15, 0)) КАК НомерСеанса,
 З.ДатаНачалаЗамера КАК ДатаНачалаЗамера, З.ДатаОкончания КАК ДатаОкончания,
 З.ВремяВыполнения КАК ДлительностьСекунд, З.ВыполненСОшибкой КАК ВыполненСОшибкой'
        $order = 'ДлительностьСекунд УБЫВ, ДатаЗаписи УБЫВ, НомерСеанса, ДатаНачалаЗамера'
    }
    $queryText = "ВЫБРАТЬ ПЕРВЫЕ $fields
ИЗ РегистрСведений.ЗамерыВремени КАК З
ГДЕ З.КлючеваяОперация = &Ключ
 И З.ДатаЗаписи >= &Начало И З.ДатаЗаписи < &Конец
 И З.ВремяВыполнения >= 0 И З.ВремяВыполнения < 1200
УПОРЯДОЧИТЬ ПО $order"
    $query = Keep-ComReference (Invoke-PlatformMethod $app 'NewObject' @('Query', $queryText))
    [void](Invoke-PlatformMethod $query 'SetParameter' @('Начало', $First))
    [void](Invoke-PlatformMethod $query 'SetParameter' @('Конец', $Until))
    return ,$query
}

$reason = 'bsp_windows_platform_unavailable'
try {
    $settings = [Console]::In.ReadToEnd() | ConvertFrom-Json
    $class = (Get-Item -LiteralPath 'Registry::HKEY_CLASSES_ROOT\V83.COMConnector\CLSID').GetValue('')
    if ($class -notmatch '^\{[a-f0-9-]{36}\}$') { throw 'registration' }
    $dll = (Get-Item -LiteralPath ('Registry::HKEY_CLASSES_ROOT\CLSID\' + $class + '\InprocServer32')).GetValue('')
    $build = [Diagnostics.FileVersionInfo]::GetVersionInfo($dll).FileVersion
    if ([IO.Path]::GetFileName($dll) -ine 'comcntr.dll' -or $build -cne $settings.build) { throw 'build' }
    $connector = Keep-ComReference (New-Object -ComObject V83.COMConnector)
    $reason = 'bsp_read_unavailable'
    $address = 'Srvr="{0}";Ref="{1}";' -f $settings.server, $settings.ref
    $app = Keep-ComReference ($connector.Connect($address))
    $reason = 'bsp_scoped_session_unverified'
    $sid = [long]$app.НомерСеансаИнформационнойБазы()
    $number = Join-Path $settings.folder 'session-number.json'
    [IO.File]::WriteAllText($number + '.tmp', $sid.ToString($culture), [Text.Encoding]::ASCII)
    [IO.File]::Move($number + '.tmp', $number)
    $permit = Join-Path $settings.folder 'admitted.json'
    $until = [DateTime]::UtcNow.AddSeconds(18)
    while (-not [IO.File]::Exists($permit) -and [DateTime]::UtcNow -lt $until) {
        Start-Sleep -Milliseconds 100
    }
    if (-not [IO.File]::Exists($permit) -or ([IO.File]::ReadAllText($permit) | ConvertFrom-Json).number -ne $sid) {
        throw 'session'
    }
    $reason = 'bsp_read_unavailable'
    $keyText = 'ВЫБРАТЬ ПЕРВЫЕ 9 Ключи.Ссылка КАК Ссылка, Ключи.Имя КАК ИмяОперации
ИЗ Справочник.КлючевыеОперации КАК Ключи
ГДЕ (Ключи.Имя ПОДОБНО &Реализация ИЛИ Ключи.Имя ПОДОБНО &Заказ)
 И Ключи.Имя ПОДОБНО &Проведение
УПОРЯДОЧИТЬ ПО ИмяОперации'
    $query = Keep-ComReference (Invoke-PlatformMethod $app 'NewObject' @('Query', $keyText))
    [void](Invoke-PlatformMethod $query 'SetParameter' @('Реализация', '%Документ.РеализацияТоваровУслуг%'))
    [void](Invoke-PlatformMethod $query 'SetParameter' @('Заказ', '%Документ.ЗаказКлиента%'))
    [void](Invoke-PlatformMethod $query 'SetParameter' @('Проведение', '%Провес%'))
    $cursor = Read-QueryResult $query
    $seen = @{}
    $count = 0
    while (Read-NextRow $cursor) {
        $count++
        if ($count -gt 8) { $reason = 'bsp_operation_keys_ambiguous'; throw 'key limit' }
        $name = Read-PlatformProperty $cursor 'ИмяОперации'
        if ($name -isnot [string]) { throw 'key' }
        $sale = $name -match '(?<![\p{L}\p{N}_])Документ\.РеализацияТоваровУслуг(?![\p{L}\p{N}_])'
        $order = $name -match '(?<![\p{L}\p{N}_])Документ\.ЗаказКлиента(?![\p{L}\p{N}_])'
        if ($sale -eq $order -or $name -match 'Записать(?:ИПровести|\s+и\s+провести)') { continue }
        $document = if ($sale) { 'sales_invoice' } else { 'customer_order' }
        $action = if ($name -match '(?<![\p{L}\p{N}_])Провести(?:ИЗакрыть|\s+и\s+закрыть)(?![\p{L}\p{N}_])') {
            'post_and_close'
        } elseif ($name -match '(?<![\p{L}\p{N}_])Провести(?![\p{L}\p{N}_])') {
            'post'
        } else { continue }
        if ($seen["$document/$action"]) { $reason = 'bsp_operation_keys_ambiguous'; throw 'duplicate key' }
        $seen["$document/$action"] = $true
        $operations.Add([ordered]@{hash = Get-OperationHash $name; document = $document; action = $action})
        $references.Add((Keep-ComReference (Read-PlatformProperty $cursor 'Ссылка')))
    }
    $first = [datetime]::ParseExact($settings.first, 'yyyy-MM-dd', $culture)
    $end = [datetime]::ParseExact($settings.end, 'yyyy-MM-dd', $culture)
    $latest = $null
    if ($references.Count) {
        $probe = New-MeasurementQuery $first $end $true
        foreach ($reference in $references) {
            [void](Invoke-PlatformMethod $probe 'SetParameter' @('Ключ', $reference))
            $cursor = Read-QueryResult $probe
            if (Read-NextRow $cursor) {
                $stamp = Read-PlatformProperty $cursor 'ДатаЗаписи'
                if ($stamp -isnot [datetime] -or $stamp -lt $first -or $stamp -ge $end) { throw 'date' }
                if ($null -eq $latest -or $latest -lt $stamp.Date) { $latest = $stamp.Date }
            }
        }
    }
    if ($null -ne $latest) {
        $query = New-MeasurementQuery $latest ($latest.AddDays(1)) $false
        for ($i = 0; $i -lt $references.Count; $i++) {
            [void](Invoke-PlatformMethod $query 'SetParameter' @('Ключ', $references[$i]))
            $cursor = Read-QueryResult $query
            while (Read-NextRow $cursor) {
                $hash = Get-OperationHash (Read-PlatformProperty $cursor 'ИмяОперации')
                if ($hash -cne $operations[$i].hash) { $reason = 'bsp_measurements_changed'; throw 'key changed' }
                $logged = Read-PlatformProperty $cursor 'ДатаЗаписи'
                $local = Read-PlatformProperty $cursor 'ДатаЗаписиЛокальная'
                $samples.Add([ordered]@{
                    key = $hash
                    logged = $logged.ToString('yyyy-MM-ddTHH:mm:ss', $culture)
                    local_logged = $local.ToString('yyyy-MM-ddTHH:mm:ss', $culture)
                    start_ms = Read-IntegerProperty $cursor 'ДатаНачалаЗамера'
                    end_ms = Read-IntegerProperty $cursor 'ДатаОкончания'
                    seconds = Read-PlatformProperty $cursor 'ДлительностьСекунд'
                    session = Read-IntegerProperty $cursor 'НомерСеанса'
                    failed = Read-PlatformProperty $cursor 'ВыполненСОшибкой'
                })
            }
        }
    }
    $reply = [ordered]@{
        format = $settings.format; status = 'observed'; build = $build; session = $sid
        selected_day = if ($null -ne $latest) { $latest.ToString('yyyy-MM-dd', $culture) } else { $null }
        keys = $operations.ToArray(); rows = $samples.ToArray()
    }
    try {
        $metadata = Keep-ComReference (Read-PlatformProperty $app 'Метаданные')
        $configuration = [ordered]@{
            name = [string](Read-PlatformProperty $metadata 'Имя')
            version = [string](Read-PlatformProperty $metadata 'Версия')
            observed_at = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', $culture)
            registered_extension_count = $null
        }
        try {
            $manager = Keep-ComReference (Read-PlatformProperty $app 'РасширенияКонфигурации')
            $extensions = Keep-ComReference (Invoke-PlatformMethod $manager 'Получить' @())
            $configuration.registered_extension_count = [long](Invoke-PlatformMethod $extensions 'Количество' @())
        } catch { $configuration.registered_extension_count = $null }
        $reply['configuration_at_read'] = $configuration
    } catch { }

} catch {
    $reply = [ordered]@{format = $settings.format; status = 'unavailable'; reason = $reason}
} finally {
    $hasher.Dispose()
    for ($i = $owned.Count - 1; $i -ge 0; $i--) {
        try { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($owned[$i]) } catch {}
    }
}
[Console]::WriteLine(($reply | ConvertTo-Json -Depth 6 -Compress))
"""
