"""Choose one local path in an interactive Windows desktop session."""

import base64
import os
from pathlib import Path, PureWindowsPath
import subprocess
import time


KINDS = ('folder', 'starter', 'measurements', 'sqlcmd', 'tj-file', 'jr-lgd', 'source-file', 'export-parent', 'export-tool')
TIMEOUT = 120
UNAVAILABLE = 'Диалог Windows недоступен. Введите путь вручную.'
EXPIRED = 'Время выбора истекло. Откройте диалог ещё раз или введите путь вручную.'

# The HTTP request selects a fixed dialog. No supplied path is passed to the shell.
_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
if (-not [Windows.Forms.SystemInformation]::UserInteractive) { exit 2 }
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)
$kind = '__KIND__'
if ($kind -eq 'folder' -or $kind -eq 'export-parent') {
    $dialog = New-Object Windows.Forms.FolderBrowserDialog
    $dialog.Description = if ($kind -eq 'export-parent') { 'Где создать каталог выгрузки 1С' } else { 'Выберите папку источника' }
    $dialog.ShowNewFolderButton = $false
} else {
    $dialog = New-Object Windows.Forms.OpenFileDialog
    $dialog.CheckFileExists = $true
    $dialog.RestoreDirectory = $true
    if ($kind -eq 'starter') {
        $dialog.Title = 'Выберите файл списка баз'
        $dialog.Filter = 'Список баз 1С (*.v8i)|*.v8i'
    } elseif ($kind -eq 'source-file') {
        $dialog.Title = 'Выберите журнал или файл измерений'
        $dialog.Filter = 'Журналы и измерения (*.log, *.txt, *.lgd, *.lgf, *.lgp, *.json)|*.log;*.txt;*.lgd;*.lgf;*.lgp;*.json'
    } elseif ($kind -eq 'tj-file') {
        $dialog.Title = 'Выберите файл технологического журнала'
        $dialog.Filter = 'Технологический журнал (*.log, *.txt)|*.log;*.txt'
    } elseif ($kind -eq 'jr-lgd') {
        $dialog.Title = 'Выберите закрытую копию журнала регистрации'
        $dialog.Filter = 'Журнал регистрации (*.lgd)|*.lgd'
    } elseif ($kind -eq 'sqlcmd') {
        $dialog.Title = 'Выберите клиент SQLCMD'
        $dialog.Filter = 'Клиент SQLCMD (sqlcmd.exe)|sqlcmd.exe'
    } elseif ($kind -eq 'export-tool') {
        $dialog.Title = 'Выберите утилиту выгрузки 1С'
        $dialog.Filter = 'Утилита выгрузки (ibcmd.exe, 1cv8.exe)|ibcmd.exe;1cv8.exe'
    } else {
        $dialog.Title = 'Выберите файл измерений'
        $dialog.Filter = 'Измерения (*.json)|*.json'
    }
}
$owner = New-Object Windows.Forms.Form
$timer = New-Object Windows.Forms.Timer
try {
    $timer.Interval = __TIMEOUT_MS__
    $timer.Add_Tick({ [Environment]::Exit(3) })
    $timer.Start()
    $owner.ShowInTaskbar = $false
    $owner.Opacity = 0
    $owner.TopMost = $true
    $owner.Show()
    if ($dialog.ShowDialog($owner) -eq [Windows.Forms.DialogResult]::OK) {
        if ($kind -eq 'folder' -or $kind -eq 'export-parent') { [Console]::Write($dialog.SelectedPath) }
        else { [Console]::Write($dialog.FileName) }
    }
} finally {
    $timer.Dispose()
    $dialog.Dispose()
    $owner.Dispose()
}
"""


def available():
    """Check whether this Windows process has a visible window station."""
    if os.name != 'nt' or not os.environ.get('SystemRoot'):
        return False

    import ctypes
    from ctypes import wintypes

    class WindowStationFlags(ctypes.Structure):
        _fields_ = [('inherit', wintypes.BOOL), ('reserved', wintypes.BOOL), ('flags', wintypes.DWORD)]

    try:
        user32 = ctypes.WinDLL('user32', use_last_error=True)
        station_handle = user32.GetProcessWindowStation
        station_handle.argtypes = []
        station_handle.restype = wintypes.HANDLE
        object_information = user32.GetUserObjectInformationW
        object_information.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ]
        object_information.restype = wintypes.BOOL
    except (AttributeError, OSError):
        return False

    station = station_handle()
    flags = WindowStationFlags()
    uoi_flags = 1
    wsf_visible = 1
    return bool(station and object_information(station, uoi_flags, ctypes.byref(flags), ctypes.sizeof(flags), None)
                and flags.flags & wsf_visible)


def choose(kind, stopped):
    if kind not in KINDS:
        raise ValueError('Выберите тип файла или папку в списке.')
    if os.name != 'nt' or not os.environ.get('SystemRoot'):
        raise ValueError(UNAVAILABLE)
    executable = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    if stopped.is_set():
        raise ValueError('Сеанс портала завершён.')
    text = _SCRIPT.replace('__KIND__', kind).replace('__TIMEOUT_MS__', str(TIMEOUT * 1000))
    script = base64.b64encode(text.encode('utf-16-le')).decode('ascii')
    command = [str(executable), '-NoLogo', '-NoProfile', '-NonInteractive', '-STA', '-EncodedCommand', script]
    try:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    except OSError:
        raise ValueError(UNAVAILABLE) from None
    with process:
        deadline = time.monotonic() + TIMEOUT
        try:
            while not stopped.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError(EXPIRED)
                try:
                    raw, _ = process.communicate(timeout=min(remaining, 0.5))
                    break
                except subprocess.TimeoutExpired:
                    continue
            else:
                raise ValueError('Сеанс портала завершён.')
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
    if process.returncode == 3:
        raise ValueError(EXPIRED)
    if process.returncode:
        raise ValueError(UNAVAILABLE)
    if not raw:
        return dict(status='cancelled')
    try:
        path = raw.decode('utf-8')
    except UnicodeError:
        raise ValueError(UNAVAILABLE) from None
    selected = PureWindowsPath(path)
    suffixes = {'starter': ('.v8i',), 'measurements': ('.json',), 'tj-file': ('.log', '.txt'), 'jr-lgd': ('.lgd',),
                'source-file': ('.log', '.txt', '.lgd', '.lgf', '.lgp', '.json')}.get(kind)
    names = {'sqlcmd': ('sqlcmd.exe',), 'export-tool': ('ibcmd.exe', '1cv8.exe')}.get(kind)
    if kind in ('export-parent', 'export-tool') and selected.drive.startswith('\\\\'):
        raise ValueError('Выберите локальный путь для выгрузки.')
    if (len(path) > 1500 or not selected.is_absolute() or any(ord(char) < 32 for char in path)
            or suffixes and selected.suffix.lower() not in suffixes or names and selected.name.casefold() not in names):
        raise ValueError('Выберите подходящий путь или введите его вручную.')
    return dict(status='selected', path=path)
