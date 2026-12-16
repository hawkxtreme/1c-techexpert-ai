"""Open the employee portal in a process owned by the desktop launcher."""

from contextlib import ExitStack
from hashlib import sha256
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import re
import sys
import threading
from time import monotonic, sleep
import webbrowser

from . import operation_state as fs, state_location
from .gui import create_server
from .inputs import InputError
from .readiness import check
from .storage import ROOT


DESKTOP_IDLE_TIMEOUT = 12 * 60 * 60


def _open_browser(url):
    message = 'Не удалось открыть браузер. Проверьте браузер по умолчанию.'
    try:
        if webbrowser.open(url):
            return
    except webbrowser.Error as error:
        raise InputError(message) from error
    raise InputError(message)


def _existing_url(slot):
    try:
        data = fs.read(slot / 'session.json', 4096)
        port, token, identity = data['port'], data['token'], data['process']
        if (data.get('schema_version') != 1 or type(port) is not int or not 1 <= port <= 65535
                or not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', token)
                or fs.inspect_process(identity)['state'] != 'running'):
            return None
        connection = HTTPConnection('127.0.0.1', port, timeout=0.4)
        try:
            connection.request('GET', '/api/portal-session', headers={'Authorization': 'Bearer ' + token})
            reply = connection.getresponse()
            if reply.status != 200 or json.loads(reply.read(2048)) != {'status': 'open', 'lifetime': 'active'}:
                return None
        finally:
            connection.close()
        if fs.inspect_process(identity)['state'] == 'running':
            return f'http://127.0.0.1:{port}/#token={token}'
    except (OSError, HTTPException, ValueError, TypeError, KeyError):
        pass
    return None


class _WorkspaceHandoff:
    def __init__(self, previous, selection):
        self.previous = Path(previous)
        self.destination = Path(selection['state_dir'])
        self.revision = selection['revision']
        self.ready = threading.Event()
        self.sent = threading.Event()
        self.url_sent = False
        self.url = None
        self.error = None

    def publish(self, url):
        self.url = url
        self.ready.set()
        # A reused target can belong to another process. Keep this handler alive to send its response.
        if not self.sent.wait(4) or not self.url_sent:
            _open_browser(url)


def _launch(state_dir, expert_library, manage_workspaces, open_url):
    library = Path(expert_library).absolute() if expert_library else None
    scope = fs.encode([os.path.normcase(str(ROOT)), os.path.normcase(str(library)) if library else None])
    slot = fs.private(Path(state_dir) / 'desktop-portal' / sha256(scope).hexdigest())
    with ExitStack() as owner:
        deadline = monotonic() + 6
        while True:
            try:
                owner.enter_context(fs.writer(slot))
                break
            except InputError as error:
                if str(error) != fs.WRITER_ACTIVE:
                    raise
                url = _existing_url(slot)
                if url:
                    open_url(url)
                    return None
                if monotonic() >= deadline:
                    raise InputError('Портал временно недоступен. Повторите открытие через ярлык.') from error
                sleep(0.1)

        report = check(state_dir)
        if report['status'] == 'blocked' or report['state_storage']['free_bytes'] is None:
            raise InputError('Проверьте комплект TechExpert и доступ к выбранному хранилищу.')
        identity = fs.process_identity(os.getpid())
        if identity['state'] != 'running':
            raise InputError('Не удалось подтвердить запуск локального портала.')
        server = create_server(state_dir, idle_timeout=DESKTOP_IDLE_TIMEOUT, first_starter=True,
                               discover_starter_on_open=True, expert_library=library, desktop=True)
        if manage_workspaces:
            server.workspace_switched = isinstance(getattr(open_url, "__self__", None), _WorkspaceHandoff)
            def switch(action, revision, *, key=None):
                with server.profile_lock:
                    if not server.session_available():
                        raise InputError('Рабочее место уже переключается. Дождитесь открытия окна.')
                    selection = state_location.switch_workspace(state_dir, action, expected_revision=revision, key=key)
                    handoff = _WorkspaceHandoff(state_dir, selection)
                    server.workspace_handoff = handoff
                    server.stop_requested.set()
                    return handoff
            server.switch_workspace = switch
        receipt = slot / 'session.json'
        worker = threading.Thread(target=server.serve_forever, name='techexpert-desktop')
        try:
            worker.start()
            fs.write(receipt, dict(schema_version=1, port=server.server_port, token=server.token, process=identity))
            open_url(server.url)
            worker.join()
        except KeyboardInterrupt:
            pass
        finally:
            if worker.ident is None:
                server.server_close()
            else:
                server.stop_requested.set()
                worker.join()
            fs.safe(receipt).unlink(missing_ok=True)
    return server.workspace_handoff


def launch(state_dir, *, expert_library=None, manage_workspaces=False):
    handoff = None
    try:
        while True:
            try:
                next_handoff = _launch(state_dir, expert_library, manage_workspaces,
                                       handoff.publish if handoff else _open_browser)
            except (OSError, ValueError):
                if handoff is None or handoff.ready.is_set():
                    raise
                # A failed launch may roll back only the selection installed by this switch.
                try:
                    state_location.save(handoff.previous, expected_revision=handoff.revision)
                    handoff.error = 'Рабочее место не открылось. Возвращаю предыдущее окно.'
                except (OSError, ValueError):
                    handoff.error = 'Рабочее место не открылось. Запустите портал через ярлык для текущих настроек.'
                    handoff.ready.set()
                    handoff.sent.wait(4)
                    raise
                handoff.ready.set()
                handoff.sent.wait(4)
                state_dir, handoff = handoff.previous, None
                continue
            if next_handoff is None:
                return 0
            handoff = next_handoff
            state_dir = handoff.destination
    except (OSError, ValueError) as error:
        if os.name == 'nt' and sys.stderr is None:
            # The packaged Windows shortcut runs pythonw and has no terminal for errors.
            import ctypes

            ctypes.windll.user32.MessageBoxW(None, str(error), '1C TechExpert AI', 0x10)
            return 2
        raise
