"""Loopback-only desktop portal with authenticated activity-based sessions."""

import io
import json
import math
import os
import re
import secrets
import socket
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import observation_settings, portal_library, profiles, setup_drafts, windows_path_picker
from .gui_storage import Storage, StorageConflict, model_context, setup_context
from .inputs import json_value
from .operation_state import StateSpaceError
from .rac import InfobaseAccessDenied


MAX_BODY = 64 * 1024
OPEN_TIMEOUT = 15 * 60
IDLE_TIMEOUT = 2 * 60 * 60
ASSET = Path(__file__).with_name('assets') / 'init.html'


class InitServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = False

    def __init__(self, state_dir, ttl, investigation_id=None, entrypoint_sha256=None,
                 section='sources', *, first_starter=False, expert_library=None, idle_timeout=None,
                 discover_starter_on_open=False, desktop=False, local_path_picker=False):
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or not math.isfinite(ttl) or ttl <= 0:
            raise ValueError('TTL must be a positive finite number of seconds')
        if idle_timeout is not None and (isinstance(idle_timeout, bool)
                                         or not isinstance(idle_timeout, (int, float))
                                         or not math.isfinite(idle_timeout) or idle_timeout <= 0):
            raise ValueError('Idle timeout must be a positive finite number of seconds')
        self.idle_timeout = idle_timeout
        self.lifetime_lock = threading.Lock()
        self.closed_by_user = False
        self.state_dir = Path(state_dir)
        context = setup_context(self.state_dir, investigation_id)
        if section not in ('sources', 'observation', 'measurements'):
            raise ValueError('Выберите раздел портала.')
        if section == 'measurements' and (not desktop or investigation_id is not None or entrypoint_sha256 is not None):
            raise ValueError('Общий список замеров открывается из рабочего места.')
        if section == 'observation' and context is None:
            raise ValueError('Для параметров наблюдения требуется выбранное расследование.')
        self.path_picker_enabled = (desktop or local_path_picker) and windows_path_picker.available()
        self.path_picker_lock = threading.Lock()
        self.switch_workspace = None
        self.workspace_handoff = None
        self.browse_saved_measurements = desktop and investigation_id is None and entrypoint_sha256 is None
        self.investigation_id=investigation_id
        self.section = section
        self.storage = Storage(self.state_dir)
        self.library = portal_library.Library(expert_library)
        self.entrypoint_sha256=entrypoint_sha256
        self.demo_lock=threading.Lock()
        self.file_check_lock = threading.Lock()
        self.deadline = time.monotonic() + ttl
        self.token = secrets.token_urlsafe(32)
        self.profile_lock = threading.Lock()
        self.pending_profile_binding = None
        self.configuration_result = (None, None)
        self.starter_lock = threading.Lock()
        self.discover_starter_on_open = first_starter and discover_starter_on_open
        self.starter_snapshot = dict(status='not_requested', message='', bases=[]) if first_starter else None
        self.starter_selection = None
        self.catalogue_starter = None
        self.stop_requested = threading.Event()
        super().__init__(('127.0.0.1', 0), InitHandler)
        self.origin = f'http://127.0.0.1:{self.server_port}'
        self.url = f'{self.origin}/#token={self.token}'

    def starter_view(self):
        with self.starter_lock:
            if self.starter_snapshot['status'] == 'not_requested':
                self.starter_snapshot = dict(status='checking', message='Читаю список баз 1С…', bases=[])
                threading.Thread(target=self._snapshot_starter, name='techexpert-starter', daemon=True).start()
            return self.starter_snapshot

    def _snapshot_starter(self):
        from .discovery import inspect_default_starter
        from .setup_profile import SetupProfile

        try:
            setup = SetupProfile(self.state_dir, self.investigation_id)
            snapshot = (inspect_default_starter() if setup.saved is None
                        else dict(status='configured', message='', bases=[]))
        except (OSError, ValueError):
            snapshot = dict(status='unavailable', message='Текущие настройки недоступны.', bases=[])
        if not self.stop_requested.is_set():
            self.starter_snapshot = snapshot

    def session_available(self, *, touch=False):
        with self.lifetime_lock:
            now = time.monotonic()
            if self.stop_requested.is_set() or now >= self.deadline:
                return False
            if touch and self.idle_timeout is not None:
                self.deadline = max(self.deadline, now + self.idle_timeout)
            return True

    def serve_forever(self, poll_interval=0.05):
        def stop_at_deadline_or_request():
            while not self.stop_requested.is_set():
                with self.lifetime_lock:
                    remaining = self.deadline - time.monotonic()
                    if remaining <= 0:
                        self.stop_requested.set()
                        break
                self.stop_requested.wait(remaining)
            self.shutdown()

        threading.Thread(target=stop_at_deadline_or_request, daemon=True).start()
        try:
            super().serve_forever(poll_interval=poll_interval)
        finally:
            self.stop_requested.set()
            self.server_close()


class InitHandler(BaseHTTPRequestHandler):
    server_version = 'TechExpertLocal'
    sys_version = ''

    def setup(self):
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_args):
        # URLs, source paths and credentials must not become access-log entries.
        pass

    def _reply(self, status, body, content_type='application/json; charset=utf-8', nonce=None, etag=None, *, library_page=False):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'SAMEORIGIN' if library_page else 'DENY')
        if etag is not None:self.send_header('ETag',etag)
        policy = "default-src 'none'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        if library_page:
            policy = portal_library.FRAME_POLICY
        if nonce:
            policy += f"; frame-src 'self'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'"
        self.send_header('Content-Security-Policy', policy)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, status, data, etag=None):
        self._reply(status, json.dumps(data, ensure_ascii=False, allow_nan=False).encode('utf-8'),etag=etag)

    def _error(self, status, message):
        self._json(status, {'error': message})

    @staticmethod
    def _profile_etag(profile):return '"profile-'+str(profile['revision'] if profile else 0)+'"'

    def _expected_profile_revision(self):
        values=self.headers.get_all('If-Match',[])
        if not values:
            self._error(428,'Сначала загрузите профиль в актуальном окне init. Сохранение без его ревизии не выполняется.')
            return None
        match=re.fullmatch(r'"profile-(0|[1-9][0-9]{0,9})"',values[0]) if len(values)==1 else None
        if match is None:
            self._error(400,'Для сохранения требуется одна точная ревизия загруженного профиля.')
            return None
        return int(match[1])

    def _editing_profile(self):
        if self.server.investigation_id is None:
            return profiles.load_profile(self.server.state_dir)
        context = setup_context(self.server.state_dir, self.server.investigation_id)
        return context['profile_snapshot'] if context else None

    def _draft_setup(self):
        from .setup_profile import SetupProfile

        return SetupProfile(self.server.state_dir, self.server.investigation_id)

    def _checked_setup(self, expected_profile, expected_investigation):
        setup = self._draft_setup()
        revision = setup.baseline()['investigation_revision']
        if type(expected_investigation) not in (type(None), int) or expected_investigation != revision:
            raise setup_drafts.DraftConflict('Ревизия расследования изменилась. Повторите init в текущем чате.')
        profiles.require_profile_revision(setup.saved, expected_profile)
        return setup

    def _select_starter(self, data, expected):
        from .setup_profile import starter_ids

        if set(data) == {'base_id', 'expected_investigation_revision'} and isinstance(data['base_id'], str):
            selected = starter_ids(data['base_id'])
        elif set(data) == {'base_ids', 'expected_investigation_revision'} and isinstance(data['base_ids'], list):
            selected = starter_ids(data['base_ids'])
        else:
            raise ValueError('Выберите базы из показанного списка.')
        revision = data['expected_investigation_revision']
        if type(revision) not in (type(None), int):
            raise ValueError('Укажите показанную ревизию расследования.')
        key = (tuple(selected), expected, revision)
        previous = self.server.starter_selection
        if previous is not None:
            if previous[0] == key:
                return previous[1]
            raise setup_drafts.DraftConflict('Первое подключение уже сохранено. Откройте актуальную карточку.')
        found = self.server.starter_snapshot
        if found is None or found['status'] != 'available':
            raise ValueError('Список баз пока недоступен. Выберите ручную настройку.')
        setup = self._checked_setup(expected, revision)
        result = setup.select_first_base(found, selected)
        if result['status'] == 'saved':
            self.server.configuration_result = (result['profile_revision'], result['investigation_revision'])
            result.update(profile=setup.saved, editor_view=setup.view)
        self.server.starter_selection = (key, result)
        return result

    def _catalogue_binding(self, data):
        from . import investigation_profiles

        identifier = self.server.investigation_id
        if identifier is None:
            raise ValueError('Откройте настройку из выбранного обращения.')
        state = self.server.state_dir
        if data.get('action') == 'bind-preview' and set(data) in (
                {'action', 'expected_revision', 'references'},
                {'action', 'expected_revision', 'references', investigation_profiles.KEEP_CURRENT_PROFILE}):
            request = {key: value for key, value in data.items() if key != 'action'}
            return investigation_profiles.preview(state, dict(request, investigation_id=identifier))
        if data.get('action') == 'bind-apply' and set(data) == {'action', 'plan', 'plan_sha256'}:
            plan = data['plan']
            if type(plan) is not dict or plan.get('investigation_id') != identifier:
                raise ValueError('Используйте план для текущего обращения.')
            with self.server.profile_lock:
                if not self._guard(write=True, api=True):
                    return None
                result = investigation_profiles.apply(state, plan, expected_sha256=data['plan_sha256'])
                last = self.server.configuration_result[1]
                if last is None or result['investigation_revision'] >= last:
                    self.server.configuration_result = (result['profile_revision'], result['investigation_revision'])
                return result
        raise ValueError('Выберите сохранённые подключения для текущего обращения.')

    @staticmethod
    def _starter_list(snapshot):
        # Selection posts only IDs. Use the actual starter label while searching and
        # keep the shorter profile name and private registration metadata on the server.
        from .discovery import starter_names

        bases = []
        for base in snapshot['bases']:
            titles = starter_names(base, snapshot.get('registrations'))
            bases.append(dict(base, name=titles[0]) if len(titles) == 1 else base)
        return dict(status=snapshot['status'], message=snapshot['message'], bases=bases)

    def _inspect_catalogue_editor(self, data):
        from . import portal_source_status, profile_catalogue, profile_setup
        from .discovery import inspect_default_starter

        state = self.server.state_dir
        reference = data['reference']
        if reference is not None:
            profile_catalogue.resolve(state, reference)
        setup = profile_setup.inspect(state, connection_id=reference['connection_id'] if reference else 'new')
        selection = setup['selection']
        scope = selection['catalogue']
        if (type(data['catalogue_revision']) is not int
                or (scope['space_id'], scope['catalogue_revision']) != (data['space_id'], data['catalogue_revision'])
                or reference and (selection['profile_revision'], selection['profile_sha256']) !=
                    (reference['profile_revision'], reference['profile_sha256'])):
            raise profiles.ProfileRevisionConflict('connection catalogue changed')
        if reference:
            setup['source_checks'] = portal_source_status.read_for_hash(state, reference['profile_sha256'])
        if reference is None:
            found = inspect_default_starter()
            key = secrets.token_urlsafe(18)
            with self.server.profile_lock:
                self.server.catalogue_starter = (key, selection, found, None)
            setup.update(starter_key=key, starter=self._starter_list(found))
        return setup

    def _catalogue_card(self, receipt):
        from . import profile_catalogue
        from .profile_resources import editor_context

        reference = {key: receipt[key] for key in ('space_id', 'connection_id', 'executor', 'profile_revision', 'profile_sha256')}
        profile = profile_catalogue.resolve(self.server.state_dir, reference)
        return dict(reference=reference, editor=editor_context(profile), replayed=receipt['replayed'])

    def _select_catalogue_starter(self, key, selected):
        from . import profile_setup
        from .setup_profile import starter_edit, starter_ids

        ids = starter_ids(selected)
        state = self.server.state_dir
        with self.server.profile_lock:
            if not self._guard(write=True, api=True):
                return None
            snapshot = self.server.catalogue_starter
            if snapshot is None or snapshot[0] != key or snapshot[2]['status'] != 'available':
                raise ValueError('Откройте актуальный список баз из каталога.')
            _, selection, found, prepared = snapshot
            if prepared is None:
                preview = profile_setup.preview(state, dict(selection=selection, edit=starter_edit(found, ids)))
                self.server.catalogue_starter = (key, selection, found, (tuple(ids), preview))
            else:
                previous, preview = prepared
                if previous != tuple(ids):
                    raise profiles.ProfileRevisionConflict('connection already selected')
            receipt = profile_setup.apply(state, preview['plan'], expected_sha256=preview['plan_sha256'])
            return self._catalogue_card(receipt)

    def _catalogue_editor(self, data):
        from . import profile_catalogue, profile_setup
        from .profile_resources import editor_context

        state = self.server.state_dir
        keys = set(data)
        action = data.get('action')
        if action == 'inspect' and keys == {'action', 'space_id', 'catalogue_revision', 'reference'}:
            return self._inspect_catalogue_editor(data)
        if action == 'archive' and keys == {'action', 'reference', 'catalogue_revision'}:
            return profile_catalogue.archive(state, data['reference'], expected_revision=data['catalogue_revision'])
        if action == 'clear-current' and keys == {'action', 'profile_revision', 'profile_sha256'}:
            return profiles.clear_current_profile(state, expected_revision=data['profile_revision'],
                                                  expected_sha256=data['profile_sha256'])
        if action == 'select' and keys == {'action', 'starter_key', 'base_id'} and type(data['base_id']) is str:
            return self._select_catalogue_starter(data['starter_key'], data['base_id'])
        if action == 'select' and keys == {'action', 'starter_key', 'base_ids'} and isinstance(data['base_ids'], list):
            return self._select_catalogue_starter(data['starter_key'], data['base_ids'])
        if action == 'preview' and keys == {'action', 'selection', 'edit'}:
            selection = data['selection']
            if type(selection) is dict and 'catalogue' in selection:
                prepared = profile_setup.preview(state, dict(selection=selection, edit=data['edit']))
                profile = prepared['plan']['profile']
                return dict(prepared, profile=profile, editor=editor_context(profile))
        if action == 'save' and keys == {'action', 'plan', 'plan_sha256'}:
            plan = data['plan']
            if type(plan) is dict and isinstance(plan.get('selection'), dict) and 'catalogue' in plan['selection']:
                if not self._guard(write=True, api=True):
                    return None
                return self._catalogue_card(profile_setup.apply(state, plan, expected_sha256=data['plan_sha256']))
        if action == 'check' and keys == {'action', 'selection', 'check'}:
            selection = data['selection']
            check = data['check']
            if type(selection) is dict and 'catalogue' in selection and type(check) is dict:
                def checked_profile():
                    profile_setup.require_current_selection(state, selection)
                    return profiles.load_profile(state, revision=selection['profile_revision']) if selection['profile_revision'] else None

                return self._source_check(check, checked_profile, reference=selection['catalogue'])
        raise ValueError('Выберите подключение и действие из каталога.')

    def _profile_draft(self, data, expected):
        action = data.get('action')
        if action == 'save':
            value_key, operation = 'form', setup_drafts.save
        elif action == 'resume':
            value_key, operation = 'draft_id', setup_drafts.resume
        else:
            raise ValueError('Выберите сохранение или продолжение черновика.')
        if set(data) != {'action', 'expected_investigation_revision', value_key}:
            raise ValueError('Укажите точную ревизию расследования и выбранный черновик.')
        setup = self._checked_setup(expected, data['expected_investigation_revision'])
        return operation(setup.state, self.server.investigation_id, setup.baseline(), data[value_key])

    def _source_check(self, data, verify_scope, *, reference=None):
        from .setup_profile import check_source, journal_chat_choices

        required = {'view', 'source_id', 'base_id', 'expected_investigation_revision'}
        if not required <= set(data) <= required | {'query', 'window', 'previous_check'}:
            raise ValueError('Выберите одну карточку источника для проверки.')
        identifier, base_id = data['source_id'], data['base_id']
        if type(identifier) is not str or (base_id is not None and type(base_id) is not str):
            raise ValueError('Укажите источник и относящуюся к нему ИБ.')
        view = data['view']
        if not isinstance(view, dict) or type(view.get('schema_version')) is not int or view['schema_version'] != 1:
            raise ValueError('Укажите настройки выбранной карточки.')
        view = profiles.validate_profile(view)
        if ([source['id'] for source in view['sources']] != [identifier]
            or {base['id'] for base in view['bases']} != set(view['sources'][0]['base_ids'])):
            raise ValueError('Разрешена проверка только выбранной карточки источника и связанных с ней ИБ.')
        if not self.server.file_check_lock.acquire(blocking=False):
            raise setup_drafts.DraftConflict('Проверка источника уже выполняется.')
        try:
            with self.server.profile_lock:
                if not self._guard(write=True, api=True):
                    return None
                profile = verify_scope()
            state = self.server.state_dir
            result = check_source(state, view, identifier, base_id=base_id,
                                  query=data.get('query'), window=data.get('window'), executor_id='gui-setup',
                                  previous=data.get('previous_check'))
            if choice := result.get('journal_choice'):
                context = None
                if reference is None and self.server.investigation_id:
                    context = (self.server.investigation_id, data['expected_investigation_revision'])
                result['journal_choice'] = journal_chat_choices(
                    state, profile, view, identifier, choice, reference=reference, investigation=context)
            from . import portal_source_status

            try:
                result['status_saved'] = portal_source_status.record(
                    state, profile, view, identifier, base_id, result,
                    query=data.get('query'), window=data.get('window'))
            except (OSError, ValueError):
                result['status_saved'] = False
            return result
        finally:
            self.server.file_check_lock.release()

    def _save_profile(self, data, expected):
        state = self.server.state_dir
        identifier = self.server.investigation_id
        if identifier is None:
            return profiles.save_profile(state, data, expected_revision=expected)

        from .investigations import _digest, read_for_display
        from .investigation_retention import writer

        with writer(state, identifier):
            context = read_for_display(state, identifier)
            if context.get('profile_connections'):
                raise ValueError('Откройте нужное подключение в каталоге, сохраните его настройки и заново выберите его для обращения.')
            result = profiles.save_profile(state, data, expected_revision=expected,
                                           pinned_profile=context['profile_snapshot'])
        self.server.pending_profile_binding = (result['revision'], (context['profile_sha256'], _digest(result)))
        return result

    @staticmethod
    def _context(doc):
        from .profile_sql import saved_query_window
        from .source_passports import setup_states
        result = dict(investigation_id=doc['investigation_id'],revision=doc['revision'],task=doc['task'],
            template_id=doc['template']['id'],variant=doc['variant']['id'] if doc['variant'] else None,
            template_revision=doc['template']['revision'],template_title=doc['template']['title'],
            template_variants=doc['template']['variants'],
            time_mode=doc['time_mode'],scale=doc['scale'],
            workflow_stage=doc.get('workflow_stage','initial_analysis'),continuation=doc.get('continuation'),
            observation_window_seconds=(doc['observation_plan']['duration_seconds'] if doc['observation_plan'] else doc['episode'].get('requested_window_seconds')),
            profile_revision=doc['profile_snapshot']['revision'] if doc['profile_snapshot'] else None,source_states=setup_states(doc))
        if period := saved_query_window(doc):
            result['query_store_window'] = period
        if doc.get('profile_connections'):
            result['named_connections'] = [{key: member[key] for key in ('reference', 'name')}
                                           for member in doc['profile_connections']['members']]
        return result

    def _guard(self, *, write=False, api=False):
        hosts = self.headers.get_all('Host', [])
        if hosts != [f'127.0.0.1:{self.server.server_port}']:
            self._error(403, 'Недопустимый адрес локального помощника.')
            return False
        origins = self.headers.get_all('Origin', [])
        if (write and origins != [self.server.origin]) or (origins and origins != [self.server.origin]):
            self._error(403, 'Запрос разрешён только из окна локального помощника.')
            return False
        if not self.server.session_available():
            self._error(410, 'Сеанс завершён. Откройте портал через ярлык TechExpert или из чата.')
            return False
        parsed = urlsplit(self.path)
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
            self._error(400, 'Параметры доступа не передаются в адресе запроса.')
            return False
        if api:
            headers = self.headers.get_all('Authorization', [])
            expected = 'Bearer ' + self.server.token
            if len(headers) != 1 or not secrets.compare_digest(headers[0], expected):
                self._error(401, 'Откройте портал через ярлык TechExpert или по актуальной ссылке из чата.')
                return False
            if not self.server.session_available(touch=True):
                self._error(410, 'Сеанс завершён. Откройте портал через ярлык TechExpert или из чата.')
                return False
        return True

    def _read_json(self):
        content_types = self.headers.get_all('Content-Type', [])
        if len(content_types) != 1 or self.headers.get_content_type() != 'application/json':
            self._error(415, 'Ожидается JSON.')
            return None
        if self.headers.get_content_charset('utf-8').lower() not in ('utf-8', 'utf8'):
            self._error(415, 'Ожидается JSON в UTF-8.')
            return None
        lengths = self.headers.get_all('Content-Length', [])
        if len(lengths) != 1 or not lengths[0].isdigit() or self.headers.get('Transfer-Encoding'):
            self._error(400, 'Некорректная длина запроса.')
            return None
        length = int(lengths[0])
        limit = setup_drafts.MAX_BYTES if self.path == '/api/profile-draft' else MAX_BODY
        if length > limit:
            self._error(413, 'Настройки слишком велики для одного запроса.')
            return None
        try:
            raw = self.rfile.read(length)
            if len(raw) != length:
                raise ValueError('Incomplete body')
            data = json_value(raw.decode('utf-8'), reject_duplicates=self.path == '/api/base-request')
            if not isinstance(data, dict):
                raise ValueError('Object required')
        except (UnicodeError, ValueError, RecursionError):
            self._error(400, 'Некорректный JSON: требуется объект настроек.')
            return None
        except TimeoutError:
            self._error(408, 'Не удалось получить запрос полностью.')
            return None
        return data

    def do_GET(self):
        library_page = self.path.startswith('/library/')
        if not self._guard(api=self.path != '/' and not library_page):
            return
        try:
            if self.path == '/':
                nonce = secrets.token_urlsafe(18)
                html = ASSET.read_text(encoding='utf-8').replace('__CSP_NONCE__', nonce)
                html = html.replace('__WORKSPACE_SWITCHED__', 'true' if getattr(self.server, 'workspace_switched', False) else 'false')
                html = html.replace('__LOCAL_PATH_PICKER__', 'true' if self.server.path_picker_enabled else 'false')
                html = html.replace('__INITIAL_SECTION__', self.server.section)
                html = html.replace('__STANDALONE__', 'true' if self.server.browse_saved_measurements else 'false')
                html = html.replace('__DESKTOP_WORKSPACES__', 'true' if self.server.switch_workspace else 'false')
                self._reply(200, html.encode('utf-8'), 'text/html; charset=utf-8', nonce)
            elif library_page:
                page = self.server.library.page(self.path)
                if page is None:
                    self._error(404, 'Страница библиотеки недоступна.')
                else:
                    self._reply(200, page, 'text/html; charset=utf-8', library_page=True)
            elif self.path == '/api/workspace':
                from . import state_location

                result = state_location.workspace_status(self.server.state_dir) if self.server.switch_workspace else dict(available=False)
                self._json(200, result)
            elif self.path == '/api/portal-session':
                mode = 'active' if self.server.idle_timeout is not None else 'fixed'
                self._json(200, dict(status='open', lifetime=mode))
            elif self.path == '/api/knowledge':
                try:
                    result = self.server.library.open()
                except (OSError, ValueError) as error:
                    result = self.server.library.bundled_view()
                    result['archive_unavailable'] = True
                    if isinstance(error, portal_library.ArchiveRevisionMismatch):
                        result['archive_revision_mismatch'] = True
                    elif isinstance(error, portal_library.ArchiveContentMismatch):
                        result['archive_content_mismatch'] = True
                self._json(200, result)
            elif self.path == '/api/profile':
                with self.server.profile_lock:
                    result = self._editing_profile()
                self._json(200, result,etag=self._profile_etag(result))
            elif self.path == '/api/profile-draft':
                setup = self._draft_setup()
                self._json(200, setup_drafts.state_for_editor(setup.state, self.server.investigation_id, setup.baseline()))
            elif self.path == '/api/storage':
                with self.server.profile_lock:
                    result = self.server.storage.settings(self.server.investigation_id)
                    result['model_context'] = model_context(self.server.state_dir, self.server.investigation_id)
                self._json(200, result)
            elif self.path == '/api/doctor':
                self._json(200, profiles.doctor(self.server.state_dir))
            elif self.path == '/api/readiness':
                from .readiness import check
                self._json(200,check(self.server.state_dir,entrypoint_sha256=self.server.entrypoint_sha256,investigation_id=self.server.investigation_id))
            elif self.path == '/api/templates':
                from .incident_templates import catalogue
                try:book=catalogue(state_dir=self.server.state_dir)
                except (OSError,ValueError,KeyError,TypeError,RecursionError) as exc:
                    # An embedded investigation template remains usable even if
                    # its independent mutable catalogue is lost or damaged.
                    book=catalogue()
                    book['private_catalogue']=dict(status='unavailable',error_type=type(exc).__name__,detail=str(exc)[:1024])
                self._json(200,book)
            elif self.path == '/api/source-help':
                from . import case_prompts
                from .client_endpoint import SUPPORTED_BUILDS
                from .setup_profile import FILE_SOURCE_CHOICES, JOURNAL_PARTS, STARTER_SYMPTOMS, UNKNOWN_INFOBASE
                from .source_help import catalogue, journal_builds

                self._json(200, dict(catalogue(), journal_builds={kind: journal_builds(kind) for kind in ('jr','tj')}, file_tj_lookup=os.name == 'nt', windows_properties=os.name == 'nt', unknown_infobase=UNKNOWN_INFOBASE, file_source_choices=FILE_SOURCE_CHOICES,
                                     starter_symptoms=STARTER_SYMPTOMS, journal_parts=JOURNAL_PARTS,
                                     client_builds=SUPPORTED_BUILDS, case_topics=case_prompts.topics()))
            elif self.path == '/api/profile-catalogue':
                from . import portal_source_status, profile_catalogue

                state = self.server.state_dir
                listing = profile_catalogue.listing(state, for_portal=True)
                for entry in listing['connections']:
                    entry['source_checks'] = portal_source_status.read_for_hash(state, entry['reference']['profile_sha256'])
                if listing['active_profile']:
                    active = listing['active_profile']
                    active['source_checks'] = portal_source_status.read_for_hash(state, active['profile_sha256'])
                self._json(200, listing)
            elif self.path == '/api/first-starter' and self.server.starter_snapshot is not None:
                snapshot = self.server.starter_view()
                self._json(200, self._starter_list(snapshot))
            elif self.path == '/api/starter-location':
                from .discovery import default_starter_path
                path = default_starter_path()
                self._json(200, dict(path=str(path) if path is not None else None, checked=False,
                                     discover_on_open=self.server.discover_starter_on_open))
            elif self.path == '/api/context':
                context = setup_context(self.server.state_dir, self.server.investigation_id)
                result = self._context(context) if context else None
                if result and self.server.section == 'observation':
                    result['section'] = 'observation'
                self._json(200, result)
            elif self.path == '/api/observation-settings' and self.server.investigation_id:
                context = setup_context(self.server.state_dir, self.server.investigation_id)
                if context is None:
                    raise ValueError('Выбранное расследование недоступно.')
                from . import portal_observation

                self._json(200, portal_observation.settings(self.server.state_dir, context))
            else:
                self._error(404, 'Неизвестное действие помощника.')
        except ValueError as error:
            self._error(400, str(error))
        except OSError:
            self._error(500, 'Локальные материалы недоступны. Проверьте путь и права доступа.')

    def _finish_rejected_post(self):
        # Windows can reset a connection with an unread body, losing the explanation
        # already returned to the portal. Send EOF first, then discard a bounded tail.
        self.close_connection = True
        lengths = self.headers.get_all('Content-Length', [])
        if (len(lengths) != 1 or not re.fullmatch(r'[0-9]{1,5}', lengths[0])
                or self.headers.get('Transfer-Encoding') or self.headers.get('Expect')):
            return
        remaining = int(lengths[0])
        if not 0 < remaining <= MAX_BODY:
            return
        try:
            self.wfile.flush()
            self.request.shutdown(socket.SHUT_WR)
            deadline = time.monotonic() + 0.15
            while remaining:
                seconds = deadline - time.monotonic()
                if seconds <= 0:
                    break
                self.request.settimeout(seconds)
                chunk = self.rfile.read1(min(4096, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            pass

    def do_POST(self):
        if not self._guard(write=True, api=True):
            self._finish_rejected_post()
            return
        if self.path not in ('/api/profile', '/api/profile-catalogue', '/api/catalogue-editor', '/api/first-starter', '/api/starter','/api/ras','/api/check','/api/file-check','/api/context','/api/demo','/api/profile-editor','/api/profile-compose','/api/profile-draft','/api/source-check','/api/source-export-plan','/api/source-export-status','/api/storage','/api/observation-settings',
                             '/api/observation-start','/api/observation-timeline','/api/saved-measurements','/api/saved-timeline','/api/saved-jr-stage','/api/saved-jr-access-update','/api/saved-apdex-measurement',
                             '/api/saved-client-measurement','/api/saved-os-measurement','/api/saved-clock-measurement','/api/saved-measurement-request','/api/base-request','/api/posting-request','/api/pick-path','/api/sqlcmd-paths','/api/rac-paths',
                             '/api/knowledge/search','/api/knowledge/card','/api/portal-close','/api/workspace','/api/manual-connection','/api/journal-folder','/api/source-folder','/api/starter-lookup'):
            self._error(404, 'Неизвестное действие помощника.')
            return
        data = self._read_json()
        if data is None or not self._guard(write=True, api=True):
            return
        try:
            if self.path == '/api/portal-close':
                if data:
                    raise ValueError('Завершение работы не принимает параметров.')
                with self.server.profile_lock:
                    self._json(200, dict(status='closed'))
                    self.server.closed_by_user = True
                    self.server.stop_requested.set()
                return
            if self.path == '/api/workspace':
                if self.server.switch_workspace is None:
                    self._error(403, 'Смена рабочего места доступна при обычном запуске через ярлык.')
                    return
                action = data.get('action')
                required = {'action', 'revision', 'key'} if action == 'open' else {'action', 'revision'}
                if set(data) != required or action not in ('new', 'previous', 'open'):
                    raise ValueError('Выберите действие и текущую ревизию рабочего места.')
                handoff = self.server.switch_workspace(action, data['revision'], key=data.get('key'))
                try:
                    if not handoff.ready.wait(12):
                        self._error(503, 'Рабочее место открывается. Если окно не появилось, запустите ярлык TechExpert.')
                    elif handoff.error:
                        self._error(409, handoff.error)
                    else:
                        self._json(200, dict(url=handoff.url))
                        handoff.url_sent = True
                finally:
                    handoff.sent.set()
                return
            if self.path in ('/api/sqlcmd-paths', '/api/rac-paths'):
                from . import discovery

                if data:
                    raise ValueError('Поиск локального клиента не принимает параметров.')
                paths = discovery.rac_paths() if self.path == '/api/rac-paths' else discovery.sqlcmd_paths()
                self._json(200, dict(paths=paths))
                return
            if self.path == '/api/pick-path':
                if not self.server.path_picker_enabled:
                    self._error(403, windows_path_picker.UNAVAILABLE)
                    return
                source_folder = data == {'kind': 'folder', 'purpose': 'configuration_export'}
                if not source_folder and (set(data) != {'kind'} or data['kind'] not in windows_path_picker.KINDS):
                    raise ValueError('Выберите тип файла или папку в списке.')
                if not self.server.path_picker_lock.acquire(blocking=False):
                    self._error(409, 'Диалог выбора уже открыт.')
                    return
                try:
                    result = windows_path_picker.choose(data['kind'], self.server.stop_requested)
                    if source_folder and result['status'] == 'selected':
                        from .profile_files import select_source_folder

                        result = select_source_folder(result['path'])
                finally:
                    self.server.path_picker_lock.release()
            elif self.path=='/api/demo':
                if data:raise ValueError('Демонстрация использует только комплектный синтетический SC-01, без параметров источников.')
                from .readiness import ensure_demo
                with self.server.demo_lock:
                    result = ensure_demo(self.server.state_dir)
            elif self.path=='/api/storage':
                try:
                    result = self.server.storage.request(self.server.investigation_id, data)
                except (OSError, KeyError, TypeError, AttributeError, RecursionError):
                    self._error(400, 'Не удалось проверить действие с хранилищем. Обновите материалы и проверьте состояние очистки.')
                    return
            elif self.path=='/api/context':
                from .investigations import revise
                if not self.server.investigation_id:raise ValueError('Помощник открыт без выбранного расследования.')
                if set(data)!={'expected_revision','profile_revision'}:raise ValueError('Помощник связывает сохранённые настройки. Вопросы об инциденте уточняются в чате.')
                with self.server.profile_lock:
                    if not self._guard(write=True, api=True):return
                    number=data['profile_revision']
                    pending = self.server.pending_profile_binding
                    if type(number) is not int or pending is None or number != pending[0]:
                        raise ValueError('Для привязки укажите ревизию, сохранённую в этом помощнике.')
                    revised=revise(self.server.state_dir,self.server.investigation_id,
                        {'profile_revision':number},expected_revision=data['expected_revision'],
                        expected_profile_hashes=pending[1])
                    self.server.pending_profile_binding = None
                    self.server.configuration_result=(number, revised['revision'])
                    result=self._context(revised)
            elif self.path=='/api/ras':
                if set(data)-{'endpoint','executable','docker_container','cluster','infobase','properties_via','match_connection'}:raise ValueError('Unsupported RAS parameter')
                if type(data.get('endpoint')) is not str or ('executable' in data and type(data['executable']) is not str):raise ValueError('RAS endpoint and executable must be text')
                if any(data.get(key) is not None and type(data[key]) is not str for key in ('docker_container','cluster','infobase')):raise ValueError('RAS selection must be text or null')
                method = data.get('properties_via', 'ras')
                if method not in ('ras', 'windows-com', 'auto'):
                    raise ValueError('Unsupported infobase properties method')
                options = dict(properties_via=method) if 'properties_via' in data else {}
                if 'match_connection' in data:
                    if not isinstance(data['match_connection'], str):
                        raise ValueError('Укажите строку подключения выбранной базы.')
                    options['match_connection'] = data['match_connection']
                result=profiles.discover_ras(data.get('endpoint'),executable=data.get('executable','rac'),
                                            docker_container=data.get('docker_container') or None,cluster=data.get('cluster') or None,infobase=data.get('infobase') or None,**options)
            elif self.path=='/api/profile-editor':
                if set(data)!={'profile'}:raise ValueError('Требуется выбранный профиль.')
                from .profile_resources import editor_context
                result=editor_context(data['profile'])
            elif self.path == '/api/starter-lookup':
                from .discovery import match_starter_lines
                if set(data) != {'starter_key', 'text'} or type(data['starter_key']) not in (str, type(None)):
                    raise ValueError('Укажите показанный список и строки для поиска.')
                if data['starter_key'] is None:
                    found = self.server.starter_snapshot
                else:
                    cached = self.server.catalogue_starter
                    found = cached[2] if cached and cached[0] == data['starter_key'] else None
                if found is None or found['status'] != 'available':
                    raise ValueError('Откройте актуальный список баз.')
                result = dict(rows=match_starter_lines(found['bases'], data['text'], registrations=found.get('registrations')))
            elif self.path == '/api/source-folder':
                from .profile_files import select_source_folder
                if set(data) != {'path'}:
                    raise ValueError('Укажите выбранную папку исходников.')
                result = select_source_folder(data['path'], explain=True)
            elif self.path == '/api/journal-folder':
                from .profile_files import select_journal_folder

                if set(data) != {'path', 'profile', 'base_id'}:
                    raise ValueError('Укажите выбранную папку и базу профиля.')
                if data['profile'] is not None and type(data['profile']) is not dict:
                    raise ValueError('Проверьте выбранный профиль.')
                if data['base_id'] is not None and type(data['base_id']) is not str:
                    raise ValueError('Проверьте выбранную базу.')
                result = select_journal_folder(data['path'], data['profile'], data['base_id'])
            elif self.path == '/api/manual-connection':
                from .discovery import ManualBaseNameRequired, manual_connection

                if set(data) != {'mode', 'address', 'name'}:
                    raise ValueError('Укажите параметры ручного добавления базы.')
                try:
                    result = manual_connection(data['mode'], data['address'], data['name'])
                except ManualBaseNameRequired as error:
                    self._json(400, {'error': str(error), 'code': 'manual_base_name_required'})
                    return
            elif self.path == '/api/profile-draft':
                expected = self._expected_profile_revision()
                if expected is None:
                    return
                with self.server.profile_lock:
                    if not self._guard(write=True, api=True):
                        return
                    result = self._profile_draft(data, expected)
            elif self.path=='/api/profile-compose':
                expected=self._expected_profile_revision()
                if expected is None:return
                from .profile_resources import prepare_editor_profile
                with self.server.profile_lock:
                    before = self._editing_profile()
                    profiles.require_profile_revision(before, expected)
                    result = prepare_editor_profile(before, data)
            elif self.path == '/api/knowledge/search':
                result = portal_library.bundled_search(data)
            elif self.path == '/api/knowledge/card':
                result = portal_library.bundled_card(data)
            elif self.path == '/api/observation-start':
                from . import portal_observation

                identifier = self.server.investigation_id
                if not identifier or set(data) != {'plan_sha256'}:
                    raise ValueError('Откройте согласованный план этого расследования.')
                result = portal_observation.start(self.server.state_dir, identifier, data['plan_sha256'])
            elif self.path == '/api/base-request':
                from . import case_prompts

                with self.server.profile_lock:
                    if 'initial_topic' in data:
                        from . import portal_observation

                        if (not self.server.browse_saved_measurements or self.server.investigation_id is not None
                                or set(data) != {'initial_topic'}):
                            raise ValueError('Откройте самостоятельный настольный портал без выбранного обращения.')
                        if not self._guard(write=True, api=True):
                            return
                        result = portal_observation.initial_topic_request(self.server.state_dir, data['initial_topic'])
                        if not self._guard(write=True, api=True):
                            return
                    elif 'first_measurement' in data:
                        from . import portal_observation

                        if (not self.server.browse_saved_measurements or set(data) != {'first_measurement'}
                                or data['first_measurement'] is not True):
                            raise ValueError('Откройте общий список замеров в настольном портале.')
                        if not self._guard(write=True, api=True):
                            return
                        result = portal_observation.first_measurement_request(self.server.state_dir)
                    else:
                        result = case_prompts.request(self.server.state_dir, data, self.server.investigation_id)
            elif self.path == '/api/posting-request':
                from . import portal_observation

                with self.server.profile_lock:
                    result = portal_observation.posting_request(self.server.state_dir, data, self.server.investigation_id)
            elif self.path == '/api/saved-measurements':
                from . import portal_observation

                fields = set(data)
                if fields in ({'client_choices_before'}, {'client_choices_before', 'query', 'first_measurement_id'}):
                    if not self.server.browse_saved_measurements:
                        raise ValueError('Откройте замеры в настольном портале.')
                    if 'query' in data:
                        if data['query'] is None or data['first_measurement_id'] is None:
                            raise ValueError('Снова откройте первый замер и введите часть названия или дату.')
                        result = portal_observation.client_choices(self.server.state_dir, data['client_choices_before'],
                            query=data['query'], first=data['first_measurement_id'])
                    else:
                        result = portal_observation.client_choices(self.server.state_dir, data['client_choices_before'])
                elif set(data) == {'base_selection'}:
                    if not self.server.browse_saved_measurements:
                        raise ValueError('Откройте карточку базы в настольном портале.')
                    with self.server.profile_lock:
                        result = portal_observation.for_saved_base(self.server.state_dir, data['base_selection'])
                else:
                    if set(data) not in ({'before'}, {'before', 'duration_mode'}) or (
                            'duration_mode' in data and data['duration_mode'] not in portal_observation.SAVED_DURATION_MODES):
                        raise ValueError('Откройте список замеров в портале.')
                    result = (portal_observation.saved_measurements(self.server.state_dir, data['before'], duration_mode=data.get('duration_mode'))
                              if self.server.browse_saved_measurements else dict(available=False))
            elif self.path in ('/api/saved-timeline', '/api/saved-client-measurement', '/api/saved-os-measurement', '/api/saved-clock-measurement', '/api/saved-jr-stage',
                               '/api/saved-jr-access-update', '/api/saved-apdex-measurement', '/api/saved-measurement-request'):
                if not self.server.browse_saved_measurements:
                    raise ValueError('Откройте замер в настольном портале.')
                if self.path == '/api/saved-measurement-request':
                    from . import portal_observation

                    result = portal_observation.saved_measurement_request(self.server.state_dir, data)
                elif self.path == '/api/saved-jr-stage':
                    from . import portal_jr_measurements
                    result = portal_jr_measurements.read(self.server.state_dir, data)
                elif self.path == '/api/saved-apdex-measurement':
                    from . import portal_jr_measurements
                    result = portal_jr_measurements.read(self.server.state_dir, data, expected_kind=portal_jr_measurements.APDEX_KIND)
                elif self.path == '/api/saved-jr-access-update':
                    from . import portal_jr_measurements
                    result = portal_jr_measurements.read(self.server.state_dir, data, expected_kind=portal_jr_measurements.ACCESS_KIND)
                elif self.path == '/api/saved-os-measurement':
                    from . import portal_observation

                    if set(data) != {'reference', 'offset'}:
                        raise ValueError('Выберите сохранённый замер метрик ОС.')
                    result = portal_observation.saved_os_measurement(self.server.state_dir, data['reference'], offset=data['offset'])
                elif self.path == '/api/saved-clock-measurement':
                    from . import portal_observation

                    result = portal_observation.saved_clock_measurement(self.server.state_dir, data)
                elif self.path == '/api/saved-client-measurement':
                    from . import portal_client_measurements

                    if isinstance(data, dict) and set(data) == {'first', 'second'}:
                        result = portal_client_measurements.compare(self.server.state_dir, data)
                    else:
                        result = portal_client_measurements.read(self.server.state_dir, data)
                else:
                    from . import observation_timeline, portal_observation

                    timeline = portal_observation.saved_timeline(self.server.state_dir, data)
                    result = dict(html=observation_timeline.render_html(timeline, nonce='__PORTAL_FRAME_NONCE__').decode('utf-8'))
            elif self.path == '/api/observation-timeline':
                from . import observation_runner, observation_timeline

                identifier = self.server.investigation_id
                if not identifier or set(data) != {'run_id'}:
                    raise ValueError('Выберите сохранённый замер из текущего расследования.')
                run = observation_runner.latest(self.server.state_dir, identifier)
                if run.get('run_id') != data['run_id'] or not run.get('result_reference'):
                    raise ValueError('Хронология этого замера недоступна в текущем расследовании.')
                timeline = observation_timeline.build(self.server.state_dir, data['run_id'])
                result = dict(html=observation_timeline.render_html(timeline, nonce='__PORTAL_FRAME_NONCE__').decode('utf-8'))
            elif self.path == '/api/observation-settings':
                if not self.server.investigation_id or set(data) != {'expected_investigation_revision', 'form'}:
                    raise ValueError('Откройте настройки наблюдения для выбранного расследования.')
                expected = self._expected_profile_revision()
                if expected is None:
                    return
                with self.server.profile_lock:
                    if not self._guard(write=True, api=True):
                        return
                    saved = observation_settings.save(self.server.state_dir, self.server.investigation_id, data['form'],
                        expected_revision=data['expected_investigation_revision'], expected_profile=expected)
                    self.server.configuration_result = (saved['profile_snapshot']['revision'], saved['revision'])
                result = observation_settings.view(self.server.state_dir, saved)
            elif self.path == '/api/source-export-plan':
                from . import discovery, profile_catalogue, source_export
                from .profile_resources import effective_profile

                required = {'base_id', 'output_directory', 'database_closed', 'expected_investigation_revision', 'reference', 'platform_executable'}
                if set(data) != required or type(data['base_id']) is not str or type(data['output_directory']) is not str:
                    raise ValueError('Выберите файловую базу и проверьте параметры выгрузки.')
                if data['database_closed'] is not True:
                    raise ValueError('Закройте файловую базу или выберите её закрытую копию, затем отметьте это в плане.')
                expected = self._expected_profile_revision()
                if expected is None:
                    return
                with self.server.profile_lock:
                    setup = self._checked_setup(expected, data['expected_investigation_revision'])
                    reference = data['reference']
                    profile = profile_catalogue.resolve(self.server.state_dir, reference) if reference else setup.saved
                    if profile is None:
                        raise ValueError('Сначала сохраните подключение.')
                    base = next((base for base in effective_profile(profile)['bases'] if base['id'] == data['base_id']), None)
                    if base is None or base['mode'] != 'file' or not base['connection']:
                        raise ValueError('Подготовка поддерживается для сохранённой закрытой файловой базы.')
                    address = base['connection']
                    if re.match(r'^File\s*=', address, re.I):
                        address = discovery.connection_parameters(address).get('file')
                    if not address:
                        raise ValueError('Укажите расположение файловой базы в её настройках.')
                    prepared = source_export.prepare(self.server.state_dir, dict(
                        schema_version=1, database_path=address, database_mode='file',
                        configuration='main', database_closed=data['database_closed'],
                        output_directory=data['output_directory'], platform_executable=data['platform_executable']))
                result = dict(plan_id=prepared['plan_id'], plan_sha256=prepared['plan_sha256'],
                              output_directory=prepared['output_directory'], platform_version=prepared['platform']['version'],
                              execution_started=False, powershell_command=source_export.powershell_command(
                                  self.server.state_dir, prepared['plan_id'], prepared['plan_sha256']))
            elif self.path == '/api/source-export-status':
                from . import source_export

                if set(data) != {'plan_id', 'plan_sha256'} or not isinstance(data['plan_sha256'], str) or not re.fullmatch(r'[0-9a-f]{64}', data['plan_sha256']):
                    raise ValueError('Откройте актуальный план выгрузки.')
                final = source_export.status(self.server.state_dir, data['plan_id'], expected_sha256=data['plan_sha256'])
                result = dict(status=final['status'], reason_code='license_unavailable'
                              if final.get('reason_code') == 'license_unavailable' else None)
            elif self.path == '/api/source-check':
                expected = self._expected_profile_revision()
                if expected is None:
                    return
                result = self._source_check(data, lambda: self._checked_setup(expected, data['expected_investigation_revision']).saved)
                if result is None:
                    return
            elif self.path=='/api/check':
                result=profiles.check_profile(data)
            elif self.path == '/api/file-check':
                from . import kernel, profile_files

                if set(data) == {'profile'}:
                    request = profile_files.from_profile(data['profile'])
                elif set(data) == {'bases'}:
                    request = profile_files.from_bases(data['bases'])
                elif set(data) == {'tj_bases'}:
                    request = profile_files.from_bases(data['tj_bases'], kind='file_tj')
                else:
                    raise ValueError('Выберите профиль или файловые базы для локальной проверки.')
                if not self.server.file_check_lock.acquire(blocking=False):
                    self._error(409, 'Локальная проверка уже выполняется.')
                    return
                try:
                    if request['items']:
                        output = io.StringIO()
                        call = kernel.invoke(self.server.state_dir, profile_files.ACTION,
                            dict(request='inline-request.json'), limits=dict(query_seconds=20), request_document=request)
                        kernel.emit(call, output)
                        answer = json.loads(output.getvalue())
                        if answer.get('stop_reason') == 'kernel_admission_timeout':
                            self._json(503, dict(
                                error='Истекло время подготовки проверки. Доступность пути пока неизвестна.',
                                code='kernel_admission_timeout', kernel_call_id=call['call_id']))
                            return
                        if call['exit_code'] != 0 or answer.get('status') != 'succeeded':
                            raise ValueError('Локальная проверка не завершилась. Проверьте доступность пути или выберите один источник.')
                        result = dict(answer['data'], kernel_call_id=answer['kernel_call_id'])
                    else:
                        result = profile_files.inspect(request)
                finally:
                    self.server.file_check_lock.release()
            elif self.path == '/api/profile-catalogue':
                if set(data) == {'reference'}:
                    from . import profile_catalogue
                    from .profile_resources import editor_context

                    result = editor_context(profile_catalogue.resolve(self.server.state_dir, data['reference']))
                else:
                    result = self._catalogue_binding(data)
                    if result is None:
                        return
            elif self.path == '/api/catalogue-editor':
                result = self._catalogue_editor(data)
                if result is None:
                    return
            elif self.path == '/api/first-starter':
                expected = self._expected_profile_revision()
                if expected is None:
                    return
                with self.server.profile_lock:
                    if not self._guard(write=True, api=True):
                        return
                    result = self._select_starter(data, expected)
            elif self.path == '/api/starter':
                if set(data)-{'path','include_registrations'} or type(data.get('include_registrations',False)) is not bool:raise ValueError('Недопустимое поле чтения списка.')
                path = data.get('path')
                if not isinstance(path, str) or not path.strip():
                    raise ValueError('Укажите путь к файлу .v8i или ibases.v8i.')
                if data.get('include_registrations'):
                    from .discovery import inspect_starter
                    result=inspect_starter(path)
                else:result = profiles.read_starter(path)
            else:
                expected=self._expected_profile_revision()
                if expected is None:return
                with self.server.profile_lock:
                    if not self._guard(write=True, api=True):return
                    result = self._save_profile(data, expected)
                    self.server.configuration_result=(result['revision'], None)
            etag_profile = (result if self.path == '/api/profile' else
                            result.get('profile') if self.path == '/api/first-starter' else None)
            self._json(200, result, etag=self._profile_etag(etag_profile) if etag_profile is not None else None)
        except StateSpaceError as error:
            from .readiness import state_storage_help

            self._error(409, state_storage_help(error.storage))
        except (StorageConflict, setup_drafts.DraftConflict) as error:
            self._error(409, str(error))
        except profiles.ProfileRevisionConflict:
            self._json(409, {'error':'Настройки изменились в другом окне. Откройте сохранённую версию, чтобы продолжить.',
                             'code':'profile_revision_conflict'})
        except InfobaseAccessDenied as error:
            self._json(400, {'error': str(error), 'code': 'ras_infobase_access_denied'})
        except ValueError as error:
            self._error(400, str(error))
        except OSError:
            self._error(400, 'Не удалось прочитать файл или сохранить профиль. Проверьте путь и права.')


def create_server(state_dir, ttl=OPEN_TIMEOUT, investigation_id=None, entrypoint_sha256=None,
                  section='sources', *, first_starter=False, expert_library=None, idle_timeout=None,
                  discover_starter_on_open=False, desktop=False, local_path_picker=False):
    """Bind only to loopback; no browser, sources or remote services are opened."""
    return InitServer(state_dir, ttl, investigation_id=investigation_id, entrypoint_sha256=entrypoint_sha256,
                      section=section, first_starter=first_starter, expert_library=expert_library,
                      idle_timeout=idle_timeout, discover_starter_on_open=discover_starter_on_open, desktop=desktop,
                      local_path_picker=local_path_picker)


def run_gui(state_dir, open_browser=False, ttl=None, investigation_id=None, entrypoint_sha256=None,
            section='sources', *, expert_library=None):
    from .readiness import check
    report=check(state_dir,entrypoint_sha256=entrypoint_sha256,investigation_id=investigation_id)
    if report['state_storage']['free_bytes'] is None:
        print(json.dumps({'url': None,'readiness':report},ensure_ascii=False), flush=True)
        return 2
    server = create_server(state_dir, ttl=OPEN_TIMEOUT if ttl is None else ttl,
                           investigation_id=investigation_id, entrypoint_sha256=entrypoint_sha256,
                           section=section, first_starter=section != 'measurements', expert_library=expert_library,
                           idle_timeout=IDLE_TIMEOUT if ttl is None else None,
                           discover_starter_on_open=section != 'measurements', desktop=True)
    print(json.dumps({'url': server.url,'readiness':report},ensure_ascii=False), flush=True)
    try:
        if open_browser:
            webbrowser.open(server.url)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
