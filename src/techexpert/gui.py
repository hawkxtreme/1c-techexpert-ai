"""Short-lived, loopback-only desktop portal for the current AI harness."""

import io
import json
import math
import os
import re
import secrets
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from . import observation_settings, portal_library, profiles, setup_drafts
from .gui_storage import Storage, StorageConflict, setup_context
from .operation_state import StateSpaceError


MAX_BODY = 64 * 1024
ASSET = Path(__file__).with_name('assets') / 'init.html'


class InitServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = False

    def __init__(self, state_dir, ttl, investigation_id=None, entrypoint_sha256=None, section='sources', *, first_starter=False, expert_library=None):
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or not math.isfinite(ttl) or ttl <= 0:
            raise ValueError('TTL must be a positive finite number of seconds')
        self.state_dir = Path(state_dir)
        context = setup_context(self.state_dir, investigation_id)
        if section not in ('sources', 'observation') or section == 'observation' and context is None:
            raise ValueError('Для параметров наблюдения требуется выбранное расследование.')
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
        self.starter_snapshot = (dict(status='checking', message='Читаю список баз 1С…', bases=[])
                                 if first_starter else None)
        self.starter_selection = None
        self.catalogue_starter = None
        self.stop_requested = threading.Event()
        super().__init__(('127.0.0.1', 0), InitHandler)
        self.origin = f'http://127.0.0.1:{self.server_port}'
        self.url = f'{self.origin}/#token={self.token}'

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

    def serve_forever(self, poll_interval=0.05):
        def stop_at_deadline_or_request():
            self.stop_requested.wait(max(0, self.deadline - time.monotonic()))
            self.shutdown()

        threading.Thread(target=stop_at_deadline_or_request, daemon=True).start()
        try:
            if self.starter_snapshot is not None:
                threading.Thread(target=self._snapshot_starter, name='techexpert-starter', daemon=True).start()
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

    def _model_context(self):
        from . import context_policy, operation_state
        from .profile_resources import upgrade_profile

        state, identifier = self.server.state_dir, self.server.investigation_id
        try:
            if identifier is None:
                profile = profiles.load_profile(state)
                scope = (operation_state.digest(profiles.validate_profile(profile)), 'saved_environment') if profile else (None, 'unselected')
            else:
                doc = setup_context(state, identifier)
                if doc is None:
                    raise ValueError('The selected investigation is unavailable.')
                profile = doc['profile_snapshot']
                scope = context_policy.scope(doc)
            view = context_policy.describe_scope(state, *scope)
            graph = upgrade_profile(profile) if profile else None
            credentials = sorted({(row['kind'], row['credential_ref'])
                                  for row in graph['connections'] if row['credential_ref']}) if graph else []
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return dict(status='unavailable', policy=context_policy.public_policy(None),
                        profile_revision=None, credential_references=[])
        return dict(status=view['status'], policy=view['policy'], profile_revision=profile['revision'] if profile else None,
                    credential_references=[dict(kind=kind, reference=reference) for kind, reference in credentials])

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
        if set(data) != {'base_id', 'expected_investigation_revision'} or type(data['base_id']) is not str:
            raise ValueError('Выберите одну базу из показанного списка.')
        revision = data['expected_investigation_revision']
        if type(revision) not in (type(None), int):
            raise ValueError('Укажите показанную ревизию расследования.')
        key = (data['base_id'], expected, revision)
        previous = self.server.starter_selection
        if previous is not None:
            if previous[0] == key:
                return previous[1]
            raise setup_drafts.DraftConflict('Первое подключение уже сохранено. Откройте актуальную карточку.')
        found = self.server.starter_snapshot
        if found is None or found['status'] != 'available':
            raise ValueError('Список баз пока недоступен. Выберите ручную настройку.')
        setup = self._checked_setup(expected, revision)
        result = setup.select_first_base(found, data['base_id'])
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
        if data.get('action') == 'bind-preview' and set(data) == {'action', 'expected_revision', 'references'}:
            return investigation_profiles.preview(state, dict(investigation_id=identifier,
                expected_revision=data['expected_revision'], references=data['references']))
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
            setup.update(starter_key=key, starter={k: found[k] for k in ('status', 'message', 'bases')})
        return setup

    def _catalogue_card(self, receipt):
        from . import profile_catalogue
        from .profile_resources import editor_context

        reference = {key: receipt[key] for key in ('space_id', 'connection_id', 'executor', 'profile_revision', 'profile_sha256')}
        profile = profile_catalogue.resolve(self.server.state_dir, reference)
        return dict(reference=reference, editor=editor_context(profile), replayed=receipt['replayed'])

    def _select_catalogue_starter(self, key, base_id):
        from . import profile_setup
        from .setup_profile import starter_edit

        state = self.server.state_dir
        with self.server.profile_lock:
            if not self._guard(write=True, api=True):
                return None
            snapshot = self.server.catalogue_starter
            if snapshot is None or snapshot[0] != key or snapshot[2]['status'] != 'available':
                raise ValueError('Откройте актуальный список баз из каталога.')
            _, selection, found, prepared = snapshot
            if prepared is None:
                preview = profile_setup.preview(state, dict(selection=selection, edit=starter_edit(found, base_id)))
                self.server.catalogue_starter = (key, selection, found, (base_id, preview))
            else:
                selected_id, preview = prepared
                if selected_id != base_id:
                    raise profiles.ProfileRevisionConflict('connection already selected')
            receipt = profile_setup.apply(state, preview['plan'], expected_sha256=preview['plan_sha256'])
            return self._catalogue_card(receipt)

    def _catalogue_editor(self, data):
        from . import profile_setup
        from .profile_resources import editor_context

        state = self.server.state_dir
        keys = set(data)
        action = data.get('action')
        if action == 'inspect' and keys == {'action', 'space_id', 'catalogue_revision', 'reference'}:
            return self._inspect_catalogue_editor(data)
        if action == 'select' and keys == {'action', 'starter_key', 'base_id'} and type(data['base_id']) is str:
            return self._select_catalogue_starter(data['starter_key'], data['base_id'])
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

                return self._source_check(check, checked_profile)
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

    def _source_check(self, data, verify_scope):
        from .setup_profile import check_source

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
            from . import portal_source_status

            try:
                result['status_saved'] = portal_source_status.record(state, profile, view, identifier, base_id, result)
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
        from .source_passports import setup_states
        result = dict(investigation_id=doc['investigation_id'],revision=doc['revision'],task=doc['task'],
            template_id=doc['template']['id'],variant=doc['variant']['id'] if doc['variant'] else None,
            template_revision=doc['template']['revision'],template_title=doc['template']['title'],
            template_variants=doc['template']['variants'],
            time_mode=doc['time_mode'],scale=doc['scale'],
            workflow_stage=doc.get('workflow_stage','initial_analysis'),continuation=doc.get('continuation'),
            observation_window_seconds=(doc['observation_plan']['duration_seconds'] if doc['observation_plan'] else doc['episode'].get('requested_window_seconds')),
            profile_revision=doc['profile_snapshot']['revision'] if doc['profile_snapshot'] else None,source_states=setup_states(doc))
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
        if self.server.stop_requested.is_set() or time.monotonic() >= self.server.deadline:
            self._error(410, 'Время работы помощника истекло. Повторите init в текущем чате.')
            return False
        parsed = urlsplit(self.path)
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
            self._error(400, 'Параметры доступа не передаются в адресе запроса.')
            return False
        if api:
            headers = self.headers.get_all('Authorization', [])
            expected = 'Bearer ' + self.server.token
            if len(headers) != 1 or not secrets.compare_digest(headers[0], expected):
                self._error(401, 'Откройте актуальную ссылку init из текущего чата.')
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
            data = json.loads(raw.decode('utf-8'), parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()))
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
                self._reply(200, html.encode('utf-8'), 'text/html; charset=utf-8', nonce)
            elif library_page:
                page = self.server.library.page(self.path)
                if page is None:
                    self._error(404, 'Страница библиотеки недоступна.')
                else:
                    self._reply(200, page, 'text/html; charset=utf-8', library_page=True)
            elif self.path == '/api/knowledge':
                try:
                    result = self.server.library.open()
                except (OSError, ValueError):
                    result = portal_library.bundled_summary()
                    result['archive_unavailable'] = True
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
                    result['model_context'] = self._model_context()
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
                from .client_endpoint import SUPPORTED_BUILDS
                from .setup_profile import UNKNOWN_INFOBASE
                from .source_help import catalogue

                self._json(200, dict(catalogue(), file_tj_lookup=os.name == 'nt', windows_properties=os.name == 'nt', unknown_infobase=UNKNOWN_INFOBASE,
                                     client_builds=SUPPORTED_BUILDS))
            elif self.path == '/api/profile-catalogue':
                from . import portal_source_status, profile_catalogue

                state = self.server.state_dir
                listing = profile_catalogue.listing(state)
                for entry in listing['connections']:
                    entry['source_checks'] = portal_source_status.read_for_hash(state, entry['reference']['profile_sha256'])
                if listing['active_profile']:
                    active = listing['active_profile']
                    active['source_checks'] = portal_source_status.read_for_hash(state, active['profile_sha256'])
                self._json(200, listing)
            elif self.path == '/api/first-starter' and self.server.starter_snapshot is not None:
                snapshot = self.server.starter_snapshot
                self._json(200, {key: snapshot[key] for key in ('status', 'message', 'bases')})
            elif self.path == '/api/starter-location':
                from .discovery import default_starter_path
                path=default_starter_path();self._json(200,dict(path=str(path) if path is not None else None,checked=False))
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

    def do_POST(self):
        if not self._guard(write=True, api=True):
            return
        if self.path not in ('/api/profile', '/api/profile-catalogue', '/api/catalogue-editor', '/api/first-starter', '/api/starter','/api/ras','/api/check','/api/file-check','/api/context','/api/demo','/api/profile-editor','/api/profile-compose','/api/profile-draft','/api/source-check','/api/source-export-plan','/api/storage','/api/observation-settings',
                             '/api/observation-start','/api/observation-timeline','/api/knowledge/search','/api/knowledge/card'):
            self._error(404, 'Неизвестное действие помощника.')
            return
        data = self._read_json()
        if data is None or not self._guard(write=True, api=True):
            return
        try:
            if self.path=='/api/demo':
                if data:raise ValueError('Демонстрация использует только комплектный синтетический SC-01, без параметров источников.')
                from .readiness import check,read_demo,require_demo,run_demo
                with self.server.demo_lock:
                    require_demo(check(self.server.state_dir))
                    previous=read_demo(self.server.state_dir)
                    if previous['status']!='completed':run_demo(self.server.state_dir)
                    result=read_demo(self.server.state_dir)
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
                if set(data)-{'endpoint','executable','docker_container','cluster','infobase','properties_via'}:raise ValueError('Unsupported RAS parameter')
                if type(data.get('endpoint')) is not str or ('executable' in data and type(data['executable']) is not str):raise ValueError('RAS endpoint and executable must be text')
                if any(data.get(key) is not None and type(data[key]) is not str for key in ('docker_container','cluster','infobase')):raise ValueError('RAS selection must be text or null')
                method = data.get('properties_via', 'ras')
                if method not in ('ras', 'windows-com'):
                    raise ValueError('Unsupported infobase properties method')
                options = {} if method == 'ras' else dict(properties_via=method)
                result=profiles.discover_ras(data.get('endpoint'),executable=data.get('executable','rac'),
                                            docker_container=data.get('docker_container') or None,cluster=data.get('cluster') or None,infobase=data.get('infobase') or None,**options)
            elif self.path=='/api/profile-editor':
                if set(data)!={'profile'}:raise ValueError('Требуется выбранный профиль.')
                from .profile_resources import editor_context
                result=editor_context(data['profile'])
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
                if set(data) != required or type(data['base_id']) is not str:
                    raise ValueError('Укажите выбранную базу, отдельную папку и состояние базы.')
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
                    if not address or not data['output_directory']:
                        raise ValueError('Укажите расположение файловой базы и отдельную папку выгрузки.')
                    prepared = source_export.prepare(self.server.state_dir, dict(
                        schema_version=1, database_path=address, database_mode='file',
                        platform_version=source_export.VERSION, configuration='main', database_closed=data['database_closed'],
                        output_directory=data['output_directory'], platform_executable=data['platform_executable']))
                result = dict(plan_id=prepared['plan_id'], plan_sha256=prepared['plan_sha256'],
                              output_directory=prepared['output_directory'], execution_started=False)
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
            self._error(409,'Настройки не сохранены. Откройте актуальную ревизию профиля и сопоставьте изменения в текущем чате.')
        except ValueError as error:
            self._error(400, str(error))
        except OSError:
            self._error(400, 'Не удалось прочитать файл или сохранить профиль. Проверьте путь и права.')


def create_server(state_dir, ttl=900, investigation_id=None, entrypoint_sha256=None, section='sources', *, first_starter=False, expert_library=None):
    """Bind only to loopback; no browser, sources or remote services are opened."""
    return InitServer(state_dir, ttl, investigation_id=investigation_id, entrypoint_sha256=entrypoint_sha256,
                      section=section, first_starter=first_starter, expert_library=expert_library)


def run_gui(state_dir, open_browser=False, ttl=900, investigation_id=None, entrypoint_sha256=None, section='sources', *, expert_library=None):
    from .readiness import check
    report=check(state_dir,entrypoint_sha256=entrypoint_sha256,investigation_id=investigation_id)
    if report['state_storage']['free_bytes'] is None:
        print(json.dumps({'url': None,'readiness':report},ensure_ascii=False), flush=True)
        return 2
    server = create_server(state_dir, ttl=ttl, investigation_id=investigation_id, entrypoint_sha256=entrypoint_sha256,
                           section=section, first_starter=True, expert_library=expert_library)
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
