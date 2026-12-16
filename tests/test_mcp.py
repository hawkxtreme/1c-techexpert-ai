"""Real stdio and managed-kernel contracts; no external server or model required."""
import importlib
import importlib.util
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

ROOT=Path(__file__).resolve().parents[1]
MODERN='2026-07-28'
LEGACY='2025-11-25'
META={'io.modelcontextprotocol/protocolVersion':MODERN,'io.modelcontextprotocol/clientCapabilities':{}}


class MCPTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.mcp_tools'),'Finite MCP adapter is missing')
        self.api=importlib.import_module('src.techexpert.mcp_tools')
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.folder=Path(self.temp.name);self.state=self.folder/'private state'

    def tools(self):return {tool['name']:tool for tool in self.api.tools()}

    def start(self,reader_enabled=True,profile='full'):
        errors=(self.folder/'stderr.txt').open('wb');self.addCleanup(errors.close)
        p=subprocess.Popen([sys.executable,'-X','utf8',str(ROOT/'techexpert.py'),'--state-dir',str(self.state),'mcp-stdio','--profile',profile],
            cwd=ROOT,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=errors)
        replies=queue.Queue()
        def reader():
            for line in p.stdout:replies.put(line)
            replies.put(None)
        if reader_enabled:threading.Thread(target=reader,daemon=True).start()
        self.addCleanup(self.close_test_process, p)
        return p,replies

    @staticmethod
    def close_test_process(process):
        if process.poll() is None:
            if not process.stdin.closed:
                process.stdin.close()
            try:
                process.wait(timeout=12)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        process.stdout.close()
        if not process.stdin.closed:
            process.stdin.close()

    def send(self,p,method,params=None,identifier=1,modern=True):
        params={} if params is None else dict(params)
        if modern and identifier is not None:params['_meta']=dict(META)
        value=dict(jsonrpc='2.0',method=method,params=params)
        if identifier is not None:value['id']=identifier
        p.stdin.write((json.dumps(value,ensure_ascii=False)+'\n').encode());p.stdin.flush()

    def receive(self,replies,identifier=1,*,timeout=15):
        line=replies.get(timeout=timeout);self.assertIsNotNone(line,'Server exited instead of replying')
        self.assertEqual(line.count(b'\n'),1)
        value=json.loads(line);self.assertEqual(value['id'],identifier)
        return value

    def args(self,key='mcp-case',**args):
        return dict(operation_key=key,executor_id='test-harness',arguments=args or dict(card_id='SC01-ORDER-LOAD',limit=80))

    def start_local_collection(self, process, replies, key, duration_seconds):
        from src.techexpert.capabilities import normalize_request

        arguments = self.args(key, transport='local', duration_seconds=duration_seconds, interval_seconds=1)
        request = normalize_request(dict(schema_version=1, operation='os.collect', **arguments))
        run_id = hashlib.sha256(key.encode('utf-8')).hexdigest()
        started = self.state / 'operations' / run_id / 'worker-started.json'
        timeout = request['budget']['timeout_seconds']
        deadline = time.monotonic() + timeout
        self.send(process, 'tools/call', dict(name='techexpert_os_collect', arguments=arguments))
        while not started.is_file():
            if process.poll() is not None or not replies.empty():
                self.fail('MCP exited or replied before the collection worker started')
            if time.monotonic() >= deadline:
                self.fail(f'Collection worker did not start within {timeout} seconds')
            time.sleep(.02)
        return arguments

    def setup_call(self, process, replies, identifier, action, key='setup-test', **fields):
        self.send(process, 'tools/call', dict(name='techexpert_init',
            arguments=dict(action=action, operation_key=key, **fields)), identifier=identifier)
        return self.receive(replies, identifier)['result']['structuredContent']

    def setup_page(self, url, method, path, body=None, token=True, **extra):
        address = urlsplit(url)
        self.assertEqual(address.hostname, '127.0.0.1')
        browser = http.client.HTTPConnection(address.hostname, address.port, timeout=3)
        headers = dict(extra)
        if token:
            headers['Authorization'] = 'Bearer ' + parse_qs(address.fragment)['token'][0]
        if body is not None:
            headers.update(Origin='http://'+address.netloc, **{'Content-Type': 'application/json'})
            body = json.dumps(body).encode('utf-8')
        try:
            browser.request(method, path, body=body, headers=headers)
            response = browser.getresponse()
            return response.status, response.read(512*1024)
        finally:
            browser.close()

    def test_init_returns_the_link_and_exact_gui_resume_revisions(self):
        from src.techexpert.investigations import create, load

        document = create(self.state, {'task': 'Private file SC-01 task'})
        investigation_id = document['investigation_id']
        process, replies = self.start()
        entry = ROOT/'skills/techexpert/SKILL.md'
        entry_hash = hashlib.sha256(entry.read_bytes().replace(b'\r\n', b'\n')).hexdigest()
        arguments = dict(investigation_id=investigation_id, entrypoint_sha256=entry_hash)
        result = self.setup_call(process, replies, 1, 'open', **arguments)
        self.assertEqual(result['status'], 'succeeded', result)
        setup = result['data']
        self.assertEqual(setup['readiness']['status'], 'ready_for_supplied_files')
        self.assertNotIn('Private file SC-01 task', json.dumps(setup))
        self.assertFalse((self.state/'profiles').exists())
        self.assertFalse((self.state/'kernel-calls').exists())
        url = setup['url']
        self.assertEqual(self.setup_page(url, 'GET', '/', token=False)[0], 200)
        self.assertEqual(self.setup_page(url, 'GET', '/api/context', token=False)[0], 401)
        self.assertEqual(self.setup_call(process, replies, 2, 'open', **arguments)['data']['url'], url)
        _, raw = self.setup_page(url, 'GET', '/api/context')
        self.assertEqual(json.loads(raw)['investigation_id'], investigation_id)
        status, raw = self.setup_page(url, 'GET', '/api/starter-location')
        self.assertEqual(status, 200, raw)
        self.assertTrue(json.loads(raw)['discover_on_open'])
        self.assertFalse(json.loads(raw)['checked'])

        file_base = self.folder/'independent file database'
        native_tj = self.folder/'independent native journal'
        profile = dict(schema_version=1, name='Selected environment',
            bases=[dict(id='file', name='Orders', mode='file', connection=str(file_base))],
            sources=[dict(id='tj', type='tj', path=str(native_tj), host='', base_ids=['file'], settings={})])
        status, raw = self.setup_page(url, 'POST', '/api/profile', profile, **{'If-Match': '"profile-0"'})
        self.assertEqual(status, 200, raw)
        mid = self.setup_call(process, replies, 3, 'status')['data']
        self.assertEqual((mid['wizard_status'], mid['profile_revision'], mid['investigation_revision']), ('open', 1, None))
        self.assertNotIn('url', mid)
        status, raw = self.setup_page(url, 'POST', '/api/context', dict(expected_revision=1, profile_revision=1))
        self.assertEqual(status, 200, raw)
        done = self.setup_call(process, replies, 4, 'status')['data']
        self.assertEqual((done['investigation_id'], done['profile_revision'], done['investigation_revision']),
                         (investigation_id, 1, 2))
        self.assertNotIn('url', done)
        self.assertEqual(load(self.state, investigation_id)['profile_snapshot']['sources'][0]['path'], str(native_tj))
        self.assertFalse(file_base.exists());self.assertFalse(native_tj.exists())
        self.assertFalse((self.state/'cases').exists())

    def test_case_setup_offers_picker_in_interactive_windows_session(self):
        from threading import Event
        from unittest.mock import patch

        from src.techexpert import investigations, mcp_setup, windows_path_picker

        case = investigations.create(self.state, {'task': 'Учебная файловая база'})
        manager = mcp_setup.SetupWindows()
        selected = str(self.folder / 'Учебная ИБ')
        for visible in (False, True):
            with self.subTest(visible_desktop=visible), \
                    patch.object(windows_path_picker, 'available', return_value=visible), \
                    patch.object(windows_path_picker, 'choose', return_value=dict(status='selected', path=selected)) as choose:
                key = 'choose-local-path-' + str(visible).lower()
                call = dict(action='open', operation_key=key, investigation_id=case['investigation_id'])
                result = manager.call(call, lambda: self.state, Event())
                self.assertEqual(result['status'], 'succeeded', result)
                url = result['data']['url']
                try:
                    code, html = self.setup_page(url, 'GET', '/', token=False)
                    self.assertEqual(code, 200)
                    self.assertIn(b'data-local-path-picker="' + str(visible).lower().encode('ascii') + b'"', html)
                    route = '/api/pick-path'
                    body = dict(kind='folder')
                    self.assertEqual(self.setup_page(url, 'POST', route, body, token=False)[0], 401)
                    code, response = self.setup_page(url, 'POST', route, body)
                    if visible:
                        self.assertEqual(code, 200, response)
                        self.assertEqual(json.loads(response), dict(status='selected', path=selected))
                        choose.assert_called_once()
                        self.assertEqual(choose.call_args.args[0], 'folder')
                    else:
                        self.assertEqual(code, 403, response)
                        choose.assert_not_called()
                    self.assertFalse((self.state/'profiles').exists())
                finally:
                    closed = manager.call(dict(action='close', operation_key=key), lambda: self.state, Event())
                    self.assertEqual(closed['data']['wizard_status'], 'closed')

    def test_observation_setup_saves_proposed_limits_and_returns_revision_without_collecting(self):
        from src.techexpert import investigations, os_observation, update_state
        from src.techexpert.inputs import InputError
        from src.techexpert.profiles import save_profile

        saved = save_profile(self.state, dict(schema_version=1, name='Test environment',
            bases=[dict(id='file', name='Test', mode='file', connection=str(self.folder/'file'))],
            sources=[dict(id='node', type='os', path='', host='', base_ids=['file'], settings={})]), expected_revision=0)
        case = investigations.create(self.state, dict(task='Замер карточки', time_mode='reproduce'))
        identifier = case['investigation_id']
        process, replies = self.start()
        options = dict(section='observation', investigation_id=identifier)
        opened = self.setup_call(process, replies, 1, 'open', **options)['data']
        self.assertEqual(opened['section'], 'observation')
        url = opened['url']
        route = '/api/observation-settings'
        self.assertEqual(self.setup_page(url, 'GET', route, token=False)[0], 401)
        status, raw = self.setup_page(url, 'GET', route)
        self.assertEqual(status, 200, raw)
        available = json.loads(raw)
        self.assertTrue(available['can_save'])
        collector = available['sources'][0]['collector']
        self.assertEqual((collector['duration_seconds'], collector['interval_seconds']), (300, 1))
        form = dict(operation='Открыть карточку', window_start='2031-11-25T10:00:00+03:00',
                    window_end='2031-11-25T11:00:00+03:00', sources=['node'], max_bytes=1024**2,
                    responsible='Оператор', verification='Проверить время готовности формы',
                    collection_budget=dict(max_runs=2, max_seconds=600, min_gap_seconds=15),
                    measurement=dict(start_condition='Двойной щелчок', end_condition='Форма доступна',
                                     target_seconds=3.5, target_reason='Рабочий порог', target_score=0.9))
        request = dict(expected_investigation_revision=case['revision'], form=form)
        headers = {'If-Match': '"profile-1"'}
        self.assertEqual(self.setup_page(url, 'POST', route, dict(request, expected_investigation_revision=2), **headers)[0],409)
        without_zone = dict(form, window_start='2031-11-25T10:00:00')
        self.assertEqual(self.setup_page(url, 'POST', route, dict(request, form=without_zone), **headers)[0],400)
        status, raw = self.setup_page(url, 'POST', route, request, **headers)
        self.assertEqual(status, 200, raw)
        data = json.loads(raw)
        self.assertEqual(data['plan']['status'], 'proposed')
        self.assertEqual(data['plan']['collection_state'], 'not_started')
        self.assertEqual(data['plan']['duration_seconds'], 3600)
        self.assertEqual(data['plan']['measurement']['target_seconds'], 3.5)
        self.assertEqual(data['plan']['measurement']['target_score'], 0.9)
        status = self.setup_call(process, replies, 2, 'status')['data']
        self.assertEqual((status['investigation_revision'], status['profile_revision']), (2, saved['revision']))
        context = dict(investigation_id=identifier, expected_revision=status['investigation_revision'])
        preview = dict(mode='preview', context=context, base_id='file', source_ids=['node'],
                       max_runs=3, max_seconds=600, min_gap_seconds=15, max_bytes=1024**2)
        with self.assertRaisesRegex(InputError, 'exceeds'):
            os_observation.control(self.state, preview)
        approved_preview = os_observation.control(self.state, dict(preview, max_runs=2))
        self.assertEqual(approved_preview['data']['budgets']['max_runs'], 2)
        self.assertEqual(update_state.inspect_state(self.state)['schemata']['investigation-progress'], [3])
        self.assertFalse((self.state/'os-observations').exists())
        self.assertFalse((self.state/'operations').exists())

    def test_explicit_workspace_measurements_open_from_the_plugin_and_cli(self):
        from unittest.mock import patch
        from src.techexpert import cli, gui, mcp_tools
        from src.techexpert.inputs import InputError

        process, replies = self.start()
        requested = dict(section='measurements')
        first = self.setup_call(process, replies, 1, 'open', **requested)['data']
        self.assertEqual(first['section'], 'measurements')
        self.assertNotIn('rows', first)
        url = first['url']
        self.assertEqual(self.setup_call(process, replies, 2, 'open', **requested)['data']['url'], url)
        code, raw = self.setup_page(url, 'POST', '/api/saved-measurements', {'before':None, 'duration_mode':'work'})
        self.assertEqual(code, 200)
        page = json.loads(raw)
        self.assertTrue(page['available'])
        self.assertEqual(page['rows'], [])
        self.assertFalse(json.loads(self.setup_page(url, 'GET', '/api/starter-location')[1])['discover_on_open'])
        self.assertEqual(self.setup_call(process, replies, 3, 'close')['data']['wizard_status'], 'closed')
        for restriction in (dict(investigation_id='a' * 32), dict(entrypoint_sha256='b' * 64)):
            with self.assertRaises(InputError):
                mcp_tools.prepare(mcp_tools.SETUP, dict(action='open', operation_key='scope', **requested, **restriction))
        with patch.object(gui, 'run_gui', return_value=0) as opened:
            self.assertEqual(cli.main(['--state-dir', str(self.state), 'init', '--measurements', '--open-browser']), 0)
            self.assertEqual(opened.call_args.kwargs['section'], 'measurements')
            self.assertTrue(opened.call_args.kwargs['open_browser'])
        self.assertFalse((self.state / 'profiles').exists())

    def test_init_busy_replay_and_close_keep_the_url_private(self):
        process, replies = self.start()
        opened = self.setup_call(process, replies, 1, 'open')['data']
        url = opened['url']
        other = self.setup_call(process, replies, 2, 'open', key='other-user-setup')
        self.assertEqual(other['stop_reason'], 'setup_busy')
        self.assertNotIn(url, json.dumps(other))
        changed = self.setup_call(process, replies, 3, 'open', ttl_seconds=100)
        self.assertEqual(changed['stop_reason'], 'setup_key_conflict')
        foreign = self.setup_call(process, replies, 4, 'close', key='other-user-setup')
        self.assertEqual(foreign['stop_reason'], 'setup_unknown')
        self.assertEqual(self.setup_page(url, 'GET', '/', token=False)[0], 200)
        closed = self.setup_call(process, replies, 5, 'close')['data']
        self.assertEqual(closed['wizard_status'], 'closed')
        self.assertNotIn('url', closed)
        with self.assertRaises(OSError):
            self.setup_page(url, 'GET', '/', token=False)
        replay = self.setup_call(process, replies, 6, 'open')['data']
        self.assertEqual(replay['wizard_status'], 'closed')
        self.assertNotIn('url', replay)
        self.assertFalse(self.state.exists())

    def test_init_expiry_and_mcp_disconnect_close_the_listening_socket(self):
        process, replies = self.start()
        expired_url = self.setup_call(process, replies, 1, 'open', ttl_seconds=1)['data']['url']
        time.sleep(1.1)
        expired = self.setup_call(process, replies, 2, 'status')['data']
        self.assertEqual(expired['wizard_status'], 'expired')
        with self.assertRaises(OSError):
            self.setup_page(expired_url, 'GET', '/', token=False)
        other_url = self.setup_call(process, replies, 3, 'open', key='setup-after-expiry')['data']['url']
        process.stdin.close()
        self.assertEqual(process.wait(timeout=10), 0)
        with self.assertRaises(OSError):
            self.setup_page(other_url, 'GET', '/', token=False)
        self.assertFalse(self.state.exists())

    def test_catalogue_is_passive_complete_and_closed(self):
        from src.techexpert.capabilities import ROUTES
        tools=self.tools();self.assertEqual(len(tools),56)
        self.assertTrue({'techexpert_'+name.replace('.','_') for name in ROUTES}<=tools.keys())
        self.assertFalse(self.state.exists())
        for tool in tools.values():
            self.assertFalse(tool['inputSchema']['additionalProperties'])
            self.assertEqual(tool['outputSchema']['type'],'object')
            self.assertIn('data',tool['outputSchema']['required'])
        self.assertFalse(tools['techexpert_os_collect']['annotations']['readOnlyHint'])
        self.assertTrue(tools['techexpert_case_show']['annotations']['readOnlyHint'])
        clock = tools['techexpert_os_clock']
        self.assertTrue(clock['annotations']['readOnlyHint'])
        self.assertEqual(clock['inputSchema']['properties']['arguments']['required'], ['host'])

    def test_program_and_direct_profiles_separate_composition_without_weakening_the_api(self):
        for profile,count,allowed,hidden in [
            ('program',8,'techexpert_code_execute','techexpert_knowledge_search'),
            ('direct',46,'techexpert_knowledge_search','techexpert_code_execute')]:
            with self.subTest(profile=profile):
                before={str(f.relative_to(self.state)):hashlib.sha256(f.read_bytes()).hexdigest() for f in self.state.rglob('*') if f.is_file()}
                p,q=self.start(profile=profile)
                try:
                    self.send(p,'tools/list')
                    catalogue=self.receive(q)['result']['tools'];self.assertEqual(len(catalogue),count)
                    self.assertIn(allowed,{t['name'] for t in catalogue});self.assertNotIn(hidden,{t['name'] for t in catalogue})
                    self.send(p,'tools/call',dict(name=hidden,arguments={}),identifier=2)
                    self.assertEqual(self.receive(q,2)['error']['code'],-32602)
                    self.assertEqual(before,{str(f.relative_to(self.state)):hashlib.sha256(f.read_bytes()).hexdigest() for f in self.state.rglob('*') if f.is_file()})
                    arguments=self.args(key='profile-'+profile,query='очередь') if profile=='direct' else self.args(key='profile-'+profile,
                        program='return api("knowledge.search", {"query": "очередь"})["data"]["knowledge_revision"]',
                        scope=dict(operations=['knowledge.search']))
                    self.send(p,'tools/call',dict(name=allowed,arguments=arguments),identifier=3)
                    result=self.receive(q,3,timeout=60)['result']['structuredContent']
                    self.assertEqual(result['status'],'succeeded',result)
                    self.assertTrue(result['integrity_verified'])
                finally:
                    self.close_test_process(p)
                self.assertEqual(p.returncode,0)

    def test_modern_discovery_without_initialize_has_no_source_or_state_side_effect(self):
        p,q=self.start();self.send(p,'server/discover')
        result=self.receive(q)['result']
        self.assertEqual(result['resultType'],'complete');self.assertIn(MODERN,result['supportedVersions'])
        self.assertEqual(result.get('cacheScope'),'public');self.assertEqual(result.get('ttlMs'),0)
        self.assertEqual(result['capabilities'],{'tools':{'listChanged':False}})
        self.send(p,'tools/list',identifier=2)
        self.assertEqual(self.receive(q,2)['result']['tools'],self.api.tools())
        self.assertFalse(self.state.exists())

    def test_legacy_initialize_and_tools_list(self):
        p,q=self.start()
        self.send(p,'initialize',dict(protocolVersion=LEGACY,capabilities={},clientInfo=dict(name='test',version='1')),modern=False)
        self.assertEqual(self.receive(q)['result']['protocolVersion'],LEGACY)
        self.send(p,'notifications/initialized',identifier=None,modern=False)
        self.send(p,'tools/list',identifier=2,modern=False)
        result=self.receive(q,2)['result'];self.assertNotIn('resultType',result)
        self.assertEqual(len(result['tools']),56);self.assertFalse(self.state.exists())

    def test_context_profile_exposes_retained_views_and_bundled_knowledge(self):
        p,replies=self.start(profile='context')
        self.send(p,'tools/list')
        tools={tool['name']:tool for tool in self.receive(replies)['result']['tools']}
        self.assertEqual(set(tools),{'techexpert_context_read','techexpert_context_intake',
                                     'techexpert_context_attach','techexpert_knowledge_card',
                                     'techexpert_knowledge_search','techexpert_code_context',
                                     'techexpert_investigation_progress','techexpert_investigation_task'})
        self.assertIn('context',tools['techexpert_code_context']['inputSchema']['required'])
        self.assertFalse(self.state.exists())
        self.send(p,'tools/call',dict(name='techexpert_case_show',arguments={}),identifier=2)
        self.assertEqual(self.receive(replies,2)['error']['code'],-32602)
        self.send(p,'tools/call',dict(name='techexpert_operation_result',arguments={}),identifier=3)
        self.assertEqual(self.receive(replies,3)['error']['code'],-32602)
        self.assertFalse(self.state.exists())

    def test_context_catalogue_runs_private_intake_and_returns_an_attachment(self):
        from src.techexpert import context_policy
        from src.techexpert.investigations import create,load,revise
        doc=create(self.state,{'task':'Private initial intake'})
        p,replies=self.start(profile='context')
        args=dict(operation='case.analyze',operation_key='initial-context-mcp',executor_id='test',
                  arguments=dict(manifest=str(ROOT/'examples/sc01/case.json')),
                  context=dict(investigation_id=doc['investigation_id'],expected_revision=1))
        self.send(p,'tools/call',dict(name='techexpert_context_intake',arguments=args))
        result=self.receive(replies)['result']
        view=result['structuredContent']
        self.assertFalse(result['isError'])
        self.assertEqual(json.loads(result['content'][0]['text']),view)
        self.assertEqual(view['attachment']['revision'],2)
        self.assertNotIn('native_observations',json.dumps(view))
        self.assertNotIn('symptom',json.dumps(view))
        self.assertEqual(load(self.state,doc['investigation_id'])['attachments'][0]['target_id'],
                         view['data']['material']['id'])
        iid=doc['investigation_id'];attachment=view['attachment']['id']
        approval=(self.state,iid,2,['case'],8192)
        context_policy.save(*approval,context_policy.plan(*approval)['plan_sha256'])
        look=dict(attachment=attachment,kind='case-summary')
        self.send(p,'tools/call',dict(name='techexpert_context_read',arguments=dict(look,
            investigation_id=iid,revision=2)),identifier=2)
        direct=self.receive(replies,2)['result']['structuredContent']
        self.assertEqual(direct['status'],'succeeded',direct)
        program='return api("context.read", selection)["data"]'
        args=dict(operation_key='context-mcp-composition',executor_id='test',
                  context=dict(investigation_id=iid,expected_revision=2),
                  arguments=dict(program=program,scope=dict(views=[look]),bindings=dict(selection=look)))
        self.send(p,'tools/call',dict(name='techexpert_code_context',arguments=args),identifier=3)
        wrapped=self.receive(replies,3)['result']
        projected=wrapped['structuredContent']
        self.assertEqual(projected['status'],'succeeded',projected)
        self.assertEqual(projected['data']['value'],direct['data'])
        self.assertEqual(json.loads(wrapped['content'][0]['text']),projected)
        self.send(p,'tools/call',dict(name='techexpert_investigation_progress',arguments=dict(investigation_id=iid)),identifier=4)
        progress=self.receive(replies,4)['result']['structuredContent']['data']
        intake=next(row for row in progress['recent_checks'] if row['operation']=='case.analyze')
        self.assertEqual((progress['revision'],intake['revision'],intake['result_receipt']),(2,1,'checked'))
        self.assertEqual(intake['captured_input_bytes'],(ROOT/'examples/sc01/events.jsonl').stat().st_size)
        self.assertEqual(progress['bytes_scope'],'saved result file size and source lengths recorded at capture')
        self.assertNotIn('Private initial intake',json.dumps(progress))
        case_id = view['data']['material']['id']
        labels = ['A-second', attachment]
        grouped = revise(self.state, iid, dict(attachments=[
            dict(id=label, kind='case', target_id=case_id) for label in labels]), expected_revision=2)
        self.send(p,'tools/call',dict(name='techexpert_context_read',arguments=dict(
            investigation_id=iid, revision=grouped['revision'], kind='case-summary', attachments=labels)),identifier=5)
        result = self.receive(replies,5)['result']
        self.assertFalse(result['isError'])
        group = result['structuredContent']
        self.assertEqual(json.loads(result['content'][0]['text']), group)
        self.assertEqual([row['attachment'] for row in group['data']['views']], labels)
        self.assertEqual([row['data'] for row in group['data']['views']], [direct['data'], direct['data']])

    def test_modern_metadata_required_on_every_request_and_not_borrowed_from_previous(self):
        p,q=self.start();self.send(p,'server/discover');self.receive(q)
        self.send(p,'tools/list',identifier=2,modern=False)
        self.assertEqual(self.receive(q,2)['error']['code'],-32602)
        params={'_meta':dict(META,**{'io.modelcontextprotocol/protocolVersion':'2099-01-01'})}
        self.send(p,'tools/list',params,identifier=3,modern=False)
        error=self.receive(q,3)['error'];self.assertEqual(error['code'],-32022)
        self.assertIn(MODERN,error['data']['supported']);self.assertFalse(self.state.exists())

    def test_real_tool_has_matching_text_structure_receipt_and_cli_replay(self):
        from src.techexpert import kernel,operation_state as fs
        p,q=self.start();args=self.args()
        self.send(p,'tools/call',dict(name='techexpert_knowledge_card',arguments=args))
        result=self.receive(q)['result'];self.assertFalse(result['isError'])
        value=result['structuredContent'];self.assertEqual(json.loads(result['content'][0]['text']),value)
        self.assertEqual(value['status'],'succeeded');self.assertEqual(value['data']['id'],'SC01-ORDER-LOAD')
        receipt=kernel.inspect_call(self.state,value['kernel_call_id'])
        self.assertFalse(receipt['transport']['full_response_json_decoded'])
        wire=receipt['response']
        self.assertEqual(wire.get('encoding'),'mcp-tool-result-compact-v1')
        self.assertEqual(wire.get('structured_payload_compact_bytes'),len(result['content'][0]['text'].encode('utf-8')))
        self.assertEqual(wire.get('tool_result_wrapper_bytes'),wire['bytes']-wire['structured_payload_compact_bytes'])
        self.assertTrue(receipt['controller']['tree_finished']);self.assertIsNone(receipt['model_tokens'])
        saved=self.state/'operations'/value['run_id']/'output.json';before=saved.read_bytes()
        cli=kernel.invoke(self.state,'result',dict(run_id=value['run_id']))
        out=io.StringIO();kernel.emit(cli,out);replay=json.loads(out.getvalue())
        self.assertEqual(value['data'],replay['data']);self.assertEqual(saved.read_bytes(),before)
        self.assertEqual(len(list((self.state/'operations').iterdir())),1)
        for path in (self.state/'kernel-calls'/value['kernel_call_id']).glob('*.json'):
            self.assertNotIn('io.modelcontextprotocol/clientCapabilities',path.read_text(encoding='utf-8'))

    def test_unknown_tool_and_invalid_arguments_start_no_kernel_and_keep_secrets_out_of_state(self):
        p,q=self.start();self.send(p,'tools/call',dict(name='shell',arguments=dict(command='secret-do-not-store')))
        self.assertEqual(self.receive(q)['error']['code'],-32602)
        self.send(p,'tools/call',dict(name='techexpert_knowledge_card',arguments=dict(self.args(),password='secret-do-not-store')),identifier=2)
        result=self.receive(q,2)['result'];self.assertTrue(result['isError'])
        self.assertEqual(result['structuredContent']['status'],'invalid_input')
        self.assertFalse(self.state.exists())

    def test_real_missing_case_is_tool_error_with_common_output_fields(self):
        p,q=self.start();self.send(p,'tools/call',dict(name='techexpert_case_show',arguments=self.args(case_id='a'*32)))
        result=self.receive(q)['result'];self.assertTrue(result['isError'])
        value=result['structuredContent'];self.assertIn(value['status'],('invalid_input','failed'))
        self.assertTrue(set(['schema_version','run_id','operation','status','data','snapshots','evidence','limitations','truncated'])<=value.keys())
        self.assertIsNone(value['data'])

    def test_duplicate_keys_and_bad_json_do_not_desynchronize_following_line(self):
        p,q=self.start()
        for raw in (b'{bad}\n',b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}\n'):
            p.stdin.write(raw);p.stdin.flush();value=json.loads(q.get(timeout=5))
            self.assertEqual(value['error']['code'],-32700)
        self.send(p,'ping',identifier=4);self.assertEqual(self.receive(q,4)['result']['resultType'],'complete')
        self.assertFalse(self.state.exists())

    def test_cancel_long_collect_keeps_discovery_responsive_and_owns_only_that_invocation(self):
        p,q=self.start()
        self.start_local_collection(p,q,'cancel-this-collect',20)
        self.send(p,'ping',identifier=2);self.assertIn('result',self.receive(q,2))
        started=time.monotonic();self.send(p,'notifications/cancelled',dict(requestId=1),identifier=None)
        self.send(p,'tools/list',identifier=3);self.assertIn('tools',self.receive(q,3)['result'])
        deadline=started+9
        from src.techexpert import kernel
        receipt=None
        while time.monotonic()<deadline:
            paths=list(self.state.glob('kernel-calls/*/call-receipt.json'))
            if paths:
                receipt=kernel.inspect_call(self.state,paths[0].parent.name);break
            time.sleep(.05)
        self.assertIsNotNone(receipt,'Cancelled controller did not finish promptly')
        self.assertTrue(receipt['controller']['tree_finished'])
        self.assertLess(time.monotonic()-started,9)
        self.assertEqual(len(list(self.state.glob('operations/*'))),1)
        self.assertTrue(q.empty(),'Cancelled request must have no response')

    def test_client_eof_cancels_its_owned_collection_and_exits_without_waiting_for_duration(self):
        p,q=self.start()
        self.start_local_collection(p,q,'closed-client',20)
        started=time.monotonic();p.stdin.close();p.wait(timeout=10)
        self.assertEqual(p.returncode,0);self.assertLess(time.monotonic()-started,10)
        from src.techexpert import kernel
        paths=list(self.state.glob('kernel-calls/*/call-receipt.json'));self.assertEqual(len(paths),1)
        self.assertTrue(kernel.inspect_call(self.state,paths[0].parent.name)['controller']['tree_finished'])

    def test_cancelling_same_key_observer_does_not_cancel_original_collect(self):
        p,q=self.start()
        args=self.start_local_collection(p,q,'original-owner',4)
        self.send(p,'tools/call',dict(name='techexpert_os_collect',arguments=dict(args,executor_id='observer')),identifier=2)
        self.send(p,'notifications/cancelled',dict(requestId=2),identifier=None)
        value=self.receive(q)['result']['structuredContent']
        self.assertEqual(value['status'],'succeeded');self.assertFalse(list(self.state.glob('operations/*/cancel.json')))
        self.assertEqual(len(list(self.state.glob('operations/*/worker-started.json'))),1)

    def test_large_compact_wire_is_formed_inside_controller_and_streamed_in_bounded_chunks(self):
        from src.techexpert import kernel
        code=('import sys;sys.path.insert(0,'+repr(str(ROOT))+');from src.techexpert import kernel_controller,operations;'
            'operations.result=lambda *a,**k:dict(status="succeeded",data=dict(body=("Привет\\n\\\"\\\\"*150000)));'
            'kernel_controller.main(sys.argv[1],int(sys.argv[2]))')
        def argv(folder,memory):return [sys.executable,'-X','utf8','-c',code,str(folder),str(memory)]
        with patch('src.techexpert.kernel_process.controller_argv',side_effect=argv):
            call=kernel.invoke(self.state,'result',dict(run_id='a'*64),wire_version=MODERN)
        sizes=[];output=io.StringIO()
        class Sink:
            def write(self,text):sizes.append(len(text.encode('utf-8')));output.write(text)
            def flush(self):pass
        kernel.emit(call,Sink());raw=output.getvalue();self.assertNotIn('\n',raw)
        result=json.loads(raw);self.assertEqual(json.loads(result['content'][0]['text']),result['structuredContent'])
        self.assertGreater(len(raw.encode('utf-8')),3*1024**2);self.assertLessEqual(max(sizes),kernel.CHUNK+4)
        self.assertFalse(kernel.inspect_call(self.state,call['call_id'])['transport']['full_response_json_decoded'])

    def test_cancellation_of_a_stuck_controller_is_recorded_as_cancellation_not_unexplained_failure(self):
        from src.techexpert import kernel
        event=threading.Event()
        code=('import sys,time;sys.path.insert(0,'+repr(str(ROOT))+');'
            'from src.techexpert import kernel_controller,operations;'
            'operations.result=lambda *a,**k:time.sleep(20);'
            'kernel_controller.main(sys.argv[1],int(sys.argv[2]))')
        def argv(folder,memory):return [sys.executable,'-X','utf8','-c',code,str(folder),str(memory)]
        def cancel_after_admission():
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                if list(self.state.glob('kernel-calls/*/admitted.json')):event.set();return
                time.sleep(.02)
        thread=threading.Thread(target=cancel_after_admission,daemon=True);thread.start()
        started=time.monotonic()
        with patch('src.techexpert.kernel_process.controller_argv',side_effect=argv):
            call=kernel.invoke(self.state,'result',dict(run_id='a'*64),wire_version=MODERN,cancel_event=event)
        thread.join(timeout=1);out=io.StringIO();kernel.emit(call,out)
        value=json.loads(out.getvalue())['structuredContent']
        self.assertEqual(value['status'],'cancelled');self.assertEqual(value['stop_reason'],'cancelled')
        receipt=kernel.inspect_call(self.state,call['call_id'])
        self.assertTrue(receipt.get('cancellation_requested'));self.assertTrue(receipt['controller']['tree_finished'])
        self.assertLess(time.monotonic()-started,9)

    def test_closed_output_terminates_transport_even_while_stdin_stays_open(self):
        process, replies = self.start(reader_enabled=False)
        # Time the shutdown after the stdio server has started answering requests.
        self.send(process, 'ping')
        threading.Thread(target=lambda: replies.put(process.stdout.readline() or None), daemon=True).start()
        self.assertIn('result', self.receive(replies, timeout=30))
        process.stdout.close()
        self.send(process, 'ping', identifier=2)
        process.wait(timeout=4)
        self.assertEqual(process.returncode, 0)

    def test_oversized_line_and_deep_json_are_rejected_then_ping_still_works(self):
        p,q=self.start()
        for raw in (b' '*270000+b'\n',b'{"nested":'+b'['*40+b'0'+b']'*40+b'}\n'):
            p.stdin.write(raw);p.stdin.flush();value=json.loads(q.get(timeout=5))
            self.assertEqual(value['error']['code'],-32700)
        self.send(p,'ping',identifier=3);self.assertIn('result',self.receive(q,3));self.assertFalse(self.state.exists())

    def test_portable_sc01_smoke_verifies_ten_answers_without_claiming_an_llm_evaluation(self):
        script=ROOT/'scripts/mcp_sc01_smoke.py'
        self.assertTrue(script.is_file(),'Portable SC01 MCP evaluation preparation is missing')
        # The two discovery requests and nine managed calls each allow 40 seconds for a reply.
        # Leave room for the interpreter to start and for the smoke script to close its client.
        smoke_timeout = (2 + 9) * 40 + 30
        result=subprocess.run([sys.executable,'-X','utf8',str(script),'--state-dir',str(self.state)],
            cwd=ROOT,capture_output=True,timeout=smoke_timeout)
        self.assertEqual(result.returncode,0,result.stderr.decode('utf-8',errors='replace'))
        value=json.loads(result.stdout);self.assertEqual(value['verified_answers'],10)
        self.assertFalse(value['llm_evaluation_performed']);self.assertFalse(value['server_license_used'])
        self.assertEqual(value['protocol'],MODERN)


    def test_huge_numeric_arguments_return_tool_error_and_keep_connection(self):
        p,q=self.start();big=10**400
        inputs=[('techexpert_knowledge_card',dict(self.args(),budget=dict(max_result_bytes=big))),
            ('techexpert_knowledge_card',dict(self.args(),budget=dict(timeout_seconds=big))),
            ('techexpert_knowledge_card',self.args(card_id='SC01-ORDER-LOAD',limit=big)),
            ('techexpert_os_collect',self.args(transport='local',duration_seconds=-big))]
        for index,(name,args) in enumerate(inputs,1):
            self.send(p,'tools/call',dict(name=name,arguments=args),identifier=index)
            result=self.receive(q,index)['result'];self.assertTrue(result['isError'])
            self.assertEqual(result['structuredContent']['status'],'invalid_input')
        self.send(p,'ping',identifier=5);self.assertIn('result',self.receive(q,5));self.assertFalse(self.state.exists())

    def test_huge_number_in_another_request_does_not_cancel_the_running_collection(self):
        p,q=self.start()
        self.start_local_collection(p,q,'survive-invalid-other-request',4)
        self.send(p,'tools/call',dict(name='techexpert_knowledge_card',arguments=dict(self.args(),budget=dict(max_result_bytes=10**400))),identifier=2)
        self.assertTrue(self.receive(q,2)['result']['isError'])
        self.send(p,'ping',identifier=3);self.assertIn('result',self.receive(q,3))
        self.assertEqual(self.receive(q)['result']['structuredContent']['status'],'succeeded')
        self.assertEqual(len(list(self.state.glob('operations/*'))),1);self.assertFalse(list(self.state.glob('kernel-calls/*/cancel.json')))

    def test_surrogate_escape_in_id_or_metadata_is_rejected_then_ping_still_works(self):
        p,q=self.start()
        values=[dict(jsonrpc='2.0',id='\ud800',method='ping',params={'_meta':dict(META)}),
            dict(jsonrpc='2.0',id=2,method='ping',params={'_meta':dict(META,**{'io.modelcontextprotocol/protocolVersion':'\ud800'})})]
        for v in values:
            p.stdin.write((json.dumps(v,ensure_ascii=True)+'\n').encode('utf-8'));p.stdin.flush()
            line=q.get(timeout=5);self.assertIsNotNone(line,'Invalid Unicode must not close the transport')
            self.assertEqual(json.loads(line)['error']['code'],-32700)
        self.send(p,'ping',identifier=3);self.assertIn('result',self.receive(q,3));self.assertFalse(self.state.exists())

if __name__=='__main__':unittest.main()
