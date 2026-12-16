from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import cli, kernel, mcp_server, mcp_tools, operation_state as fs


class StateLocationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.app_data = self.root / 'profile data'
        self.default = self.app_data / '1c-techexpert-ai'
        self.settings = self.app_data / '1c-techexpert-ai-settings' / 'state-location.json'
        self.selected = self.root / 'выбранное состояние'
        self.later = self.root / 'later'
        environment = patch.dict(os.environ, LOCALAPPDATA=str(self.app_data), XDG_STATE_HOME=str(self.app_data))
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop('TECHEXPERT_STATE_DIR', None)

    def command(self, *arguments):
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(io.StringIO()):
            try:
                code = cli.main(list(map(str, arguments)))
            except SystemExit as error:
                code = error.code
        return code, json.loads(output.getvalue()) if output.getvalue() else {}

    def select(self, path, revision):
        return self.command('state-location', '--select', path, '--expected-revision', revision)

    def tool(self, server, identifier):
        request = dict(name='techexpert_case_show', arguments=dict(
            operation_key='state-' + str(identifier), executor_id='test',
            arguments=dict(case_id='a' * 32)))
        server.launch(identifier, request, mcp_tools.MODERN)
        reply, entry = server.outgoing.get(timeout=10)
        server._release(entry)
        return reply

    def test_selection_uses_one_per_user_setting_and_checks_the_displayed_revision(self):
        code, first = self.command('state-location')
        self.assertEqual(code, 0, first)
        self.assertEqual((first['revision'], Path(first['state_dir'])), (0, self.default))
        self.assertFalse(self.app_data.exists())
        self.assertEqual(self.select('relative', 0)[0], 2)
        self.assertFalse(self.app_data.exists())

        code, chosen = self.select(self.selected, 0)
        self.assertEqual(code, 0, chosen)
        self.assertEqual((chosen['revision'], Path(chosen['state_dir'])), (1, self.selected))
        self.assertFalse(self.default.exists())
        self.assertFalse(self.selected.exists())
        self.assertTrue(self.settings.is_file())
        stored = self.settings.read_bytes()
        self.assertEqual(self.select(self.later, 0)[0], 2)
        self.assertEqual(self.settings.read_bytes(), stored)
        self.assertEqual(Path(self.command('doctor')[1]['state_dir']), self.selected)
        self.assertEqual(Path(self.command('--state-dir', self.default, 'doctor')[1]['state_dir']), self.default)
        self.assertFalse(self.default.exists())

    def test_new_workspace_and_return_preserve_both_directories_and_revisions(self):
        from src.techexpert import state_location

        self.default.mkdir(parents=True)
        old_file = self.default / 'retained.txt'
        old_file.write_text('original', encoding='utf-8')
        self.assertEqual(self.command('state-location', '--new-workspace')[0], 2)
        self.assertFalse(self.settings.exists())
        self.assertEqual(self.command('state-location', '--previous-workspace', '--expected-revision', 0)[0], 2)
        self.assertEqual(self.command('state-location', '--new-workspace', '--expected-revision', 4)[0], 2)
        self.assertFalse(self.settings.exists())
        code, first = self.command('state-location', '--new-workspace', '--expected-revision', 0)
        self.assertEqual(code, 0, first)
        other = Path(first['state_dir'])
        self.assertTrue(other.is_dir())
        self.assertEqual(list(other.iterdir()), [])
        self.assertEqual(state_location.for_process(), other)
        self.assertTrue(state_location.workspace_status(other)['can_return'])
        self.assertFalse(state_location.workspace_status(self.default)['available'])
        (other / 'local.txt').write_text('test notes', encoding='utf-8')
        self.assertEqual(self.command('state-location', '--previous-workspace', '--expected-revision', 0)[0], 2)
        code, restored = self.command('state-location', '--previous-workspace', '--expected-revision', 1)
        self.assertEqual(code, 0, restored)
        self.assertEqual((restored['revision'], state_location.for_process()), (2, self.default))
        self.assertEqual(old_file.read_text('utf-8'), 'original')
        self.assertEqual((other / 'local.txt').read_text('utf-8'), 'test notes')
        self.assertFalse(state_location.workspace_status(self.default)['can_return'])
        with patch.dict(os.environ, TECHEXPERT_STATE_DIR=str(other)):
            self.assertFalse(state_location.workspace_status(self.default)['available'])
            self.assertEqual(self.command('state-location', '--new-workspace', '--expected-revision', 2)[0], 2)
        self.assertEqual(self.command('--state-dir', other, 'state-location', '--new-workspace',
                                      '--expected-revision', 2)[0], 2)
        self.assertEqual(state_location.load()['revision'], 2)

    def test_list_and_reopen_workspace_by_exact_origin_without_disclosing_state(self):
        from src.techexpert import state_location

        def listing():
            return self.command('state-location', '--list-workspaces')

        code, menu = listing()
        self.assertEqual((code, menu['saved']), (0, []))
        self.assertFalse(self.app_data.exists())
        for revision in (0, 2):
            with patch.object(fs, 'stamp', return_value=f'2026-03-20T09:00:0{revision}+00:00'):
                code, item = self.command('state-location', '--new-workspace', '--expected-revision', revision)
            self.assertEqual(code, 0)
            folder = Path(item['state_dir'])
            (folder/'private.txt').write_text('private-' + str(revision), encoding='utf-8')
            self.assertEqual(self.command('state-location', '--previous-workspace',
                                          '--expected-revision', revision + 1)[0], 0)
        code, menu = listing()
        self.assertEqual((code, menu['revision'], len(menu['saved'])), (0, 4, 2))
        self.assertNotIn('private-', json.dumps(menu))
        self.assertTrue(all(set(row) == {'key', 'created_at'} for row in menu['saved']))
        self.assertNotIn(folder.parent.name, json.dumps(menu))
        created = json.loads((folder.parent/'origin.json').read_text(encoding='utf-8'))['created_at']
        key = next(x['key'] for x in menu['saved'] if x['created_at'] == created)
        for option, revision in ((key, 3), (str(folder), 4), ('0'*64, 4)):
            self.assertEqual(self.command('state-location', '--open-workspace', option,
                                          '--expected-revision', revision)[0], 2)
        self.assertEqual(state_location.load()['revision'], 4)
        self.assertEqual(self.command('state-location', '--open-workspace', key, '--expected-revision', 4)[0], 0)
        self.assertEqual(state_location.for_process(), folder)
        self.assertEqual((folder/'private.txt').read_text(encoding='utf-8'), 'private-2')
        self.assertEqual(listing()[1]['saved'], [])
        self.assertEqual(self.command('state-location', '--open-workspace', menu['saved'][-1]['key'],
                                      '--expected-revision', 5)[0], 2)
        self.assertEqual(self.command('--state-dir', self.default, 'state-location', '--list-workspaces')[0], 2)
        with patch.dict(os.environ, TECHEXPERT_STATE_DIR=str(folder)):
            self.assertEqual(listing()[0], 2)

    def test_workspace_selection_rechecks_origin_after_taking_the_settings_lock(self):
        from src.techexpert import state_location

        child = Path(state_location.switch_workspace(self.default, 'new', expected_revision=0)['state_dir'])
        state_location.switch_workspace(child, 'previous', expected_revision=1)
        menu = state_location.workspace_status(self.default)
        key = menu['saved'][0]['key']
        origin_path = child.parent / 'origin.json'
        old = json.loads(origin_path.read_bytes())
        original_writer = fs.writer
        def changed_before_lock(directory):
            fs.write(origin_path, dict(old, previous=str(self.later)))
            return original_writer(directory)
        with patch.object(fs, 'writer', side_effect=changed_before_lock):
            with self.assertRaises(state_location.StateLocationError):
                state_location.switch_workspace(self.default, 'open', expected_revision=2, key=key)
        self.assertEqual(state_location.load()['revision'], 2)
        self.assertEqual(state_location.workspace_status(self.default)['saved'], [])
        fs.write(origin_path, old)
        child.rename(child.with_name('retained'))
        self.assertEqual(state_location.workspace_status(self.default)['saved'], [])
        child.mkdir()
        with self.assertRaises(state_location.StateLocationError):
            state_location.switch_workspace(self.default, 'open', expected_revision=2, key=key)
        self.assertEqual(state_location.for_process(), self.default)

    def test_workspace_menu_ignores_invalid_siblings_and_unrelated_branches(self):
        from src.techexpert import state_location

        a = Path(state_location.switch_workspace(self.default, 'new', expected_revision=0)['state_dir'])
        b = Path(state_location.switch_workspace(a, 'new', expected_revision=1)['state_dir'])
        state_location.switch_workspace(b, 'previous', expected_revision=2)
        sub = state_location.workspace_status(a)['saved'][0]
        state_location.switch_workspace(a, 'previous', expected_revision=3)
        broken = a.parent.parent / ('a' * 32)
        (broken/'state').mkdir(parents=True)
        (broken/'origin.json').write_text('{', encoding='utf-8')
        menu = state_location.workspace_status(self.default)
        self.assertEqual(len(menu['saved']), 1)
        self.assertNotEqual(menu['saved'][0]['key'], sub['key'])
        with self.assertRaises(state_location.StateLocationError):
            state_location.switch_workspace(self.default, 'open', expected_revision=4, key=sub['key'])
        state_location.switch_workspace(self.default, 'open', expected_revision=4, key=menu['saved'][0]['key'])
        self.assertEqual(state_location.workspace_status(a)['saved'], [sub])

    def test_unbound_mcp_can_use_the_new_selection_after_a_capacity_refusal(self):
        server = mcp_server.Server(None, None, None)
        session = dict(jsonrpc='2.0', id=1, method='tools/list', params={'_meta': {
            'io.modelcontextprotocol/protocolVersion': mcp_tools.MODERN,
            'io.modelcontextprotocol/clientCapabilities': {},
        }})
        server.handle(session)
        discovery, _ = server.outgoing.get(timeout=5)
        self.assertTrue(discovery['result']['tools'])
        self.assertIsNone(server.state)
        self.assertFalse(self.app_data.exists())

        with server.pool, patch.object(kernel, 'invoke', return_value={}) as invoke:
            with patch.object(fs, 'require_free_space', side_effect=fs.StateSpaceError(3)):
                denied = self.tool(server, 2)
            self.assertIsInstance(denied, dict)
            self.assertEqual(denied['result']['structuredContent']['stop_reason'], 'state_space_insufficient')
            invoke.assert_not_called()
            self.assertIsNone(server.state)

            self.assertEqual(self.select(self.selected, 0)[0], 0)
            self.tool(server, 3)
            self.assertEqual(invoke.call_args.args[0], self.selected)
            self.assertEqual(self.select(self.later, 1)[0], 0)
            self.tool(server, 4)
            self.assertEqual(invoke.call_args.args[0], self.selected)
        fresh = mcp_server.Server(None, None, None)
        with fresh.pool, patch.object(kernel, 'invoke', return_value={}) as invoke:
            self.tool(fresh, 5)
            self.assertEqual(invoke.call_args.args[0], self.later)
        self.assertFalse(self.default.exists())

    def test_process_override_keeps_the_saved_selection_and_binds_an_mcp_session_once(self):
        self.assertEqual(self.select(self.selected, 0)[0], 0)
        stored = self.settings.read_bytes()
        server = mcp_server.Server(None, None, None)
        with server.pool, patch.object(kernel, 'invoke', return_value={}) as invoke:
            with patch.dict(os.environ, TECHEXPERT_STATE_DIR=str(self.later)):
                self.assertEqual(Path(self.command('doctor')[1]['state_dir']), self.later)
                self.assertEqual(Path(self.command('--state-dir', self.default, 'doctor')[1]['state_dir']),
                                 self.default)
                self.assertEqual(Path(self.command('state-location')[1]['state_dir']), self.selected)
                self.tool(server, 6)
                self.assertEqual(invoke.call_args.args[0], self.later)
            self.tool(server, 7)
            self.assertEqual(invoke.call_args.args[0], self.later)
        self.assertEqual(self.settings.read_bytes(), stored)
        self.assertEqual(Path(self.command('doctor')[1]['state_dir']), self.selected)
        self.assertFalse(self.later.exists())

    def test_invalid_process_override_does_not_open_the_default_state(self):
        server = mcp_server.Server(None, None, None)
        with patch.dict(os.environ, TECHEXPERT_STATE_DIR='relative'):
            code, answer = self.command('doctor')
            self.assertEqual((code, answer['stop_reason']), (2, 'state_location_invalid'))
            with server.pool, patch.object(kernel, 'invoke', return_value={}) as invoke:
                answer = self.tool(server, 8)
                self.assertEqual(answer['result']['structuredContent']['stop_reason'], 'state_location_invalid')
                invoke.assert_not_called()
            self.assertIsNone(server.state)
            self.assertEqual(self.command('--state-dir', self.selected, 'doctor')[0], 0)
        self.assertFalse(self.app_data.exists())

    def test_bad_selection_refuses_default_runs_and_keeps_an_explicit_override_available(self):
        self.settings.parent.mkdir(parents=True)
        self.settings.write_text('{"schema_version":1,"revision":1,"state_dir":"relative"}', encoding='utf-8')
        old = self.settings.read_bytes()
        code, answer = self.command('readiness')
        self.assertEqual(code, 2)
        self.assertEqual(answer.get('stop_reason'), 'state_location_invalid')
        self.assertFalse(self.default.exists())
        self.assertEqual(self.select(self.selected, 0)[0], 2)
        self.assertEqual(self.settings.read_bytes(), old)
        code, override = self.command('--state-dir', self.selected, 'doctor')
        self.assertEqual(code, 0, override)
        self.assertEqual(Path(override['state_dir']), self.selected)
        self.assertEqual(self.command('capabilities')[0], 0)

    def test_low_space_setup_shows_recovery_and_keeps_the_default_mcp_unbound(self):
        server = mcp_server.Server(None, None, None)
        self.addCleanup(server.setup.shutdown)
        with server.pool, patch.object(fs, 'require_free_space', side_effect=fs.StateSpaceError(3)):
            request = dict(name='techexpert_init', arguments=dict(action='open', operation_key='low-space-setup'))
            server.launch(1, request, mcp_tools.MODERN)
            answer, entry = server.outgoing.get(timeout=60)
            server._release(entry)
            data = answer['result']['structuredContent']['data']
            self.assertEqual(data['readiness']['status'], 'state_storage_blocked')
            self.assertTrue(data['url'].startswith('http://127.0.0.1:'))
            self.assertIsNone(server.state)
            self.assertFalse(self.app_data.exists())
