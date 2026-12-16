"""Exercise the employee launcher with a simulated break in the working day."""
import json
import os
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from queue import Queue
from urllib.parse import parse_qs, urlsplit
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.techexpert import desktop_portal, gui


class DesktopWorkdayTests(unittest.TestCase):
    def test_switch_from_an_existing_profile_to_an_empty_workspace_and_back_in_one_tab(self):
        from src.techexpert import profiles, state_location
        from test_profiles import profile

        opened = Queue()
        servers, results = [], []
        def start(*args, **kwargs):
            server = gui.create_server(*args, **kwargs)
            servers.append(server)
            return server
        def call(url, route, data=None):
            origin = urlsplit(url)
            token, = parse_qs(origin.fragment)['token']
            connection = HTTPConnection(origin.hostname, origin.port, timeout=16)
            try:
                connection.request('GET' if data is None else 'POST', route,
                                   body=None if data is None else json.dumps(data).encode(),
                                   headers={'Origin':'http://' + origin.netloc, 'Authorization':'Bearer ' + token,
                                            'Content-Type':'application/json'})
                reply = connection.getresponse()
                return reply.status, json.loads(reply.read(32768))
            finally:
                connection.close()
        with tempfile.TemporaryDirectory() as work, patch.dict(os.environ, LOCALAPPDATA=work, XDG_STATE_HOME=work), \
             patch.object(desktop_portal, 'create_server', side_effect=start), \
             patch.object(desktop_portal, 'check', return_value={'status':'ready','state_storage':{'free_bytes':1000000}}), \
             patch.object(desktop_portal, '_open_browser', side_effect=opened.put):
            os.environ.pop('TECHEXPERT_STATE_DIR', None)
            original = state_location.for_process()
            saved = profiles.save_profile(original, profile(), expected_revision=0)
            owner = threading.Thread(target=lambda:results.append(desktop_portal.launch(original, manage_workspaces=True)),
                                     daemon=True)
            owner.start()
            try:
                old_url = opened.get(timeout=10)
                status, info = call(old_url, '/api/workspace')
                self.assertEqual((status,info['revision'],info['can_return']), (200,0,False))
                self.assertEqual(call(old_url, '/api/profile'), (200,saved))
                rejected, _ = call(old_url, '/api/workspace', {'action':'new','revision':1})
                self.assertNotEqual(rejected, 200)
                code, moved = call(old_url, '/api/workspace', {'action':'new','revision':0})
                self.assertEqual(code, 200, moved)
                new_url = moved['url']
                self.assertNotEqual(new_url, old_url)
                self.assertEqual(call(new_url, '/api/profile'), (200,None))
                self.assertTrue(call(new_url, '/api/starter-location')[1]['discover_on_open'])
                self.assertEqual(call(new_url, '/api/saved-measurements', {'before':None})[1]['rows'], [])
                self.assertTrue(call(new_url, '/api/workspace')[1]['can_return'])
                self.assertNotEqual(state_location.for_process(), original)
                code, returned = call(new_url, '/api/workspace', {'action':'previous','revision':1})
                self.assertEqual(code, 200, returned)
                self.assertEqual(state_location.for_process(), original)
                self.assertEqual(call(returned['url'], '/api/profile'), (200,saved))
                menu = call(returned['url'], '/api/workspace')[1]
                row, = menu['saved']
                self.assertEqual(set(row), {'key', 'created_at'})
                request = dict(action='open', revision=menu['revision'], key=row['key'])
                for invalid in (dict(request, revision=1), dict(request, key=str(original)),
                                dict(request, action='previous'), dict(request, path=str(original))):
                    self.assertNotEqual(call(returned['url'], '/api/workspace', invalid)[0], 200)
                code, reopened = call(returned['url'], '/api/workspace', request)
                self.assertEqual(code, 200, reopened)
                self.assertNotEqual(reopened['url'], new_url)
                self.assertEqual(call(reopened['url'], '/api/profile'), (200, None))
                self.assertEqual(call(reopened['url'], '/api/workspace')[1]['revision'], 3)
                self.assertTrue(opened.empty(), 'switches use the returned URL in the original browser tab')
                self.assertEqual(call(reopened['url'], '/api/portal-close', {})[0], 200)
            finally:
                for server in servers:
                    server.stop_requested.set()
                owner.join(8)
            self.assertFalse(owner.is_alive())
            self.assertEqual(results, [0])

    def test_failed_workspace_launch_rolls_back_only_its_own_selection(self):
        from src.techexpert import state_location
        from src.techexpert.inputs import InputError

        for changed_elsewhere in (False, True):
            with self.subTest(changed_elsewhere=changed_elsewhere), tempfile.TemporaryDirectory() as work, \
                 patch.dict(os.environ, LOCALAPPDATA=work, XDG_STATE_HOME=work):
                os.environ.pop('TECHEXPERT_STATE_DIR', None)
                original = state_location.for_process()
                choice = state_location.switch_workspace(original, 'new', expected_revision=0)
                handoff = desktop_portal._WorkspaceHandoff(original, choice)
                handoff.sent.set()
                other = Path(work)/'another'
                attempts = []

                def start(directory, _library, _manage, _open):
                    attempts.append(Path(directory))
                    if len(attempts) == 1:
                        return handoff
                    if len(attempts) == 2:
                        if changed_elsewhere:
                            state_location.save(other, expected_revision=choice['revision'])
                        raise InputError('test startup failure')
                    return None

                with patch.object(desktop_portal, '_launch', side_effect=start):
                    if changed_elsewhere:
                        with self.assertRaises(state_location.StateLocationError):
                            desktop_portal.launch(original, manage_workspaces=True)
                        self.assertEqual(state_location.for_process(), other)
                        self.assertEqual(len(attempts), 2)
                    else:
                        self.assertEqual(desktop_portal.launch(original, manage_workspaces=True), 0)
                        self.assertEqual(state_location.for_process(), original)
                        self.assertEqual(attempts, [original, Path(choice['state_dir']), original])
                self.assertTrue(handoff.ready.is_set())
                self.assertIsNotNone(handoff.error)

    def test_idle_open_workplace_survives_a_shift_then_expires(self):
        moment = 0
        created = []

        def start(*args, **kwargs):
            server = gui.create_server(*args, **kwargs)
            created.append(server)
            return server

        def open_workplace(url):
            nonlocal moment
            server, = created
            try:
                self.assertEqual(server.url, url)
                self.assertEqual(server.deadline, 15 * 60)
                moment = 40
                self.assertTrue(server.session_available(touch=True))
                moment += 8 * 60 * 60
                self.assertTrue(server.session_available())
                moment = 40 + 12 * 60 * 60
                self.assertFalse(server.session_available(touch=True))
            finally:
                server.stop_requested.set()

        with tempfile.TemporaryDirectory() as work, \
             patch.object(gui, 'time', SimpleNamespace(monotonic=lambda: moment)), \
             patch.object(desktop_portal, 'create_server', side_effect=start), \
             patch.object(desktop_portal, 'check', return_value={'status':'ready','state_storage':{'free_bytes':1000000}}), \
             patch.object(desktop_portal, '_open_browser', side_effect=open_workplace):
            self.assertEqual(desktop_portal.launch(Path(work)), 0)
