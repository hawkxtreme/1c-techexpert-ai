"""A real bounded observer outlives the portal. All journal data is synthetic."""

from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import tempfile
from threading import Thread
import time
import unittest
from unittest.mock import patch

from src.techexpert import (gui, investigations, mcp_observation, observation_runner as runner,
                           operation_state as fs, profiles)


class DetachedObservationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        self.state = home / 'state'
        self.log = home / 'test.log'
        profiles.save_profile(self.state, dict(schema_version=1, name='Synthetic',
            bases=[dict(id='ib', name='Test', mode='unknown', connection='')],
            sources=[dict(id='tj', type='tj', path=str(self.log), host='', base_ids=['ib'],
                          settings=dict(platform_version='8.3.27.1989', utc_offset='+00:00', timestamp_format='iso'))]))
        self.case = investigations.create(self.state, dict(task='Synthetic observation'))['investigation_id']

    def _prepare(self, end_in=60):
        start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=5)
        window = end_in + 5
        plan = dict(operations=['Synthetic'], sources=['tj'], metrics=[], status='proposed',
                    responsible='Operator', rollback='Stop', verification='Check the log',
                    start=start.isoformat(), end=(start+timedelta(seconds=window)).isoformat(),
                    duration_seconds=window, max_bytes=65536)
        investigations.revise(self.state, self.case, dict(observation_plan=plan), expected_revision=1)
        self.request = dict(investigation_id=self.case, expected_revision=2, before_seconds=3,
                            after_seconds=3, step_seconds=1, trigger=dict(source_id='tj', base_id='ib', event='EXCP'))
        prepared = self._action('prepare_portal', request=self.request)
        self.key = prepared['plan_sha256']
        self.assertFalse(runner.folder(self.state, self.key).exists())
        self.addCleanup(self._stop)

    def _action(self, action, **args):
        return mcp_observation.execute(self.state, dict(action=action, **args))['data']

    def _stop(self):
        if (runner.folder(self.state, self.key) / 'plan.json').exists():
            runner.cancel(self.state, self.key)
            self._wait(self._closed)

    @staticmethod
    def _closed(view):
        return (view['status'] in runner.TERMINAL and not view['worker_lock'] and
                view['process_state'] not in ('running', 'starting', 'unknown'))

    def _wait(self, check, seconds=20):
        end = time.monotonic() + seconds
        while True:
            view = self._action('status', run_id=self.key)
            if check(view):
                return view
            if time.monotonic() >= end or view['status'] == 'interrupted':
                self.fail('Unexpected observer state: ' + str((view['status'], view['source_state'],
                          view['last_confirmed_stage'], view['process_state'], view.get('worker_failure'))))
            time.sleep(.1)

    def _start_and_close(self):
        with gui.create_server(self.state, investigation_id=self.case, section='observation') as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            conn = HTTPConnection('127.0.0.1', server.server_port, timeout=15)
            try:
                headers = {'Origin': server.origin, 'Content-Type': 'application/json',
                           'Authorization': 'Bearer ' + server.token}
                conn.request('POST', '/api/observation-start',
                             body=json.dumps(dict(plan_sha256=self.key)).encode(), headers=headers)
                response = conn.getresponse()
                reply = json.loads(response.read())
                self.assertEqual(response.status, 200, reply)
                self.assertEqual(reply['run_id'], self.key)
            finally:
                conn.close()
                server.shutdown()
                thread.join(5)
                self.assertFalse(thread.is_alive())

    def _replay(self):
        return self._action('start', request=self.request, expected_sha256=self.key)

    def test_closed_portal_missing_then_restored_source_and_one_replayable_episode(self):
        self._prepare()
        self._start_and_close()
        running = self._wait(lambda view: view['source_state'] == 'missing')
        self.assertTrue(running['worker_lock'])
        directory = runner.folder(self.state, self.key)
        owner = fs.read(directory/'launch.json')
        self.assertEqual(self._replay()['run_id'], self.key)
        self.assertEqual(fs.read(directory/'launch.json'), owner)
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        with self.log.open('xb') as f:
            for delta, kind in [(-1, 'CALL'), (0, 'EXCP')]:
                at = (now+timedelta(seconds=delta)).isoformat(timespec='microseconds')
                f.write(f'{at}-100,{kind},1\n'.encode())
        self._wait(lambda view: view['status']=='after_event')
        with self.log.open('ab') as f:
            at = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(timespec='microseconds')
            f.write(f'{at}-100,EXCP,1\n'.encode())
        final = self._wait(self._closed)
        self.assertEqual(final['status'], 'completed')
        result = self._action('result', run_id=self.key)
        self.assertEqual(result['event_counts'], dict(before=1,event=1,after=1))
        self.assertTrue(any(gap['code']=='missing' for gap in result['gaps']))
        self.assertEqual(result['investigation_id'], self.case)
        self.assertTrue(result['episode_id'])
        self.assertEqual(self._replay()['result_reference'], final['result_reference'])
        self.assertEqual(fs.read(directory/'launch.json'), owner)
        self.assertEqual(self._action('result', run_id=self.key), result)
        self.assertEqual(self._action('latest', investigation_id=self.case)['result_reference'], final['result_reference'])

    def test_observer_starts_when_python_omits_the_working_directory(self):
        # An embedded interpreter with a ._pth file also omits cwd from sys.path.
        self._prepare()
        with patch.dict(os.environ, {'PYTHONSAFEPATH': '1', 'PYTHONPATH': ''}):
            self._start_and_close()
        running = self._wait(lambda view: view['worker_lock'] and view['source_state'] == 'missing')
        self.assertEqual(running['status'], 'awaiting_event')
        self._action('cancel', run_id=self.key)
        self.assertEqual(self._wait(self._closed)['status'], 'cancelled')
        self.assertFalse(self.log.exists())

    def test_request_to_cancel_is_followed_by_verified_exit(self):
        self._prepare()
        self._start_and_close()
        self._wait(lambda view: view['source_state']=='missing')
        reply = self._action('cancel', run_id=self.key)
        self.assertIn(reply['status'], ('cancellation_requested', 'cancelled'))
        self.assertEqual(self._wait(self._closed)['status'], 'cancelled')
        self.assertIsNone(self._action('result', run_id=self.key)['episode_id'])
        self.assertEqual(self._replay()['status'], 'cancelled')

    def test_expired_without_event_preserves_gap_and_cannot_restart_collection(self):
        self._prepare(end_in=7)
        self._start_and_close()
        self.assertEqual(self._wait(self._closed)['status'], 'expired')
        self.log.write_bytes(b'late bytes')
        result = self._action('result', run_id=self.key)
        self.assertIsNone(result['episode_id'])
        self.assertGreater(result['gap_count'], 0)
        self.assertEqual(self._replay()['status'], 'expired')
        self.assertEqual(self._action('result', run_id=self.key), result)
