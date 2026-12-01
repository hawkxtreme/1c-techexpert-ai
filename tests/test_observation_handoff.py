"""Exercise transfer isolation and exact replay across observation executors."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from src.techexpert import capabilities, context_policy, investigations, mcp_observation
from src.techexpert import observation_runner, operation_state as fs, profiles
from src.techexpert.inputs import InputError


class ObservationHandoffTests(unittest.TestCase):
    def setUp(self):
        workspace = TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        root = Path(workspace.name)
        self.first = root / 'one'
        self.second = root / 'two'
        self.origin = root / 'origin'
        self.request = self.make_source(self.first, 'one')
        self.other = self.make_source(self.second, 'two')
        self.case = self.make_origin('Обмен в двух средах')
        self.foreign = self.make_origin('Другое обращение')

    def policy(self, state, case, categories):
        identifier = case['investigation_id']
        rev = case['revision']
        plan = context_policy.plan(state, identifier, rev, categories, 16384)
        context_policy.save(state, identifier, rev, categories, 16384, plan['plan_sha256'])

    def make_origin(self, task):
        case = investigations.create(self.origin, dict(task=task))
        self.policy(self.origin, case, ['case'])
        return case

    def make_source(self, state, name):
        profiles.save_profile(state, dict(schema_version=1, name=name,
            bases=[dict(id='selected', name='Дублирующееся имя', mode='unknown', connection='')],
            sources=[dict(id='tj', type='tj', path=str(state / 'private-file.log'), host='source-'+name,
                          base_ids=['selected'], settings=dict(platform_version='8.3.27.1989',
                          utc_offset='+00:00', timestamp_format='iso'))]))
        case = investigations.create(state, dict(task='Частное описание ' + name))
        start = datetime.now(timezone.utc) - timedelta(seconds=1)
        plan = dict(operations=['Частное название'], sources=['tj'], metrics=[], start=start.isoformat(),
                    end=(start + timedelta(seconds=180)).isoformat(), duration_seconds=180, max_bytes=16384,
                    responsible='Оператор', rollback='Завершить чтение',
                    verification='Сопоставить с журналом', status='proposed')
        case = investigations.revise(state, case['investigation_id'], dict(observation_plan=plan), expected_revision=1)
        self.policy(state, case, ['case'])
        return dict(investigation_id=case['investigation_id'], expected_revision=2, before_seconds=1,
                    after_seconds=4, step_seconds=1, trigger=dict(source_id='tj', base_id='selected',
                    event='EXCP', property=dict(name='SessionID', equals='private-selector')))

    def exchange(self, state, step, **args):
        normalized = mcp_observation.normalize(dict(action='handoff', handoff=dict(step=step, **args)), capabilities)
        return mcp_observation.execute(state, normalized)['data']

    def offer(self, state, request):
        return self.exchange(state, 'prepare', request=request)

    def approve_offer(self, offer, case=None):
        context = case or self.case
        return self.exchange(self.origin, 'approve', investigation_id=context['investigation_id'],
                             expected_revision=context['revision'], offer=offer['value'],
                             expected_sha256=offer['sha256'])

    def start(self, state, ticket, step='start'):
        return self.exchange(state, step, ticket=ticket['value'], expected_sha256=ticket['sha256'])

    def consume(self, report, case=None):
        context = case or self.case
        return self.exchange(self.origin, 'accept', investigation_id=context['investigation_id'],
                             report=report['value'], expected_sha256=report['sha256'])

    def test_policy_filters_scope_and_preparation_does_not_read_sources(self):
        with patch('src.techexpert.tj_capture.read_prefix', side_effect=AssertionError('opened journal')):
            first = self.offer(self.first, self.request)
            self.assertEqual(self.offer(self.first, self.request), first)
            second = self.offer(self.second, self.other)
        self.assertNotEqual(first['value']['executor_id'], second['value']['executor_id'])
        self.assertNotEqual(first['value']['streams'][0]['base'], second['value']['streams'][0]['base'])
        self.assertNotEqual(first['value']['streams'][0]['node'], second['value']['streams'][0]['node'])
        for secret in ('private-file', 'private-selector', 'source-one', 'Частное'):
            self.assertNotIn(secret, json.dumps(first, ensure_ascii=False))
        self.assertFalse((self.first / 'observation-runs').exists())

    def test_rejects_cross_executor_cross_case_and_tamper_before_launch(self):
        offer = self.offer(self.first, self.request)
        ticket = self.approve_offer(offer)
        self.offer(self.second, self.other)
        with patch.object(observation_runner, 'start') as start:
            with self.assertRaises(InputError):
                self.start(self.second, ticket)
            with self.assertRaises(InputError):
                self.start(self.first, dict(ticket, sha256='0' * 64))
            with self.assertRaises(InputError):
                self.start(self.first, ticket, 'status')
            start.assert_not_called()
        with patch.object(observation_runner, 'start'):
            report = self.start(self.first, ticket)
        with self.assertRaises(InputError):
            self.consume(report, self.foreign)
        self.assertEqual(self.consume(report)['last_received_report'], report)
        with self.assertRaises(InputError):
            self.start(self.first, self.approve_offer(offer, self.foreign))

    def test_historical_terminal_report_wins_over_finalizing_and_duplicates(self):
        ticket = self.approve_offer(self.offer(self.first, self.request))
        with patch.object(observation_runner, 'start'):
            first = self.start(self.first, ticket)['value']
        now = datetime.now(timezone.utc)
        initial = dict(first, status='finalizing', checkpoint=4,
                       started_at=(now - timedelta(seconds=1)).isoformat(), reported_at=now.isoformat())
        ack = dict(value=initial, sha256=fs.digest(initial))
        accepted = self.consume(ack)
        end = dict(initial, status='expired', reported_at=(now - timedelta(milliseconds=20)).isoformat(),
                   result=dict(page_sha256='1' * 64, gap_count=2, evidence_scope='retained_observation',
                               counts=dict(before=0, event=0, after=0, same_reported_second=0)))
        final = dict(value=end, sha256=fs.digest(end))
        investigations.revise(self.origin, self.case['investigation_id'], dict(open_questions=['Уточнение']), expected_revision=1)
        response = self.consume(final)
        self.assertEqual(response['start_receipt'], accepted['start_receipt'])
        self.assertEqual(self.consume(ack), response)
        self.assertEqual(self.consume(final), response)
        self.assertEqual(self.exchange(self.origin, 'read', investigation_id=self.case['investigation_id'],
                                      ticket_sha256=ticket['sha256']), response)
        self.assertEqual(response['last_received_report'], final)
        spoof = dict(end, executor_id='2' * 32)
        with self.assertRaises(InputError):
            self.consume(dict(value=spoof, sha256=fs.digest(spoof)))

    def test_exchanged_policy_is_rechecked_after_approval_and_before_read(self):
        ticket = self.approve_offer(self.offer(self.first, self.request))
        source_case = investigations.load(self.first, self.request['investigation_id'])
        self.policy(self.first, source_case, [])
        with patch.object(observation_runner, 'start') as start:
            with self.assertRaisesRegex(InputError, 'политике данных'):
                self.start(self.first, ticket)
            start.assert_not_called()
        self.policy(self.origin, self.case, [])
        with self.assertRaisesRegex(InputError, 'политике данных'):
            self.exchange(self.origin, 'read', investigation_id=self.case['investigation_id'],
                          ticket_sha256=ticket['sha256'])
