"""Regression checks for typed observation conditions and scope."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import (artifacts, capabilities, investigations, mcp_observation, observation_monitor,
                           observation_runner, observation_signals, operation_state as fs, os_probe, profiles)
from src.techexpert.inputs import InputError


class SignalTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root/'state'
        self.native = self.root/'events.log'
        self.profile = profiles.save_profile(self.state, dict(schema_version=1, name='Synthetic', bases=[
            dict(id='a',name='One',mode='server',connection='Srvr=fixture;Ref=one'),
            dict(id='b',name='Two',mode='server',connection='Srvr=fixture;Ref=two')],
            sources=[
                dict(id='db',type='sql',host='sql-fixture',path='',base_ids=['a'],
                     settings=dict(engine='sqlserver',databases={'a':'sample'},port=1433)),
                dict(id='pg',type='sql',host='pg-fixture',path='',base_ids=['a'],
                     settings=dict(engine='postgresql',databases={'a':'sample'},port=5432)),
                dict(id='journal',type='tj',host='',path=str(self.native),base_ids=['b'],
                     settings=dict(platform_version='8.3.27.1989',timestamp_format='iso',utc_offset='+00:00'))]))
        self.case = investigations.create(self.state, dict(task='Test bounded observation'))
        self.start = datetime(2026,11,30,12,tzinfo=timezone.utc)
        self.end = self.start+timedelta(seconds=100)
        self.form = dict(operation='Проверить повторение',window_start=self.start.isoformat(),window_end=self.end.isoformat(),
                         sources=['db','pg','journal'],responsible='Оператор',verification='Сверить снимки',
                         max_bytes=65536,retention_days=3,
                         collection_budget=dict(max_runs=1,max_seconds=5,min_gap_seconds=0),
                         measurement=dict(start_condition='Порог выполнен',end_condition='Сохранён эпизод'))
        self.save = dict(investigation_id=self.case['investigation_id'], expected_revision=1,
                         expected_profile_revision=self.profile['revision'], form=self.form)

    def _mcp(self, payload):
        return mcp_observation.execute(self.state, mcp_observation.normalize(payload,capabilities))['data']

    def _request(self, source='db'):
        persisted=self._mcp(dict(action='save_settings',settings=self.save))
        return dict(investigation_id=self.case['investigation_id'],expected_revision=persisted['investigation_revision'],
                    before_seconds=5,after_seconds=4,step_seconds=1,journal_sources=[dict(source_id='journal',base_id='b')],
                    trigger=dict(source_id=source,base_id='a',kind='sql_blocking',
                                 minimum_blockers=1,consecutive=2,capture=dict(rounds=4,step_seconds=3)))

    def test_settings_revision_and_scoped_plan_keep_configuration_passive(self):
        with patch('src.techexpert.tj_capture.read_appended',side_effect=AssertionError('unexpected input read')):
            previous = self._mcp(dict(action='settings',investigation_id=self.case['investigation_id']))
            with self.assertRaises(InputError):
                self._mcp(dict(action='save_settings',settings=dict(self.save,expected_profile_revision=2)))
            request=self._request('pg')
            headless=self._mcp(dict(action='preview',request=request))
            reviewed=observation_monitor.preview(self.state,request)
        self.assertIsNone(previous['plan'])
        self.assertEqual(headless['plan_sha256'],reviewed['plan_sha256'])
        self.assertEqual(reviewed['plan']['schema_version'],3)
        job=reviewed['plan']['companions'][0]
        self.assertEqual(job['templates'][0]['arguments']['query'],'locks')
        self.assertEqual(headless['journal_sources'][0]['base_id'],'b')
        self.assertFalse(self.native.exists())
        with self.assertRaises(InputError):
            observation_monitor.preview(self.state,dict(request,journal_sources=[dict(source_id='journal',base_id='a')]))
        with self.assertRaises(InputError):
            self._mcp(dict(action='save_settings',settings=self.save))

    def test_interrupted_sequence_and_done_replay_use_same_bound_captures(self):
        plan=observation_monitor.preview(self.state,self._request())['plan']
        directory=self.root/fs.digest(plan)
        statements=(True,False,True,True)
        def receipt(_,job,number,sequence):
            return dict(round=number,sequence=sequence,finished_at=(self.start+timedelta(seconds=number+1)).isoformat())
        def verify(_,selected,run_id,job,item):
            value=statements[item['round']-1]
            captured=self.start+timedelta(seconds=item['round'])
            result=dict(status='observed',operation='blockers',database='sample',
                        metadata=dict(captured_at_utc=captured.isoformat()),visibility='server_state_permission_reported',
                        rows=[dict(session_id=12,waiting_tasks=1)] if value else [],
                        started_at=captured.isoformat(),finished_at=item['finished_at'])
            return dict(artifact_id=str(item['round'])),dict(kind='sqlserver',result=result)
        decisions = []
        with patch.object(observation_signals.captures,'read_capture',side_effect=receipt), \
             patch.object(observation_signals.captures,'verified_capture',side_effect=verify):
            for _ in range(3):
                row,trigger=observation_signals.check(self.state,directory,plan,decisions)
                self.assertIsNone(trigger)
                decisions.append(row)
            decisions=json.loads(json.dumps(decisions))
            row,trigger=observation_signals.check(self.state,directory,plan,decisions)
            decisions.append(row)
            observation_signals.verify(self.state,directory,plan,decisions,trigger)
            with self.assertRaises(InputError):
                observation_signals.verify(self.state,directory,plan,decisions,dict(trigger,minimum=99))
        self.assertEqual([row['round'] for row in trigger['samples']],[3,4])
        self.assertEqual(decisions[1]['status'],'below_threshold')

    def test_scope_and_visibility_are_not_negative_evidence(self):
        bounds=(self.start,self.end)
        result=dict(status='observed',operation='blockers',database='sample',
                    started_at=self.start.isoformat(),finished_at=self.end.isoformat(),
                    metadata=dict(captured_at_utc=self.start.isoformat()),rows=[],visibility='permission_limited_or_unknown')
        template=dict(arguments=dict(database='sample',query='blockers'))
        rule=dict(minimum=1)
        evaluate=lambda value:observation_signals._sql(dict(kind='sqlserver',result=value),rule,template,bounds)
        self.assertEqual(evaluate(result)['status'],'visibility_unknown')
        self.assertEqual(evaluate(dict(result,database='different'))['status'],'database_scope_unverified')
        self.assertEqual(evaluate(dict(result,status='unavailable',reason='permission_denied'))['status'],'access_denied')
        self.assertEqual(evaluate(dict(result,rows_may_be_truncated=True))['status'],'truncated_selection')

    def test_known_metric_zero_is_measured_and_journal_keeps_its_own_base(self):
        capture=dict(schema_version=1,profile='os-metrics-v1',status='completed',
                     plan=os_probe.plan(2,1,32768),observed_hostname='fixture-node',samples=[])
        for i,value in enumerate((None,0,0)):
            sample=dict(metric='disk.avg_queue',instance='disk0',value=value,unit='requests',
                        status='warmup' if value is None else 'known')
            capture['samples'].append(dict(elapsed_seconds=i,timestamp=(self.start+timedelta(seconds=i)).isoformat(),
                                           metrics=[sample]))
        report=artifacts.save_artifact(self.state,'os_metrics',{},[('os-metrics.json',json.dumps(capture).encode())],
                                       os_probe.summarize(capture))
        hit=observation_signals._os(self.state,report,dict(metric='disk.avg_queue',instance='disk0',
                    unit='requests',minimum=0),(self.start,self.end))
        self.assertEqual((hit['status'],hit['value'],hit['sample']),('at_or_above_threshold',0,1))
        plan=observation_monitor.preview(self.state,self._request())['plan']
        self.native.write_bytes(b'2026-11-30T12:00:04.000000-100,CALL,1'+b'\n')
        progress=observation_runner._initial()
        updated=dict(progress)
        journal, match=observation_runner._journal_step(plan,progress,updated,[],plan['journal_sources'][0],0)
        self.assertIsNone(match)
        self.assertIsNone(updated['source_state'])
        self.assertEqual(journal['source']['base_id'],'b')
        self.assertEqual(journal['records'][0]['event'],'CALL')
        self.assertGreater(updated['charged_bytes'],0)
