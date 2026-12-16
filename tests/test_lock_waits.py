"""SC-01. A sampled owner is narrower evidence than the measured wait."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from src.techexpert import (context_disclosure, context_policy, investigations, lock_waits,
                           profiles, storage, update_state)
from src.techexpert.analysis import analyze_events
from test_sc01 import event, records, SCOPE


def pair():
    keys = dict(wait_id='private-wait-1', lock_id='private-key-1', waiter_session=970013,
                waiter_started_at='2026-11-15T08:50:00+03:00')
    wait = event('wait', '2026-11-15T09:05:00+03:00', end='2026-11-15T09:07:00+03:00',
                 reason='lock', **keys)
    sample = event('lock_owner', '2026-11-15T06:06:00Z', owner_session=876543,
                   owner_started_at='2026-11-15T09:00:00+03:00', **keys)
    return wait, sample


class LockLinkTests(unittest.TestCase):
    def check(self, rows, status, seconds=120):
        result = analyze_events(records()+rows, SCOPE)
        self.assertEqual(result['cause_state'], 'insufficient_data')
        self.assertEqual(result['wait_seconds'], seconds)
        row = result['lock_waits']['records'][0]
        self.assertEqual(row['seconds'], seconds)
        self.assertEqual(row['status'], status)
        if status != 'reported_owner':
            self.assertIsNone(row['sample'])
        return row

    def test_scoped_sample_and_two_distinct_citations(self):
        wait, sample = pair()
        row = self.check([wait, sample], 'reported_owner')
        self.assertEqual(row['sample']['owner_session'], 876543)
        self.assertEqual(row['sample']['sampled_at'], '2026-11-15T06:06:00+00:00')
        self.assertEqual([row['evidence'],row['sample']['evidence']], ['event-4','event-5'])

    def test_missing_identity_does_not_remove_wait(self):
        for side in range(2):
            for key in ('wait_id','lock_id','waiter_session','waiter_started_at'):
                rows = list(pair())
                del rows[side][key]
                with self.subTest(side=side, key=key):
                    state = 'no_owner_sample' if side == 1 and key == 'wait_id' else 'missing_key'
                    self.check(rows, state)
        wait, sample = pair()
        self.check([wait], 'no_owner_sample')
        for field in SCOPE:
            other = dict(sample, scope={**SCOPE, field:'elsewhere'})
            self.check([wait, other], 'no_owner_sample')

    def test_conflicts_owner_lifetime_boundaries_and_partial_data(self):
        wait, sample = pair()
        self.check([wait, sample, dict(sample, owner_session=44)], 'ambiguous')
        self.check([wait, sample, wait], 'ambiguous')
        self.check([wait, dict(sample, lock_id='other')], 'ambiguous')
        self.check([wait, dict(sample, waiter_started_at='2026-11-15T08:51:00+03:00')], 'ambiguous')
        self.check([wait, dict(sample, owner_started_at='2026-11-15T09:06:01+03:00')], 'invalid_owner')
        self.check([wait, dict(sample, timestamp=wait['end'])], 'outside_wait')
        self.check([wait, dict(sample, timestamp=wait['timestamp'])], 'reported_owner')
        for value in (True, 0, -1, 2**31, 'private', [], 970013):
            self.check([wait, dict(sample, owner_session=value)], 'invalid_owner')
        self.check([wait, sample, dict(sample, timestamp='bad')], 'incomplete_input')
        self.check([dict(wait, timestamp='2026-11-15T09:03:00+03:00'),
                    dict(sample, timestamp='2026-11-15T09:03:59+03:00')], 'outside_wait', seconds=180)

    def test_duration_and_count_are_not_an_owner_or_a_deadlock(self):
        wait, sample = pair()
        self.assertNotIn('lock_waits', analyze_events(records()+[dict(wait,reason='io'),sample], SCOPE))
        self.assertNotIn('lock_waits', analyze_events(records()+[event('TLOCK',wait['timestamp'])], SCOPE))
        rows = [dict(wait,wait_id=str(i)) for i in range(lock_waits.MAX_DETAILS+5)]
        result = analyze_events(records()+rows, SCOPE)
        self.assertEqual(result['wait_seconds'], 120)
        self.assertEqual(result['lock_waits']['omitted'], 5)
        self.assertEqual(len(result['lock_waits']['records']), lock_waits.MAX_DETAILS)


class SavedLockTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.state = self.home/'state'
        self.file = self.home/'private-log.jsonl'
        profiles.save_profile(self.state, dict(schema_version=1,name='Synthetic',sources=[],
            bases=[dict(id='ib',name='Synthetic',mode='unknown',connection='')]))

    def save(self, rows, other=None, bad_line=None):
        def store(path, items):
            path.write_text(''.join(json.dumps(r)+'\n' for r in items), encoding='utf8')
            return dict(path=path.name,format='normalized-events-v1')

        sources = [store(self.file, records()+rows)]
        if bad_line:
            with self.file.open('a', encoding='utf8') as f:
                f.write(bad_line+'\n')
        if other:
            sources.append(store(self.home/'other.jsonl',other))
        manifest = self.home/'manifest.json'
        manifest.write_text(json.dumps(dict(schema=1,scenario='SC-01',origin='synthetic',
                                            selection=SCOPE,sources=sources)),encoding='utf8')
        return storage.investigate(manifest,self.state)

    def attach(self, report):
        case = investigations.create(self.state,dict(task='SC-01 synthetic'))
        key = case['investigation_id']
        investigations.revise(self.state,key,dict(attachments=[
            dict(id='A-1',kind='case',target_id=report['case_id'])]),expected_revision=1)
        return dict(investigation_id=key, revision=2, attachment='A-1',kind=lock_waits.VIEW)

    def allow(self, req, categories):
        key = req['investigation_id']
        plan = context_policy.plan(self.state,key,2,categories,4096)
        context_policy.save(self.state,key,2,categories,4096,plan['plan_sha256'])

    def test_duplicate_fields_and_separate_sources_do_not_imply_a_match(self):
        wait,sample = pair()
        first = self.save([wait], [dict(sample,evidence={'source':'s1'})])
        self.assertEqual(first['lock_waits']['records'][0]['status'], 'no_owner_sample')
        second = self.save([wait,sample],bad_line='{"kind":"lock_owner","kind":"other"}')
        self.assertEqual(second['lock_waits']['records'][0]['status'], 'incomplete_input')
        self.assertEqual(second['wait_seconds'],120)
        self.assertIn('invalid_record',[x['code'] for x in second['limitations']])

    def test_policy_paging_aliases_snapshot_integrity_and_revocation(self):
        rows = []
        for i in range(20):
            rows.extend(dict(r,wait_id=f'private-{i}') for r in pair())
        report = self.save(rows)
        req = self.attach(report)
        self.file.unlink()
        self.allow(req,['case'])
        self.assertEqual(context_disclosure.read(self.state,req)['stop_reason'],'context_category_not_allowed')
        self.allow(req,['case',lock_waits.CATEGORY])
        self.assertIn(lock_waits.READER_CAPABILITY,
                      update_state.inspect_state(self.state)['schemata']['context-disclosure'])
        reply = context_disclosure.read(self.state,req)
        self.assertEqual(reply['status'],'succeeded',reply)
        self.assertTrue(reply['truncated'])
        self.assertLessEqual(reply['disclosure']['payload_bytes'],4096)
        text = json.dumps(reply)
        for label in ('private-', '"owner_session"', '"waiter_session"', 'demo-ib'):
            self.assertNotIn(label,text)
        data = reply['data']
        first = data['records'][0]
        self.assertEqual([first['wait'], first['owner_evidence']], ['s1:4','s1:5'])
        self.assertNotEqual(first['waiter'], first['owner'])
        self.assertEqual(first['owner'], data['records'][1]['owner'])
        self.assertEqual(data['next_offset'],len(data['records']))
        page = context_disclosure.read(self.state,dict(req,offset=data['next_offset'],limit=1))
        self.assertEqual(page['data']['records'][0]['wait'], 's1:'+str(4+2*data['next_offset']))
        second = self.attach(report)
        self.allow(second,['case',lock_waits.CATEGORY])
        self.assertNotEqual(first['owner'], context_disclosure.read(self.state,second)['data']['records'][0]['owner'])
        self.allow(req,['case'])
        self.assertEqual(context_disclosure.read(self.state,req)['stop_reason'],'context_category_not_allowed')
        self.allow(req,['case',lock_waits.CATEGORY])
        storage.case_source_path(self.state,report['case_id'],'s1').write_bytes(b'changed test snapshot')
        self.assertEqual(context_disclosure.read(self.state,req)['stop_reason'],'context_evidence_unavailable')

    def test_same_protected_observation_in_cli_mcp_and_code_mode(self):
        import test_mcp

        req = self.attach(self.save(list(pair())))
        self.allow(req, [lock_waits.CATEGORY])
        iid = req['investigation_id']
        root = Path(__file__).resolve().parents[1]
        run = subprocess.run([sys.executable, '-X', 'utf8', str(root/'techexpert.py'),
            '--state-dir', str(self.state), 'context-read', iid, lock_waits.VIEW,
            '--revision', '2', '--attachment', 'A-1'], capture_output=True, encoding='utf8', timeout=35)
        self.assertEqual(run.returncode, 0, run.stderr)
        cli = json.loads(run.stdout)
        self.assertEqual(cli['data']['records'][0]['status'], 'reported_owner')
        self.assertIn(lock_waits.LIMITATION, cli['limitations'])
        client = test_mcp.MCPTests()
        client.folder, client.state = self.home, self.state
        self.addCleanup(client.doCleanups)
        child, replies = client.start(profile='context')
        client.send(child,'tools/call',dict(name='techexpert_context_read',arguments=req))
        direct = client.receive(replies)['result']['structuredContent']
        self.assertEqual(direct['data'],cli['data'])
        view = dict(kind=lock_waits.VIEW,attachment='A-1')
        args = dict(operation_key='check-owner',executor_id='test',
                    context=dict(investigation_id=iid, expected_revision=2),
                    arguments=dict(program='return api("context.read", selection)["data"]',
                                   scope=dict(views=[view]),bindings=dict(selection=view)))
        for number in (2,3):
            client.send(child,'tools/call',dict(name='techexpert_code_context',arguments=args),identifier=number)
            result = client.receive(replies,number,timeout=45)['result']['structuredContent']
            self.assertEqual(result['status'],'succeeded',result)
            self.assertEqual(result['data']['value'],cli['data'])
            self.assertIn(lock_waits.LIMITATION, result['limitations'])
        self.assertIn(lock_waits.READER_CAPABILITY, update_state.inspect_state(self.state)['schemata']['context-program'])
