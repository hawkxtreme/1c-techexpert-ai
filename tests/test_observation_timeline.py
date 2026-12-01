from datetime import datetime
import json
import os
from pathlib import Path
import tempfile
import unittest

from src.techexpert import (artifacts, investigations, observation_capture, observation_monitor,
                           observation_runner, observation_timeline, operation_state as fs,
                           os_process, os_probe, profiles, reader_scope, sqlserver_queries)
from src.techexpert.inputs import InputError


class TimelineTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.state = self.home / 'state'
        native = self.home / 'events.log'
        settings = {'engine':'sqlserver','databases':{'ib':'testdb'},'port':1433}
        profile = profiles.save_profile(self.state,dict(schema_version=1,name='Fixture',
            bases=[dict(id='ib',name='One',mode='server',connection='Srvr=fixture;Ref=one')],
            sources=[dict(id='tj',type='tj',path=str(native),host='',base_ids=['ib'],
                         settings=dict(platform_version='8.3.27.1989',utc_offset='+03:00',timestamp_format='iso')),
                     dict(id='sql',type='sql',path='',host='fixture-db',base_ids=['ib'],settings=settings),
                     dict(id='node',type='os',path='',host='',base_ids=['ib'],settings={})]))
        self.profile_revision = profile['revision']
        case=investigations.create(self.state,dict(task='Проверка < карточки'))
        self.case_id=case['investigation_id']
        window=dict(start='2026-11-30T10:00:00+03:00',end='2026-11-30T10:00:30+03:00')
        saved=dict(window,operations=['Открытие карточки'],sources=['tj','sql','node'],metrics=[],
                   duration_seconds=30,max_bytes=16384,responsible='Оператор',rollback='Остановить',
                   verification='Сверить хронологию',status='proposed')
        case=investigations.revise(self.state,self.case_id,dict(observation_plan=saved),expected_revision=1)
        request=dict(investigation_id=self.case_id,expected_revision=case['revision'],
            trigger=dict(source_id='tj',base_id='ib',event='EXCP'),before_seconds=2,after_seconds=3,step_seconds=1)
        plan=observation_monitor.preview(self.state,request)['plan']
        self.run_id=fs.digest(plan)
        run=fs.private(observation_runner.folder(self.state,self.run_id))
        fs.private(run/'journal')
        fs.write(run/'plan.json',plan)
        native.write_bytes(b'2026-11-30T10:00:05.000000-100,EXCP,1'+bytes([10]))
        cursor,sample=observation_capture.sample(plan,dict(path=plan['path'],reader=plan['reader']),None,plan['max_bytes'])
        sample.update(source_member=native.name,epoch=1)
        event=dict(page=1,**{key:sample['records'][0][key] for key in
                   ('timestamp','timestamp_utc','event','byte_start','byte_end','record_sha256')})
        observation_runner._commit(run,(None,None),
            dict(observation_runner._initial(),stage='completed',trigger=event,charged_bytes=sample['charged_bytes'],
                 cursor=cursor),sample=sample)
        self.records=[]
        self.native=native

    def _sql(self, operation, rows, state='observed', reason=None):
        values=dict(operation=operation,status=state,rows=rows,database='testdb',
                    metadata=dict(captured_at_utc='2026-11-30T07:00:05.250000Z') if state=='observed' else None,
                    visibility='server_state_permission_reported' if state=='observed' else 'permission_limited_or_unknown',
                    started_at='2026-11-30T07:00:05+00:00',finished_at='2026-11-30T07:00:06+00:00',
                    reason=reason)
        artifact=artifacts.save_artifact(self.state,'sqlserver',{},[('scope.json',json.dumps(values).encode())],values)
        self.records.append(('sql',artifact))

    def _os(self):
        timeline=dict(schema_version=1,profile='os-metrics-v1',node='fixture-node',observed_hostname='fixture-node',
                      status='completed',plan=os_probe.plan(2,1,32768),samples=[])
        for i in range(3):
            cpu=dict(status='observed',pid=78,lifetime='fixed-lifetime',total_cpu_ns=i*500000000,
                     process_started_at='2026-11-30T06:55:00+00:00',start_basis='windows_get_process_times')
            if i==2:
                cpu['lifetime']='different-process'
            metrics=[dict(metric='disk.read_bytes_rate',instance='D:',unit='B/s',value=0,status='known'),
                     dict(metric='disk.queue',instance='D:',unit='requests',value=None,status='access_denied')]
            timeline['samples'].append(dict(timestamp=f'2026-11-30T07:00:0{4+i}+00:00',
                                           elapsed_seconds=i,metrics=metrics,process_cpu=cpu))
        payload=json.dumps(timeline).encode('utf-8')
        artifact=artifacts.save_artifact(self.state,'os_metrics',{},[('os-metrics.json',payload)],os_probe.summarize(timeline))
        self.records.append(('node',artifact))

    def _attach(self):
        links=[dict(id=f'A-{index}',kind='artifact',target_id=report['artifact_id'])
               for index,(_,report) in enumerate(self.records,1)]
        bindings=[dict(id=f'S-{index}',attachment=f'A-{index}',profile_revision=self.profile_revision,
                       profile_source_id=source,base_id='ib')
                  for index,(source,report) in enumerate(self.records,1)]
        return investigations.revise(self.state,self.case_id,dict(attachments=links,source_bindings=bindings),expected_revision=2)

    def test_scoped_chart_thresholds_are_detected_by_update_inspection(self):
        from src.techexpert import update_state

        doc = investigations.read_for_display(self.state, self.case_id)
        rules = [dict(source_id='sql', base_id='ib', metric='sql_wait_seconds', limit=5)]
        plan = dict(doc['observation_plan'], chart_thresholds=rules)
        investigations.revise(self.state, self.case_id, dict(observation_plan=plan), expected_revision=doc['revision'])
        inspection = update_state.inspect_state(self.state)
        self.assertIn(5, inspection['schemata']['investigation-progress'])

    def test_independent_timed_sources_and_portable_chronology(self):
        self._sql('waits',[dict(session_id=45,blocking_session_id=47,wait_duration_ms=0,wait_type='LCK_M_S')])
        self._sql('blockers',[dict(session_id=47,waiting_tasks=1,login_time='2026-11-30T09:12:00')])
        self._sql('waits',None,state='unavailable',reason='permission_denied')
        self._os()
        revision=self._attach()['revision']
        self.native.unlink()
        chart=observation_timeline.build(self.state,self.run_id,revision=revision)
        self.assertEqual(chart['clock_alignment'],'not_verified')
        self.assertEqual(chart['source_binding_revision'],3)
        groups={lane['kind']:lane['points'] for lane in chart['series']}
        self.assertEqual(groups['journal'][0]['reported_at'],'2026-11-30T10:00:05.000000+03:00')
        self.assertEqual(groups['sql_wait'][0]['rows'][0]['wait_duration_ms'],0)
        self.assertIn('access_denied', {entry['status'] for entry in groups['sql_wait']})
        self.assertEqual(groups['sql_block'][0]['rows'][0]['session_id'],47)
        cpu=groups['process_cpu']
        self.assertEqual((cpu[0]['node'],cpu[0]['pid'],cpu[0]['value'],cpu[0]['unit'] ),
                         ('fixture-node',78,.5,'cpu_s'))
        self.assertIsNone(cpu[1]['value'])
        self.assertEqual(cpu[0]['interval_seconds'],1)
        disk=groups['disk'][0]['metrics']
        self.assertEqual((disk[0]['value'],disk[1]['value'],disk[1]['status']),(0,None,'access_denied'))
        with self.assertRaises(InputError):
            observation_timeline.build(self.state,self.run_id,revision=revision,attachments=['A-88'])
        file=self.home/'timeline.html'
        receipt=observation_timeline.write_html(chart,file)
        self.assertTrue(file.is_file())
        self.assertEqual(receipt['status'],'written')
        self.assertNotIn('Проверка < карточки',file.read_text(encoding='utf-8'))

    def test_companion_plan_keeps_trigger_and_sql_schedule_independent(self):
        initial = observation_runner._saved_plan(observation_runner.folder(self.state,self.run_id))
        request = dict(initial['request'],companions=[
            dict(source_id='sql',base_id='ib',rounds=2,step_seconds=3)
        ])
        preview = observation_monitor.preview(self.state,request)
        compiled=preview['plan']['companions'][0]
        self.assertEqual([(item['operation'],item['arguments']['query']) for item in compiled['templates']],
                         [('sqlserver.observe','waits'),('sqlserver.observe','blockers')])
        self.assertEqual((compiled['base_id'],compiled['rounds'],compiled['step_seconds']),('ib',2,3))
        self.assertNotEqual(preview['plan_sha256'],self.run_id)
        self.assertEqual(preview['plan']['request']['trigger'],initial['request']['trigger'])
        self.assertFalse(preview['connected'])
        wrong=[dict(source_id='sql',base_id='other',rounds=2,step_seconds=3)]
        with self.assertRaises(InputError):
            observation_monitor.preview(self.state,dict(request,companions=wrong))
        unapproved=[dict(source_id='node',base_id='ib',rounds=1,step_seconds=5,
                         duration_seconds=3,approval_sha256='a'*64)]
        with self.assertRaises(InputError):
            observation_monitor.preview(self.state,dict(request,companions=unapproved))

    @unittest.skipUnless(os.name=='nt' or Path('/proc/self/stat').is_file(),'requires local process accounting')
    def test_cpu_counter_belongs_to_current_process_lifetime(self):
        domain=reader_scope.observe()
        if domain['status']!='observed':
            self.skipTest('local reader domain unavailable')
        target=os_process.select(dict(pid=os.getpid()),domain,None)
        sample=os_process.sampler(target)()
        cpu=sample['cpu']
        self.assertEqual((cpu['status'],cpu['pid'],cpu['lifetime']),('observed',os.getpid(),target['lifetime']))
        self.assertIsNotNone(datetime.fromisoformat(cpu['process_started_at']).utcoffset())
        self.assertGreaterEqual(cpu['total_cpu_ns'],0)

    def test_blocking_read_is_bound_to_current_database_scope(self):
        self.assertIn('blockers',sqlserver_queries.OPERATIONS)
        sql=sqlserver_queries.script('blockers')
        self.assertIn('w.blocking_session_id>0',sql)
        self.assertIn('r.database_id=DB_ID()',sql)
        self.assertIn('GROUP BY w.blocking_session_id,s.login_time',sql)


class ThresholdProjectionTests(unittest.TestCase):
    def test_scoped_thresholds_classify_measurements_without_guessing_from_partial_data(self):
        def sample(**fields):
            return dict(dict(evidence=dict(profile_source_id='db', base_id='one'), scope_verified=True, engine='sqlserver'), **fields)

        def rule(metric, limit, instance=None, source='db'):
            return dict(source_id=source, base_id='one', metric=metric, limit=limit,
                        **({'instance': instance} if instance else {}))

        waits = [
            sample(status='observed', visibility_known=True, rows=[dict(wait_duration_ms=12000)]),
            sample(status='observed', visibility_known=True, rows=[dict(wait_duration_ms=2500)]),
            sample(status='observed', visibility_known=False, rows=[dict(wait_duration_ms=12000)], truncated=True),
            sample(status='observed', visibility_known=True, rows=[dict(wait_duration_ms=2500)], truncated=True),
            sample(status='access_denied', rows=[]),
            sample(status='observed', visibility_known=True, scope_verified=False, rows=[dict(wait_duration_ms=12000)]),
            sample(status='visible_empty', visibility_known=True, scope_verified=False, engine='postgresql', rows=[]),
            dict(sample(status='observed', visibility_known=True, rows=[dict(wait_duration_ms=12000)]),
                 evidence=dict(profile_source_id='db', base_id='other')),
        ]
        cpu = [sample(value=1.5, interval_seconds=2)]
        disk = [sample(metrics=[dict(metric='disk.avg_queue', unit='requests', device='D:', value=4.2, status='known'),
                                dict(metric='disk.queue', unit='requests', device='E:', value=7, status='unavailable'),
                                dict(metric='disk.avg_queue', unit='requests', device='D:', instance=None, value=8, status='known')])]
        rows = dict(sql_wait=waits, sql_block=[], process_cpu=cpu, disk=disk)
        observation_timeline._annotate_thresholds(rows, [
            rule('sql_wait_seconds', 5), rule('process_cpu_cores', 1),
            rule('disk_queue_requests', 2, 'D:'), rule('disk_queue_requests', 2, 'E:'),
        ])
        projected = rows['sql_wait_duration']
        self.assertEqual([row.get('assessment', {}).get('state') for row in projected],
                         ['above', 'within', 'above', 'unverified', 'missing', 'unverified'])
        self.assertEqual(projected[0]['value'], 12)
        self.assertTrue(projected[2]['assessment']['lower_bound_only'])
        self.assertNotIn('assessment', waits[0])
        self.assertEqual(cpu[0]['plot_value'], .75)
        self.assertEqual(cpu[0]['assessment']['state'], 'within')
        self.assertEqual([item.get('assessment', {}).get('state') for item in disk[0]['metrics']], ['above', 'missing', None])

    def test_plan_thresholds_require_the_matching_saved_source_and_base(self):
        from src.techexpert import observation_settings

        profile = dict(schema_version=1, name='Test',
            bases=[dict(id='ib', name='Test', mode='server', connection='Srvr=lab;Ref=test')],
            sources=[dict(id='sql', type='sql', host='lab', path='', base_ids=['ib'],
                settings=dict(engine='sqlserver', port=1433, databases={'ib': 'test'}))])
        rule = dict(metric='sql_wait_seconds', source_id='sql', base_id='ib', limit=5)
        observation_settings.validate_plan_options(dict(sources=['sql'], chart_thresholds=[rule]), profile)
        for thresholds in ([dict(rule, base_id='other')], [rule, rule], [dict(rule, limit=float('inf'))],
                           [dict(rule, metric='disk_queue_requests', instance='D:')], [dict(rule, source_id=' sql ')]):
            with self.subTest(thresholds=thresholds), self.assertRaises(InputError):
                observation_settings.validate_plan_options(dict(sources=['sql'], chart_thresholds=thresholds), profile)
