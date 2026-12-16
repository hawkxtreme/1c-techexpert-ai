"""Windows endpoint ownership and the finite Testpilot subprocess contract."""
import importlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from hashlib import sha256

from src.techexpert.inputs import InputError
from src.techexpert.processes import CommandStopped
from test_client_episode import document


ROW_NAVIGATION=dict(current_row=dict(list_form='Справочник.Products.Форма.List',table='Products',
                                     column='ProductName'),ready_form='Справочник.Products.Форма.Item')


class CatalogueClient:
    connection_id='example'
    list_key='MainFrame[1].ManagedForm[1]'
    table_key=list_key+'.Table[1]'

    def __init__(self,*,visible=True,duplicate=False,group=False,cell_changed=False):
        self.visible,self.duplicate,self.group,self.cell_changed=visible,duplicate,group,cell_changed
        self.calls=[]
        self.opened=False
        self.cell_reads=0

    def call(self,action,**params):
        name=action
        self.calls.append(name)
        reply=dict(ok=True,connection_id=self.connection_id)
        if name=='connect':
            if params['version']!='8.3.27.2074':
                raise AssertionError('Requested build must follow the approved profile')
        elif name=='get_active_window':
            reply.update(key='MainFrame[1]',platform_version='8.3.27.2074',title='private display text')
        elif name=='get_child_objects':
            key=self.list_key if not self.opened else 'MainFrame[1].ManagedForm[2]'
            form=ROW_NAVIGATION['ready_form'] if self.opened else ROW_NAVIGATION['current_row']['list_form']
            reply['children']=[dict(key=key,form_name=form,title='private display text')]
        elif name=='get_performance':
            reply.update(cleared=False,indicators={'Вызовы':len(self.calls)})
        elif name=='find_objects':
            if params['root_key']!=self.list_key or params['name']!='Products':
                raise AssertionError('Finder must be limited to the approved form and table')
            table=dict(name='Products',key=self.table_key,handle='123abc',**{'class':'Table'})
            reply.update(objects=[table,dict(table)] if self.duplicate else [table],has_more=False)
        elif name=='is_visible':
            reply.update(visible=self.visible)
        elif name=='can_be_expanded':
            reply.update(can_expand=self.group)
        elif name=='get_cell_text':
            if params['column']!='ProductName':
                raise AssertionError('Worker must use only the selected column')
            self.cell_reads+=1
            reply['text']='different text' if self.cell_changed and self.cell_reads>1 else 'private display text'
        elif name=='choose_row':
            if params['key']!=self.table_key or params['handle']!='123abc':
                raise AssertionError('Command must address the resolved form table')
            self.opened=True
        else:
            raise AssertionError(f'Unexpected action {name}')
        return reply



SEARCH_NAVIGATION=dict(ready_form=ROW_NAVIGATION['current_row']['list_form'],
    advanced_search=dict(table='Products',column='ProductName',command='ProductsAdvancedFind',
                         field='Наименование',mode='prefix',current_prefix=7))


class SearchClient(CatalogueClient):
    window='MainFrame[1]'
    modal='SecondaryFrame[2]'
    find_key=CatalogueClient.list_key+'.Button[Find]'
    controls={'FieldSelector':('EditField','InputField'),'Pattern':('EditField','InputField'),
              'CompareType':('EditField','RadioButtonField'),'Find':('Button','CommandBarButton')}

    def __init__(self,*,wrong_mode=False,matching_result=True,group=False):
        super().__init__(group=group)
        self.wrong_mode=wrong_mode
        self.matching_result=matching_result
        self.dialog_open=False
        self.submissions=0
        self.fields={'FieldSelector':'Наименование','CompareType':'По точному совпадению','Pattern':''}

    def call(self,action,**params):
        if action=='get_active_window' and self.dialog_open:
            return dict(ok=True,connection_id=self.connection_id,key=self.modal,title='Найти')
        if action=='find_objects' and params.get('root_key')==self.modal:
            elements=[dict(name=name,key=self.modal+'.'+name,handle=name, type=kind,**{'class':cls})
                      for name,(cls,kind) in self.controls.items()]
            return dict(ok=True,connection_id=self.connection_id,objects=elements,has_more=False)
        if action=='find_objects' and params.get('name')=='ProductsAdvancedFind':
            assert params['root_key']==CatalogueClient.list_key
            element=dict(name='ProductsAdvancedFind',title='Расширенный поиск',key=self.find_key,
                         handle='find-control',type='CommandBarButton',**{'class':'Button'})
            return dict(ok=True,connection_id=self.connection_id,objects=[element],has_more=False)
        if action=='get_text':
            return dict(ok=True,connection_id=self.connection_id,text=self.fields[params['handle']])
        if action=='select_option':
            assert params['handle']=='CompareType' and self.dialog_open
            if not self.wrong_mode:
                self.fields['CompareType']=params['value']
        elif action=='input_text':
            assert params['handle']=='Pattern' and params['finish'] is True and self.dialog_open
            self.fields['Pattern']=params['text']
        elif action=='click':
            if params['key']==self.find_key:
                assert not self.dialog_open and params['handle']=='find-control'
                self.dialog_open=True
            else:
                assert params['key']==self.modal+'.Find' and self.dialog_open
                self.submissions+=1
                self.dialog_open=False
        elif action=='close_window':
            assert params['key']==self.modal and self.dialog_open and not self.submissions
            self.dialog_open=False
        elif action=='goto_first_row':
            assert params['key']==self.table_key and self.submissions
        elif action=='get_cell_text' and self.submissions and not self.matching_result:
            return dict(ok=True,connection_id=self.connection_id,text='different resulting row')
        else:
            return super().call(action,**params)
        self.calls.append(action)
        return dict(ok=True,connection_id=self.connection_id)


LIST_CELL=dict(list_form='Документ.Sales.Форма.ФормаСписка',table='Orders',row_column='Number',
               row_sha256=sha256(b'Test row 001').hexdigest(),value_column='Comment',
               expected_value_sha256=sha256(b'').hexdigest())


class PassiveListClient:
    connection_id='sample'
    list_window='MainFrame[1]'
    editor_window='MainFrame[2]'
    list_key=list_window+'.ManagedForm[1]'
    editor_key=editor_window+'.ManagedForm[1]'
    table_key=list_key+'.Table[1]'

    def __init__(self,row_changed=False,duplicate=False,active_changed=False):
        self.row_changed=row_changed
        self.duplicate=duplicate
        self.active_changed=active_changed
        self.calls=[]
        self.rows=0
        self.active_reads=0

    def call(self,action,**params):
        self.calls.append(action)
        reply=dict(ok=True,connection_id=self.connection_id)
        if action=='connect':
            if params['version']!='8.3.27.2074':
                raise AssertionError('The selected release must be used')
        elif action=='get_active_window':
            self.active_reads+=1
            key=self.list_window if self.active_changed and self.active_reads>1 else self.editor_window
            reply.update(key=key,title='private caption',platform_version='8.3.27.2074')
        elif action=='get_child_objects':
            if params.get('scope')=='application':
                reply.update(parent=None,children=[dict(key=key) for key in (self.list_window,self.editor_window)])
            elif params['key']==self.list_window:
                reply.update(parent=self.list_window,children=[
                    dict(key=self.list_key,form_name=LIST_CELL['list_form'],**{'class':'ManagedForm'})])
                if self.duplicate:
                    reply['children'].append(dict(reply['children'][0],key=self.list_window+'.ManagedForm[2]'))
            elif params['key']==self.editor_window:
                reply.update(parent=self.editor_window,children=[
                    dict(key=self.editor_key,form_name='Документ.Sales.Форма.ФормаДокумента',**{'class':'ManagedForm'})])
            else:
                raise AssertionError('Read outside the selected windows')
        elif action=='get_performance':
            reply.update(cleared=False,indicators={})
        elif action=='find_objects':
            if (params.get('root_key'),params.get('name'),params.get('limit'))!=(self.list_key,'Orders',2):
                raise AssertionError('Finder must stay inside the selected form and table')
            reply.update(objects=[dict(name='Orders',key=self.table_key,handle='cells',**{'class':'Table'})],has_more=False)
        elif action=='get_cell_text':
            if (params.get('key'),params.get('handle'))!=(self.table_key,'cells'):
                raise AssertionError('Read outside the selected table')
            if params['column']=='Number':
                self.rows+=1
                reply['text']='Different row' if self.row_changed and self.rows>1 else 'Test row 001'
            elif params['column']=='Comment':
                reply['text']=''
            else:
                raise AssertionError('Read outside the selected columns')
        else:
            raise AssertionError(f'Unexpected action {action}')
        return reply


class TestpilotCaptureTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.testpilot_capture'),'Bounded Testpilot capture is missing')
        self.api=importlib.import_module('src.techexpert.testpilot_capture')
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        path=Path(self.temp.name)
        self.state=path/'state'
        self.settings=dict(endpoint=dict(port=62353,pid=170,lifetime='134131874954012300'),
            python=str(path/'python.exe'),database_mode='file',
            navigation=dict(link='e1cib/list/Документ.Sales',ready_form='Документ.Sales.ФормаСписка'))

    def frame(self,stage='result',trace=None):
        if trace is None:
            trace=document()
            trace['action']['label']=self.settings['navigation']['link']
        return (json.dumps(dict(stage=stage,episode=trace),ensure_ascii=False)+'\n').encode('utf-8')

    def completed(self,trace=None):
        if trace is None:
            trace=document()
            trace['action']['label']=self.settings['navigation']['link']
        pending=document()
        pending['action'].update(label=trace['action']['label'],status='outcome_unknown',ready=None,returned_ns=None)
        pending['after']=None
        return self.frame('pending',pending)+self.frame(trace=trace)

    def test_normalization_refuses_network_targets_and_arbitrary_actions(self):
        for update in (
            dict(endpoint=dict(self.settings['endpoint'],port=True)),
            dict(endpoint=dict(self.settings['endpoint'],host='remote.invalid')),
            dict(endpoint=dict(self.settings['endpoint'],lifetime='')),
            dict(python='relative.exe'),
            dict(navigation=dict(link='https://example.invalid/',ready_form='OtherForm')),
            dict(navigation=dict(link='e1cib/data/Документ.Sales',ready_form='Документ.Sales.ФормаСписка')),
            dict(navigation=dict(link='e1cib/list/Документ.Sales',ready_form='Документ.Other.ФормаСписка')),
        ):
            with self.subTest(update=update),self.assertRaises(InputError):
                self.api.normalize(dict(self.settings,**update))

    def test_passive_list_read_keeps_background_row_and_captures_empty_expected_value(self):
        from src.techexpert import testpilot_worker as worker

        settings=dict(self.settings,platform_build='8.3.27.2074',list_cell=LIST_CELL)
        del settings['navigation']
        packet=document()
        packet.update(started_at=worker.stamp(),session=None,before=None,after=None,action=None)
        client=PassiveListClient()
        with patch.object(worker,'verify_connection'):
            cell=worker.attached(client,packet,settings)
        packet['finished_at']=worker.stamp()
        self.assertEqual(cell['status'],'observed')
        self.assertTrue(cell['background_list'])
        self.assertTrue(cell['value_matches'])
        self.assertEqual(client.calls.count('get_cell_text'),3)
        self.assertNotIn('is_visible',client.calls)
        self.assertIsNone(packet['before']['caption'])
        self.assertIsNone(packet['action'])
        frame=dict(stage='result',episode=packet,list_cell=cell)
        raw=(json.dumps(frame,ensure_ascii=False)+'\n').encode()
        with patch.object(self.api,'inspect_endpoint',return_value=settings['endpoint']),\
             patch.object(self.api,'run_bounded',return_value=(0,raw,b'')):
            saved=self.api.observe(self.state,**settings)
        self.assertEqual(saved['result']['list_cell']['profile'],'testpilot-list-cell-v1')
        self.assertTrue(saved['result']['list_cell']['value_matches'])
        self.assertFalse(saved['result']['action_may_have_run'])
        self.assertIsNone(saved['result']['durations_seconds']['refresh'])
        self.assertNotIn('private caption',str(saved))
        self.assertNotIn('Test row 001',str(saved))
        self.assertEqual([source['name'] for source in saved['sources']],['client-episode.json','list-cell.json'])
        for bad in (dict(cell,text='private value'),dict(cell,observed_at='2022-01-01T00:00:00Z'),
                    dict(cell,value_matches=1)):
            malformed=(json.dumps(dict(frame,list_cell=bad))+'\n').encode()
            with self.subTest(bad=bad),self.assertRaises(InputError):
                self.api._matched_frame(malformed,completed=True,settings=settings)

    def test_protected_list_views_compare_the_same_cell_and_verify_saved_evidence(self):
        from src.techexpert import (artifacts, context_client_list, context_disclosure, context_policy,
                                   investigations, kernel, testpilot_worker, update_state)

        settings = dict(self.settings, platform_build='8.3.27.2074')
        del settings['navigation']
        admitted = []
        different = sha256(b'different private value').hexdigest()
        for expected in (LIST_CELL['expected_value_sha256'], different):
            selected = dict(settings, list_cell=dict(LIST_CELL, expected_value_sha256=expected))
            packet = document()
            packet.update(started_at=testpilot_worker.stamp(), session=None, before=None, after=None, action=None)
            with patch.object(testpilot_worker, 'verify_connection'):
                cell = testpilot_worker.attached(PassiveListClient(), packet, selected)
            packet['finished_at'] = testpilot_worker.stamp()
            frame = dict(stage='result', episode=packet, list_cell=cell)
            raw = (json.dumps(frame, ensure_ascii=False)+'\n').encode()
            with (patch.object(self.api, 'inspect_endpoint', return_value=selected['endpoint']),
                  patch.object(self.api, 'run_bounded', return_value=(0, raw, b''))):
                admitted.append(self.api.observe(self.state, **selected))

        initial = investigations.create(self.state, dict(task='Проверить состояние ячейки динамического списка'))
        iid = initial['investigation_id']
        labels = ('A-before', 'A-after')
        saved = investigations.revise(self.state, iid, dict(attachments=[
            dict(id=label, kind='artifact', target_id=artifact['artifact_id'])
            for label, artifact in zip(labels, admitted, strict=True)]), expected_revision=1)
        revision = saved['revision']
        query = dict(investigation_id=iid, revision=revision, kind=context_client_list.VIEW, attachments=list(labels))
        self.assertEqual(context_disclosure.read_selection(self.state, query)['stop_reason'], 'context_policy_required')
        rule = (self.state, iid, revision, ['client'], 8192)
        plan = context_policy.plan(*rule)
        context_policy.save(*rule, plan['plan_sha256'])

        response = context_disclosure.read_selection(self.state, query)
        self.assertEqual(response['status'], 'succeeded', response)
        before, after = [item['data'] for item in response['data']['views']]
        for view in (before, after):
            self.assertEqual(view['profile'], self.api.LIST_CELL_PROFILE)
            self.assertTrue(view['background_list'])
            self.assertEqual(view['status'], 'observed')
            self.assertEqual(view['evidence']['source'], 's2')
            self.assertGreater(view['evidence']['byte_end'], 0)
        self.assertEqual(before['evidence']['sha256'], admitted[0]['sources'][1]['sha256'])
        self.assertEqual(before['client_instance'], after['client_instance'])
        self.assertEqual(before['selected_cell'], after['selected_cell'])
        self.assertNotEqual(before['expected_state'], after['expected_state'])
        self.assertTrue(before['value_matches'])
        self.assertFalse(after['value_matches'])
        public = json.dumps(response, ensure_ascii=False)
        for private in (LIST_CELL['row_sha256'], LIST_CELL['expected_value_sha256'], different,
                        LIST_CELL['list_form'], 'Test row 001', settings['python'],
                        settings['endpoint']['lifetime']):
            self.assertNotIn(private, public)
        call = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(query)))
        self.assertEqual(call['exit_code'], 0)
        self.assertIn(context_client_list.READER_CAPABILITY,
                      update_state.inspect_state(self.state)['schemata']['context-disclosure'])

        latest = admitted[-1]
        path = artifacts.source_path(artifacts.artifact_folder(self.state, latest['artifact_id']), latest['sources'][1])
        path.write_bytes(b'changed')
        invalid = context_disclosure.read_selection(self.state, query)
        self.assertEqual(invalid['stop_reason'], 'context_evidence_unavailable')
        self.assertIsNone(invalid['data'])

    def test_passive_list_read_rejects_ambiguous_window_changed_row_or_changed_focus(self):
        from src.techexpert import testpilot_worker as worker

        settings=dict(self.settings,platform_build='8.3.27.2074',list_cell=LIST_CELL)
        del settings['navigation']
        conditions=(
            (dict(duplicate=True),'selected_list_form_unavailable'),
            (dict(row_changed=True),'observation_scope_changed'),
            (dict(active_changed=True),'observation_scope_changed'),
        )
        for flags,reason in conditions:
            with self.subTest(flags=flags),patch.object(worker,'verify_connection'):
                packet=document()
                packet.update(session=None,before=None,after=None,action=None)
                client=PassiveListClient(**flags)
                result=worker.attached(client,packet,settings)
                self.assertEqual(result,self.api.unavailable_list_cell(reason))
                self.assertIsNone(packet['action'])
        with self.assertRaisesRegex(InputError,'cannot perform navigation'):
            self.api.normalize(dict(settings,navigation=self.settings['navigation']))
        with self.assertRaises(InputError):
            self.api.normalize(dict(settings,list_cell=dict(LIST_CELL,row_sha256='unknown')))

    def test_changed_lifetime_prevents_subprocess_and_saves_unavailable_report(self):
        with patch.object(self.api,'inspect_endpoint',return_value=dict(self.settings['endpoint'],lifetime='134131874954012301')),\
             patch.object(self.api,'run_bounded',side_effect=AssertionError('Wrong process must not start capture')):
            result=self.api.observe(self.state,**self.settings)['result']
        self.assertEqual(result['status'],'unavailable')
        self.assertFalse(result['action_may_have_run'])

    def test_driver_isolated_subprocess_uses_a_fixed_worker_and_bounded_input(self):
        def run(argv,**kwargs):
            self.assertEqual(argv[:2],[self.settings['python'],'-I'])
            self.assertTrue(argv[-1].endswith('testpilot_worker.py'))
            options=json.loads(kwargs['input_data'])
            self.assertEqual(options['navigation'],self.settings['navigation'])
            self.assertEqual(kwargs['env']['TC1C_CODE_EXECUTION'],'false')
            self.assertEqual(kwargs['env']['TC1C_QUERY_EXECUTION'],'false')
            self.assertNotIn('PYTHONPATH',kwargs['env'])
            self.assertNotIn('SQLCMDPASSWORD',kwargs['env'])
            return 0,self.completed(),b''
        with patch.object(self.api,'inspect_endpoint',return_value=self.settings['endpoint']),patch.object(self.api,'run_bounded',side_effect=run):
            result=self.api.observe(self.state,**self.settings)['result']
        self.assertEqual(result['status'],'observed')
        self.assertEqual(result['durations_seconds']['observed_ready'],.228)

    def test_loss_after_action_keeps_pending_evidence_without_restarting(self):
        pending=document()
        pending['action'].update(label=self.settings['navigation']['link'],status='outcome_unknown',returned_ns=None,ready=None)
        pending['after']=None
        stop=CommandStopped('timeout',stdout=self.frame('pending',pending)+b'{"stage":',process_started=True)
        with patch.object(self.api,'inspect_endpoint',return_value=self.settings['endpoint']),patch.object(self.api,'run_bounded',side_effect=stop) as run:
            report=self.api.observe(self.state,**self.settings)
        self.assertEqual(run.call_count,1)
        evidence=report['result']
        self.assertEqual(evidence['status'],'partial')
        self.assertEqual(evidence['action']['status'],'outcome_unknown')
        self.assertIsNone(evidence['durations_seconds']['observed_ready'])
        self.assertEqual(evidence['before']['counters']['Вызовы'],13)

    def test_changed_endpoint_after_command_or_wrong_action_refuses_ready_claim(self):
        with patch.object(self.api,'inspect_endpoint',side_effect=[self.settings['endpoint'],dict(self.settings['endpoint'],pid=171)]),\
             patch.object(self.api,'run_bounded',return_value=(0,self.completed(),b'')):
            evidence=self.api.observe(self.state,**self.settings)['result']
        self.assertNotEqual(evidence['status'],'observed')
        self.assertIsNone(evidence['durations_seconds']['observed_ready'])
        self.assertTrue(evidence['action_may_have_run'])
        with patch.object(self.api,'inspect_endpoint',return_value=self.settings['endpoint']),\
             patch.object(self.api,'run_bounded',return_value=(0,self.completed(trace=document()),b'')):
            invalid=self.api.observe(self.state,**self.settings)['result']
        self.assertNotEqual(invalid['status'],'observed')
        self.assertIsNone(invalid['durations_seconds']['observed_ready'])

    def test_one_shared_state_writer_per_port_and_no_action_without_pending_frame(self):
        from src.techexpert import operation_state as fs
        lock=fs.private(self.state/'testpilot-endpoints'/'62353')
        with fs.writer(lock),patch.object(self.api,'run_bounded',side_effect=AssertionError('Busy endpoint must not attach')):
            result=self.api.observe(self.state.parent/'owned-output',lock_state=self.state,**self.settings)['result']
        self.assertEqual(result['status'],'unavailable')
        self.assertFalse(result['action_may_have_run'])
        with patch.object(self.api,'inspect_endpoint',return_value=self.settings['endpoint']),\
             patch.object(self.api,'run_bounded',return_value=(0,self.frame(),b'')):
            result=self.api.observe(self.state,**self.settings)['result']
        self.assertEqual(result['status'],'unavailable')
        self.assertIsNone(result['durations_seconds']['observed_ready'])

    def test_cancellation_survives_loss_of_endpoint(self):
        stopped=CommandStopped('cancelled',process_started=True)
        with patch.object(self.api,'inspect_endpoint',side_effect=[self.settings['endpoint'],InputError('endpoint ended')]),\
             patch.object(self.api,'run_bounded',side_effect=stopped):
            result=self.api.observe(self.state,**self.settings)['result']
        self.assertEqual(result['status'],'cancelled')
        self.assertTrue(result['action_may_have_run'])
        self.assertIn('endpoint_or_worker_result_unverified',result['issues'])

    @unittest.skipUnless(os.name=='nt','Windows IPv4 TCP table')
    def test_port_lookup_observes_exact_owned_loopback_listener(self):
        from src.techexpert.client_endpoint import listener
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
            sock.bind(('127.0.0.1',0))
            sock.listen(1)
            self.assertEqual(listener(sock.getsockname()[1]),dict(pid=os.getpid(),address='127.0.0.1'))

    @unittest.skipUnless(os.name=='nt','Windows IPv4 TCP table')
    def test_connection_check_matches_both_established_loopback_owners(self):
        from src.techexpert import client_endpoint as windows
        from src.techexpert.operation_state import process_identity
        with socket.socket() as listener,socket.socket() as caller:
            listener.bind(('127.0.0.1',0))
            listener.listen(1)
            caller.connect(listener.getsockname())
            peer,_=listener.accept()
            with peer:
                target=dict(port=listener.getsockname()[1],pid=os.getpid(),lifetime=process_identity(os.getpid())['lifetime'])
                windows.verify_connection(target,os.getpid())
                with self.assertRaises(InputError):
                    windows.verify_connection(target,os.getpid()+1)
                with self.assertRaises(InputError):
                    windows.verify_connection(dict(target,lifetime='1'),os.getpid())

    def test_navigation_is_not_dispatched_if_established_peer_changes(self):
        from src.techexpert import testpilot_worker as worker
        trace=document()
        trace.update(session=None,before=None,after=None,action=None)
        class TestClient:
            connection_id='example'

            def call(self,name,**params):
                if name=='connect':
                    return dict(ok=True,connection_id=self.connection_id)
                if name=='get_active_window':
                    return dict(ok=True,title='Session',connection_id=self.connection_id)
                if name=='get_performance':
                    return dict(ok=True,cleared=False,indicators={},connection_id=self.connection_id)
                raise AssertionError('Navigation must not reach an unverified peer')
        with patch.object(worker,'verify_connection',side_effect=[None,InputError('peer changed')]) as verify:
            worker.attached(TestClient(),trace,self.settings)
        self.assertEqual(verify.call_count,2)
        self.assertIsNone(trace['action'])
        self.assertIn('testclient_connection_owner_unverified',trace['issues'])

    def test_open_form_inventory_reads_bounded_window_children_and_keeps_useful_partial_data(self):
        from src.techexpert import testpilot_worker as worker

        class Client:
            connection_id='same-session'

            def __init__(self,changed):
                self.changed=changed
                self.windows_read=0

            def call(self,name,**params):
                data=dict(ok=True,connection_id=self.connection_id)
                if name=='get_active_window':
                    data.update(title='active',form_name='Документ.Sales.Форма.Документ')
                elif name=='get_performance':
                    data.update(cleared=False,indicators={})
                elif name=='get_child_objects':
                    if params.get('scope')=='application':
                        self.assert_no_key(params)
                        self.windows_read+=1
                        keys=['MainFrame[1]','MainFrame[2]']
                        if self.changed and self.windows_read==2:
                            keys.pop()
                        data.update(parent=None,children=[dict(key=key) for key in keys])
                    else:
                        key=params['key']
                        number=int(key[-2])
                        data.update(parent=key,children=[
                            dict(key=key+'.ManagedForm[1]',form_name=f'ОбщаяФорма.Форма{number}',
                                 title='private title',**{'class':'ManagedForm'})])
                elif name!='connect':
                    raise AssertionError(f'Unexpected driver action {name}')
                return data

            def assert_no_key(self,params):
                if 'key' in params:
                    raise AssertionError('Application enumeration must be address-free.')

        for changed in (False,True):
            client=Client(changed)
            trace=document()
            trace.update(session=None,before=None,after=None,action=None)
            settings={key:value for key,value in self.settings.items() if key!='navigation'}
            with patch.object(worker,'verify_connection'),patch.object(worker,'stamp',return_value=trace['started_at']):
                worker.attached(client,trace,dict(settings,form_inventory=True))
            result=self.api.summarize(trace,basis='approved_live_capture')
            baseline=result['form_observation']['baseline']
            self.assertEqual(baseline['status'],'partial' if changed else 'observed')
            self.assertEqual([item['form_name'] for item in baseline['items']],
                             ['ОбщаяФорма.Форма1','ОбщаяФорма.Форма2'])
            self.assertEqual(client.windows_read,2)
            self.assertNotIn('private title',json.dumps(baseline))
            self.assertNotIn('MainFrame',json.dumps(baseline))
            self.assertIsNone(result['durations_seconds']['selected_forms_ready'])

    def test_supported_builds_are_selected_passively_without_changing_legacy_endpoint_shape(self):
        from src.techexpert import client_endpoint

        endpoint=self.settings['endpoint']
        with patch.object(client_endpoint,'listener',return_value=dict(pid=endpoint['pid'],address='127.0.0.1')), \
             patch.object(client_endpoint,'process_identity',return_value=dict(state='running',lifetime=endpoint['lifetime'])), \
             patch.object(client_endpoint,'process_image',return_value=Path('1cv8c.exe')), \
             patch.object(client_endpoint,'file_version') as version:
            for build in client_endpoint.SUPPORTED_BUILDS:
                version.return_value=build
                self.assertEqual(client_endpoint.describe_endpoint(endpoint['port']),
                                 dict(endpoint=endpoint,platform_build=build))
                self.assertEqual(client_endpoint.inspect_endpoint(endpoint['port'],platform_build=build),endpoint)
            with self.assertRaisesRegex(InputError,'differs'):
                client_endpoint.inspect_endpoint(endpoint['port'],platform_build=client_endpoint.BUILD)
            version.return_value='8.3.27.9999'
            with self.assertRaisesRegex(InputError,'build required'):
                client_endpoint.describe_endpoint(endpoint['port'])

    def test_navigation_selection_names_one_exact_action_and_ready_form(self):
        full=dict(link='e1cib/list/Справочник.Products',ready_form='Справочник.Products.Форма.List')
        self.assertEqual(self.api.normalize(dict(self.settings,navigation=full))['navigation'],full)
        self.assertNotIn('platform_build',self.api.normalize(self.settings))
        settings=dict(self.settings,platform_build='8.3.27.2074',navigation=ROW_NAVIGATION)
        self.assertEqual(self.api.normalize(settings),settings)
        invalid=[
            dict(settings,platform_build='8.3.27.9999'),
            dict(settings,navigation=dict(ROW_NAVIGATION,link=full['link'])),
            dict(settings,navigation=dict(ROW_NAVIGATION,ready_form='Справочник.Other.Форма.Item')),
            dict(settings,navigation=dict(ROW_NAVIGATION,ready_form='Справочник.Products.List')),
            dict(settings,navigation=dict(ROW_NAVIGATION,current_row=dict(ROW_NAVIGATION['current_row'],table='*'))),
        ]
        for entry in invalid:
            with self.subTest(entry=entry),self.assertRaises(InputError):
                self.api.normalize(entry)

    def test_current_row_capture_pins_the_prepared_form_and_approved_build(self):
        from src.techexpert import testpilot_worker as worker

        packet=document()
        packet.update(started_at=worker.stamp(),session=None,before=None,after=None,action=None)
        settings=dict(self.settings,platform_build='8.3.27.2074',navigation=ROW_NAVIGATION)
        client=CatalogueClient()
        frames=[]
        with patch.object(worker,'verify_connection') as verify, \
             patch.object(worker,'emit',side_effect=lambda stage,episode:frames.append(self.frame(stage,episode))):
            worker.attached(client,packet,settings)
        packet['finished_at']=worker.stamp()
        frames.append(self.frame(trace=packet))
        self.assertEqual(verify.call_count,2)
        self.assertEqual(client.calls.count('choose_row'),1)
        self.assertNotIn('execute_command',client.calls)
        self.assertNotIn('private display text',str(packet))
        self.assertEqual(packet['action']['status'],'returned_ok')
        self.assertEqual(packet['action']['ready']['form_name'],ROW_NAVIGATION['ready_form'])
        self.assertEqual(self.api._matched_frame(b''.join(frames),completed=True,settings=settings),packet)
        with self.assertRaisesRegex(InputError,'session'):
            self.api._matched_frame(b''.join(frames),completed=True,settings=self.settings)
        changed=dict(ROW_NAVIGATION,current_row=dict(ROW_NAVIGATION['current_row'],list_form='Справочник.Products.Other'))
        with self.assertRaisesRegex(InputError,'action'):
            self.api._matched_frame(b''.join(frames),completed=True,settings=dict(settings,navigation=changed))

    def test_current_row_capture_stops_on_ambiguous_hidden_or_changed_selection(self):
        from src.techexpert import testpilot_worker as worker

        cases=[
            (dict(visible=False),'selected_list_table_hidden_or_unverified'),
            (dict(duplicate=True),'selected_list_table_unavailable'),
            (dict(group=True),'selected_list_row_unavailable'),
            (dict(cell_changed=True),'selected_list_row_changed'),
        ]
        settings=dict(self.settings,platform_build='8.3.27.2074',navigation=ROW_NAVIGATION)
        for kwargs,issue in cases:
            client=CatalogueClient(**kwargs)
            packet=document()
            packet.update(session=None,before=None,after=None,action=None)
            with self.subTest(kwargs=kwargs),patch.object(worker,'verify_connection'), \
                 patch.object(worker,'emit',side_effect=AssertionError('No command may have been sent in preflight')):
                worker.attached(client,packet,settings)
                self.assertIn(issue,packet['issues'])
                self.assertNotIn('choose_row',client.calls)
                self.assertIsNone(packet['action'])


    def test_advanced_search_confirms_first_row_and_retains_no_search_text(self):
        from src.techexpert import testpilot_worker as worker

        settings=dict(self.settings,platform_build='8.3.27.2074',navigation=SEARCH_NAVIGATION)
        packet=document()
        packet.update(started_at=worker.stamp(),session=None,before=None,after=None,action=None)
        client=SearchClient()
        frames=[]
        with patch.object(worker,'verify_connection'), \
             patch.object(worker,'emit',side_effect=lambda stage,episode:frames.append(self.frame(stage,episode))):
            worker.attached(client,packet,settings)
        packet['finished_at']=worker.stamp()
        frames.append(self.frame(trace=packet))
        self.assertEqual(client.fields['Pattern'],'private')
        self.assertEqual(client.fields['CompareType'],'По началу строки')
        self.assertEqual(client.submissions,1)
        self.assertNotIn('private',str(packet))
        self.assertEqual(packet['action']['ready']['form_name'],SEARCH_NAVIGATION['ready_form'])
        self.assertEqual(self.api._matched_frame(b''.join(frames),completed=True,settings=settings),packet)
        changed=dict(settings,navigation=dict(SEARCH_NAVIGATION,advanced_search=dict(
            SEARCH_NAVIGATION['advanced_search'],mode='contains')))
        with self.assertRaisesRegex(InputError,'action'):
            self.api._matched_frame(b''.join(frames),completed=True,settings=changed)

    def test_advanced_search_does_not_submit_unverified_mode_or_group_and_distinguishes_unverified_result(self):
        from src.techexpert import testpilot_worker as worker

        settings=dict(self.settings,platform_build='8.3.27.2074',navigation=SEARCH_NAVIGATION)
        scenarios=((SearchClient(wrong_mode=True),'search_selection_unverified',0),
                   (SearchClient(group=True),'search_current_value_unavailable',0),
                   (SearchClient(matching_result=False),'search_first_row_unverified',1))
        for client,issue,submissions in scenarios:
            trace=document()
            trace.update(started_at=worker.stamp(),session=None,before=None,after=None,action=None)
            with self.subTest(issue=issue),patch.object(worker,'verify_connection'),patch.object(worker,'emit'), \
                 patch.object(worker.time,'sleep'):
                worker.attached(client,trace,settings)
            self.assertEqual(client.submissions,submissions)
            self.assertFalse(client.dialog_open)
            self.assertIn(issue,trace['issues'])
            self.assertIsNone((trace['action'] or {}).get('ready'))


if __name__=='__main__':unittest.main()
