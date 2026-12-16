"""Client data follows the same sealed CLI, MCP and programme boundaries."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import capabilities,operations,mcp_tools
from src.techexpert.inputs import InputError
from test_client_episode import document


class ClientOperationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.state=self.root/'state'
        self.trace=self.root/'trace.json'
        self.trace.write_text(json.dumps(document('manual'),ensure_ascii=False),encoding='utf-8')
        self.live=dict(endpoint=dict(port=62353,pid=170471,lifetime='134131874954012300'),
                       python=str(self.root/'python.exe'),database_mode='file')

    def req(self,operation,arguments,key='client-operation'):
        return dict(schema_version=1,operation_key=key,executor_id='tests',operation=operation,arguments=arguments)

    def programme(self,program,scope,bindings,key):
        return operations.run(self.state,self.req('code.execute',dict(program=program,scope=scope,bindings=bindings),key))

    def test_managed_client_import_replays_and_checks_its_snapshot(self):
        request=self.req('client.import',dict(path=str(self.trace)))
        result=operations.run(self.state,request)
        self.assertEqual(result['status'],'succeeded')
        self.assertIsNotNone(result['data']['result']['durations_seconds']['reported_wall_clock'])
        identifier=result['data']['artifact_id']
        self.trace.unlink()
        replay=operations.run(self.state,request)
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['data'],result['data'])
        (self.state/'artifacts'/identifier/'sources/s1.bin').write_bytes(b'changed')
        with self.assertRaises(InputError):
            operations.result(self.state,result['run_id'])

    def test_navigation_without_exact_grant_is_rejected_before_any_api_start(self):
        approved=dict(self.live)
        args=dict(self.live,navigation=dict(link='e1cib/list/Документ.Sales',ready_form='Документ.Sales.ФормаСписка'))
        result=self.programme('return api("client.observe", args)',
            dict(operations=['client.observe'],testpilot=[dict(settings=approved)]),dict(args=args),'denied-navigation')
        self.assertEqual(result['data']['diagnostic']['code'],'scope_denied')
        self.assertEqual(result['data']['metrics']['calls_started'],0)

    def test_exact_configured_import_is_allowed_and_retained_as_programme_product(self):
        source='one = api("client.import", args)\nreturn api("artifact.show", {"artifact_id": one["data"]["artifact_id"]})["data"]["result"]["ready_basis"]'
        args=dict(path=str(self.trace))
        result=self.programme(source,dict(operations=['client.import','artifact.show'],client_episodes=[str(self.trace)]),dict(args=args),'episode')
        self.assertEqual(result['data']['value'],'operator_reported_marker',result)
        self.assertEqual(result['data']['metrics']['calls_started'],2)
        self.assertEqual(len(result['snapshots']),1)

    def test_a_program_cannot_repeat_an_approved_navigation_via_another_grant(self):
        from src.techexpert.code_policy import Scope
        from src.techexpert.code_values import CodeError
        first=dict(self.live,navigation=dict(link='e1cib/list/Документ.Sales',ready_form='Документ.Sales.ФормаСписка'))
        second=dict(self.live,navigation=dict(link='e1cib/list/Документ.Other',ready_form='Документ.Other.ФормаСписка'))
        scope=dict(operations=['client.observe'],testpilot=[dict(settings=first,max_calls=5),dict(settings=second)])
        normalized=capabilities.normalize_request(self.req('code.execute',dict(program='return None',scope=scope)))['arguments']['scope']
        authorization=Scope(normalized,('client.observe',))
        approved=normalized['testpilot']
        authorization.authorize('client.observe',approved[0]['settings'])
        for grant in approved:
            with self.assertRaisesRegex(CodeError,'One TestClient navigation'):
                authorization.authorize('client.observe',grant['settings'])

    def test_item_navigation_grants_match_the_exact_table_and_share_the_endpoint_limit(self):
        from src.techexpert.code_policy import Scope
        from src.techexpert.code_values import CodeError

        row=dict(list_form='Справочник.Products.Форма.List',table='Products',column='ProductName')
        item=dict(self.live,platform_build='8.3.27.2074',
                  navigation=dict(current_row=row,ready_form='Справочник.Products.Форма.Item'))
        opening_list=dict(self.live,platform_build='8.3.27.2074',
                          navigation=dict(link='e1cib/list/Справочник.Products',ready_form=row['list_form']))
        settings=dict(operations=['client.observe'],testpilot=[dict(settings=item),dict(settings=opening_list)])
        program=self.req('code.execute',dict(program='return None',scope=settings))
        from src.techexpert.operation_state import plan_schema

        normalized=capabilities.normalize_request(program)
        self.assertEqual(plan_schema(normalized),2)
        self.assertEqual(plan_schema(capabilities.normalize_request(self.req('client.observe',item))),2)
        self.assertEqual(plan_schema(capabilities.normalize_request(self.req('client.observe',self.live))),1)
        scope=Scope(normalized['arguments']['scope'],('client.observe',))
        other_item=dict(item,navigation=dict(item['navigation'],current_row=dict(row,table='OtherTable')))
        with self.assertRaisesRegex(CodeError,'explicit approval'):
            scope.authorize('client.observe',other_item)
        scope.authorize('client.observe',item)
        with self.assertRaisesRegex(CodeError,'One TestClient navigation'):
            scope.authorize('client.observe',opening_list)

    def test_transport_schema_is_passive_and_has_no_arbitrary_target_fields(self):
        with patch('src.techexpert.testpilot_capture.inspect_endpoint',side_effect=AssertionError('discovery accessed endpoint')):
            routes=capabilities.ROUTES
            self.assertIn('client.observe',routes)
            self.assertIn('client.import',routes)
            tools={tool['title']:tool for tool in mcp_tools.tools()}
            self.assertFalse(tools['client.observe']['annotations']['readOnlyHint'])
            self.assertTrue(tools['client.observe']['annotations']['destructiveHint'])
            capabilities.normalize_request(self.req('client.observe',self.live))
        for extra in ('command','host','password'):
            with self.subTest(extra=extra),self.assertRaises(InputError):
                capabilities.normalize_request(self.req('client.observe',dict(self.live,**{extra:'unsupported'})))

    def test_passive_list_cell_has_an_exact_grant_and_its_own_replay_reader(self):
        from src.techexpert.code_policy import Scope
        from src.techexpert.code_values import CodeError
        from src.techexpert.operation_state import plan_schema

        cell=dict(list_form='Документ.Sales.Форма.ФормаСписка',table='Orders',row_column='Number',
                  row_sha256='a'*64,value_column='Comment',expected_value_sha256='b'*64)
        selected=dict(self.live,list_cell=cell)
        request=capabilities.normalize_request(self.req('client.observe',selected))
        self.assertEqual(plan_schema(request),4)
        program=capabilities.normalize_request(self.req('code.execute',dict(program='return None',
            scope=dict(operations=['client.observe'],testpilot=[dict(settings=selected)]))))
        self.assertEqual(plan_schema(program),4)
        scope=Scope(program['arguments']['scope'],('client.observe',))
        with self.assertRaisesRegex(CodeError,'explicit approval'):
            scope.authorize('client.observe',dict(selected,list_cell=dict(cell,expected_value_sha256='c'*64)))
        scope.authorize('client.observe',selected)

    def test_form_inventory_has_its_own_reader_and_requires_the_exact_grant(self):
        from src.techexpert.code_policy import Scope
        from src.techexpert.code_values import CodeError
        from src.techexpert.operation_state import plan_schema

        inventory=dict(self.live,form_inventory=True)
        request=capabilities.normalize_request(self.req('client.observe',inventory))
        self.assertEqual(plan_schema(request),3)
        with self.assertRaises(InputError):
            capabilities.normalize_request(self.req('client.observe',dict(inventory,form_inventory=False)))
        for selected in (self.live,inventory):
            scope=capabilities.normalize_request(self.req('code.execute',dict(program='return None',
                scope=dict(operations=['client.observe'],testpilot=[dict(settings=selected)]))))
            reader=Scope(scope['arguments']['scope'],('client.observe',))
            if selected is self.live:
                with self.assertRaisesRegex(CodeError,'explicit approval'):
                    reader.authorize('client.observe',inventory)
            else:
                self.assertEqual(plan_schema(scope),3)
                reader.authorize('client.observe',inventory)


    def test_advanced_search_grants_pin_query_mode_build_and_capability(self):
        from src.techexpert.code_policy import Scope
        from src.techexpert.code_values import CodeError
        from src.techexpert.operation_state import plan_schema
        from src.techexpert.update_state import FORMATS

        search=dict(table='Products',column='Name',command='ProductsFind',field='Наименование',
                    mode='contains',text='Test seed')
        navigation=dict(advanced_search=search,ready_form='Справочник.Products.Форма.ФормаСписка')
        selected=dict(self.live,navigation=navigation,platform_build='8.3.27.2074')
        call=capabilities.normalize_request(self.req('client.observe',selected))
        self.assertEqual(plan_schema(call),5)
        self.assertIn(plan_schema(call),FORMATS['operations'])
        self.assertEqual(call['arguments'],selected)
        program=capabilities.normalize_request(self.req('code.execute',dict(program='return None',
            scope=dict(operations=['client.observe'],testpilot=[dict(settings=selected,max_calls=2)]))))
        self.assertEqual(plan_schema(program),5)
        authorization=Scope(program['arguments']['scope'],('client.observe',))
        changed=dict(selected,navigation=dict(navigation,advanced_search=dict(search,mode='prefix')))
        with self.assertRaisesRegex(CodeError,'explicit approval'):
            authorization.authorize('client.observe',changed)
        authorization.authorize('client.observe',selected)
        with self.assertRaisesRegex(CodeError,'One TestClient navigation'):
            authorization.authorize('client.observe',selected)
        for invalid in (
            dict(selected,platform_build='8.3.27.1989'),
            dict(selected,navigation=dict(navigation,advanced_search=dict(search,current_prefix=10))),
            dict(selected,navigation=dict(navigation,advanced_search=dict(search,command='OtherFind'))),
        ):
            with self.subTest(invalid=invalid),self.assertRaises(InputError):
                capabilities.normalize_request(self.req('client.observe',invalid))


if __name__=='__main__':unittest.main()
