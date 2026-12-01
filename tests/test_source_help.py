import importlib
import importlib.util
import unittest

from src.techexpert import capabilities, source_help
from src.techexpert.inputs import InputError

class SourceHelpTests(unittest.TestCase):
    def test_each_source_explains_purpose_expected_input_and_os_preparation(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.source_help'),'bundled source preparation help is missing')
        api=importlib.import_module('src.techexpert.source_help')
        help=api.catalogue()
        self.assertEqual(set(help['sources']),{'tj','jr','source','sql','os','rac','client','apdex'})
        for kind,item in help['sources'].items():
            with self.subTest(kind=kind):
                for key in ('purpose','expected_format','example','rights','agent_actions'):self.assertTrue(item[key])
                self.assertTrue(item['windows_steps']);self.assertTrue(item['linux_steps'])
        self.assertIn('logcfg.xml',help['sources']['tj']['expected_format'])
        self.assertIn('1Cv8.lgf',help['sources']['jr']['expected_format'])
        self.assertIn('XML',help['sources']['jr']['excluded_inputs'])
        self.assertIn('сут',help['sources']['os']['long_observation'])

    def test_source_export_help_distinguishes_planning_copy_and_explicit_native_step(self):
        api=importlib.import_module('src.techexpert.source_help')
        help=api.catalogue()['sources']['source'].get('export_help')
        self.assertIsNotNone(help,'obtaining sources is missing from the setup helper')
        self.assertTrue(help['title']);self.assertTrue(help['request_in_chat']);self.assertGreaterEqual(len(help['steps']),3)
        text=' '.join(help['steps'])+' '+help['scope']
        self.assertIn('копи',text);self.assertIn('отдельн',text);self.assertIn('Windows',text)

    def test_access_matrix_uses_only_registered_operations_for_each_source(self):
        for kind in source_help.catalogue()['sources']:
            with self.subTest(kind=kind):
                rows = source_help.source_help(kind)['access_operations']
                self.assertTrue(rows)
                for row in rows:
                    route = capabilities.ROUTES[row['operation']]
                    self.assertTrue(row['required_access'])
                    self.assertEqual(row['required_inputs'], route['required_sources'])
                    self.assertEqual(row['managed_timeout_seconds'], route['timeout_seconds'])
                    self.assertEqual(row['max_result_bytes'], route['max_result_bytes'])

    def test_access_instruction_scopes_database_engine_and_rejects_other_source_operations(self):
        value = source_help.source_help('sql', operations=['sqlserver.observe', 'sqlserver.observe'])
        rows = value['access_operations']
        self.assertEqual([row['operation'] for row in rows], ['sqlserver.observe'])
        self.assertIn('capabilities', rows[0]['queries'])
        self.assertIn('Query Store', rows[0]['required_access'])
        self.assertIn('sqlserver-2022-monitor-v1', rows[0]['compatibility']['adapter_profiles'])
        self.assertNotIn('windows_steps', value)
        with self.assertRaisesRegex(InputError, 'unsupported operation'):
            source_help.source_help('sql', operations=['rac.observe'])

if __name__=='__main__':unittest.main()
