import unittest
from pathlib import Path

from src.techexpert import knowledge
from src.techexpert import mcp_observation

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / 'src/techexpert/assets/init.html'


class PortalAcceptance(unittest.TestCase):
    def test_project_and_agent_use_the_full_editorial_library(self):
        library = knowledge.load_library()
        self.assertEqual(len(library['cards']), 328)
        self.assertEqual(library['digest'], 'cb53cb8cda63665530ee71c0cdf86a22b7d30b06709d282efa7b18f5318115aa')
        result = knowledge.search('номенклатура зависает при открытии карточки')
        self.assertEqual(result['matches'][0]['id'], 'PLAYBOOK-SLOW-FORM')

    def test_card_source_editor_and_exact_start_are_present(self):
        text = PAGE.read_text(encoding='utf-8')
        for marker in ('#ffdd00', 'source-status-nav', 'openFieldHelp', 'MCP Toolkit',
                       'id="observation-start"', 'Добавить другую базу'):
            self.assertIn(marker, text.lower() if marker == '#ffdd00' else text,
                          msg=f'Missing {marker} in the shipped portal')

    def test_agent_has_an_explicit_action_to_prepare_a_portal_launch(self):
        self.assertIn('prepare_portal', mcp_observation.ACTIONS)


    def test_prepared_observation_is_bound_to_exact_case_and_revision(self):
        from datetime import datetime, timedelta, timezone
        from tempfile import TemporaryDirectory
        from src.techexpert import investigations, profiles, portal_observation
        from src.techexpert.inputs import InputError

        with TemporaryDirectory() as folder:
            state = Path(folder) / 'state'
            native = Path(folder) / 'events.log'
            native.write_text('', encoding='utf-8')
            profile = {'schema_version':1, 'name':'Проба',
                       'bases':[{'id':'ib','name':'База','mode':'server','connection':'Srvr=localhost;Ref=probe'}],
                       'sources':[{'id':'tj','type':'tj','path':str(native),'host':'','base_ids':['ib'],
                                   'settings':{'platform_version':'8.3.27.1989','utc_offset':'+00:00','timestamp_format':'iso'}}]}
            profiles.save_profile(state, profile)
            case = investigations.create(state, {'task':'Проверка из окна'})
            identifier = case['investigation_id']
            now = datetime.now(timezone.utc)
            plan = {'start':now.isoformat(), 'end':(now+timedelta(seconds=150)).isoformat(),
                    'operations':['Проведение'], 'sources':['tj'], 'metrics':[], 'duration_seconds':150,
                    'max_bytes':16384, 'responsible':'Оператор','rollback':'Остановить',
                    'verification':'Сверить эпизод','status':'proposed'}
            case = investigations.revise(state,identifier,{'observation_plan':plan},expected_revision=case['revision'])
            request = {'investigation_id':identifier,'expected_revision':case['revision'],
                       'trigger':{'source_id':'tj','base_id':'ib','event':'EXCP'},
                       'before_seconds':2,'after_seconds':3,'step_seconds':1}
            self.assertIsNone(portal_observation.settings(state,case)['launch'])
            ready = portal_observation.prepare(state,request)
            self.assertEqual(portal_observation.settings(state,case)['launch']['plan_sha256'],ready['plan_sha256'])
            self.assertFalse((state/'observation-runs').exists())
            with self.assertRaisesRegex(InputError,'План или профиль изменился'):
                portal_observation.start(state,identifier,'0'*64)
            revised = investigations.revise(state,identifier,{'open_questions':['Проверить окно']},expected_revision=case['revision'])
            self.assertIsNone(portal_observation.settings(state,revised)['launch'])
            with self.assertRaisesRegex(InputError,'План или профиль изменился'):
                portal_observation.start(state,identifier,ready['plan_sha256'])


if __name__ == '__main__':
    unittest.main()
