import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import discovery, investigations, profiles
from src.techexpert.inputs import InputError
from src.techexpert import operation_state as fs
from src.techexpert.profile_resources import effective_profile
from src.techexpert.setup_profile import SetupProfile, check_source
from src.techexpert.terminal_setup import TerminalSetup, run_setup

ROOT = Path(__file__).resolve().parents[1]


class TerminalSetupTest(unittest.TestCase):
    def setUp(self):
        private = tempfile.TemporaryDirectory(dir=Path(tempfile.gettempdir()).resolve())
        self.addCleanup(private.cleanup)
        self.root = Path(private.name)
        self.state = self.root / 'state'

    def configure(self, answers, *options, exit_code=0):
        result = subprocess.run(
            [sys.executable, '-X', 'utf8', str(ROOT / 'techexpert.py'), '--state-dir', str(self.state),
             'init', '--cli', *options],
            input='\n'.join([*map(str, answers), '']), capture_output=True, text=True, encoding='utf-8',
            cwd=ROOT, timeout=90, env=dict(os.environ, APPDATA=str(self.root / 'appdata')))
        self.assertEqual(result.returncode, exit_code, result.stdout + result.stderr[-4000:])
        return json.loads(result.stdout), result.stderr

    def test_cli_can_open_os_artifact_without_setting_up_a_base(self):
        from src.techexpert import artifacts, os_metrics, os_probe

        path = self.root / 'capture.json'
        data = dict(schema_version=1, profile='os-metrics-v1', node='Стенд ОС', role='terminal',
                    scope='windows_host', started_at='2026-12-14T09:00:00Z', plan=os_probe.plan(1, 1),
                    status='completed', samples=[dict(elapsed_seconds=0, metrics=[
                        os_probe.metric('disk.avg_queue', 'Q:', 0, 'requests')])])
        path.write_text(json.dumps(data), encoding='utf-8')
        report = os_metrics.import_os(self.state, path)
        _, digest = artifacts.checked_record(self.state, report['artifact_id'])
        _, text = self.configure([21, 1, 0])
        self.assertIn('21 Открыть метрики ОС', text)
        self.assertIn('Средняя очередь диска · среднее 0 запр.', text)
        self.assertIn('Окончание сбора · Нет отметки', text)
        self.assertIn('Частичное окно · 1 из 2 точек по плану', text)
        self.assertIn('Записано отсчётов · 1', text)
        self.assertIn(f"Выбран замер ОС {report['artifact_id']} с SHA-256 отчёта {digest}.", text)
        self.assertFalse(profiles.load_profile(self.state))

    def test_cli_opens_saved_clock_and_copies_its_reference_without_a_base(self):
        from src.techexpert import artifacts, os_metrics
        from test_os_metrics import save_clock_fixture

        report = save_clock_fixture(self.state)
        with patch.object(os_metrics, '_read_windows_peer_time', side_effect=AssertionError('opened a remote endpoint')):
            _, text = self.configure([21, 1, 0])
        _, digest = artifacts.checked_record(self.state, report['artifact_id'])
        self.assertIn('21 Открыть метрики ОС и часы Windows', text)
        self.assertIn('Часы Windows · clock-test.invalid', text)
        self.assertIn('от -0,435 до +0,580 с', text)
        self.assertIn('Смещение UTC по ответу узла · UTC+03:00', text)
        self.assertIn(f"Артефакт {report['artifact_id']}, SHA-256 отчёта {digest}.", text)
        self.assertIsNone(profiles.load_profile(self.state))

    def test_articles_keep_initial_question_and_read_the_selected_card_without_an_infobase(self):
        question = 'Долго проводится заказ клиента'
        _, text = self.configure([question, 18, 'PLAYBOOK-SLOW-DOCUMENT-POSTING', '', 0, '11', 0])
        self.assertIn('Признаки', text)
        self.assertIn('Что проверить', text)
        self.assertIn('Среда в примере', text)
        self.assertIn('Жалоба сотрудника «'+question+'»', text)
        self.assertFalse(profiles.load_profile(self.state))

    def test_terminal_article_filter_compares_only_the_selected_metadata_and_keeps_starter(self):
        from src.techexpert import knowledge
        cards = knowledge.load_library()['cards']
        starter = self.root / 'choices.v8i'
        starter.write_text('[Продажи]\nConnect=Srvr="demo.invalid";Ref="orders";', encoding='utf-8-sig')
        screen = io.StringIO()
        published_versions = sorted({
            environment['dbms_version'] for card in cards for environment in knowledge.recorded_environments(card)
            if environment.get('dbms_engine') == 'sqlserver' and 'dbms_version' in environment
        }, key=str.casefold)
        published_2019 = str(2 + published_versions.index('2019'))
        # The fifth field with available applicability values in this edition is the engine.
        answers = [':статьи', ':отбор', '1', '5', '2', ':отбор', '1', '6', '2',
                   ':отбор', '2', '6', published_2019, ':все', '0', '0']
        wizard = TerminalSetup(SetupProfile(self.state), io.StringIO('\n'.join(answers)+'\n'), screen)
        with patch.object(discovery, 'default_starter_path', return_value=starter):
            self.assertIsNone(wizard.first_starter())
        rules = sum('2019' in c['applicability_constraints'].get('dbms_version', [])
                    and 'sqlserver' in c['applicability_constraints'].get('dbms_engine', []) for c in cards)
        examples = sum(any(environment.get('dbms_version') == '2019' and environment.get('dbms_engine') == 'sqlserver'
                           for environment in knowledge.recorded_environments(c)) for c in cards)
        text = screen.getvalue()
        self.assertIn('Условия применения · СУБД — Microsoft SQL Server · Версия СУБД — 2019', text)
        self.assertIn('Среда в примере · СУБД — Microsoft SQL Server · Версия СУБД — 2019', text)
        self.assertIn(f'Статьи · найдено {rules}\n', text)
        self.assertIn(f'Статьи · найдено {examples}\n', text)
        self.assertIn('Продажи', text)
        self.assertFalse(profiles.load_profile(self.state))

    def test_context_view_is_passive_and_does_not_consume_the_employee_question(self):
        question = 'Долго проводится заказ клиента'
        _, text = self.configure([question, ':данные', '17', '11', 0])
        self.assertEqual(text.count('Категории ещё не согласованы.'), 2)
        self.assertIn('Жалоба сотрудника «'+question+'»', text)
        self.assertFalse(profiles.load_profile(self.state))
        starter = self.root / 'choices.v8i'
        starter.write_text('[Продажи]\nConnect=Srvr="demo.invalid";Ref="orders";', encoding='utf-8-sig')
        screen = io.StringIO()
        wizard = TerminalSetup(SetupProfile(self.state), io.StringIO(question+'\n:данные\n:вопрос\n0\n'), screen)
        with patch.object(discovery, 'default_starter_path', return_value=starter):
            self.assertIsNone(wizard.first_starter())
        self.assertIn('Профиль ещё не выбран.', screen.getvalue())
        self.assertIn('Жалоба сотрудника «'+question+'»', screen.getvalue())
        self.assertFalse(profiles.load_profile(self.state))

    def test_model_context_keeps_the_saved_case_scope_and_leaves_the_policy_untouched(self):
        from src.techexpert import context_policy
        case = investigations.create(self.state, dict(task='Synthetic lock waits'))
        key = case['investigation_id']
        categories = ['lock_waits']
        plan = context_policy.plan(self.state, key, 1, categories, 4096)
        context_policy.save(self.state, key, 1, categories, 4096, plan['plan_sha256'])
        before = context_policy.show(self.state, key, 1)
        _, text = self.configure([17, 0], '--investigation', key)
        self.assertIn('Расследование без профиля', text)
        self.assertIn('Ожидания на блокировках', text)
        self.assertIn('4 096 байт', text)
        self.assertNotIn('alias_key', text)
        self.assertNotIn(before['scope_sha256'], text)
        self.assertEqual(context_policy.show(self.state, key, 1), before)

    def test_short_sentences_become_one_checked_question_only_after_explicit_choice(self):
        for question in ('Испытание без базы. Фоновая загрузка заняла больше 5 минут.',
                         'Испытание без базы!  Фоновая загрузка заняла больше 5 минут?',
                         'Испытание без базы… Фоновая загрузка заняла больше 5 минут',
                         'Испытание без базы: Фоновая загрузка заняла больше 5 минут.'):
            with self.subTest(question=question):
                _, text = self.configure([question, 11, 0])
                self.assertIn('Жалоба сотрудника «Испытание без базы Фоновая загрузка заняла больше 5 минут»', text)
                self.assertEqual(text.count('[ТЭ1:'), 1)
                self.assertFalse(self.state.exists())

    def test_symptom_punctuation_does_not_make_addresses_or_private_values_searchable(self):
        from src.techexpert.terminal_setup import _symptom_words, _article_phrase
        for question in ('Сбой. Узел qa.invalid', 'Медленно. 10.1.1.1', 'Сбой. Код abc:def',
                         'Сбой. Подключение Srvr="test"', 'Логин: сотрудник', 'Сбой. Pwd: пример',
                         'Сбой! token=abc', 'Загрузка. secret: abc', 'Долго.\nОткрывается',
                         'Файл не найден. C:\тест\журнал.log', 'Медленно. https://lab.invalid'):
            with self.subTest(question=question):
                self.assertFalse(_article_phrase(_symptom_words(question)))

    def test_first_menu_explains_length_and_rejects_an_earlier_request_without_echo(self):
        lengthy = 'загрузка ' * 17
        _, text = self.configure(['тормозит отчёт', lengthy, 11, 'ошибка qa.invalid', 11, 0])
        self.assertIn('до 16 слов', text)
        self.assertIn('без адресов', text)
        self.assertNotIn('qa.invalid', text)
        self.assertNotIn('[ТЭ1:', text)
        self.assertFalse(self.state.exists())

    def test_first_menu_searches_local_articles_without_a_profile(self):
        phrase = 'долго открывается документ'
        result, text = self.configure([phrase + '.', 'блокировки', 0])
        self.assertEqual(text.count('Статьи по теме'), 2)
        self.assertNotIn('Выберите номер действия', text)
        self.assertNotIn('введите название базы', text)
        self.assertNotIn('[ТЭ1:', text)
        self.assertNotIn(phrase, json.dumps(result, ensure_ascii=False))
        self.assertFalse(self.state.exists())

    def test_first_menu_offers_only_the_latest_problem_and_waits_for_explicit_choice(self):
        result, text = self.configure(['тормозит отчёт', 'блокировки', 11, 0])
        self.assertEqual(text.count('[ТЭ1:'), 1)
        request = text.split('Запрос ТехЭксперта · ')[1].splitlines()
        self.assertIn('блокировки', request[0])
        self.assertNotIn('тормозит отчёт', request[0])
        self.assertIn(':u:', request[1])
        self.assertNotIn('[ТЭ1:', json.dumps(result, ensure_ascii=False))
        self.assertFalse(self.state.exists())

    def test_first_menu_does_not_send_credentials_or_commands_to_search(self):
        lines = ['мой пароль 333', 'логин тест', 'секрет token', 'pwd=secret', ':назад', '15?', '0']
        output = io.StringIO()
        with patch('src.techexpert.knowledge.search') as search:
            setup = TerminalSetup(SetupProfile(self.state), io.StringIO('\n'.join(lines) + '\n'), output)
            self.assertEqual(setup.run()['status'], 'closed')
            search.assert_not_called()
        self.assertNotIn('333', output.getvalue())
        self.assertFalse(self.state.exists())

    def test_workspace_menu_uses_numbers_and_keeps_explicit_or_dirty_setups_bound(self):
        from src.techexpert import state_location
        with patch.dict(os.environ, LOCALAPPDATA=str(self.root), XDG_STATE_HOME=str(self.root)):
            os.environ.pop('TECHEXPERT_STATE_DIR', None)
            original = state_location.for_process()
            child = Path(state_location.switch_workspace(original, 'new', expected_revision=0)['state_dir'])
            state_location.switch_workspace(child, 'previous', expected_revision=1)
            setup = SetupProfile(original, None)
            for managed, changed in ((False, False), (True, True)):
                output = io.StringIO()
                with patch.object(type(setup), 'changed', new=changed):
                    terminal = TerminalSetup(setup, io.StringIO('14\n0\n2\n'), output)
                    terminal.run(manage_workspaces=managed)
                self.assertNotIn('14 Сменить рабочее место', output.getvalue())
                self.assertEqual(state_location.for_process(), original)
            output = io.StringIO()
            terminal = TerminalSetup(setup, io.StringIO('14\n0\n14\n1\n'), output)
            self.assertEqual(terminal.run(manage_workspaces=True)['workspace_revision'], 3)
            self.assertIn('Открыть место от', output.getvalue())
            self.assertNotIn(child.parent.name, output.getvalue())
            self.assertEqual(state_location.for_process(), child)

    def test_query_store_reuses_only_an_unambiguous_case_window_and_accepts_exact_input(self):
        from datetime import datetime
        from src.techexpert.profile_sql import saved_query_window

        setup = SetupProfile(self.state)
        episode = dict(start='2026-11-26T08:23:07.289482+03:00', end='2026-11-26T08:23:10.914153+03:00')
        setup.case = dict(episode=episode)
        expected = dict(start='2026-11-26T05:23:07.289482+00:00', end='2026-11-26T05:23:10.914153+00:00')
        for answer in ('\n', '0\n' + episode['start'] + '\n' + episode['end'] + '\n',
                       episode['start'] + '\n' + episode['end'] + '\n'):
            terminal = TerminalSetup(setup, io.StringIO(answer), io.StringIO())
            self.assertEqual(terminal.query_store_window(), expected)
        for incomplete in ({'start':episode['start']}, dict(episode, utc_offset='-03:00'),
                           dict(episode, end='2026-12-30T08:23:10+03:00')):
            self.assertIsNone(saved_query_window(dict(episode=incomplete)))
        setup.case = None
        for answer, minutes in [('\n', 5), ('15\n', 15), ('60\n', 60)]:
            selected = TerminalSetup(setup, io.StringIO(answer), io.StringIO()).query_store_window()
            start, end = [datetime.fromisoformat(selected[side]) for side in ('start','end')]
            self.assertEqual((end-start).total_seconds(), minutes*60)
            self.assertIsNotNone(start.utcoffset())

    def test_sql_client_can_be_selected_by_number_or_entered_as_a_path(self):
        choices = ['C:/Tools/one/sqlcmd.exe', 'C:/Tools/two/sqlcmd.exe']
        base = dict(id='ib', name='Training')
        for answer, expected in (('2', choices[1]), ('C:/Other/sqlcmd.exe', 'C:/Other/sqlcmd.exe'), ('', None)):
            with self.subTest(answer=answer), patch.object(discovery, 'sqlcmd_paths', return_value=choices):
                output = io.StringIO()
                terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('\n'*5 + answer + '\n'), output)
                settings = {}
                self.assertTrue(terminal.sql_fields({'host':'sql.invalid'}, settings, [base]))
                self.assertEqual(settings.get('executable'), expected)
                self.assertIn('2  ' + choices[1], output.getvalue())

    def test_cli_offers_discovered_rac_choices_and_an_automatic_default(self):
        choices = ['C:/one/rac.exe','C:/two/rac.exe']
        for answer, expected in (('2',choices[1]),('', 'rac'),('C:/custom/rac.exe','C:/custom/rac.exe')):
            with self.subTest(answer=answer), patch.object(discovery, 'rac_paths', return_value=choices):
                output = io.StringIO()
                screen = TerminalSetup(None, io.StringIO(answer + '\n'), output)
                self.assertEqual(screen.rac_executable('rac'), expected)
                self.assertIn('2  ' + choices[1], output.getvalue())

    def test_manual_connection_detects_type_without_retaining_credentials(self):
        base = dict(id='sample', name='', mode='unknown', connection='')
        terminal = TerminalSetup(None, io.StringIO('\n\nSrvr="example.invalid:1541";Ref="test";\n'), io.StringIO())
        entered = terminal.base_fields(base)
        self.assertEqual((entered['mode'], entered['connection']), ('server', 'Srvr=example.invalid:1541;Ref=test'))
        self.assertEqual(entered['name'], 'test')
        file_base = discovery.manual_connection('unknown', r'"C:\Local Test\Base"')
        self.assertEqual(file_base, dict(mode='file', connection=r'C:\Local Test\Base', name='Base'))
        with self.assertRaisesRegex(InputError, 'без имени пользователя') as error:
            discovery.manual_connection('unknown', 'Srvr=test;Ref=demo;Usr=example;Pwd=placeholder;')
        self.assertNotIn('placeholder', str(error.exception))

    def test_file_database_path_matches_registered_directory(self):
        for offered, directory, name in (
            (r'"C:\Local Test\Base\1Cv8.1CD"', r'C:\Local Test\Base', 'Base'),
            (r'File="\\example.invalid\test-share\Учебная ИБ\1cv8.1cd";',
             r'\\example.invalid\test-share\Учебная ИБ', 'Учебная ИБ'),
            ('/tests/Archive/1Cv8.1CD', '/tests/Archive', 'Archive'),
        ):
            with self.subTest(offered=offered):
                self.assertEqual(discovery.manual_connection('unknown', offered),
                                 dict(mode='file', connection=directory, name=name))
                self.assertEqual(discovery.lookup_address(offered),
                                 discovery.lookup_address(directory))
        directory = 'C:\\Local Test\\1Cv8.1CD\\'
        self.assertEqual(discovery.manual_connection('file', directory, 'Existing name')['connection'], directory)

    def test_first_starter_falls_back_to_confirmed_file_only_without_rows_or_marked_bases(self):
        starter = self.root / 'file-first.v8i'
        starter.write_text('[Обмен]\nConnect=Srvr="training.invalid";Ref="orders";\nID=east\n', encoding='utf-8')
        path = self.root / 'Рабочий Отчёт.JsOn'
        for index, (answers, source) in enumerate((
            (f'"{path}"\n1\n', True), (f'{path}\n0\n1\n', False), (f'+1\n{path}\n\n', False)
        )):
            with self.subTest(index=index), patch.object(discovery, 'default_starter_path', return_value=starter):
                setup, output = SetupProfile(self.state / str(index)), io.StringIO()
                result = TerminalSetup(setup, io.StringIO(answers), output).first_starter()
                self.assertEqual(result['status'], 'saved')
                view = effective_profile(setup.saved)
                if source:
                    self.assertEqual([(s['type'], s['path']) for s in view['sources']], [('apdex', str(path))])
                    self.assertEqual(view['bases'][0]['connection'], '')
                    self.assertIn(path.name, output.getvalue())
                else:
                    self.assertEqual(view['sources'], [])
                    self.assertIn('training.invalid', view['bases'][0]['connection'])
                self.assertFalse(path.exists())

    def test_starter_question_is_explicit_unbound_and_cleared_on_new_input(self):
        starter = self.root / 'choices.v8i'
        starter.write_text('[Продажи]\nConnect=Srvr="demo.invalid";Ref="orders";', encoding='utf-8-sig')
        question = 'Долго проводится, заказ клиента!'
        for index, (answers, expected) in enumerate((
                ([question, ':вопрос'], True),
                ([question, '', ':вопрос'], True),
                ([question, ''], False),
                ([question, 'Продажи', ':вопрос'], False),
                ([question, 'пароль от сайта', ':вопрос'], False),
                (['+1', question, ':вопрос'], False),
                (['Тормозит…', ':вопрос'], True))):
            state = self.state / str(index)
            setup, output = SetupProfile(state), io.StringIO()
            wizard = TerminalSetup(setup, io.StringIO('\n'.join(answers+['0',''])), output)
            with self.subTest(index=index), patch.object(discovery, 'default_starter_path', return_value=starter):
                self.assertIsNone(wizard.first_starter())
                text = output.getvalue()
                self.assertEqual(text.count('[ТЭ1:'), int(expected))
                if expected:
                    self.assertIn('Жалоба сотрудника «'+('Тормозит' if index==6 else 'Долго проводится заказ клиента')+'»', text)
                if index == 1:
                    self.assertIn('PLAYBOOK-SLOW-DOCUMENT-POSTING', text)
                self.assertIsNone(setup.saved)
                self.assertIsNone(profiles.load_profile(state))

    def test_no_match_can_search_local_articles_then_keep_searching_for_a_base(self):
        starter = self.root / 'words.v8i'
        starter.write_text('[Тестовая база]\nConnect=Srvr="dev.invalid";Ref="orders";\nID=first\n', encoding='utf-8')
        question = 'долго проводится заказ клиента'
        with patch.object(discovery, 'default_starter_path', return_value=starter):
            for index, (answers, searched) in enumerate((
                (question + '\n\nТестовая база\n\n', True),
                (question + '\n0\n', False),
                ('+1\n' + question + '\n\n', False),
                ('пароль от базы\n\n0\n', False),
                ('Тестовая база\n\n', False),
            )):
                with self.subTest(index=index):
                    setup, output = SetupProfile(self.state / str(index)), io.StringIO()
                    result = TerminalSetup(setup, io.StringIO(answers), output).first_starter()
                    self.assertEqual('PLAYBOOK-SLOW-DOCUMENT-POSTING' in output.getvalue(), searched)
                    if answers.endswith('0\n'):
                        self.assertIsNone(result)
                        self.assertIsNone(setup.saved)
                    else:
                        self.assertEqual(result['status'], 'saved')
                        self.assertEqual(setup.saved['bases'][0]['registrations'][0]['entry_id'], 'first')

    def test_unknown_starter_address_can_be_saved_after_enter_only_if_no_base_was_marked(self):
        starter = self.root / 'one.v8i'
        starter.write_text('[Список]\nConnect=Srvr="dev.invalid";Ref="orders";\nID=first\n', encoding='utf-8')
        first, new = 'Srvr=dev.invalid;Ref=orders', 'Srvr=dev.invalid:1551;Ref=orders'
        for index, (answers, expected, offered) in enumerate((
            (new + '\n\n', new, True),
            ('File="C:\\Work\\File Base";\n\n', 'C:\\Work\\File Base', True),
            (new + '\n0\n', None, True),
            (new + '\nno longer wanted\n\n0\n', None, True),
            ('+1\n' + new + '\n\n', first, False),
            ('Ref="orders";Srvr="dev.invalid:1541";\n\n', first, False),
            (new + ';Pwd=dont-display\n\n0\n', None, False),
            ('Ref=orders\n\n0\n', None, False),
            ('Srvr=dev.invalid\n\n0\n', None, False),
            ('Ref=not-present\n\n0\n', None, False),
        )):
            with self.subTest(index=index), patch.object(discovery, 'default_starter_path', return_value=starter):
                setup, output = SetupProfile(self.state / str(index)), io.StringIO()
                result = TerminalSetup(setup, io.StringIO(answers), output).first_starter()
                self.assertEqual('Enter — добавить эту базу' in output.getvalue(), offered)
                self.assertNotIn('dont-display', output.getvalue())
                if expected is None:
                    self.assertIsNone(result)
                    self.assertIsNone(setup.saved)
                    continue
                self.assertEqual(result['status'], 'saved')
                self.assertEqual([b['connection'] for b in effective_profile(setup.saved)['bases']], [expected])
                self.assertEqual(bool(setup.saved['bases'][0].get('registrations')), expected == first)

    def test_first_starter_accepts_the_displayed_address_and_canonical_address(self):
        starter = self.root / 'templated.v8i'
        starter.write_text('[Обмен]\nConnect=Srvr="training.invalid";Ref="orders/east";\nID=east\n'
                           '[Обмен]\nConnect=Srvr="secondary.invalid";Ref="orders/east";\nID=other\n', encoding='utf-8')
        for index, phrase in enumerate(('training.invalid / orders/east', 'Srvr=training.invalid;Ref=orders/east')):
            with self.subTest(phrase=phrase), patch.object(discovery, 'default_starter_path', return_value=starter):
                output = io.StringIO()
                setup = SetupProfile(self.state / str(index))
                terminal = TerminalSetup(setup, io.StringIO(phrase + '\n1\n0\n'), output)
                result = terminal.first_starter()
                self.assertIsNotNone(result, 'the address from the portal must identify a displayed base')
                self.assertEqual(result['status'], 'saved')
                self.assertIn('training.invalid / orders/east', output.getvalue())
                self.assertIn('Найдено 1 из 2.', output.getvalue())
                self.assertEqual(setup.saved['bases'][0]['registrations'][0]['entry_id'], 'east')

    def test_exact_pasted_starter_address_and_enter_do_not_select_a_similar_name(self):
        rows = [dict(name='Обмен', mode='server', connection='Srvr=lab;Ref=orders2'),
                dict(name='Обмен', mode='server', connection='Srvr=lab;Ref=orders')]
        for query in ('Srvr="lab";Ref="orders";', 'Ref="orders";Srvr="lab";'):
            with self.subTest(query=query):
                output = io.StringIO()
                terminal = TerminalSetup(None, io.StringIO(query + '\n\n'), output)
                self.assertEqual(terminal.choose_bases(rows, multiple=True), [rows[1]])
                self.assertIn('Найдено 1 из 2.', output.getvalue())
                self.assertIn('Enter — выбрать найденную базу.', output.getvalue())
        output = io.StringIO()
        terminal = TerminalSetup(None, io.StringIO('orders\n\n0\n'), output)
        self.assertEqual(terminal.choose_bases(rows, multiple=True), [])

    def test_file_name_can_select_a_registered_folder_without_changing_exact_case(self):
        rows = [dict(name='Учёт склада', mode='file', connection=r'C:\Lab\Orders'),
                dict(name='Архив склада', mode='file', connection=r'C:\Lab\Orders2'),
                dict(name='Основной Linux', mode='file', connection='/var/lib/onec/Orders'),
                dict(name='Другой Linux', mode='file', connection='/var/lib/onec/orders')]
        for query, selected in ((r'C:\LAB\Orders\1Cv8.1CD', 0),
                                ('/var/lib/onec/Orders/1Cv8.1CD', 2),
                                ('File="/var/lib/onec/orders";', 3),
                                ('учет склад', 0)):
            with self.subTest(query=query):
                output = io.StringIO()
                terminal = TerminalSetup(None, io.StringIO(query + '\n\n0\n'), output)
                self.assertEqual(terminal.choose_bases(rows, multiple=True), [rows[selected]])
                self.assertIn('Найдено 1 из 4.', output.getvalue())

    def test_multiple_starter_selection_survives_search_page_and_numeric_names(self):
        starter = self.root / 'large.v8i'
        entries = [(f'Отдел {i:03d}', f'ref-{i:03d}') for i in range(120)]
        entries.extend([('Отправитель', 'sending'), ('Получатель', 'receiving')])
        starter.write_text('\n'.join(f'[{name}]\nConnect=Srvr="lab.invalid";Ref="{ref}";' for name, ref in entries), encoding='utf-8')
        found = discovery.inspect_starter(starter)
        output = io.StringIO()
        setup = SetupProfile(self.state)
        inputs = ['sending', '+1', '/042', '+1', '-1', 'receiving', '+1', '', '0']
        terminal = TerminalSetup(setup, io.StringIO('\n'.join(inputs)+'\n'), output)
        terminal.select_bases(found)
        self.assertEqual([base['name'] for base in setup.view['bases']], ['Отправитель', 'Получатель'])
        transcript = output.getvalue()
        self.assertIn('Отдел 042', transcript)
        self.assertIn('Отмечено 2', transcript)
        self.assertIsNone(profiles.load_profile(self.state), 'marking choices is still only a draft')
        cancelled = SetupProfile(self.state)
        TerminalSetup(cancelled, io.StringIO('>\n+1\n0\n'), io.StringIO()).select_bases(found)
        self.assertEqual(cancelled.view['bases'], [])

    def test_native_journal_recognized_from_directory_or_part_without_implicit_read(self):
        paths = [
            (r'\\mock.invalid\share\1Cv8Log\1Cv8.lgf', r'\\mock.invalid\share\1Cv8Log'),
            (r'D:\Synthetic Copy\1Cv8Log\20261125000000.LGP', r'D:\Synthetic Copy\1Cv8Log'),
            ('/data/archive/1Cv8.lgf', '/data/archive'),
            ('/data/journal/1cv8log', '/data/journal/1cv8log')]
        for i, (path, folder) in enumerate(paths):
            with self.subTest(path=path):
                state = self.state / str(i)
                output = io.StringIO()
                setup = SetupProfile(state)
                result = TerminalSetup(setup, io.StringIO(f'"{path}"\n1\n'), output).run()
                self.assertEqual(result['status'], 'saved')
                profile = effective_profile(profiles.load_profile(state))
                self.assertEqual([b['mode'] for b in profile['bases']], ['unknown'])
                self.assertEqual([(s['type'], s['path']) for s in profile['sources']], [('jr', folder)])
                if folder != path:
                    self.assertIn(folder, output.getvalue())
                    self.assertIn('ко всей папке', output.getvalue())

    def test_pasted_journal_path_does_not_repeat_or_retain_credentials(self):
        for i, key in enumerate(('password', 'token', 'логин', 'usr')):
            state = self.state / str(i)
            setup, output = SetupProfile(state), io.StringIO()
            path = '/example/' + key + '=fakeSensitiveValue/1cv8log/1cv8.lgf'
            TerminalSetup(setup, io.StringIO(path+'\n0\n'), output).run()
            self.assertNotIn('fakeSensitiveValue', output.getvalue())
            self.assertIn('без учётных данных', output.getvalue())
            self.assertIsNone(profiles.load_profile(state))
            self.assertFalse(setup.changed)

    def test_native_journal_not_saved_when_cancelled_or_directory_is_ambiguous(self):
        for i, (path, reply) in enumerate((
                ('/archives/daily/1cv8.lgf', '0\n'), ('/1cv8.lgf', ''), (r'C:\1Cv8.lgf', ''),
                (r'\\mock.invalid\share\1Cv8.lgf', ''), (r'D:\data\..\1Cv8.lgf', ''))):
            with self.subTest(path=path):
                state = self.state / str(i)
                setup = SetupProfile(state)
                TerminalSetup(setup, io.StringIO(path+'\n'+reply+'0\n'), io.StringIO()).run()
                self.assertIsNone(profiles.load_profile(state))
                self.assertFalse(setup.changed)

    def test_clean_cli_saves_a_pasted_address_and_never_asks_for_known_fields(self):
        for index, (address, mode, name, stored) in enumerate((
            ('Srvr="training.invalid:1541";Ref="orders/east";', 'server', 'orders/east', 'Srvr=training.invalid:1541;Ref=orders/east'),
            (str(self.root / 'Учебная база'), 'file', 'Учебная база', str(self.root / 'Учебная база')),
        )):
            with self.subTest(mode=mode):
                output = io.StringIO()
                setup = SetupProfile(self.state / str(index))
                result = TerminalSetup(setup, io.StringIO(address + '\n0\n'), output).run()
                self.assertEqual(result['status'], 'saved')
                saved, = setup.view['bases']
                self.assertEqual((saved['name'], saved['mode'], saved['connection']), (name, mode, stored))
                self.assertNotIn('Название ИБ (', output.getvalue())
                self.assertNotIn('Выбрать тип', output.getvalue())
                self.assertNotIn('Убрать источник из профиля', output.getvalue())

    def test_clean_cli_refuses_credentials_and_only_asks_for_an_unknown_name(self):
        setup = SetupProfile(self.state)
        output = io.StringIO()
        inputs = ['Srvr=training.invalid;Ref=sample;Pwd=placeholder;', 'WS=https://training.invalid/app', 'Учебная публикация', '0']
        result = TerminalSetup(setup, io.StringIO('\n'.join(inputs)+'\n'), output).run()
        self.assertEqual(result['status'], 'saved')
        self.assertEqual(setup.view['bases'][0]['name'], 'Учебная публикация')
        self.assertEqual(setup.view['bases'][0]['connection'], 'https://training.invalid/app')
        self.assertIn('без имени пользователя', output.getvalue())
        self.assertNotIn('placeholder', output.getvalue() + str(setup.saved))

    def test_initial_menu_without_actions_creates_no_profile_or_investigation(self):
        result, prompt = self.configure(['0'])
        self.assertEqual(result['status'], 'closed')
        self.assertIn('Добавить готовый журнал', prompt)
        self.assertIsNone(result['profile_revision'])
        self.assertIsNone(result['investigation_id'])
        self.assertFalse((self.state / 'profiles').exists())
        self.assertFalse((self.state / 'investigations').exists())

    def test_first_starter_selection_saves_and_returns_the_linked_case(self):
        starter = self.root / 'ibases.v8i'
        starter.write_text('[Бухгалтерия]\nConnect=Srvr="one-c-1";Ref="acc";\nID=first\n'
                           '[Бухгалтерия]\nConnect=Srvr="one-c-2";Ref="acc";\nID=second\n', encoding='utf-8')
        case = investigations.create(self.state, {'task': 'Проверка обмена'})
        out = io.StringIO()
        with patch.object(discovery, 'default_starter_path', return_value=starter), \
             patch.object(discovery, 'inspect_ras', side_effect=AssertionError('starter contacted RAS')):
            result = run_setup(self.state, investigation_id=case['investigation_id'],
                               stdin=io.StringIO('one-c-2\n1\n'), output=out)
        self.assertEqual(result['status'], 'saved')
        self.assertEqual(result['investigation_id'], case['investigation_id'])
        self.assertEqual(result['investigation_revision'], case['revision'] + 1)
        saved = investigations.load(self.state, case['investigation_id'])['profile_snapshot']
        self.assertEqual(result['profile_revision'], saved['revision'])
        self.assertEqual(saved['bases'][0]['registrations'][0]['entry_id'], 'second')
        self.assertEqual(effective_profile(saved)['bases'][0]['connection'], 'Srvr=one-c-2;Ref=acc')
        self.assertIn('Найдено 1 из 2.', out.getvalue())

    def test_multiline_starter_selection_ambiguity_keeps_previous_marks_and_retry_deduplicates(self):
        starter = self.root / 'participants.v8i'
        starter.write_text('[Один]\nConnect=Srvr="one.invalid";Ref="orders";\n'
                           '[Два]\nConnect=Srvr="two.invalid";Ref="orders";\n'
                           '[Архив]\nConnect=Srvr="one.invalid";Ref="archive";', encoding='utf-8-sig')
        out = io.StringIO()
        with patch.object(discovery, 'default_starter_path', return_value=starter), \
             patch.object(discovery, 'inspect_ras', side_effect=AssertionError('unexpected network')):
            result = run_setup(self.state, output=out, stdin=io.StringIO(
                '+1\n:список\nДва\norders\nnot-present\n\n:список\nДва\n'
                'Srvr="two.invalid:1541";Ref="orders";\n\n\n'))
        self.assertEqual(result['status'], 'saved')
        saved = profiles.load_profile(self.state)
        self.assertEqual([base['name'] for base in saved['bases']], ['Один', 'Два'])
        self.assertIn('Строка 2 — несколько совпадений', out.getvalue())
        self.assertIn('Строка 3 — совпадений нет', out.getvalue())

    def test_multiline_lookup_respects_path_case_limits_and_private_connection_options(self):
        rows = [dict(id='web', name='Публикация', mode='unknown', connection='https://catalog.invalid/ERP'),
                dict(id='file', name='Файловая', mode='file', connection='/data/Test'),
                dict(id='server', name='Сервер', mode='server', connection='Srvr=training.invalid;Ref=orders')]
        queries = ['WS="https://CATALOG.invalid:443/ERP";', 'https://catalog.invalid/erp', '/data/Test', '/data/test',
                   'Srvr=training.invalid;Ref=orders;Pwd=placeholder;', 'https://catalog.invalid/ERP?token=placeholder',
                   'Srvr=TRAINING.invalid:1541;Ref=ORDERS', 'Srvr=training.invalid:1542;Ref=orders']
        result = discovery.match_starter_lines(rows, '\n'.join(queries))
        self.assertEqual([row.get('id') for row in result], ['web', None, 'file', None, None, None, 'server', None])
        self.assertNotIn('placeholder', str(result))
        for value in ('', 'x\n'*101, 'x'*65537):
            with self.assertRaises(InputError):
                discovery.match_starter_lines(rows, value)

    def test_first_selection_keeps_only_two_filtered_participants_in_the_same_case(self):
        starter = self.root / 'exchange.v8i'
        starter.write_text('\n'.join(f'[База {n:03}]\nConnect=Srvr="training.invalid";Ref="unit_{n:03}";'
                                     for n in range(150)), encoding='utf-8-sig')
        case = investigations.create(self.state, dict(task='Обмен остановился'))
        with patch.object(discovery, 'default_starter_path', return_value=starter):
            result = run_setup(self.state, investigation_id=case['investigation_id'],
                               stdin=io.StringIO('unit_105\n+1\nunit_047\n+1\n\n'), output=io.StringIO())
        self.assertEqual(result['investigation_revision'], case['revision'] + 1)
        saved = investigations.load(self.state, case['investigation_id'])['profile_snapshot']
        self.assertEqual([base['name'] for base in saved['bases']], ['База 105','База 047'])
        self.assertTrue(all(len(base['registrations']) == 1 for base in saved['bases']))

    def test_start_from_tj_then_select_exchange_participants_and_shared_ras(self):
        journal = self.root / 'first.log'
        journal.write_bytes(b'2026-11-24T12:15:10.123456-0,CALL,1,Context=PrivateMember\n')
        result, _ = self.configure(['1', '1', journal, '1', '2', '+03:00', '8'])
        self.assertEqual(result['status'], 'materials_saved')
        self.assertIsNone(result['profile_revision'])
        self.assertNotIn('PrivateMember', str(result))
        self.assertNotIn(str(journal), str(result))
        case_id = result['investigation_id']
        attachment = result['materials'][0]['attachment']
        saved_case = investigations.load(self.state, case_id)
        self.assertEqual(saved_case['revision'], result['investigation_revision'])
        self.assertIsNone(saved_case['profile_snapshot'])
        self.assertEqual(saved_case['attachments'][0]['id'], attachment)

        starter = self.root / 'selected.v8i'
        entries = [(f'Другая-{i:03d}', f'other_{i}') for i in range(128)]
        entries.extend([('Обмен Отправитель', 'sending'), ('Обмен Получатель', 'receiving')])
        starter.write_text('\n'.join(f'[{label}]\nConnect=Srvr="dev.invalid";Ref="{ref}";\n'
                                     for label, ref in entries), encoding='utf-8')
        result, prompt = self.configure([
            '3', '1', starter, 'обмен', '1,2',
            '2', '4', '1,2', 'ras.invalid:1545', '', '',
            '2', '1', '1', '', journal, '', '',
            '4', 'Технологический', '1',
            '8',
        ], '--investigation', case_id)
        self.assertIn('Найдено 130 из 130', prompt)
        self.assertIn('Найдено 2 из 130', prompt)
        self.assertNotIn('Другая-127', prompt)
        self.assertIn('Заголовок прочитан', prompt)
        self.assertEqual(result['status'], 'saved')
        self.assertEqual(result['investigation_id'], case_id)
        after = investigations.load(self.state, case_id)
        self.assertEqual(after['revision'], saved_case['revision'] + 1)
        self.assertEqual(after['attachments'], saved_case['attachments'])
        graph = after['profile_snapshot']
        self.assertEqual(graph['revision'], result['profile_revision'])
        self.assertEqual(len([c for c in graph['connections'] if c['kind'] == 'rac']), 1)
        self.assertEqual([row['name'] for row in graph['bases']], ['Обмен Отправитель', 'Обмен Получатель'])
        sources = {row['type']: row for row in graph['sources']}
        self.assertEqual(sources['rac']['base_ids'], [base['id'] for base in graph['bases']])
        self.assertEqual(sources['tj']['base_ids'], [graph['bases'][0]['id']])

    def test_journal_registration_without_infobase_is_attached_to_a_case(self):
        journal = ROOT / 'tests' / 'fixtures' / 'native-jr'
        result, _ = self.configure(['1', '2', journal, '1', '+03:00', '8'])
        self.assertEqual(result['status'], 'materials_saved')
        self.assertIsNone(result['profile_revision'])
        case = investigations.load(self.state, result['investigation_id'])
        self.assertEqual(case['attachments'][0]['id'], result['materials'][0]['attachment'])
        self.assertEqual(case['attachments'][0]['kind'], 'artifact')

    def test_import_registration_uses_selected_build_without_assuming_the_case_clock(self):
        journal = str(ROOT / 'tests' / 'fixtures' / 'native-jr')
        setup = SetupProfile(self.state)
        setup.case = {'episode': {'utc_offset': '+08:00'}}
        terminal = TerminalSetup(setup, io.StringIO('2\n\n'), io.StringIO())
        self.assertEqual(terminal.material_settings('jr', journal), {'platform_version': '8.3.27.2074'})
        result, _ = self.configure(['1', '2', journal, '1', '', '8'])
        self.assertEqual(result['status'], 'materials_saved')
        self.assertTrue(result['materials'][0]['attachment'])

    def test_hourly_file_offers_the_wall_hour_and_requires_an_explicit_offset(self):
        from src.techexpert import native_tj

        path = self.root / 'rphost_4892_26112608.LOG'
        for answer, expected in [('1', '+03:00'), ('2', '+00:00'), ('+05:45', '+05:45'),
                                 ('+26:00\n-03:30', '-03:30'), ('2026-11-26T08:00:00+04:00', '+04:00')]:
            with self.subTest(answer=answer):
                output = io.StringIO()
                setup = SetupProfile(self.state)
                terminal = TerminalSetup(setup, io.StringIO('2\n' + answer + '\n'), output)
                result = terminal.material_settings('tj', path)
                self.assertEqual(native_tj.validate_profile(result, path)['file_hour'], '2026-11-26T08:00:00' + expected)
                self.assertIn('26.11.2026 08:00', output.getvalue())
                self.assertIsNone(setup.case)
        for filename in ('26023006.log', '26112625.log', 'my-snapshot.log', '26112608.log.extra'):
            self.assertIsNone(native_tj.suggested_file_hour(self.root / filename))
        opaque = self.root / 'snapshot.log'
        terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('2\n2026-11-26T08:00:00-03:30\n'), io.StringIO())
        self.assertEqual(terminal.material_settings('tj', opaque)['file_hour'], '2026-11-26T08:00:00-03:30')

    def test_terminal_recognizes_native_json_before_asking_for_the_offset(self):
        from src.techexpert import native_tj

        path = self.root / 'ibcmd_502_26112608.log'
        path.write_bytes(native_tj.BOM + b'{"ts":"2026-11-26T08:03:00.000001","duration":"17",'
                         b'"name":"DBV8DBEng","depth":"3"}\r\n')
        output = io.StringIO()
        terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('2\n+05:45\n'), output)
        settings = terminal.material_settings('tj', path)
        self.assertEqual(settings['format'], native_tj.JSON_FORMAT)
        self.assertEqual(settings['placement'], 'plain')
        self.assertEqual(settings['utc_offset'], '+05:45')
        self.assertNotIn('file_hour', settings)
        self.assertIn('Распознан JSON ТЖ', output.getvalue())

    def test_unknown_journal_writer_retains_path_without_reading_or_importing(self):
        journal = self.root / 'not-yet-provided' / '1Cv8Log'
        result, prompt = self.configure(['1','2', journal, '', '1', '2',journal,'0','8'])
        self.assertEqual(result['status'], 'saved')
        self.assertIn('Этот путь уже есть в настройках', prompt)
        view = effective_profile(profiles.load_profile(self.state))
        source, = view['sources']
        self.assertEqual(source['path'], str(journal))
        self.assertNotIn('platform_version', source['settings'])
        self.assertNotIn('utc_offset', source['settings'])
        self.assertEqual(view['bases'][0]['mode'], 'unknown')
        self.assertFalse(journal.exists())
        self.assertFalse((self.state / 'investigations').exists())

    def test_unavailable_build_or_missing_tj_hour_keeps_the_declared_version(self):
        for version, answers in [('8.3.28.1234',['8.3.28.1234']), ('8.3.27.2074',['2',''])]:
            with self.subTest(version=version):
                path = str(self.root / version / '26121010.log')
                setup = SetupProfile(self.state)
                terminal = TerminalSetup(setup, io.StringIO('\n'.join(answers) + '\n'), io.StringIO())
                self.assertIsNone(terminal.material_settings('tj', path))
                source, = setup.view['sources']
                self.assertEqual(source['settings'], {'platform_version': version})
                self.assertEqual(source['path'], path)
                self.assertFalse(Path(path).exists())
                self.assertIsNone(setup.case)

    def _save_setup_draft(self, case=None, name='Ожидает проверки'):
        setup = SetupProfile(self.state, case)
        setup.add_bases([dict(id='sender', mode='server', name=name, connection='Srvr=dev.invalid;Ref=send')])
        return setup.save_draft()['draft_id']

    def test_continue_terminal_draft_is_an_explicit_menu_choice(self):
        identity = self._save_setup_draft()
        setup, output = SetupProfile(self.state), io.StringIO()
        result = TerminalSetup(setup, io.StringIO('0\n'), output).run()
        self.assertIn('16 Продолжить последний черновик', output.getvalue())
        self.assertNotIn(identity, output.getvalue())
        self.assertNotIn('Ожидает проверки', output.getvalue())
        self.assertFalse(setup.changed)
        self.assertEqual(result['status'], 'closed')
        self.assertIsNone(profiles.load_profile(self.state))
        result, output = self.configure(['16', '8'])
        self.assertIn('Черновик открыт', output)
        self.assertNotIn(identity, output)
        self.assertEqual(result['status'], 'saved')
        self.assertEqual(SetupProfile(self.state).view['bases'][0]['name'], 'Ожидает проверки')
        self.assertIsNone(SetupProfile(self.state).recent_draft())

    def test_continue_terminal_draft_from_starter_without_saving_or_reading_sources(self):
        self._save_setup_draft()
        starter = self.root / 'one.v8i'
        starter.write_text('[Другая база]\nConnect=Srvr="dev.invalid";Ref="orders";\nID=first\n', encoding='utf-8')
        setup, output = SetupProfile(self.state), io.StringIO()
        with patch.object(discovery, 'default_starter_path', return_value=starter), patch(
                'src.techexpert.terminal_setup.check_source') as check:
            TerminalSetup(setup, io.StringIO(':черновик\n'), output).first_starter()
            check.assert_not_called()
        self.assertIn('Введите :черновик', output.getvalue())
        self.assertEqual([x['name'] for x in setup.view['bases']], ['Ожидает проверки'])
        self.assertTrue(setup.changed)
        self.assertIsNone(setup.recent_draft())
        self.assertIsNone(profiles.load_profile(self.state))

    def test_latest_setup_draft_is_bound_to_the_displayed_choice_case_and_revision(self):
        case_id = investigations.create(self.state, dict(task='Обмен остановился'))['investigation_id']
        old = self._save_setup_draft(case_id)
        self.assertIsNone(SetupProfile(self.state).recent_draft())
        shell = SetupProfile(self.state, case_id)
        receipt = shell.recent_draft()
        self.assertEqual(receipt['draft_id'], old)
        new = self._save_setup_draft(case_id, 'Следующий')
        with self.assertRaises(InputError):
            shell.open_recent_draft(receipt)
        self.assertFalse(shell.changed)
        self.assertEqual(shell.recent_draft()['draft_id'], new)
        self.assertEqual(SetupProfile.resume(self.state, old).view['bases'][0]['name'], 'Ожидает проверки')
        investigations.revise(self.state, case_id, dict(episode=dict(operation='Выгрузка')),
                              expected_revision=shell.case['revision'])
        with self.assertRaises(InputError):
            shell.open_recent_draft(shell.recent_draft())
        self.assertIsNone(SetupProfile(self.state, case_id).recent_draft())
        self.assertFalse(shell.changed)

    def test_recent_setup_draft_preserves_edits_and_rejects_replaced_bytes(self):
        key = self._save_setup_draft()
        setup = SetupProfile(self.state)
        shown = setup.recent_draft()
        path = self.state / 'setup-drafts' / (key + '.json')
        document = fs.read(path)
        document['profile']['name'] = 'Подмена'
        fs.write(path, document)
        with self.assertRaisesRegex(InputError, 'изменилось'):
            setup.open_recent_draft(shown)
        self.assertFalse(setup.changed)
        setup.add_bases([dict(id='b', mode='server', name='Правка', connection='Srvr=dev.invalid;Ref=b')])
        with self.assertRaises(InputError):
            setup.open_recent_draft(shown)
        self.assertEqual(setup.view['bases'][0]['name'], 'Правка')
        self.assertIsNone(profiles.load_profile(self.state))

    def test_invalid_reference_does_not_prevent_normal_menu_or_expose_data(self):
        self._save_setup_draft()
        setup = SetupProfile(self.state)
        fs.write(setup._recent_folder() / 'latest.json', {'draft_id': '../secret-data'})
        output = io.StringIO()
        result = TerminalSetup(setup, io.StringIO('0\n'), output).run()
        self.assertEqual(result['status'], 'closed')
        self.assertIn('Не удалось проверить последний черновик', output.getvalue())
        self.assertNotIn('secret-data', output.getvalue())
        self.assertNotIn('16 Продолжить', output.getvalue())

    def test_draft_remains_accessible_if_only_the_menu_update_fails(self):
        write = fs.write

        def fail_menu(path, data):
            if path.name == 'latest.json':
                raise OSError('synthetic write failure')
            return write(path, data)

        setup = SetupProfile(self.state)
        setup.add_bases([dict(id='new', mode='server', name='Восстановление', connection='Srvr=dev.invalid;Ref=b')])
        output = io.StringIO()
        with patch.object(fs, 'write', side_effect=fail_menu):
            result = TerminalSetup(setup, io.StringIO('9\n'), output).run()
        self.assertEqual(result['status'], 'draft_saved')
        self.assertIn('обновить меню не удалось', output.getvalue())
        self.assertIn('--resume ' + result['draft_id'], output.getvalue())
        self.assertNotIn('пункт 16', output.getvalue())
        self.assertEqual(SetupProfile.resume(self.state, result['draft_id']).view, setup.view)
        self.assertIsNone(profiles.load_profile(self.state))

    def test_file_base_draft_is_private_and_can_be_resumed_and_saved(self):
        result, prompt = self.configure(['3', '3', 'Файловая ИБ', '2', self.root / 'infobase', '9'])
        self.assertEqual(result['status'], 'draft_saved')
        self.assertIn('--resume ' + result['draft_id'], prompt)
        self.assertIsNone(profiles.load_profile(self.state))
        resumed, prompt = self.configure(['8'], '--resume', result['draft_id'])
        self.assertEqual(resumed['status'], 'saved')
        self.assertIn('Файловая ИБ', prompt)
        view = effective_profile(profiles.load_profile(self.state))
        self.assertEqual(view['bases'][0]['mode'], 'file')
        self.configure([], '--resume', result['draft_id'], exit_code=2)
        self.assertEqual(profiles.load_profile(self.state)['revision'], resumed['profile_revision'])

    def test_source_catalog_picker_and_exact_or_git_choices(self):
        project = self.root / 'local-project'
        export = project / 'src' / 'cf'
        export.mkdir(parents=True)
        (export / 'Configuration.xml').touch()
        for option, kind, expected in [('1', 'catalog', export), ('2', 'git', project), ('3', 'catalog', project)]:
            with self.subTest(option=option):
                setup = SetupProfile(self.state)
                setup.add_bases([dict(id='sample', name='Учебная', mode='file', connection=str(self.root / 'base'))])
                answers = ['3', str(project), option]
                if kind == 'git':
                    answers.append('HEAD')
                output = io.StringIO()
                TerminalSetup(setup, io.StringIO('\n'.join(answers) + '\n'), output).edit_source()
                source, = setup.view['sources']
                self.assertEqual(source['settings']['kind'], kind)
                self.assertEqual(source['path'], str(expected))
                self.assertEqual('Найдена выгрузка' in output.getvalue(), option == '1')

    def test_pasted_configuration_folder_or_descriptor_offers_a_source_without_a_base(self):
        for suffix in ('', '/Configuration.xml'):
            with self.subTest(suffix=suffix):
                sample = self.root / 'Новый проект' / 'src' / 'cf'
                path = str(sample) + suffix
                self.state = self.root / ('from-file' if suffix else 'from-folder')
                saved, prompt = self.configure(['"' + path + '"', '1'])
                self.assertEqual(saved['status'], 'saved')
                self.assertIn('Исходники 1С', prompt)
                view = effective_profile(profiles.load_profile(self.state))
                self.assertEqual([(b['mode'], b['connection']) for b in view['bases']], [('unknown', '')])
                source, = view['sources']
                self.assertEqual((source['type'], source['path'], source['settings']['kind']), ('source', str(sample), 'catalog'))
                self.assertFalse(sample.exists())

    def test_pasted_configuration_folder_is_ambiguous_and_keeps_explicit_file_choice(self):
        from src.techexpert.terminal_setup import _pasted_source
        for address in (r'\\files\share\Repo\SRC\CF\\', '/mnt/work/src/cf', 'D:/ERP/Configuration.XML'):
            self.assertEqual(_pasted_source(address).kinds, ('source',))
        for address in ('/mnt/work/src/cf2', '/mnt/work/cf', '/mnt/work/src/cf/folder', '/mnt/work/Configuration.xml.tmp'):
            self.assertIsNone(_pasted_source(address))
        sample = self.root / 'src' / 'cf'
        saved, prompt = self.configure([sample, '2'])
        self.assertIn('Папка файловой базы 1С', prompt)
        view = effective_profile(profiles.load_profile(self.state))
        self.assertEqual([(b['mode'], b['connection']) for b in view['bases']], [('file', str(sample))])
        self.assertFalse(view['sources'])

    def test_pasted_configuration_descriptor_never_expands_to_root_or_saves_on_back(self):
        closed, prompt = self.configure(['D:/Configuration.xml', 'D:/a/../Configuration.xml',
                                         'D:/safe/Configuration.xml', '0', '0'])
        self.assertIn('отдельную папку', prompt)
        self.assertEqual(closed['status'], 'closed')
        self.assertIsNone(profiles.load_profile(self.state))

    def test_paste_measurement_file_in_clean_terminal_setup(self):
        sample = self.root / 'saved measurements.json'
        saved, prompt = self.configure([sample,'1'])
        self.assertIn('Что находится по этому пути?',prompt)
        self.assertEqual(saved['status'],'saved')
        view=effective_profile(profiles.load_profile(self.state))
        self.assertEqual([(b['mode'],b['connection']) for b in view['bases']], [('unknown','')])
        self.assertEqual([(s['type'],s['path']) for s in view['sources']], [('apdex',str(sample))])
        self.assertFalse(sample.exists())

    def test_folder_named_like_measurements_can_still_be_an_infobase(self):
        folder = self.root / 'reference.json'
        folder.mkdir()
        saved, _ = self.configure([folder,'4'])
        self.assertEqual(saved['status'],'saved')
        view=effective_profile(profiles.load_profile(self.state))
        self.assertEqual(view['bases'][0]['mode'],'file')
        self.assertEqual(view['sources'],[])

    def test_prepare_local_source_before_identifying_its_infobase(self):
        journal = self.root / 'future.log'
        result, prompt = self.configure(['2', '1', '1', '1', journal, '', '', '8'])
        self.assertEqual(result['status'], 'saved')
        self.assertIn('Продолжить без известной ИБ', prompt)
        view = effective_profile(profiles.load_profile(self.state))
        self.assertEqual([(base['mode'], base['connection']) for base in view['bases']], [('unknown', '')])
        self.assertEqual(view['sources'][0]['base_ids'], [view['bases'][0]['id']])
        self.assertEqual(view['sources'][0]['path'], str(journal))
        self.assertFalse(journal.exists())
        self.assertFalse((self.state / 'investigations').exists())

    def test_conflicting_investigation_revision_leaves_draft_unpublished(self):
        case = investigations.create(self.state, dict(task='Обмен остановился'))
        editor = SetupProfile(self.state, case['investigation_id'])
        editor.add_bases([dict(id='sender', mode='server', name='Отправитель', connection='Srvr=dev;Ref=send')])
        draft = editor.save_draft()
        investigations.revise(self.state, case['investigation_id'], dict(episode=dict(operation='Выгрузка')),
                              expected_revision=case['revision'])
        with self.assertRaisesRegex(InputError, 'Ревизия расследования изменилась'):
            editor.save()
        with self.assertRaisesRegex(InputError, 'изменились после сохранения'):
            SetupProfile.resume(self.state, draft['draft_id'])
        self.assertIsNone(profiles.load_profile(self.state))

    def test_edit_case_profile_preserves_another_active_profile(self):
        setup = SetupProfile(self.state)
        setup.add_bases([dict(id='sender', mode='server', name='Отправитель', connection='Srvr=dev;Ref=send')])
        setup.save()
        case = investigations.create(self.state, dict(task='Обмен остановился'))
        active = profiles.save_profile(self.state, dict(setup.saved, name='Другое окружение'),
                                       expected_revision=setup.saved['revision'])

        editor = SetupProfile(self.state, case['investigation_id'])
        editor.add_bases([dict(id='receiver', mode='server', name='Получатель', connection='Srvr=dev;Ref=receive')])
        result = editor.save()
        self.assertEqual(result['status'], 'saved')
        self.assertEqual(profiles.load_profile(self.state), active)
        saved = investigations.load(self.state, case['investigation_id'])
        self.assertEqual(saved['revision'], case['revision'] + 1)
        self.assertEqual({base['id'] for base in saved['profile_snapshot']['bases']}, {'sender', 'receiver'})

    def test_client_and_apdex_profiles_use_passive_setup_and_explicit_checks(self):
        from src.techexpert import update_state

        trace = self.root / 'apdex.json'
        trace.write_text(json.dumps([dict(id='1', operation='Открытие', started_at='2026-11-25T10:00:00+03:00',
                                          duration_seconds=3, success=True)], ensure_ascii=False), encoding='utf-8')
        result, _ = self.configure([
            '2', '7', '1', '16995', r'C:\Tools\testpilot\Scripts\python.exe', '3',
            '2', '8', trace, 'Открытие', 'v1', '3,5', '8'
        ])
        self.assertEqual(result['status'], 'saved')
        graph = profiles.load_profile(self.state)
        view = effective_profile(graph)
        by_type = {row['type']: row for row in view['sources']}
        self.assertEqual(by_type['client']['settings']['platform_build'], '8.3.27.2074')
        self.assertEqual(by_type['apdex']['settings']['target_seconds'], 3.5)
        self.assertFalse((self.state / 'operations').exists())
        self.assertEqual(update_state.inspect_state(self.state)['schemata']['profile-source-types'], [1])

        with patch('src.techexpert.client_endpoint.describe_endpoint', return_value=dict(
                platform_build='8.3.27.2074', endpoint=dict(port=16995, pid=1000, lifetime='123'))) as endpoint:
            ready = check_source(self.state, graph, by_type['client']['id'])
        endpoint.assert_called_once_with(16995)
        self.assertEqual(ready['status'], 'client_endpoint_verified')
        self.assertFalse((self.state / 'operations').exists())
        inventory = check_source(self.state, graph, by_type['apdex']['id'])
        self.assertEqual((inventory['status'], inventory['measurement_count'], inventory['operation_count']),
                         ('inventory', 1, 1))
        self.assertEqual(profiles.load_profile(self.state), graph)

    def test_endpoint_checks_use_managed_run_and_selected_sql_database(self):
        setup = SetupProfile(self.state)
        setup.add_bases([dict(id=bid, name=bid, mode='server', connection=f'Srvr=dev;Ref={bid}') for bid in ('a', 'b')])
        setup.put_source(dict(id='ras', type='rac', path='ras.invalid:1545', host='', base_ids=['a', 'b'],
                              settings=dict(executable=str(self.root / 'missing' / 'rac.exe'))))
        setup.put_source(dict(id='db', type='sql', path='', host='sql.invalid', base_ids=['a', 'b'],
                              settings=dict(engine='sqlserver', port=1434, databases={'a': 'source', 'b': 'receiver'},
                                            executable=str(self.root / 'missing' / 'sqlcmd.exe'))))
        checks = (('ras', None, 'rac.observe'), ('db', 'b', 'sqlserver.observe'))
        for source, bid, operation in checks:
            with self.subTest(source=source):
                result = check_source(self.state, setup.draft, source, base_id=bid)
                self.assertEqual(result['status'], 'unavailable', result)
                plan = fs.plan(fs.folder(self.state, result['run_id']))
                self.assertEqual(plan['request']['operation'], operation)
                if bid:
                    arguments = plan['request']['arguments']
                    self.assertEqual((arguments['database'], arguments['port']), ('receiver', 1434))

    def test_mode_change_preserves_other_members_of_shared_connections(self):
        setup = SetupProfile(self.state)
        sender = dict(id='a', name='Отправитель', mode='server', connection='Srvr=dev;Ref=send')
        receiver = dict(id='b', name='Получатель', mode='server', connection='Srvr=dev;Ref=receive')
        setup.add_bases([sender, receiver])
        setup.put_source(dict(id='shared-ras', type='rac', path='ras.invalid:1545', host='',
                              base_ids=['a', 'b'], settings={}))
        setup.put_source(dict(id='shared-sql', type='sql', path='', host='db.invalid', base_ids=['a', 'b'],
                              settings=dict(engine='postgresql', databases={'a': 'send_sql', 'b': 'receive_sql'})))
        setup.save()
        previous = setup.saved
        setup.replace_base(dict(sender, mode='file', connection=str(self.root / 'file-ib')))
        self.assertEqual([row['base_ids'] for row in setup.view['sources']], [['b'], ['b']])
        self.assertEqual(setup.view['sources'][1]['settings']['databases'], {'b': 'receive_sql'})
        self.assertEqual(profiles.load_profile(self.state, revision=previous['revision']), previous)

    def test_find_posting_base_does_not_read_properties_or_run_a_measurement(self):
        from src.techexpert import rac, bsp_posting
        cluster = '11111111-1111-1111-1111-111111111111'
        ib = '22222222-2222-2222-2222-222222222222'
        catalogue = dict(clusters=f'cluster : {cluster}\nhost : example.invalid\nport : 1541\n',
                         infobases=f'infobase : {ib}\nname : erp\n', servers='')
        calls = []
        def read_selected(client, operation, **options):
            self.assertEqual(client.endpoint, 'example.invalid:1545')
            calls.append(operation)
            return catalogue[operation]
        setup = SetupProfile(self.state)
        setup.add_bases([dict(id='retained', name='Моя база', mode='server', connection='Srvr=example.invalid;Ref=erp;')])
        setup.save()
        with patch.object(rac.RacClient, 'execute', autospec=True, side_effect=read_selected):
            messages = io.StringIO()
            terminal = TerminalSetup(setup, io.StringIO('\n'), messages)
            terminal.ras_properties(registration_only=True)
            self.assertIn('Регистрация найдена', messages.getvalue())
            previous = calls.copy()
            terminal.ras_properties(registration_only=True)
            self.assertEqual(calls, previous)
        self.assertIn('infobases', calls)
        self.assertNotIn('infobase_info', calls)
        self.assertEqual(bsp_posting.targets(setup.draft)[0]['infobase'], ib)
        self.assertFalse(profiles.load_profile(self.state)['bases'][0].get('registrations'))
        setup.save()
        self.assertEqual(bsp_posting.targets(profiles.load_profile(self.state))[0]['infobase'], ib)

    def test_existing_manual_base_finds_its_registration_by_default_endpoint_and_keeps_its_id(self):
        from src.techexpert import rac
        cluster = '11111111-1111-1111-1111-111111111111'
        first = '22222222-2222-2222-2222-222222222222'
        second = '33333333-3333-3333-3333-333333333333'
        catalogue = dict(clusters=f'cluster : {cluster}\nhost : example.invalid\nport : 1541\n',
                         infobases=f'infobase : {first}\nname : erp\n\ninfobase : {second}\nname : neighbor\n', servers='',
                         infobase_info=f'infobase : {first}\nname : erp\ndbms : MSSQLServer\ndb-server : sql.invalid\ndb-name : aliases\n')
        calls = []
        def read_selected(client, operation, **options):
            self.assertEqual(client.endpoint, 'example.invalid:1545')
            calls.append((operation, options.get('infobase')))
            return catalogue[operation]
        setup = SetupProfile(self.state)
        setup.add_bases([dict(id='retained',name='Моя база',mode='server',connection='Srvr=example.invalid;Ref=erp;')])
        setup.save()
        with patch.object(rac.RacClient, 'execute', autospec=True, side_effect=read_selected):
            messages=io.StringIO()
            TerminalSetup(setup, io.StringIO('\n'), messages).ras_properties()
            self.assertIn('sql.invalid', messages.getvalue())
        self.assertEqual([b['id'] for b in setup.view['bases']], ['retained'])
        self.assertEqual([ib for op, ib in calls if op=='infobase_info'], [first])
        self.assertEqual([r['kind'] for r in setup.draft['bases'][0]['registrations']], ['ras','ras_info'])
        self.assertFalse(profiles.load_profile(self.state)['bases'][0].get('registrations'))

    def test_selected_ras_properties_suggest_sql_without_overwriting_an_existing_source(self):
        cluster = '7125a978-19ea-4363-9c5e-5811fe993d84'
        infobase = '8ea52bf8-1af9-4338-a8ca-2bd6cb77d25b'
        texts = {
            'clusters': f'cluster : {cluster}\nhost : app.invalid\nport : 1541\n',
            'infobases': f'infobase : {infobase}\nname : orders\n',
            'servers': '',
            'infobase_info': (f'infobase : {infobase}\nname : orders\ndbms : MSSQLServer\n'
                              'db-server : reported.invalid\ndb-name : orders_sql\ndb-pwd : private-value\n'),
        }
        with patch('src.techexpert.rac.RacClient.execute', side_effect=lambda operation, **_: texts[operation]) as run:
            found = discovery.inspect_ras('ras.invalid:1545', cluster=cluster)
            setup = SetupProfile(self.state)
            setup.add_bases(found['bases'], found)
            base = setup.view['bases'][0]
            selected = dict(id='manual-sql', type='sql', path='', host='manual.invalid', base_ids=[base['id']],
                            settings=dict(engine='sqlserver', databases={base['id']: 'manual_name'}))
            setup.put_source(selected)
            output = io.StringIO()
            terminal = TerminalSetup(setup, io.StringIO('1\n'), output)
            run.reset_mock()
            terminal.ras_properties()
            run.assert_called_once()
            self.assertEqual(run.call_args.args, ('infobase_info',))
            self.assertEqual(run.call_args.kwargs['infobase'], infobase)
        self.assertIn('reported.invalid', output.getvalue())
        self.assertNotIn('private-value', output.getvalue())

        from src.techexpert.rac import InfobaseAccessDenied
        for choice, methods in (('0', ['ras']), ('1', ['ras', 'windows-com'])):
            with self.subTest(choice=choice), patch('sys.platform', 'win32'):
                answers = io.StringIO('1\n' + choice + '\n')
                messages = io.StringIO()
                replies = [InfobaseAccessDenied('Недостаточно прав для чтения ИБ.'), {'dbms': 'MSSQLServer'}]
                with patch.object(setup, 'read_ras_properties', side_effect=replies) as observed:
                    TerminalSetup(setup, answers, messages).ras_properties()
                self.assertEqual([(call.args[0], call.kwargs['properties_via']) for call in observed.call_args_list],
                                 [(base['id'], method) for method in methods])
                self.assertIn('этой же базы', messages.getvalue())
                self.assertEqual(setup.view['sources'][0]['host'], 'manual.invalid')
        self.assertEqual(setup.view['sources'][0]['host'], 'manual.invalid')
        terminal = TerminalSetup(setup, io.StringIO('\n' * 6), io.StringIO())
        source, settings = dict(host=''), {}
        self.assertTrue(terminal.sql_fields(source, settings, [base]))
        self.assertEqual(source['host'], 'reported.invalid')
        self.assertEqual(settings['databases'], {base['id']: 'orders_sql'})
