"""Exercise the standalone menu with synthetic saved journal measurements."""
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import call, patch

from src.techexpert import portal_jr_measurements as journal, portal_observation
from src.techexpert.inputs import InputError
from src.techexpert.setup_profile import SetupProfile
from src.techexpert.terminal_setup import TerminalSetup


START = '2026-03-04T12:15:40'
GUIDE = 'Вставьте запрос целиком в чат с агентом. После смены рабочего места откройте новый чат.'


def row(key, elapsed, kind=journal.ACCESS_KIND):
    return dict(kind=kind, start_local=START, duration_ms=elapsed, reference=dict(measurement_id=key * 64))


def page(*rows, before=None, unavailable=0):
    return dict(rows=rows, before=before, unavailable=unavailable)


def access(elapsed, role, times, **counts):
    return dict(thread_role=role, duration_ms=elapsed, start_local=START, phase_durations_ms=times, counts=counts)


class TerminalJournalTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name).resolve() / 'state'

    def menu(self, answers):
        output = io.StringIO()
        terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('15\n' + answers + '0\n'), output)
        self.assertEqual(terminal.run()['status'], 'closed')
        self.assertFalse(self.state.exists())
        return output.getvalue()

    def test_short_access_first_across_pages_and_handoff_only_for_the_chosen_pin(self):
        cursor = ('2026-03-04T12:15:40+00:00', 'f' * 64)
        selected = row('c', 500000)
        pages = [page(row('a', 1199999, journal.KIND), row('b', 1200000), row('d', 1300000),
                      row('e', None), row('1', True), row('2', 1000, journal.APDEX_KIND),
                      before=cursor, unavailable=1),
                 page(row('3', 10), selected)]
        worker = access(500000, 'worker', dict(wait_for_new_jobs=326123, execute_jobs=150000),
                        completed_jobs=13000, job_retries=0)
        reference = dict(investigation_id='a' * 32, revision=3, kind='jr-access-update-record',
                         attachment='A-jr', record='s2:r7')
        with (patch.object(portal_observation, 'saved_measurements', side_effect=pages) as listing,
              patch.object(journal, 'read', side_effect=[worker, reference]) as read,
              patch.object(portal_observation, 'saved_measurement_request',
                           wraps=portal_observation.saved_measurement_request) as handoff):
            text = self.menu('2\n:время\n1\n1\n')
        self.assertEqual(listing.call_args_list, [call(self.state, None, duration_mode='20'),
                                                 call(self.state, list(cursor), duration_mode='20')])
        self.assertEqual(read.call_args_list, [
            call(self.state, selected['reference'], expected_kind=journal.ACCESS_KIND),
            call(self.state, selected['reference'], expected_kind=journal.ACCESS_KIND, for_chat=True)])
        handoff.assert_called_once_with(self.state, dict(kind=journal.ACCESS_KIND, reference=selected['reference']))
        self.assertIn('Часть сохранённых замеров недоступна.', text)
        self.assertIn('19 мин 59,999 с', text)
        self.assertNotIn('20 мин 0 с', text)
        self.assertIn('Исполнитель ждал новых заданий 5 мин 26,123 с (65,2 % времени сеанса).', text)
        self.assertIn('Выполнено заданий — 13 000', text)
        self.assertIn('Повторов из-за ошибок — 0', text)
        self.assertIn('Не складывайте их длительности', text)
        self.assertIn('причину задержки установить нельзя', text)
        self.assertIn(GUIDE, text)
        self.assertIn('по вложению A-jr и записи s2:r7', text)
        self.assertIn('[ТЭ1:', text)
        self.assertNotIn(selected['reference']['measurement_id'], text)

    def test_floor_keeps_navigation_available_and_selects_the_right_record(self):
        cursor = ['2026-03-04T12:15:40+00:00', 'f' * 64]
        selected = row('c', 300000)
        pages = [page(row('a', 59999), row('b', 299999), before=cursor), page(selected, row('d', 1200000))]
        with (patch.object(portal_observation, 'saved_measurements', side_effect=pages) as listing,
              patch.object(journal, 'read', return_value=access(300000, 'controller', {})) as read):
            text = self.menu(':от1\n:от5\n1\n:время\n1\n0\n')
        self.assertIn('Найдено 1 из 2.', text)
        self.assertIn('Найдено 0 из 2.', text)
        self.assertIn('Найдено 1 из 3.', text)
        self.assertEqual(listing.call_args.args[1], cursor)
        read.assert_called_once_with(self.state, selected['reference'], expected_kind=journal.ACCESS_KIND)

    def test_pick_day_searches_older_pages_without_changing_the_journal_clock(self):
        def cursor(i):
            return ['2026-03-04T12:15:40+00:00', str(i) * 64]

        earlier = dict(row('a', 450000), start_local='2026-03-03T23:59:59')
        selected = row('c', 305000)
        pages = [page(row('b', 60001), earlier, before=cursor(1)), page(earlier, before=cursor(2)),
                 page(selected)]
        with (patch.object(portal_observation, 'saved_measurements', side_effect=pages) as listing,
              patch.object(journal, 'read', return_value=access(305000, 'controller', {})) as read):
            text = self.menu(':от5\n:день\n2\n1\n0\n')
        self.assertIn('День в списке — 04.03.2026.', text)
        self.assertIn('Найдено 1 из 4.', text)
        self.assertEqual(listing.call_count, 3)
        read.assert_called_once_with(self.state, selected['reference'], expected_kind=journal.ACCESS_KIND)

    def test_day_choice_stops_after_four_earlier_pages_and_keeps_navigation(self):
        pages = [page(row('a', 61000), before=['2026-03-04T12:15:40+00:00', str(i) * 64]) for i in range(6)]
        with patch.object(portal_observation, 'saved_measurements', side_effect=pages) as listing:
            text = self.menu(':день\n2\n0\n')
        self.assertEqual(listing.call_count, 5)
        self.assertIn('Найдено 5 из 5.', text)
        self.assertIn('Проверить более ранние сохранения', text)

    def test_controller_on_second_screen_and_no_implicit_request(self):
        rows = [row('a', i) for i in range(10)] + [row('b', 12000)]
        detail = access(12000, 'controller', dict(wait_for_available_worker=561, dispatch_jobs=5000,
                        process_job_results=6000, update_restrictions=440), issued_jobs=12345,
                        workers_abnormally_terminated=0)
        with (patch.object(portal_observation, 'saved_measurements', return_value=page(*rows)),
              patch.object(journal, 'read', return_value=detail) as read,
              patch.object(portal_observation, 'saved_measurement_request') as handoff):
            text = self.menu('>\n1\n0\n')
        read.assert_called_once_with(self.state, rows[-1]['reference'], expected_kind=journal.ACCESS_KIND)
        handoff.assert_not_called()
        for part in ('Страница 2 из 2', 'Управляющий поток', 'Выдано заданий — 12 345',
                     'Ожидание свободного исполнителя — 0,561 с', 'Выдача заданий — 5 с',
                     'Обработка результатов — 6 с', 'Обновление ограничений — 0,44 с',
                     'Аварийных завершений потоков — 0', 'не доказывает потерю заданий'):
            self.assertIn(part, text)
        self.assertNotIn('% времени сеанса', text)
        self.assertNotIn(GUIDE, text)

    def test_worker_share_distinguishes_missing_inconsistent_zero_and_rounded_values(self):
        cases = [(None, 1000, 'нет времени ожидания'), (0, 0, 'равна нулю'),
                 (1100, 1000, 'больше длительности сеанса'), (0, 1000, '(0 % времени сеанса)'),
                 (1, 10000, '(менее 0,1 %'), (9999, 10000, '(более 99,9 %'), (1000, 1000, '(100 %')]
        for wait, total, expected in cases:
            detail = access(total, 'worker', {} if wait is None else dict(wait_for_new_jobs=wait))
            with (self.subTest(wait=wait, total=total),
                  patch.object(portal_observation, 'saved_measurements', return_value=page(row('1', total))),
                  patch.object(journal, 'read', return_value=detail)):
                text = self.menu('1\n0\n')
                self.assertIn(expected, text)
                self.assertIn('Выполнено заданий — нет данных', text)
                if '%' not in expected:
                    self.assertIn('Доля ожидания новых заданий неизвестна', text)
                    self.assertNotIn('%', text)

    def test_stage_and_single_session_keep_independent_durations(self):
        stage = dict(start_local=START, finish_local='2026-03-04T12:15:44', duration_ms=3800,
                     marker_interval_seconds=7.0, marker_status='within_recorded_local_boundaries')
        single = access(15000, 'single_session', dict(execute_jobs=13001), completed_jobs=0)
        with (patch.object(portal_observation, 'saved_measurements',
                           return_value=page(row('3', 3800, journal.KIND), row('4', 15000))),
              patch.object(journal, 'read', side_effect=[stage, single]) as read):
            text = self.menu('этап\n1\n2\n1\n0\n')
        self.assertEqual([x.kwargs['expected_kind'] for x in read.call_args_list], [journal.KIND, journal.ACCESS_KIND])
        for part in ('Этап закрытия месяца · 3,8 с', '04.03.2026 12:15:44', 'отметками фонового задания — 7 с',
                     'всего закрытия месяца нужно проверить отдельно', 'Один сеанс · 15 с', 'Выполнено заданий — 0'):
            self.assertIn(part, text)
        self.assertNotIn('% времени сеанса', text)

    def test_empty_menu_is_read_only_and_gives_the_next_step(self):
        text = self.menu('')
        self.assertIn('15 Открыть замеры журнала регистрации', text)
        self.assertIn('Попросите агента найти в журнале регистрации и сохранить замер', text)
        self.assertNotIn(GUIDE, text)

    def test_revocation_or_change_stops_display_and_handoff(self):
        detail = access(2000, 'controller', {}, issued_jobs=17)
        denied = InputError('Замер недоступен.')
        for answers, replies, displayed in [('1\n', [denied], False),
                                            ('1\n', [dict(detail, duration_ms=1200000)], False),
                                            ('1\n1\n', [detail, denied], True)]:
            with (self.subTest(replies=replies),
                  patch.object(portal_observation, 'saved_measurements', return_value=page(row('a', 2000))),
                  patch.object(journal, 'read', side_effect=replies)):
                text = self.menu(answers)
                self.assertEqual('Выдано заданий — 17' in text, displayed)
                self.assertNotIn(GUIDE, text)
                self.assertNotIn('[ТЭ1:', text)

    def test_incomplete_stage_after_non_journal_page_does_not_claim_a_job_interval(self):
        older = ('2026-03-04T12:15:40+00:00', '1' * 64)
        pages = [page(row('1', 14000, journal.APDEX_KIND), before=older), page(row('2', 3800, journal.KIND))]
        stage = dict(start_local=START, finish_local='2026-03-04T12:16:44', duration_ms=3800,
                     marker_interval_seconds=None, marker_status='inconsistent_reported_time')
        with (patch.object(portal_observation, 'saved_measurements', side_effect=pages),
              patch.object(journal, 'read', return_value=stage),
              patch.object(portal_observation, 'saved_measurement_request') as handoff):
            text = self.menu('1\n1\n0\n')
        handoff.assert_not_called()
        self.assertIn('В просмотренной части подходящих замеров нет.', text)
        self.assertIn('Интервал между отметками фонового задания — не установлен', text)
        self.assertIn('Начало и окончание этапа расходятся с длительностью', text)
        self.assertNotIn('По местному времени этап попадает', text)

    def test_menu_rejects_the_workspace_catalogue_in_a_case_or_unfinished_setup(self):
        for mode in ('case', 'draft', 'materials'):
            setup = SetupProfile(self.state)
            if mode == 'case':
                setup.case = dict(investigation_id='a' * 32, revision=2, attachments=[])
            if mode == 'materials':
                setup.materials = [dict(attachment_status='attached')]
            with (self.subTest(mode=mode), patch.object(SetupProfile, 'changed', new=mode == 'draft'),
                  patch.object(portal_observation, 'saved_measurements') as listing):
                output = io.StringIO()
                TerminalSetup(setup, io.StringIO('15\n0\n2\n'), output).run()
                self.assertNotIn('15 Открыть замеры журнала регистрации', output.getvalue())
                listing.assert_not_called()

    def test_listing_uses_only_permitted_access_metrics_without_another_read(self):
        access_kind = journal.ACCESS_KIND
        pins = [(START + 'Z', kind, key * 64) for key, kind in
                [('a', access_kind), ('b', access_kind), ('c', access_kind), ('d', journal.KIND)]]
        details = {
            'a': access(1000, 'worker', dict(wait_for_new_jobs=0, execute_jobs=970), completed_jobs=0, job_retries=2),
            'b': access(1000, 'controller', dict(wait_for_available_worker=900), issued_jobs=12),
            'c': access(1000, 'single_session', dict(execute_jobs=30), completed_jobs=7),
            'd': access(1000, 'worker', dict(wait_for_new_jobs=30), completed_jobs=7),
        }

        def read(state, reference, *, expected_kind, verify_source):
            self.assertFalse(verify_source)
            title = journal.TITLE if expected_kind == journal.KIND else journal.ACCESS_TITLE
            return dict(details[reference['measurement_id'][0]], title=title, run_marker='private', comment='private')

        with (patch.object(journal, 'candidates', return_value=(pins, 0)),
              patch.object(journal, 'recorded_duration', return_value=1000),
              patch.object(journal, 'read', side_effect=read) as opening):
            rows = portal_observation.saved_measurements(self.state, None, duration_mode='20')['rows']
        self.assertEqual(opening.call_count, len(pins))
        common = {'kind', 'title', 'status', 'operations', 'ended_at', 'event_at', 'start_local',
                  'duration_ms', 'reference'}
        extra = {item['reference']['measurement_id'][0]: {k: v for k, v in item.items() if k not in common}
                 for item in rows}
        self.assertEqual(extra, {
            'a': dict(thread_role='worker', wait_for_new_jobs_ms=0, completed_jobs=0),
            'b': dict(thread_role='controller', issued_jobs=12),
            'c': dict(thread_role='single_session', completed_jobs=7),
            'd': {},
        })
        self.assertNotIn('private', repr(rows))

    def test_bad_optional_fields_are_not_disclosed_or_converted_to_zeros(self):
        for invalid in (None, False, 'private', -1, 0.1, [], {}, 100_000_000_000):
            with self.subTest(value=invalid):
                detail = access(1000, invalid, dict(wait_for_new_jobs=invalid), completed_jobs=invalid,
                                issued_jobs=invalid)
                self.assertEqual(portal_observation.access_row_fields(detail), {})
        self.assertEqual(portal_observation.access_row_fields(
            dict(thread_role='worker', phase_durations_ms=None, counts=['private'])), dict(thread_role='worker'))
        cases = [dict(row('a', 1000), thread_role=['private']),
                 dict(row('b', 1000), thread_role='worker', wait_for_new_jobs_ms=False, completed_jobs='private'),
                 dict(row('c', 0), thread_role='worker', wait_for_new_jobs_ms=0, completed_jobs=None),
                 dict(row('d', 1000), thread_role='worker', wait_for_new_jobs_ms=1001, completed_jobs=-1)]
        with patch.object(portal_observation, 'saved_measurements', return_value=page(*cases)):
            text = self.menu('0\n')
        self.assertEqual(text.count('доля ожидания неизвестна'), 3)
        for hidden in ('private', 'выполнено заданий', '%'):
            self.assertNotIn(hidden, text)

    def test_equal_timings_can_be_selected_by_completed_jobs(self):
        first = dict(row('a', 400000), thread_role='worker', wait_for_new_jobs_ms=260800, completed_jobs=3012)
        second = dict(row('b', 400000), thread_role='worker', wait_for_new_jobs_ms=266800, completed_jobs=3141)
        controller = dict(row('c', 400000), thread_role='controller', issued_jobs=0)
        single = dict(row('d', 400000), thread_role='single_session', completed_jobs=0)
        zero = dict(row('e', 400000), thread_role='worker', wait_for_new_jobs_ms=0, completed_jobs=0)
        selected = access(400000, 'worker', dict(wait_for_new_jobs=266800, execute_jobs=100000), completed_jobs=3141)
        with (patch.object(portal_observation, 'saved_measurements',
                           return_value=page(first, second, controller, single, zero)),
              patch.object(journal, 'read', return_value=selected) as read):
            text = self.menu('/3141\n1\n0\n')
        read.assert_called_once_with(self.state, second['reference'], expected_kind=journal.ACCESS_KIND)
        for label in ('Исполняющий поток · выполнено заданий — 3012 · ожидание 65,2 %',
                      'Исполняющий поток · выполнено заданий — 3141 · ожидание 66,7 %',
                      'Исполняющий поток · выполнено заданий — 0 · ожидание 0 %',
                      'Управляющий поток · выдано заданий — 0', 'Один сеанс · выполнено заданий — 0'):
            self.assertIn(label, text)
        self.assertIn('Найдено 1 из 5', text)

    def test_changed_worker_metrics_block_opening_the_wrong_record(self):
        selected = dict(row('a', 1000), thread_role='worker', wait_for_new_jobs_ms=600, completed_jobs=15)
        other = access(1000, 'worker', dict(wait_for_new_jobs=600), completed_jobs=16)
        with (patch.object(portal_observation, 'saved_measurements', return_value=page(selected)),
              patch.object(journal, 'read', return_value=other),
              patch.object(portal_observation, 'saved_measurement_request') as handoff):
            text = self.menu('1\n')
        self.assertIn('Замер изменился', text)
        self.assertNotIn('Выполнено заданий — 16', text)
        handoff.assert_not_called()

    def test_worker_filter_accepts_spaced_counters_and_decimal_percentages(self):
        # The adjacent worker has the same start, duration and last three digits of the counter.
        pairs = [(669, 2156), (652, 3156), (667, 3000), (663, 3301), (657, 3032), (659, 3175)]
        workers = [dict(row(str(i), 500000), thread_role='worker', wait_for_new_jobs_ms=share * 500,
                        completed_jobs=count) for i, (share, count) in enumerate(pairs)]
        controller = dict(row('a', 530000), thread_role='controller', issued_jobs=13200)
        results = page(*workers, controller, dict(row('b', 1200000), thread_role='worker', completed_jobs=3156))
        selected = access(500000, 'worker', dict(wait_for_new_jobs=326000, execute_jobs=150000), completed_jobs=3156)
        for query in ('3156', '/3156', '3 156', '/3 156', '3\u00a0156', '/3\u202f156',
                      '65,2', '65.2', '/65,2', '65,2%', '65,2 %', '65.2%', '65.2\u00a0%',
                      'Исполнитель 65.2% /3 156', 'исполняющий поток 3156'):
            with (self.subTest(query=query),
                  patch.object(portal_observation, 'saved_measurements', return_value=results),
                  patch.object(journal, 'read', return_value=selected) as read):
                text = self.menu(query + '\n:время\n1\n0\n')
                read.assert_called_once_with(self.state, workers[1]['reference'], expected_kind=journal.ACCESS_KIND)
                self.assertEqual(text.count('Найдено 1 из 7'), 2)
                self.assertNotIn('Выберите номер из показанных строк.', text)

    def test_measurement_filter_keeps_row_numbers_and_other_choosers_unchanged(self):
        first = dict(row('a', 600), thread_role='worker', completed_jobs=2)
        second = dict(row('b', 700), thread_role='worker', completed_jobs=1)
        with (patch.object(portal_observation, 'saved_measurements', return_value=page(first, second)),
              patch.object(journal, 'read', return_value=access(700, 'worker', {}, completed_jobs=1)) as read):
            self.menu('2\n0\n')
        read.assert_called_once_with(self.state, second['reference'], expected_kind=journal.ACCESS_KIND)
        terminal = TerminalSetup(None, io.StringIO('2,1\n2,1\n1\n'), io.StringIO())
        self.assertEqual(terminal.choose(['A', 'B'], str, multiple=True), ['B', 'A'])
        self.assertEqual(terminal.choose(['A', 'B'], str), ['A'])
        self.assertIn('Выберите номер из показанных строк.', terminal.output.getvalue())
