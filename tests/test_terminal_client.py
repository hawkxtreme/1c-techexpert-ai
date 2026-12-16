"""Client observations in the terminal keep trace evidence separate from measured readiness."""
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_client_episode import document, form_episode
from src.techexpert import client_episode, portal_client_measurements as client, portal_handoff
from src.techexpert.setup_profile import SetupProfile
from src.techexpert.terminal_setup import TerminalSetup


class TerminalClientTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.state = self.root / 'state'

    def store(self, trace):
        file = self.root / 'private-input.json'
        file.write_text(json.dumps(trace), encoding='utf-8')
        return client_episode.import_episode(self.state, file)

    def menu(self, *answers):
        output = io.StringIO()
        terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('\n'.join((*answers, '0', ''))), output)
        self.assertEqual(terminal.run()['status'], 'closed')
        self.assertFalse((self.state / 'profiles').exists())
        return output.getvalue()

    def test_empty_standalone_workspace_offers_menu_without_creating_data(self):
        out = self.menu('20')
        self.assertIn('20 Открыть замеры клиента 1С', out)
        self.assertIn('Сохранённых клиентских замеров нет', out)
        self.assertNotIn('[ТЭ1:', out)
        self.assertFalse(self.state.exists())

    def test_ready_of_selected_forms_does_not_replace_server_or_refresh_time(self):
        report = self.store(form_episode())
        before = {p: p.read_bytes() for p in self.state.rglob('*') if p.is_file()}
        out = self.menu(':клиент', '1')
        self.assertIn('Testpilot · импорт из файла', out)
        self.assertIn('Ответ Testpilot · 135 мс', out)
        self.assertIn('Готовность всех выбранных форм · 900 мс', out)
        self.assertIn('Проверено ожидаемое состояние', out)
        self.assertIn('Форма доступна для чтения', out)
        self.assertIn('Время записи и обновления списка отдельно не измерено', out)
        self.assertNotIn('private-input.json', out)
        self.assertNotIn('cefc6571', out)
        self.assertNotIn('[ТЭ1:', out.split('Готовность всех выбранных форм')[0])
        handoff = out[out.index(portal_handoff._TITLE):].split(']', 1)[0] + ']'
        self.assertTrue(portal_handoff.measurement_only(self.state, handoff))
        self.assertIn(report['artifact_id'], handoff)
        self.assertNotIn('Документ.Sales', handoff)
        self.assertEqual(before, {p: p.read_bytes() for p in self.state.rglob('*') if p.is_file()})

    def test_missing_list_keeps_editor_marker_but_never_measures_the_whole_action(self):
        trace = form_episode()
        trace['action']['ready'] = document()['action']['ready']
        trace['form_observation']['ready'].pop()
        self.store(trace)
        out = self.menu('20', ':от1', ':от0', '1')
        self.assertIn('Найдено 0 из 1', out)
        self.assertIn('Частичный замер', out)
        self.assertIn('Готовность формы · 228 мс', out)
        self.assertIn('Нет отметки готовности для 1 из 2', out)
        self.assertIn('Документ.Sales.Форма.Список · Нет отметки', out)
        self.assertNotIn('Готовность всех выбранных форм · 228', out)
        self.assertNotIn('Готовность всех выбранных форм · 400', out)

    def test_manual_elapsed_time_is_not_a_testpilot_observation(self):
        self.store(document('manual'))
        out = self.menu('20', '1')
        self.assertIn('Ручной замер', out)
        self.assertIn('По отметкам оператора · 228 мс', out)
        self.assertNotIn('Ответ Testpilot', out)

    def test_long_readiness_is_excluded_before_text_search_and_sort(self):
        for minutes in (1, 5, 20, 24):
            trace = document()
            action = trace['action']
            action['label'] = 'Открытие заказа ' + str(minutes)
            action['ready'].update(at=f'2026-11-18T09:{minutes:02}:02+03:00', elapsed_ns=minutes * 60 * 10**9)
            trace['finished_at'] = f'2026-11-18T09:{minutes:02}:04+03:00'
            trace['after']['at'] = f'2026-11-18T09:{minutes:02}:03+03:00'
            self.store(trace)
        out = self.menu('20', ':время', ':от5', 'открытие', '1')
        self.assertIn('Найдено 1 из 2', out)
        self.assertIn('Готовность формы · 5 мин', out)
        self.assertNotIn('Открытие заказа 20', out)
        self.assertNotIn('Открытие заказа 24', out)
        self.assertEqual(out.count('[ТЭ1:'), 1)

    def test_report_changed_or_source_removed_never_prints_a_handoff(self):
        report = self.store(document())
        source, = (self.state / 'artifacts' / report['artifact_id'] / 'sources').glob('*')
        source.write_bytes(b'changed')
        out = self.menu('20', '1')
        self.assertIn('Не удалось проверить сохранённые материалы', out)
        self.assertNotIn('[ТЭ1:', out)

    def test_selection_rechecks_observed_time_and_action_title(self):
        self.store(document())
        originals = client.saved_rows(self.state)
        row = originals[0][0][1]
        row['title'] = 'Подменённое действие'
        with patch.object(client, 'saved_rows', return_value=originals):
            out = self.menu('20', '1')
        self.assertIn('Замер изменился', out)
        self.assertNotIn('[ТЭ1:', out)

    def test_unknown_measurement_does_not_hide_other_properly_timed_actions(self):
        missing = document()
        missing['action'].update(label='Замер без отметки', ready=None)
        self.store(document())
        self.store(missing)
        out = self.menu('20', ':время', '1')
        self.assertIn('Замер без отметки', out)
        self.assertIn('Готовность формы · 228 мс', out)
        self.assertEqual(out.count('[ТЭ1:'), 1)

    def test_display_filters_direction_switches_and_separators_in_imported_labels(self):
        trace = document()
        trace['action']['label'] = 'Перед\u202eача\u2028заказа'
        self.store(trace)
        out = self.menu('20', '0')
        self.assertIn('заказа', out)
        self.assertNotIn('\u202e', out)
        self.assertNotIn('\u2028', out)
        self.assertNotIn('[ТЭ1:', out)

    def test_desktop_explains_the_missing_marker_and_clears_it_on_the_next_measurement(self):
        from portal_browser import run_portal_scenario
        from src.techexpert import gui

        trace = form_episode()
        trace['action']['label'] = 'Частичная готовность'
        trace['form_observation']['ready'].pop()
        self.store(trace)
        self.store(document())
        server = gui.create_server(self.state, desktop=True)
        run_portal_scenario(self, self.root, server, r"""
            await click(tab('observation'));
            const buttons = () => [...document.querySelectorAll('#saved-measurement-list button.measurement-open')];
            await click(buttons().find(b=>b.textContent.includes('Частичная готовность')));
            const hint=q('#saved-client-reason');
            check(!hint.hidden && hint.textContent.includes('Нет отметки готовности для 1 из 2'),
                  'missing form explained in the detail');
            check(q('#saved-client-form-values').textContent.includes('Нет отметки'), 'missing value visible');
            await click(q('#saved-measurement-back'));
            await click(buttons().find(b=>b.textContent.includes('Open sales list')));
            check(hint.hidden && !hint.textContent,'unrelated operation must not inherit a warning');
        """)

    def _two_runs(self, *, incomplete=False, form_names=()):
        first = form_episode()
        for key in ('ready', 'selection'):
            first['form_observation'][key].pop()
        first['form_observation']['baseline']['items'].pop()
        second = form_episode()
        if incomplete:
            second['form_observation']['ready'].pop()
        for trace in (first, second):
            for form, name in zip(trace['form_observation']['baseline']['items'], form_names):
                form['form_name'] = name
        reports = [self.store(trace) for trace in (first, second)]
        saved, errors = client.saved_rows(self.state)
        self.assertEqual(errors, 0)
        by_id = {row['reference']['artifact_id']: row['reference'] for _, row in saved}
        return dict(zip(('first', 'second'), [by_id[report['artifact_id']] for report in reports]))

    def test_comparison_counts_after_response_separately_and_keeps_source_order(self):
        ref = self._two_runs()
        before = {p: p.read_bytes() for p in self.state.rglob('*') if p.is_file()}
        pair = client.compare(self.state, ref)
        self.assertEqual(pair['difference_ns'], 500_000_000)
        self.assertEqual(pair['second']['after_tool_ns'], 765_000_000)
        self.assertEqual([x['gap_ns'] for x in pair['second']['forms']], [265_000_000, 500_000_000])
        self.assertTrue(any('Набор форм' in line for line in pair['issues']))
        self.assertTrue(any('чтения' in line for line in pair['issues']))
        self.assertIsNone(pair['effect'])
        self.assertIsNone(pair['cause'])
        self.assertEqual(client.compare(self.state, dict(first=ref['second'], second=ref['first']))['difference_ns'],
                         -500_000_000)
        output = self.menu('20', ':время', '2,1')
        self.assertIn('Второй минус первый по выбранным формам · +500 мс', output)
        self.assertIn('от предыдущей отметки 500 мс', output)
        handoff = output[output.index(portal_handoff._TITLE):].split(']', 1)[0] + ']'
        self.assertTrue(portal_handoff.measurement_only(self.state, handoff))
        self.assertLess(handoff.index(ref['first']['artifact_id']), handoff.index(ref['second']['artifact_id']))
        self.assertEqual(portal_handoff.public_wording(handoff, lambda *_: 'hidden'), 'Сравнение клиентских замеров 1С')
        for key in ref:
            self.assertIn(ref[key]['report_sha256'], handoff)
        self.assertNotIn('Документ.Sales', handoff)
        self.assertNotIn('cefc6571', handoff)
        self.assertEqual(before, {p: p.read_bytes() for p in self.state.rglob('*') if p.is_file()})

    def test_comparison_missing_final_marker_keeps_partial_data_and_no_difference(self):
        pair = client.compare(self.state, self._two_runs(incomplete=True))
        self.assertIsNone(pair['difference_ns'])
        self.assertIsNone(pair['second']['selected_ns'])
        self.assertIsNone(pair['second']['after_tool_ns'])
        self.assertIsNone(pair['second']['forms'][1]['gap_ns'])
        self.assertEqual(pair['second']['forms'][0]['ns'], 400_000_000)
        output = self.menu(':клиент', ':время', '+1', '+2', '')
        self.assertIn('Разницу итогового времени вычислить нельзя', output)
        self.assertNotIn('Второй минус первый', output)

    def test_comparison_checks_both_reports_and_never_uses_duplicate_artifacts(self):
        from src.techexpert import portal_observation
        from src.techexpert.inputs import InputError

        ref = self._two_runs()
        for invalid in [dict(first=ref['first'], second=ref['first']), {}, dict(ref, extra=1),
                        dict(ref, first=None), dict(ref, second=dict(ref['second'], report_sha256='0'*64))]:
            with self.assertRaises(InputError):
                portal_observation.saved_measurement_request(self.state, dict(kind='client_ui_pair', reference=invalid))
        self.store(form_episode())
        rows, _ = client.saved_rows(self.state)
        equal = [row['reference'] for _, row in rows if row['timing']['seconds'] == .9]
        with self.assertRaisesRegex(InputError, 'один и тот же'):
            client.compare(self.state, dict(first=equal[0], second=equal[1]))
        folder = self.state / 'artifacts' / ref['first']['artifact_id']
        (folder / 'report.json').write_bytes(b'{}')
        with self.assertRaises(InputError):
            client.compare(self.state, ref)

    def test_partial_run_at_twenty_minute_lower_bound_is_filtered_before_search_and_pairing(self):
        from src.techexpert import portal_observation

        trace = form_episode()
        trace['finished_at'] = '2026-11-18T09:22:05+03:00'
        trace['action']['label'] = 'Двадцать минут без второй отметки'
        trace['form_observation']['ready'].pop()
        trace['form_observation']['ready'][0].update(at='2026-11-18T09:20:02+03:00', elapsed_ns=1_200_000_000_000)
        self.store(trace)
        page = portal_observation.saved_measurements(self.state, None, duration_mode='work')
        self.assertEqual(page['rows'], [])
        self.assertTrue(page['filtered_out'])
        self.assertNotIn(trace['action']['label'], self.menu('20'))
        rows, _ = client.saved_rows(self.state)
        self.assertIsNone(rows[0][1]['timing'])
        self.assertFalse(rows[0][1]['pairable'])

    def test_comparison_does_not_match_duplicate_form_names_or_hide_changed_conditions(self):
        trace = form_episode()
        self.store(trace)
        trace['session']['database_mode'] = 'server'
        trace['action']['label'] = 'Другой документ'
        baseline = trace['form_observation']['baseline']
        baseline['settings_sha256'] = None
        baseline['items'][1]['form_name'] = baseline['items'][0]['form_name']
        trace['form_observation']['selection'].reverse()
        self.store(trace)
        refs = [row['reference'] for _, row in client.saved_rows(self.state)[0]]
        pair = client.compare(self.state, dict(first=refs[0], second=refs[1]))
        for fragment in ('режим базы', 'названия действий', 'Имена форм повторяются', 'Настройки форм'):
            self.assertTrue(any(fragment in line for line in pair['issues']), fragment)
        self.assertEqual(pair['difference_ns'], 0)
        self.assertIsNone(pair['effect'])
        for column in ('first', 'second'):
            self.assertEqual([f['ns'] for f in pair[column]['forms']], [400_000_000, 900_000_000])

    def test_desktop_selects_second_run_and_restores_single_read_without_a_stale_request(self):
        from portal_browser import run_portal_scenario
        from src.techexpert import gui

        self._two_runs(form_names=(
            'Документ.Sales.Форма.ФормаДокумента', 'Документ.Sales.ФормаСписка',
        ))
        self.store(document())
        server = gui.create_server(self.state, desktop=True)
        run_portal_scenario(self, self.root, server, r"""
            await click(tab('observation'));
            const buttons = () => [...document.querySelectorAll('#saved-measurement-list button.measurement-open')];
            await click(buttons().find(b=>b.textContent.includes('Write the selected document')));
            const select=q('#client-compare-select'), result=q('#client-compare-result');
            check(!q('#client-compare').hidden && select.options.length===2, 'only a distinct compatible run');
            select.selectedIndex=1;select.dispatchEvent(new Event('change'));
            for(let i=0;result.hidden && i<100;i++)await new Promise(r=>setTimeout(r,25));
            check(!result.hidden && result.textContent.includes('500 мс'), 'elapsed difference visible');
            check(result.querySelectorAll('.client-run').length===2, 'two columns');
            const second = [...result.querySelectorAll('.client-run')].find(run=>run.querySelectorAll('.client-marker').length===2);
            const titles = [...second.querySelectorAll('.client-marker strong')].map(item=>item.textContent);
            check(titles.length === 2 && titles.join(',') === 'Карточка документа,Список', 'compact readiness labels');
            const fullNames = second.querySelector('details.client-form-names');
            check(fullNames && !fullNames.open, 'technical names initially collapsed');
            await click(fullNames.querySelector('summary'));
            check(fullNames.open && fullNames.textContent.includes('Документ.Sales.ФормаСписка'), 'exact name remains available');
            check(q('#selected-measurement-copy').textContent.includes('сравнения'), 'two-run request');
            check(q('#saved-client-measurement').hidden, 'original measurement is collapsed');
            await click(q('#client-compare-clear'));
            check(result.hidden && !result.textContent && !q('#saved-client-measurement').hidden, 'restored');
            await click(q('#saved-measurement-back'));
            await click(buttons().find(b=>b.textContent.includes('Open sales list')));
            check(q('#client-compare').hidden && !select.options.length, 'no stale choice on unrelated action');
        """)

    def test_comparison_menu_is_built_once_from_verified_rows_beyond_the_mixed_page(self):
        from src.techexpert import portal_observation as observations

        self._two_runs(incomplete=True)
        self.store(document())
        with patch.object(observations, '_SAVED_PAGE', 1), patch.object(
                observations.artifacts, 'saved_rows', wraps=observations.artifacts.saved_rows) as scan:
            page = observations.saved_measurements(self.state, None, duration_mode='work')
            scan.assert_called_once_with(self.state, {'client_ui': client.saved_row, 'os_metrics': observations._os_row,
                                                       'os_clock': observations._clock_row})
        self.assertEqual(len(page['rows']), 1)
        options = page['client_choices']
        self.assertEqual(len(options['rows']), 2)
        self.assertEqual({row['seconds'] for row in options['rows']}, {None, 0.4})
        self.assertIsNone(options['before'])
        for row in options['rows']:
            self.assertEqual(set(row), {'reference', 'title', 'measured_at', 'seconds', 'label'})
            self.assertIn(row['title'], row['label'])
            self.assertIn('UTC', row['label'])
            self.assertEqual(set(row['reference']), {'artifact_id', 'report_sha256'})
        self.assertNotIn('client_choices', observations.saved_measurements(self.state, page['before'], duration_mode='work'))
        self.assertNotIn('client_choices', observations.saved_measurements(self.state, None))

    def test_client_choice_cursor_orders_ties_and_excludes_long_and_ineligible_before_limiting(self):
        from src.techexpert import portal_observation as observations

        created = '2026-07-04T12:00:00+00:00'

        def row(index, seconds=4, **options):
            return created, dict(title=f'Форма {index}', measured_at=created,
                                 reference=dict(artifact_id=f'{index:032x}', report_sha256='1' * 64),
                                 timing=dict(seconds=seconds) if seconds is not None else None,
                                 **dict(dict(pairable=True, over_limit=False), **options))

        rows = [row(i) for i in range(260)] + [
            row(260, 1200), row(261, None, over_limit=True), row(262, pairable=False), row(263, None)]
        with patch.object(client, 'saved_rows', return_value=(rows, 3)), patch.object(
                observations.portal_jr_measurements, 'candidates', side_effect=AssertionError('unexpected journal read')):
            first = observations.client_choices(self.state, None)
            self.assertEqual(first['unavailable'], 3)
            self.assertEqual(len(first['rows']), 240)
            rows.reverse()
            last = observations.client_choices(self.state, first['before'])
        self.assertIsNone(last['before'])
        all_rows = first['rows'] + last['rows']
        self.assertEqual(len(all_rows), 261)
        self.assertEqual({row['title'] for row in all_rows}, {f'Форма {i}' for i in range(260)} | {'Форма 263'})

    def test_client_choice_cursor_checked_before_opening_any_saved_report(self):
        from src.techexpert import portal_observation

        with patch.object(client, 'saved_rows', side_effect=AssertionError('unexpected scan')):
            for bad in ({}, False, ['date', 'a' * 64], ['2026-01-01', 'b' * 64], ['2026-01-01T10:00:00Z', '!' * 64]):
                with self.assertRaises(ValueError):
                    portal_observation.client_choices(self.state, bad)

    def test_terminal_keeps_the_first_choice_visible_across_filtered_results(self):
        for name in ('Запись заказа', 'Контроль остатка'):
            trace = form_episode()
            trace['action']['label'] = name
            self.store(trace)
        out = self.menu('20', 'заказа', '+1', 'остатка', '1')
        self.assertGreaterEqual(out.count('Первый замер · '), 2)
        self.assertIn('Запись заказа', out.rsplit('Первый замер · ', 1)[1].splitlines()[0])
        self.assertIn('Второй · Контроль остатка', out)
        self.assertEqual(out.count('[ТЭ1:'), 1)

    def test_desktop_comparison_finds_older_choice_without_manual_pages_and_waits_for_enter(self):
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, portal_observation

        for i in range(10):
            trace = form_episode()
            trace['action']['label'] = f'Открытие заказа {i:03d}'
            self.store(trace)
        with patch.object(portal_observation, '_SAVED_PAGE', 2):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), r"""
                await click(tab('observation'));
                await click(q('#saved-measurement-list button'));
                const select=q('#client-compare-select'), filter=q('#client-compare-filter');
                const result=q('#client-compare-result');
                const search=text=>{filter.value=text;filter.dispatchEvent(new Event('input'))};
                const enter=()=>filter.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true}));
                check(select.length===10 && !q('#client-compare-search').hidden,'all other choices available');
                check(q('#client-compare-more').hidden,'no mixed-page navigation');
                search('ЗАКАЗА');enter();
                check(result.hidden && document.activeElement===select,'multiple results require an explicit choice');
                const code=select.options[9].text.match(/заказа (\d{3})/)[1];
                search(code+' ОТКРЫТИЕ');
                check(select.length===2 && !select.value && result.hidden, 'no automatic comparison');
                const one=q('#client-compare-one');
                check(!q('#client-compare-match').hidden && one.textContent.includes(code) &&
                    one.textContent.includes('Enter'), 'matched title and action shown');
                check(q('#client-compare-status').hidden && q('#client-compare-match').getAttribute('aria-live')==='polite',
                    'unique match must be announced once');
                enter();
                for(let i=0;result.hidden && i<100;i++)await new Promise(r=>setTimeout(r,25));
                check(!result.hidden && result.textContent.includes('заказа '+code),'matched result opened');
                search('Несуществующий документ');enter();
                check(result.hidden && select.disabled && !q('#saved-client-measurement').hidden, 'empty restores first');
                check(!q('#selected-measurement-copy').textContent.includes('сравнения'), 'no stale handoff');
            """)

    def test_comparison_search_only_pages_matches_and_omits_ineligible_reports(self):
        from src.techexpert import portal_observation as observations

        for n in range(6):
            trace = form_episode()
            trace['action']['label'] = f'Расчёт партии №{n:02}'
            self.store(trace)
        trace = form_episode()
        trace['action']['label'] = 'Расчёт партии от 20 минут'
        trace['finished_at'] = '2026-11-18T09:22:05+03:00'
        trace['form_observation']['ready'][-1].update(
            elapsed_ns=1_200_000_000_000, at='2026-11-18T09:20:02+03:00')
        self.store(trace)

        ordered = observations.client_choices(self.state, None)['rows']
        self.assertEqual(len(ordered), 6)
        first = ordered[0]['reference']['artifact_id']
        lookup = {'query': 'партии РАСЧЕТ', 'first': first}
        expected = [row['reference'] for row in ordered[1:]]
        before = None
        found = []
        with patch.object(observations, '_CLIENT_CHOICE_PAGE', 2), patch.object(
                observations.portal_jr_measurements, 'candidates', side_effect=AssertionError('Journal reopened')):
            for size in (2, 2, 1):
                page = observations.client_choices(self.state, before, **lookup)
                self.assertEqual(len(page['rows']), size)
                self.assertTrue(all('900 мс' in row['label'] for row in page['rows']))
                found.extend(row['reference'] for row in page['rows'])
                before = page['before']
            self.assertIsNone(before)
            self.assertEqual(found, expected)
            last = ordered[-1]
            date = last['label'].split(', ', 1)[0]
            results = observations.client_choices(self.state, None, first=first,
                                                  query=f"{date} {last['title'].split()[-1]} 900")
            self.assertEqual(results['rows'], [last])
            results = observations.client_choices(self.state, None, first=first,
                                                  query=last['measured_at'].split('T')[0])
            self.assertEqual(len(results['rows']), 2)
            self.assertIsNotNone(results['before'])

    def test_client_search_rejects_bad_input_before_opening_any_saved_rows(self):
        from src.techexpert import portal_observation as observations
        from src.techexpert.inputs import InputError

        with patch.object(observations, '_client_rows', side_effect=AssertionError('Read before validation')):
            for query, first in (('', '0' * 32), ('a' * 241, '0' * 32), ('a\0b', '0' * 32),
                                 ('заказ', 'not-an-identifier'), (False, '0' * 32),
                                 ('заказ', None)):
                with self.subTest(query=query, first=first), self.assertRaises(InputError):
                    observations.client_choices(self.state, None, query=query, first=first)

    def test_desktop_search_reads_the_whole_history_once_when_the_menu_is_partial(self):
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, portal_observation

        for i in range(12):
            trace = form_episode()
            trace['action']['label'] = f'Сверка заказа {i:03d}'
            self.store(trace)
        ordered = portal_observation.client_choices(self.state, None)['rows']
        oldest = ordered[-1]['title']
        with patch.object(portal_observation, '_CLIENT_CHOICE_PAGE', 4), patch.object(
                portal_observation, 'client_choices', wraps=portal_observation.client_choices) as fetch:
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), r"""
                await click(tab('observation'));
                await click(q('#saved-measurement-list button'));
                const input=q('#client-compare-filter'), select=q('#client-compare-select');
                check(!q('#client-compare-search').hidden && !q('#client-compare-more').hidden,'small partial menu');
                const lookup = text => {input.value=text;input.dispatchEvent(new Event('input'))};
                for(const text of ['заменённый запрос','__OLDEST__']) lookup(text);
                for(let i=0;select.disabled && i<140;i++)await new Promise(r=>setTimeout(r,25));
                check(select.length===2 && select.options[1].text.includes('__OLDEST__'), 'older choice found');
                check(q('#client-compare-more').hidden && q('#client-compare-result').hidden, 'comparison waits for explicit choice');
                q('#client-compare-one').click();
                for(let i=0;q('#client-compare-result').hidden && i<120;i++)await new Promise(r=>setTimeout(r,25));
                check(q('#client-compare-result').textContent.includes('__OLDEST__'), 'visible single result clicked');
                q('#client-compare-clear').click();
                check(!input.value && select.length===4 && !select.value,'clearing restores the previous unfiltered list');
                check(!q('#client-compare-more').hidden && q('#client-compare-result').hidden,'older options can be browsed');
            """.replace('__OLDEST__', oldest))
            fetch.assert_called_once_with(self.state, None, query=oldest,
                                          first=ordered[0]['reference']['artifact_id'])

    def test_desktop_waits_for_current_search_and_can_repeat_a_failed_read(self):
        from portal_browser import run_portal_scenario
        from src.techexpert import gui, portal_observation

        for i in range(10):
            trace = form_episode()
            trace['action']['label'] = f'Проверка формы {i:03d}'
            self.store(trace)
        choices = portal_observation.client_choices(self.state, None)['rows']
        old, wanted = choices[-2]['title'], choices[-1]['title']
        with patch.object(portal_observation, '_CLIENT_CHOICE_PAGE', 4), patch.object(
                portal_observation, 'client_choices', wraps=portal_observation.client_choices) as fetch:
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), r"""
                await click(tab('observation'));
                await click(q('#saved-measurement-list button'));
                const input=q('#client-compare-filter'), result=q('#client-compare-result');
                const select=q('#client-compare-select'), retry=q('#client-compare-more');
                const lookup = text => {input.value=text;input.dispatchEvent(new Event('input'))};
                const delay = () => new Promise(r=>setTimeout(r,25));
                let reply, count=0;
                const actualFetch=window.fetch;
                try {
                  window.fetch=async (url, opts) => {
                    let query;
                    if (url==='/api/saved-measurements' && opts?.body) query=JSON.parse(opts.body).query;
                    if (query && ++count===1) await new Promise(resolve=>reply=resolve);
                    if (query && count===2) return Response.json({error:'Проверка отказа'}, {status:503});
                    return actualFetch(url,opts);
                  };
                  lookup('__OLD__');
                  for(let i=0;!reply && i<120;i++)await delay();
                  check(typeof reply==='function','first query not started');
                  lookup('__WANTED__');
                  for(let i=0;i<14;i++)await delay();
                  check(count===1 && result.hidden && select.disabled,'reads are serialized');
                  reply();
                  for(let i=0;count<2 && i<120;i++)await delay();
                  for(let i=0;retry.hidden && i<120;i++)await delay();
                  check(!retry.hidden && retry.textContent.includes('Повторить') && select.disabled
                     && result.hidden, 'retry offered without old candidates');
                  await click(retry);
                  for(let i=0;q('#client-compare-match').hidden && i<120;i++)await delay();
                  check(count===3 && !q('#client-compare-match').hidden && result.hidden
                     && select.options[1].text.includes('__WANTED__'), 'only the current query was restored');
                } finally {
                  if (reply) reply();
                  window.fetch=actualFetch;
                }
            """.replace('__OLD__', old).replace('__WANTED__', wanted))
            self.assertEqual([call.kwargs['query'] for call in fetch.call_args_list], [old, wanted])
