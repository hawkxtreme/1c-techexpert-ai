from pathlib import Path
import io
import json
import tempfile
import unittest
from unittest.mock import patch

from portal_browser import run_portal_scenario
from src.techexpert import (bsp_posting_session, case_prompts, discovery, gui, portal_observation,
                            profile_catalogue, profile_setup, profiles, rac)
from src.techexpert.inputs import InputError
from src.techexpert.setup_profile import SetupProfile
from src.techexpert.terminal_setup import TerminalSetup


def site(number, host):
    return dict(id='base' + str(number), name='ERP', mode='server', connection='Srvr=' + host + ';Ref=copy;')


def view(*rows):
    return dict(schema_version=1, name='ERP', sources=[], bases=list(rows))


def scope(number, version=1, ref=None):
    return dict(profile_revision=version, reference=ref, base_id='base' + str(number))


def add_named(state, *bases):
    selection = profile_setup.inspect(state, connection_id='new')['selection']
    planned = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view(*bases))))
    saved = profile_setup.apply(state, planned['plan'], expected_sha256=planned['plan_sha256'])
    return {key: saved[key] for key in ('space_id', 'executor', 'connection_id', 'profile_revision', 'profile_sha256')}


class CaseRequestTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.state = self.root / 'state'
        self.first = site(1, 'first.invalid')
        self.second = site(2, 'second.invalid')
        self.saved = profiles.save_profile(self.state, view(self.first))

    def test_lock_request_links_to_the_method_and_keeps_scope_in_browser_and_terminal(self):
        from src.techexpert import portal_handoff
        request = dict(topic='locks', selection=scope(1), peer=None, day='2026-01-30')
        result = case_prompts.prepare(self.state, request)
        text = result['text']
        self.assertIn('технологического журнала', result['review_notice'])
        self.assertIn('2026-01-30', text)
        self.assertIn('20 минут', text)
        self.assertIn('тайм-аут', text)
        self.assertIn('Разделяй блокировки 1С и СУБД', text)
        self.assertNotIn('first.invalid', text)
        self.assertEqual(portal_handoff.public_wording(text, None), 'Блокировка или тайм-аут')
        with self.assertRaises(InputError):
            case_prompts.prepare(self.state, dict(request, peer=scope(2)))
        scenario = r"""
            await click(q('#catalogue-list button.catalogue-title'));
            const topic=q('#case-topic'), day=q('#case-day');
            const change=(e,v)=>{e.value=v;e.dispatchEvent(new Event('change'));};
            change(topic,'locks');
            check(!q('#case-guide').hidden && !q('#case-day-field').hidden,'lock article and date');
            check(q('#posting-scope-field').hidden,'no posting selector');
            change(day,'2026-01-30');
            await click(q('#case-guide'));
            check(q('#knowledge-guide-library').src.endsWith('#card=KB-TJ-TLOCK&from=connections'),'lock article');
            await click(q('#knowledge-back-measurement'));
            check(topic.value==='locks' && day.value==='2026-01-30','topic and day survive return');
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{sent=t;}}});
            await click(q('#posting-copy'));
            check(sent===EXPECTED,'same lock request');
            change(topic,'item');
            check(!q('#posting-prompt').value,'stale lock request cleared');
        """.replace('EXPECTED', json.dumps(text))
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
            output = io.StringIO()
            TerminalSetup(SetupProfile(self.state), io.StringIO('6\n2026-01-30\n'), output).prepare_case_request()
            self.assertIn(text, output.getvalue())
            self.assertIn('KB-TJ-TLOCK', output.getvalue())
            ras.assert_not_called()
            capture.assert_not_called()
        profiles.save_profile(self.state, view(self.second), expected_revision=1)
        with self.assertRaises(profiles.ProfileRevisionConflict):
            case_prompts.prepare(self.state, request)

    def test_lock_request_with_an_unknown_mode_checks_applicability_first(self):
        base = dict(id='base1', name='Test', mode='unknown', connection='')
        profiles.save_profile(self.state, view(base), expected_revision=1)
        result = case_prompts.prepare(self.state, dict(topic='locks', selection=scope(1, 2), peer=None, day=None))
        self.assertIn('проверь режим базы', result['text'])
        self.assertNotIn('Для файловой', result['text'])
        self.assertNotIn('Разделяй блокировки 1С и СУБД', result['text'])

    def test_file_lock_request_does_not_assume_a_database_server(self):
        base = dict(id='base1', name='Test', mode='file', connection=r'C:\Private')
        profiles.save_profile(self.state, view(base), expected_revision=1)
        text = case_prompts.prepare(self.state, dict(topic='locks', selection=scope(1, 2), peer=None, day=None))['text']
        self.assertIn('файловой', text)
        self.assertNotIn('Private', text)
        self.assertNotIn('Дата эпизода', text)

    def test_request_pins_only_the_selected_apdex_alias_without_reading_or_disclosing_paths(self):
        from src.techexpert import apdex
        sources = [dict(id='file' + key, type='apdex', path=str(self.root / ('private-location-' + key + '.json')),
                        settings={}, base_ids=['base' + key]) for key in ('1','2')]
        new = profiles.save_profile(self.state, dict(view(self.first, self.second), sources=sources), expected_revision=1)
        file = dict(selection=scope(2, 2), source_id='file2')
        result = case_prompts.request(self.state, dict(measurement_file=file))
        self.assertIn('source=a2', result['text'])
        self.assertIn('selection_sha256=' + apdex.file_selections(new, ['a2'])['a2'], result['text'])
        self.assertNotIn('private-location', str(result))
        self.assertNotIn('second.invalid', str(result))
        self.assertIn('из файла', result['review_notice'])
        for wrong in (dict(file, source_id='file1'), dict(file, source_id='missing'), dict(file, alias='a1'),
                      dict(file, selection=scope(1,2)), None):
            with self.assertRaises(InputError):
                case_prompts.request(self.state, dict(measurement_file=wrong))
        profiles.save_profile(self.state, view(self.first), expected_revision=2)
        with self.assertRaises(profiles.ProfileRevisionConflict):
            case_prompts.request(self.state, dict(measurement_file=file))

    def test_file_only_portal_and_cli_agree_and_an_unsaved_path_hides_the_copy_button(self):
        from src.techexpert.setup_profile import UNKNOWN_INFOBASE
        source = dict(id='s1', type='apdex', path=str(self.root / 'private-data.json'), settings={}, base_ids=['base1'])
        profiles.save_profile(self.state, dict(view(dict(UNKNOWN_INFOBASE,id='base1')), sources=[source]),
                              expected_revision=1)
        text = case_prompts.file_request(self.state, dict(selection=scope(1,2), source_id='s1'))['text']
        output = io.StringIO()
        TerminalSetup(SetupProfile(self.state), io.StringIO(''), output).prepare_case_request()
        self.assertIn(text, output.getvalue())
        self.assertNotIn('private-data', text)
        run_portal_scenario(self, self.root, gui.create_server(self.state,desktop=True), r"""
            await click(q('#catalogue-list button.catalogue-title'));
            const action=q('#source-list [data-file-request]'), copy=action.querySelector('button');
            check(copy.offsetHeight>0 && action.querySelector('textarea').hidden, 'visible saved file action');
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{sent=t;}}});
            await click(copy);
            check(sent===EXPECTED && action.querySelector('small').innerText.includes('из файла') &&
                  action.querySelector('textarea').hidden, 'same protected file selector as in CLI');
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{throw Error('denied')}}});
            await click(copy);
            check(action.querySelector('textarea').value===sent && !action.querySelector('textarea').hidden,
                  'browser denied the clipboard, original request is available to copy');
            const input=q('#source-list [data-source-path]');
            input.value+='x';input.dispatchEvent(new Event('input',{bubbles:true}));
            check(!action.offsetHeight && !action.querySelector('textarea').value,
                  'a changed draft cannot offer a request for the previous path');
        """.replace('EXPECTED', json.dumps(text)))
        self.assertFalse((self.root / 'private-data.json').exists())

    def test_scoped_prompts_omit_addresses_and_refuse_changed_or_duplicate_members(self):
        alias = site(3, 'FIRST.invalid:1541')
        ref = add_named(self.state, alias, self.second)
        options = case_prompts.participants(self.state, scope(1))
        self.assertEqual(len(options), 1)
        peer = options[0]['selection']
        self.assertEqual(peer, scope(2, 2, ref))
        data = dict(topic='exchange', selection=scope(1), peer=peer, day='2026-01-30')
        result = case_prompts.prepare(self.state, data)['text']
        for field in ('версия профиля 1', 'версия профиля 2', ref['connection_id'], 'база №2 из 2', '2026-01-30'):
            self.assertIn(field, result)
        for field in ('first.invalid', 'second.invalid', 'ERP', 'base1', 'base2', 'copy;'):
            self.assertNotIn(field, result)
        for invalid in (dict(data, peer=None), dict(data, peer=scope(3, 2, ref)), dict(data, peer=scope(1)),
                        dict(data, day='2026-02-31'), dict(data, day='2099-12-30'), dict(data, day=''),
                        dict(data, topic='posting'), dict(data, topic='item'), dict(data, topic='unknown'),
                        dict(data, command='extra'), dict(data, peer=dict(peer, profile_revision=True))):
            with self.subTest(case=invalid['topic']), self.assertRaises((InputError, ValueError)):
                case_prompts.prepare(self.state, invalid)
                case_prompts.request(self.state, invalid)
        self.assertEqual(profiles.load_profile(self.state), self.saved)
        profiles.save_profile(self.state, dict(view(self.first), name='Another'), expected_revision=1)
        with self.assertRaises(profiles.ProfileRevisionConflict):
            case_prompts.prepare(self.state, data)

    def test_archived_counterpart_is_unavailable_for_new_prompts(self):
        ref = add_named(self.state, self.second)
        data = dict(topic='exchange', selection=scope(1), peer=scope(2, 2, ref), day=None)
        case_prompts.prepare(self.state, data)
        directory = profile_catalogue.listing(self.state)
        profile_catalogue.archive(self.state, ref, expected_revision=directory['catalogue_revision'])
        with self.assertRaises((ValueError, InputError, profiles.ProfileRevisionConflict)):
            case_prompts.prepare(self.state, data)
        self.assertEqual(case_prompts.participants(self.state, scope(1)), [])

    def test_saved_starter_label_and_explanation_are_passive_on_first_request(self):
        from test_bsp_posting import registration
        from src.techexpert import context_policy

        graph = registration()
        label = 'Srvr="server.invalid:1541";Ref="orders";'
        graph['name'] = graph['bases'][0]['name'] = label
        saved = profiles.save_profile(self.state, graph, expected_revision=1)
        query = dict(profile_revision=saved['revision'], reference=None, base_id=saved['bases'][0]['id'], days=7)
        scenario = r"""
            const title = q('#catalogue-list button.catalogue-title');
            check(title.textContent==='orders' && !title.getAttribute('aria-label').includes('Srvr=') &&
                  q('#catalogue-list').textContent.includes('регистрация для замеров БСП'), 'saved name and registration');
            await click(title);
            check(!q('#card-save').getClientRects().length, 'no save action for an unchanged base');
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{sent=t;}}});
            await click(q('#posting-copy'));
            check(sent.includes('проверь доступность сводок APDEX') && sent.includes('сохранённого вложения') &&
                   q('#posting-status').textContent.includes('согласовать состав данных'), 'explain consent before collection');
        """
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture,
              patch.object(context_policy, 'save') as change):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
            output = io.StringIO()
            TerminalSetup(SetupProfile(self.state), io.StringIO('11\n1\n2\n0\n'), output).run()
            self.assertIn('согласовать состав данных', output.getvalue())
            self.assertNotIn('Srvr=', output.getvalue())
            with patch.object(context_policy, 'describe_scope', return_value=dict(
                    status='configured', policy=dict(categories=['apdex']))):
                self.assertEqual(portal_observation.posting_request(self.state, query)['review_notice'], '')
            capture.assert_not_called()
            ras.assert_not_called()
            change.assert_not_called()
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_all_postings_is_explicit_passive_and_identical_in_browser_and_terminal(self):
        from test_bsp_posting import registration
        saved = profiles.save_profile(self.state, registration(), expected_revision=1)
        query = dict(profile_revision=saved['revision'], reference=None, base_id=saved['bases'][0]['id'],
                     through_day='2026-01-30', days=1)
        basic = portal_observation.posting_request(self.state, query)['text']
        self.assertIn('по одному самому долгому примеру', basic)
        self.assertEqual(portal_observation.posting_request(self.state, dict(query, save_all=False))['text'], basic)
        self.assertNotIn('--save-apdex-page-for', basic)
        for invalid in (1, 0, 'true', [], None, {}):
            with self.assertRaises(InputError):
                portal_observation.posting_request(self.state, dict(query, save_all=invalid))
        expected = portal_observation.posting_request(self.state, dict(query, save_all=True))['text']
        self.assertIn('из этой выборки', expected)
        self.assertIn('--save-apdex-page-for', expected)
        self.assertIn('короче 20 минут', expected)
        self.assertNotIn('по одному', expected)
        scenario = r"""
            await click(q('#catalogue-list button.catalogue-title'));
            const scope=q('#posting-scope'), period=q('#posting-period'), topic=q('#case-topic');
            const change=(e,v)=>{e.value=v;e.dispatchEvent(new Event('change'));};
            check(!q('#posting-scope-field').hidden && scope.value==='examples','one by default');
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{sent=t;}}});
            change(period,'date');
            change(q('#case-day'),'2026-01-30');
            await click(q('#posting-copy'));
            check(sent===BASIC,'default prompt preserved');
            change(scope,'all');
            check(!q('#posting-prompt').value && !q('#posting-status').textContent,'old copy dismissed');
            await click(q('#posting-copy'));
            check(sent===EXPECTED,'only selected day and all recorded postings');
            change(topic,'item');
            check(q('#posting-scope-field').hidden && !q('#posting-prompt').value,'unrelated task');
        """.replace('BASIC', json.dumps(basic)).replace('EXPECTED', json.dumps(expected))
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
            messages = io.StringIO()
            answers = '11\n7\n5\n2026-01-30\n0\n'  # Stable even as new topics are added.
            TerminalSetup(SetupProfile(self.state), io.StringIO(answers), messages).run()
            self.assertIn(expected, messages.getvalue())
            ras.assert_not_called()
            capture.assert_not_called()
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_from_card_to_recorded_postings_keeps_the_day_and_excludes_similar_names(self):
        from test_bsp_posting import registration
        from src.techexpert import bsp_posting

        saved = profiles.save_profile(self.state, registration(), expected_revision=1)
        matched = bsp_posting.measurement_scope(bsp_posting.targets(saved)[0])
        stamp = '2026-01-30T12:52:26.064Z'
        records = [dict(kind='apdex_measurement', title='Заказ клиента · Провести', origin=origin,
                        ended_at=stamp, event_at=stamp, operations=[], duration_ms=620706,
                        reference=dict(measurement_id=letter * 64))
                   for origin, letter in [('bsp_register', 'a'), ('bsp_register', 'b'), ('measurement_file', 'c')]]
        records[0]['base_scope'] = matched
        records[1]['base_scope'] = dict(label=matched['label'], key='b' * 64)
        page = dict(available=True, rows=records, before=None, unavailable=0, duration_mode='work')
        scenario = r"""
            await click(q('#catalogue-list button.catalogue-title'));
            const period=q('#posting-period'), calendar=q('#case-day'), open=q('#card-measurements');
            const back=q('#measurement-card-return'), list=q('#saved-measurement-list'), sel=q('#saved-measurement-base');
            check(!open.hidden && !open.disabled && open.getClientRects().length, 'registered card offers history');
            period.value='date'; period.dispatchEvent(new Event('change'));
            calendar.value='2026-01-30';calendar.dispatchEvent(new Event('input'));
            await click(open);
            check(q('#saved-list-actions').offsetHeight && q('#saved-measurement-refresh').offsetHeight &&
                  !q('#saved-measurement-tools').contains(q('#saved-measurement-clear')), 'actions separate from fields');
            check(!back.hidden && list.children.length===1 && sel.value==='TARGET',
              'filter by ID even when labels match');
            check(q('#saved-measurement-duration').value==='work' && list.textContent.includes('Регистр БСП') &&
                  q('#saved-measurement-origin').value==='bsp_register' && q('#saved-request-postings').hidden,
              'show the proven source and bounded durations, no empty-list action when a row exists');
            await click(back);
            check(!q('#posting-tools').hidden && calendar.value==='2026-01-30' && period.value==='date',
              'same day on return');
            await click(open);
            await click(q('#saved-measurement-clear'));
            check(back.hidden && !sel.value && list.children.length===3,'reset removes the scoped return');
        """.replace('TARGET', matched['key'])
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture,
              patch.object(portal_observation, 'saved_measurements', return_value=page) as history):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
            self.assertTrue(history.called)
            self.assertTrue(all(call.kwargs['duration_mode'] == 'work' for call in history.call_args_list))
            ras.assert_not_called()
            capture.assert_not_called()
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_empty_history_from_card_points_back_to_that_base_without_collecting(self):
        from test_bsp_posting import BASE, CLUSTER, encoded, packet, registration
        from src.techexpert import bsp_posting, investigations
        from src.techexpert import operation_state as fs

        profile = profiles.save_profile(self.state, registration(), expected_revision=1)
        target, = bsp_posting.targets(profile)
        doc = investigations.create(self.state, dict(task='Медленно проводится заказ'))
        binding = dict(investigation_id=doc['investigation_id'], expected_revision=1,
                       report_sha256=fs.digest(doc), profile_sha256=doc['profile_sha256'])
        query = dict(base='b1', through_day='2026-12-14', days=1,
                     registration_sha256=bsp_posting.registration_digest(target))
        raw = encoded(dict(packet(), selected_day=None, rows=[]))
        receipt = dict(numeric_session=42, cluster=CLUSTER, infobase=BASE, scope_verified=True,
                       new_session_verified=True, server_session_after_close='absent')
        with patch.object(bsp_posting_session, 'capture', return_value=(raw, receipt)):
            bsp_posting.execute('apdex.import', dict(profile_bsp=query), self.state, self.state, binding, stop=None)
        scenario = r"""
            await click(q('#catalogue-list button.catalogue-title'));
            await click(q('#card-measurements'));
            const empty=q('#saved-measurement-empty');
            check(!empty.hidden && empty.textContent.includes('Вернитесь в карточку') &&
               empty.textContent.includes('БСП за 14.12.2026 нет проведений короче 20 минут') &&
              !q('#measurement-card-return').hidden && !q('#saved-measurement-base-field').hidden &&
              q('#saved-measurement-first').hidden,'empty history explains how to start for this base');
            await click(q('#measurement-card-return'));
            check(!q('#card-measurements').hidden && q('#observation-heading').getClientRects().length===0,
              'same card remains open');
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{sent=text}}});
            const period=q('#posting-period'), calendar=q('#case-day'), copy=q('#saved-request-postings');
            period.value='date';period.dispatchEvent(new Event('change'));
            calendar.value='2026-01-30';calendar.dispatchEvent(new Event('input'));
            await click(q('#card-measurements'));
            check(copy.offsetHeight && copy.textContent.includes('30.01.2026') && !sent,
                  'display the exact period without copying or collecting');
            await click(copy);
            check(sent.includes('days=1, through_day=2026-01-30') && sent.includes('registration_sha256=') &&
                  q('#posting-status').textContent.includes('скопирован') && calendar.value==='2026-01-30',
                  'copy one request from empty history, then show its status on the same card');
            calendar.value='';calendar.dispatchEvent(new Event('input'));
            await click(q('#card-measurements'));
            check(copy.hidden && !empty.hidden,'no shortcut without the selected calendar date');
            await click(q('#measurement-card-return'));
            const other=[...q('#case-topic').options].find(o=>o.value!=='posting');
            q('#case-topic').value=other.value;q('#case-topic').dispatchEvent(new Event('change'));
            await click(q('#card-measurements'));
            check(copy.hidden,'another task is not silently replaced by posting');
        """
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
            output = io.StringIO()
            selected = dict(profile_revision=2, reference=None, base_id=profile['bases'][0]['id'])
            TerminalSetup(SetupProfile(self.state), io.StringIO(), output).saved_postings(selected)
            self.assertIn('БСП за 14.12.2026 нет проведений короче 20 минут', output.getvalue())
            ras.assert_not_called()
            capture.assert_not_called()

    def test_history_does_not_follow_changed_registration_or_unverified_connections(self):
        from test_bsp_posting import registration

        with patch.object(portal_observation, 'saved_measurements') as history:
            with self.assertRaises(ValueError):
                portal_observation.for_saved_base(self.state, scope(1))
            history.assert_not_called()
        saved = profiles.save_profile(self.state, registration(), expected_revision=1)
        choice = dict(base_id=saved['bases'][0]['id'], reference=None, profile_revision=saved['revision'])

        revised = dict(registration(), name='Изменённое подключение')

        def update(*args, **kwargs):
            profiles.save_profile(self.state, revised, expected_revision=saved['revision'])
            return dict(available=True, rows=[], before=None)

        with patch.object(portal_observation, 'saved_measurements', side_effect=update):
            with self.assertRaises(profiles.ProfileRevisionConflict):
                portal_observation.for_saved_base(self.state, choice)
        self.assertEqual(profiles.load_profile(self.state)['revision'], saved['revision'] + 1)
        with self.assertRaises(profiles.ProfileRevisionConflict):
            portal_observation.for_saved_base(self.state, choice)

    def test_file_history_sort_remains_stable_across_pages_and_can_be_reversed(self):
        row = dict(kind='apdex_measurement', title='Последняя', origin='measurement_file',
                   event_at='2026-01-30T12:52:26.064Z', ended_at='2026-02-01T10:01:00Z',
                   file_row_key='x', duration_ms=15, reference=dict(measurement_id='a' * 64))
        long = dict(row, title='Долгая', duration_ms=618000, file_row_key='y', reference=dict(measurement_id='b' * 64))
        extra = dict(row, title='Ранее', duration_ms=654000, file_row_key='z', reference=dict(measurement_id='c' * 64))
        ignored = dict(row, title='За пределом', duration_ms=1200000, file_row_key='w')
        pages = [dict(rows=[row,long,ignored], before=['cursor'], unavailable=0),
                 dict(rows=[extra], before=None, unavailable=0)]
        for answers, expected in [('13\n:время\n3\n1\n0\n',extra), ('13\n:время\n3\n:новые\n1\n0\n',row),
                                  ('13\n:от5\n2\n:время\n1\n0\n',extra), ('13\n:от1\n2\n:от0\n1\n0\n',row)]:
            output = io.StringIO()
            with patch.object(portal_observation,'saved_measurements',side_effect=pages), \
                 patch.object(portal_observation,'saved_measurement_request',return_value=dict(text='Сохранение')) as copy:
                TerminalSetup(SetupProfile(self.state), io.StringIO(answers), output).run()
                copy.assert_called_once_with(self.state, dict(kind=row['kind'], reference=expected['reference']))
            self.assertNotIn('За пределом', output.getvalue())

    def test_select_day_preserves_the_operation_filter_across_file_pages(self):
        row = dict(kind='apdex_measurement', title='Заказ', origin='measurement_file',
                   event_at='2026-11-26T14:00:00Z', file_row_key='x', duration_ms=546.211 * 1000,
                   reference=dict(measurement_id='a' * 64))
        other = dict(row, title='Реализация', file_row_key='y', reference=dict(measurement_id='b' * 64))
        picked = dict(row, duration_ms=680000, file_row_key='z', reference=dict(measurement_id='c' * 64))
        pages = [dict(rows=[row], before=['cursor'], unavailable=0), dict(rows=[other,picked], before=None, unavailable=0)]
        output = io.StringIO()
        with (patch.object(portal_observation, 'saved_measurements', side_effect=pages),
              patch.object(portal_observation, 'saved_measurement_request', return_value=dict(text='Сохранение')) as copy):
            TerminalSetup(SetupProfile(self.state), io.StringIO('13\nЗаказ\n:день\n2\n:время\n1\n0\n'), output).run()
        copy.assert_called_once_with(self.state, dict(kind=row['kind'], reference=picked['reference']))
        self.assertIn('Найдено 2 из 3.', output.getvalue())

    def test_terminal_reuses_catalogue_cursor_without_an_http_round_trip(self):
        from src.techexpert import portal_jr_measurements as journal
        stamp = '2026-11-26T12:52:26.064Z'
        # Identical timestamps exercise the secondary key. The longest row is on the older page.
        candidates = [(stamp, journal.APDEX_KIND, f'{i:064x}') for i in range(1, 45)]

        def detail(state, reference, **options):
            key = reference['measurement_id']
            return dict(title='Заказ клиента · Провести', document_kind='customer_order', action='post',
                        origin='measurement_file', file_row_key=key, started_at_utc=stamp,
                        duration_ms=700000 if int(key, 16)==1 else 60000)

        with (patch.object(journal, 'candidates', return_value=(candidates, 0)),
              patch.object(journal, 'recorded_duration', return_value=60000), patch.object(journal, 'read', side_effect=detail),
              patch.object(portal_observation, 'saved_measurement_request', return_value=dict(text='Сохранение')) as copy):
            messages = io.StringIO()
            terminal = TerminalSetup(SetupProfile(self.state), io.StringIO(':день\n2\n:время\n1\n'), messages)
            terminal.saved_postings(None)
        self.assertIn('Найдено 44 из 44.', messages.getvalue())
        copy.assert_called_once_with(self.state, dict(kind=journal.APDEX_KIND, reference=dict(measurement_id=f'{1:064x}')))

    def test_terminal_operation_choice_separates_post_from_close_across_pages(self):
        row = dict(kind='apdex_measurement', title='Заказ клиента · Провести', origin='measurement_file',
                   posting_operation='customer_order.post', file_row_key='x', duration_ms=300000,
                   event_at='2026-11-26T12:52:26.064Z', reference=dict(measurement_id='a' * 64))
        other = dict(row, posting_operation='customer_order.post_and_close', duration_ms=700000,
                     file_row_key='y', reference=dict(measurement_id='b' * 64))
        picked = dict(row, duration_ms=680000, file_row_key='z', reference=dict(measurement_id='c' * 64))
        pages = [dict(rows=[row], before=['cursor'], unavailable=0), dict(rows=[other,picked], before=None, unavailable=0)]
        output = io.StringIO()
        with (patch.object(portal_observation, 'saved_measurements', side_effect=pages),
              patch.object(portal_observation, 'saved_measurement_request', return_value=dict(text='Сохранение')) as copy):
            TerminalSetup(SetupProfile(self.state), io.StringIO('13\n:команда\n3\n:от5\n:время\n1\n0\n'), output).run()
        copy.assert_called_once_with(self.state, dict(kind=row['kind'], reference=picked['reference']))
        self.assertIn('Найдено 2 из 3.', output.getvalue())

    def test_terminal_precise_file_durations_do_not_round_up_to_the_next_minute(self):
        rows = [dict(kind='apdex_measurement', title=f'Замер {i}', origin='measurement_file', file_row_key=str(i),
                     duration_ms=milliseconds, event_at='2026-11-26T12:52:26.064Z')
                for i, milliseconds in enumerate((0.2, 59999.8, 620.706 * 1000, 1199999.99, 1200000))]
        output = io.StringIO()
        with patch.object(portal_observation, 'saved_measurements', return_value=dict(rows=rows, before=None, unavailable=0)):
            TerminalSetup(SetupProfile(self.state), io.StringIO('13\n:от1\n0\n0\n'), output).run()
        text = output.getvalue()
        self.assertIn('меньше 1 мс', text)
        self.assertIn('чуть меньше 1 мин', text)
        self.assertIn('чуть меньше 20 мин', text)
        self.assertIn('10 мин 20,706 с (620,706 с)', text)
        self.assertNotIn('нет данных', text)
        self.assertNotIn('1200,000 с', text)
        self.assertNotIn('Замер 4', text)
        self.assertIn('Найдено 2 из 4.', text)

    def test_same_chat_destination_skips_the_extra_question_only_when_all_saves_agree(self):
        row = dict(kind='apdex_measurement', title='Заказ клиента · Провести', origin='measurement_file',
                   event_at='2026-01-30T12:52:26.064Z', ended_at='2026-02-01T10:01:00Z',
                   file_row_key='x', duration_ms=620706, handoff_key='1' * 64, reference=dict(measurement_id='a' * 64))
        older = dict(row, ended_at='2026-02-01T10:00:00Z', reference=dict(measurement_id='b' * 64))
        another = dict(older, handoff_key='2' * 64, reference=dict(measurement_id='c' * 64))
        for rows, answers, picked in (([row,older], '13\n1\n0\n', row),
                                      ([row,older,another], '13\n1\n3\n0\n', another)):
            with self.subTest(count=len(rows)):
                result = io.StringIO()
                with patch.object(portal_observation, 'saved_measurements',
                                  return_value=dict(rows=rows, unavailable=0, before=None)), \
                     patch.object(portal_observation, 'saved_measurement_request',
                                  return_value=dict(text='Выбранный файл')) as copy:
                    TerminalSetup(SetupProfile(self.state), io.StringIO(answers), result).run()
                copy.assert_called_once_with(self.state, dict(kind=row['kind'], reference=picked['reference']))
                output = result.getvalue()
                self.assertNotIn(row['handoff_key'], output)
                if len(rows) == 2:
                    self.assertNotIn('Какое сохранение использовать', output)
                    self.assertIn('Одна и та же ссылка', output)
                else:
                    self.assertIn('Какое сохранение использовать', output)
                    self.assertIn('ссылка как у №1', output)

    def test_file_history_keeps_rows_and_scopes_distinct_and_copies_the_chosen_edition(self):
        row = dict(kind='apdex_measurement', title='Заказ клиента · Провести', origin='measurement_file',
                   event_at='2026-01-30T12:52:26.064Z', ended_at='2026-02-01T10:01:00Z',
                   file_row_key='x', duration_ms=620.706 * 1000, reference=dict(measurement_id='a' * 64))
        older = dict(row, ended_at='2026-02-01T10:00:00Z', reference=dict(measurement_id='b' * 64))
        others = [dict(row, title='Соседняя строка', file_row_key='y'),
                  dict(row, title='Прямое чтение', origin='bsp_register', episode_key='x'),
                  dict(row, title='Граница', duration_ms=1200000)]
        result = io.StringIO()
        pages = [dict(rows=[row,*others], before=['cursor'], unavailable=0),
                 dict(rows=[older], before=None, unavailable=0)]
        with patch.object(portal_observation, 'saved_measurements', side_effect=pages) as listing, \
             patch.object(portal_observation, 'saved_measurement_request', return_value=dict(text='Выбранный файл')) as copy:
            TerminalSetup(SetupProfile(self.state), io.StringIO('13\n3\n1\n2\n0\n'), result).run()
        copy.assert_called_once_with(self.state, dict(kind=row['kind'], reference=older['reference']))
        self.assertTrue(all(call.kwargs['duration_mode'] == '20' for call in listing.call_args_list))
        text = result.getvalue()
        self.assertIn('Выбранный файл', text)
        self.assertIn('сохранений 2', text)
        self.assertIn('Соседняя строка', text)
        self.assertNotIn('Прямое чтение', text)
        self.assertNotIn('Граница', text)

    def test_terminal_shows_only_registered_short_rows_and_copies_the_reviewed_save(self):
        from test_bsp_posting import registration
        from src.techexpert import bsp_posting

        saved = profiles.save_profile(self.state, registration(), expected_revision=1)
        matched = bsp_posting.measurement_scope(bsp_posting.targets(saved)[0])
        base = dict(kind='apdex_measurement', title='Заказ клиента · Провести', origin='bsp_register',
                    event_at='2026-01-30T12:52:26.064Z', ended_at='2026-02-01T10:01:00Z',
                    base_scope=matched, episode_key='verified', duration_ms=620706, reference=dict(measurement_id='a' * 64))
        older = dict(base, ended_at='2026-02-01T09:00:00Z', reference=dict(measurement_id='b' * 64))
        private = [dict(base, title='Чужой результат', base_scope=dict(key='other', label=matched['label'])),
                   dict(base, title='Длинный результат', duration_ms=1_200_000),
                   dict(base, title='Импорт файла', origin='measurement_file')]
        pages = [dict(available=True, rows=private, before=['cursor'], unavailable=1),
                 dict(available=True, rows=[base, older], before=None, unavailable=0)]
        result = io.StringIO()
        with (patch.object(portal_observation, 'saved_measurements', side_effect=pages) as history,
              patch.object(portal_observation, 'saved_measurement_request', return_value=dict(text='Выбранное сохранение')) as copy,
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
            TerminalSetup(SetupProfile(self.state), io.StringIO('12\n1\n1\n2\n0\n'), result).run()
            self.assertEqual([x.args[1] for x in history.call_args_list], [None, ['cursor']])
            self.assertTrue(all(x.kwargs['duration_mode'] == 'work' for x in history.call_args_list))
            copy.assert_called_once_with(self.state, dict(kind=base['kind'], reference=older['reference']))
            ras.assert_not_called()
            capture.assert_not_called()
        text = result.getvalue()
        self.assertIn('Часть сохранённых замеров недоступна.', text)
        self.assertIn('Выбранное сохранение', text)
        self.assertEqual(text.count('Заказ клиента · Провести'), 1)
        self.assertIn('10 мин 20,706 с (620,706 с)', text)
        self.assertIn('UTC', text)
        for other in private:
            self.assertNotIn(other['title'], text)
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_terminal_history_refuses_unregistered_base_and_changed_card(self):
        from test_bsp_posting import registration

        out = io.StringIO()
        with patch.object(portal_observation, 'saved_measurements') as history:
            TerminalSetup(SetupProfile(self.state), io.StringIO('12\n0\n'), out).run()
            history.assert_not_called()
        self.assertIn('Настроить ИБ', out.getvalue())
        profiles.save_profile(self.state, registration(), expected_revision=1)
        terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('12\n0\n'), out)
        profiles.save_profile(self.state, dict(registration(), name='Новая версия'), expected_revision=2)
        with patch.object(portal_observation, 'saved_measurements') as history:
            terminal.run()
            history.assert_not_called()
        self.assertIn('Настройки изменились.', out.getvalue())

    def test_find_registered_connection_by_visible_status_or_filter_and_restore_list(self):
        from test_bsp_posting import registration

        saved = profiles.save_profile(self.state, dict(registration(), name='ERP сервер'), expected_revision=1)
        add_named(self.state, self.second)
        scenario = r"""
            const field=q('#catalogue-filter'), kind=q('#catalogue-kind'), count=q('#catalogue-count');
            const visible=()=>[...q('#catalogue-list').children].filter(e=>!e.hidden);
            const filter=value=>{field.value=value;field.dispatchEvent(new Event('input'))};
            const select=value=>{kind.value=value;kind.dispatchEvent(new Event('change'))};
            check(!q('#catalogue-kind-field').hidden && kind.options.length===3 && count.textContent==='2 из 2',
                  'available source types and initial count');
            filter('ЕРП БСП');
            check(visible().length===1 && visible()[0].innerText.includes('регистрация') && count.textContent==='1 из 2',
                  'search by visible status with cyrillic spelling');
            filter('проведение');
            check(visible().length===1,'search by task');
            filter('ТЖ');
            check(!visible().length,'do not claim a journal is configured');
            filter('');
            select('bsp');
            check(visible().length===1 && visible()[0].innerText.includes('server.invalid'), 'choose a registered base');
            await click(visible()[0].querySelector('button.catalogue-title'));
            check(!q('#card-measurements').hidden && q('#source-status-nav').innerText.includes('Файл замеров APDEX'),
                  'file setup separate from registered history');
            await click(q('#card-to-catalogue'));
            check(kind.value==='bsp' && visible().length===1 && count.textContent==='1 из 2','restore source selection');
            filter('Srvr=second.invalid;Ref=copy;');
            check(!visible().length && !q('#catalogue-empty').hidden, 'require both source and exact address');
            await click(q('#catalogue-filter-clear'));
            check(!field.value && !kind.value && visible().length===2 && document.activeElement===field,
                  'clear both controls in one action');
            select('none');
            check(visible().length===1 && visible()[0].innerText.includes('second.invalid'), 'unconfigured connections');
        """
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
            ras.assert_not_called()
            capture.assert_not_called()
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_selecting_source_opens_the_one_matching_panel_without_connection(self):
        from src.techexpert import setup_profile

        sources = [
            dict(id='ap', type='apdex', path=str(self.root/'timings.json'), host='', base_ids=['base1'], settings={}),
            dict(id='db', type='sql', path='', host='db.invalid', base_ids=['base1'],
                 settings=dict(engine='sqlserver', port=1433, databases={'base1':'copy'})),
            dict(id='logs', type='tj', path=str(self.root/'logs'), host='', base_ids=['base1']),
        ]
        saved = profiles.save_profile(self.state, dict(view(self.first), sources=sources), expected_revision=1)
        add_named(self.state, self.second)
        scenario = r"""
            const field=q('#catalogue-filter'), kind=q('#catalogue-kind'), list=q('#catalogue-list');
            const visible=()=>list.querySelector('li:not([hidden])');
            const filter=value=>{field.value=value;field.dispatchEvent(new Event('input'))};
            const select=value=>{kind.value=value;kind.dispatchEvent(new Event('change'))};
            const first=visible();
            const file=first.querySelector('[data-open-source="apdex"]');
            check(file?.offsetHeight && file.getAttribute('aria-label').includes('Файл замеров'), 'specific source action');
            await click(file);
            check(q('#source-list > [data-source-id=ap]').offsetHeight &&
                  q('#source-status-nav [data-source-pane=ap]').getAttribute('aria-current')==='true',
                  'open the file settings with one click');
            await click(q('#card-to-catalogue'));
            check(document.activeElement.dataset.openSource==='apdex' && !kind.value && !field.value,
                  'focus the exact source on return without changing search');
            const more = visible().querySelector('details');
            await click(more.querySelector('summary'));
            check(more.open && q('#catalogue-list').offsetHeight, 'expanding is not opening a card');
            const third = more.querySelector('[data-open-source=tj]');
            await click(third);
            check(q('#source-list > [data-source-id=logs]').offsetHeight, 'a previously collapsed source');
            await click(q('#card-to-catalogue'));
            check(document.activeElement.dataset.openSource==='tj' && document.activeElement.closest('details').open,
                  'focus restored even after expanding the list');
            await click(visible().querySelector('.connection-address'));
            check(q('#card-base-overview').offsetHeight, 'address also opens the card');
            await click(q('#card-to-catalogue'));
            filter('ТЖ');
            check(visible().innerText.includes('Технологический журнал') &&
                  !visible().querySelector('details').open, 'matched item visible without details');
            filter('');
            select('sql');
            check(visible().innerText.includes('SQL Server') &&
                  visible().querySelector('strong').innerText.startsWith('SQL Server'),'selected source first');
            await click(visible().querySelector('[data-open-source=apdex]'));
            check(q('#source-list > [data-source-id=ap]').offsetHeight,
                  'an explicit file button takes precedence over a SQL filter');
            await click(q('#card-to-catalogue'));
            check(kind.value==='sql' && document.activeElement.dataset.openSource==='apdex','restore filter and button');
            await click(visible().querySelector('button.catalogue-title'));
            check(q('#source-list > [data-source-id="db"]').getClientRects().length &&
                  q('#source-status-nav [data-source-pane="db"]').getAttribute('aria-current')==='true',
                  'open SQL directly');
            await click(q('#card-to-catalogue'));
            check(kind.value==='sql','keep type');
            select('tj');
            field.focus();
            field.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true}));
            for(let i=0;i<100 && !q('#source-list > [data-source-id="logs"]')?.offsetHeight;i++)
                await new Promise(r=>setTimeout(r,25));
            check(q('#source-list > [data-source-id="logs"]').offsetHeight &&
                  q('#source-status-nav [data-source-pane="logs"]').getAttribute('aria-current')==='true',
                  'enter for a single match selected by type only');
        """
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(setup_profile, 'check_source') as check, patch.object(rac.RacClient, 'execute') as ras):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
            check.assert_not_called()
            ras.assert_not_called()
        self.assertEqual(profiles.load_profile(self.state), saved)

    def _check_pair(self, primary, other, option):
        query = dict(topic='exchange', selection=primary, peer=other, day='2026-01-30')
        expected = case_prompts.prepare(self.state, query)['text']
        scenario = r"""
            const entry = [...document.querySelectorAll('#catalogue-list button.catalogue-title')].find(
               btn=>btn.getAttribute('aria-label').includes('second.invalid'));
            await click(entry);
            const button=q('#pair-copy'), date=q('#pair-day'), message=q('#pair-status'), field=q('#pair-prompt');
            check(button.offsetHeight && !button.disabled && q('#first-members-list').children.length===2,
              'pair selected without entering individual cards');
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{sent=t;}}});
            const [today, yesterday, unknown] = q('#pair-day-shortcuts').querySelectorAll('button');
            await click(today);
            check(date.value && date.value===date.max, 'local day for pair');
            const earlier = new Date(date.value + 'T12:00:00Z');
            earlier.setUTCDate(earlier.getUTCDate()-1);
            await click(yesterday);
            check(date.value===earlier.toISOString().slice(0,10), 'yesterday for pair');
            await click(unknown);
            check(!date.value && !sent && !field.value, 'unknown day without transmission');
            date.value='2026-01-30';date.dispatchEvent(new Event('input'));
            await click(q('#pair-guide'));
            check(q('#knowledge-guide-library').src.endsWith('#card=PLAYBOOK-EXCHANGE-TWO-BASES&from=connections') && !sent, 'read instructions before copying');
            await click(q('#knowledge-back-measurement'));
            check(date.value==='2026-01-30' && document.activeElement===q('#pair-guide') && !sent, 'pair day retained');
            await click(button);
            check(sent===EXPECTED && field.hidden && message.textContent.includes('скопирован'), 'exact pair copied once');
            date.value='2099-12-31';date.dispatchEvent(new Event('input')); sent='';
            await click(button);
            check(!sent && !field.value && message.textContent.includes('дату'), 'reject an invalid day before copy');
            date.value='';date.dispatchEvent(new Event('input'));
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{throw Error('denied')}}});
            await click(button);
            check(field.value.includes('между двумя') && !field.value.includes('2026-01-30') &&
               !field.hidden && field.selectionEnd===field.value.length && message.textContent.includes('Ctrl+C'),
               'fallback for the undated request');
        """.replace('EXPECTED', repr(expected))
        out = io.StringIO()
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
            TerminalSetup(SetupProfile(self.state), io.StringIO(f'11\n{option}\n2026-01-30\n0\n'), out).run()
            self.assertIn('Обмен между базами', out.getvalue())
            self.assertIn(expected, out.getvalue())
            ras.assert_not_called()
            capture.assert_not_called()

    def test_relative_file_exchange_explains_which_base_needs_a_full_path(self):
        relative = dict(id='base1', name='Отправитель', mode='file', connection=r'copies\outgoing')
        saved = profiles.save_profile(self.state, view(relative, self.second), expected_revision=1)
        self.assertTrue(case_prompts.needs_file_path(relative))
        for address in (r'D:\Bases\Store', r'\\share.invalid\bases\Store', '/var/bases/store'):
            self.assertFalse(case_prompts.needs_file_path(dict(relative, connection=address)))
        for first, second in [(1, 2), (2, 1)]:
            data = dict(topic='exchange', selection=scope(first, 2), peer=scope(second, 2), day=None)
            with self.assertRaisesRegex(InputError, 'полный путь'):
                case_prompts.prepare(self.state, data)
        output = io.StringIO()
        terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('1\n1\n'), output)
        with patch.object(terminal, 'add_exchange_peer', side_effect=AssertionError('unexpected new base')):
            terminal.prepare_case_request()
        self.assertIn('полный путь', output.getvalue())
        self.assertNotIn('[ТЭ1:', output.getvalue())
        output = io.StringIO()
        terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('2\n1\n0\n'), output)
        terminal.prepare_case_request()
        self.assertIn('У другой файловой базы', output.getvalue())
        self.assertNotIn('[ТЭ1:', output.getvalue())
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_terminal_pair_repairs_only_after_review_and_uses_the_new_revision(self):
        rows = [dict(id='base'+str(i), name=name, mode='file', connection='relative\\'+str(i))
                for i, name in [(1, 'Склад'), (2, 'Продажи')]]
        before = profiles.save_profile(self.state, view(*rows), expected_revision=1)
        answers = '3\nD:\\Bases\\Stock\nD:\\Bases\\Sales\n'
        for form in ('3\n\n', answers+'0\n'):
            output = io.StringIO()
            TerminalSetup(SetupProfile(self.state), io.StringIO(form), output).prepare_case_request()
            self.assertIn('Уточнить адреса для обмена', output.getvalue())
            self.assertNotIn('[ТЭ1:', output.getvalue())
            self.assertEqual(profiles.load_profile(self.state), before)
        output = io.StringIO()
        wizard = TerminalSetup(SetupProfile(self.state), io.StringIO(answers+'1\n2026-01-30\n'), output)
        wizard.prepare_case_request()
        saved = profiles.load_profile(self.state)
        self.assertEqual(saved, wizard.setup.saved)
        self.assertFalse(wizard.setup.changed)
        self.assertEqual(profiles.load_profile(self.state, revision=2), before)
        expected = case_prompts.prepare(self.state, dict(topic='exchange', selection=scope(1,3),
                                                        peer=scope(2,3),day='2026-01-30'))
        self.assertIn(expected['text'], output.getvalue())

    def test_exchange_folder_repair_rejects_duplicate_wrong_and_stale_paths_without_writing(self):
        rows = [dict(id='base'+str(i), name=str(i), mode='file', connection='relative\\'+str(i))
                for i in (1, 2)]
        before = profiles.save_profile(self.state, view(*rows), expected_revision=1)
        members = (scope(1,2), scope(2,2))
        for value in ('relative', 'https://example.invalid/path', 'D:\\Same\nD:\\Same',
                      'Srvr="host";Ref="orders";', 'File="D:\\Same";Pwd="example";'):
            output = io.StringIO()
            wizard = TerminalSetup(SetupProfile(self.state), io.StringIO(value+'\n'), output)
            with self.assertRaises(InputError):
                wizard.repair_exchange_pair(members)
            self.assertEqual(profiles.load_profile(self.state), before)
            self.assertEqual(wizard.setup.saved, before)
            self.assertNotIn('[ТЭ1:', output.getvalue())
        output = io.StringIO()
        wizard = TerminalSetup(SetupProfile(self.state), io.StringIO('D:\\A\nD:\\B\n'), output)
        def concurrent_save(*args):
            profiles.save_profile(self.state, view(self.second), expected_revision=2)
            return 'save'
        with patch.object(wizard, 'option', side_effect=concurrent_save):
            with self.assertRaises(profiles.ProfileRevisionConflict):
                wizard.repair_exchange_pair(members)
        self.assertEqual(profiles.load_profile(self.state)['revision'], 3)
        self.assertEqual(profiles.load_profile(self.state, revision=2), before)
        self.assertNotIn('[ТЭ1:', output.getvalue())

    def test_terminal_pair_preserves_active_connection_when_repairing_named_profile(self):
        active = profiles.load_profile(self.state)
        ref = add_named(self.state, self.first, dict(id='base2',name='Продажи',mode='file',connection='copies'))
        output = io.StringIO()
        wizard = TerminalSetup(SetupProfile(self.state), io.StringIO('D:\\Bases\\Sales\n1\n'), output)
        members = tuple(scope(i, ref['profile_revision'], ref) for i in (1, 2))
        pair = wizard.repair_exchange_pair(members)
        self.assertEqual(profiles.load_profile(self.state), active)
        self.assertEqual(pair[0]['reference']['connection_id'], ref['connection_id'])
        self.assertGreater(pair[0]['profile_revision'], ref['profile_revision'])
        self.assertEqual(pair[0]['reference'], pair[1]['reference'])
        case_prompts.resolve(self.state, pair[1])
        with self.assertRaises(profiles.ProfileRevisionConflict):
            wizard.repair_exchange_pair(members)

    def test_incomplete_exchange_opens_the_right_address_editor_without_saving(self):
        relative = dict(id='base2', name='Приёмник', mode='file', connection=r'copies\inbox')
        saved = profiles.save_profile(self.state, view(self.first, relative), expected_revision=1)
        scenario = r"""
            await click(q('#catalogue-list button.catalogue-title'));
            const warning = q('#pair-addresses'), buttons = warning.querySelectorAll('button');
            check(q('#pair-actions').hidden && warning.offsetHeight && warning.innerText.includes('полный путь') &&
              buttons.length===1 && buttons[0].textContent.includes('Приёмник'), 'address before copying');
            await click(buttons[0]);
            const detail=q('#base-list details[data-edit-base="base2"]'), address=detail?.querySelector('[data-base-address]');
            check(detail?.open && address?.value==='copies\\inbox' && document.activeElement===address, 'focus exact base');
            const picker=detail.querySelector('[data-pick-path="folder"]');
            check(picker && picker.getAttribute('aria-controls')===address.id,'specific folder picker');
            check(address.labels.length===1 && address.labels[0].textContent.includes('Приёмник'), 'label points to address');
            check(address.getBoundingClientRect().top >= 0 && picker.getBoundingClientRect().bottom <= innerHeight,
                  'input and folder picker visible together');
            await click(picker);
            check(address.value==='copies\\inbox','cancel preserves original');
            await click(picker);
            check(address.value==='D:\\Bases\\Inbox','new folder staged');
        """
        server=gui.create_server(self.state, desktop=True)
        server.path_picker_enabled=True
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch('src.techexpert.windows_path_picker.choose', side_effect=[
                  {'status':'cancelled'}, {'status':'selected', 'path':r'D:\Bases\Inbox'}]) as picker):
            run_portal_scenario(self, self.root, server, scenario)
            self.assertEqual([call.args[0] for call in picker.call_args_list], ['folder', 'folder'])
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_two_incomplete_exchange_addresses_advance_to_review_without_an_implicit_save(self):
        rows = [dict(id='base'+str(i), name=name, mode='file', connection='relative\\'+str(i))
                for i, name in [(1, 'Склад'), (2, 'Продажи')]]
        saved = profiles.save_profile(self.state, view(*rows), expected_revision=1)
        scenario = r"""
            await click(q('#catalogue-list button.catalogue-title'));
            await click(q('#pair-address-edits button:last-child'));
            const [a,b]=document.querySelectorAll('#base-list [data-base-address]');
            const action=x=>x.closest('.base-location').querySelector('.repair-step button');
            const change=(x,v)=>{x.value=v;x.dispatchEvent(new Event('input',{bubbles:true}))};
            check(document.activeElement===b && action(b).hidden, 'focus second unresolved address');
            change(b, 'D:\\Bases\\Sales');
            check(!action(b).hidden && action(b).innerText.includes('Склад'), 'next unresolved member');
            await click(action(b));
            check(document.activeElement===a && action(a).hidden, 'first address selected');
            change(a, 'D:\\Bases\\Stock');
            check(!action(a).hidden && action(a).innerText.includes('сохранением'), 'both ready');
            change(a, '');
            check(action(a).hidden && action(b).innerText.includes('Склад'), 'recheck edits');
            change(a, 'D:\\Bases\\Stock');
            await click(action(a));
            check(q('#save-profile').offsetHeight && !q('#save-profile').disabled, 'existing review step');
        """
        server=gui.create_server(self.state, desktop=True)
        with patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'):
            run_portal_scenario(self, self.root, server, scenario)
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_reviewed_address_repair_returns_to_the_saved_pair_after_explicit_save(self):
        relative = dict(id='base2', name='Приёмник', mode='file', connection=r'copies\inbox')
        before = profiles.save_profile(self.state, view(self.first, relative), expected_revision=1)
        scenario = r"""
            await click(q('#catalogue-list button.catalogue-title'));
            await click(q('#pair-address-edits button'));
            const input = document.activeElement;
            input.value = 'D:\\Bases\\Inbox';
            input.dispatchEvent(new Event('input',{bubbles:true}));
            await click(input.closest('.base-location').querySelector('.repair-step button'));
            await click(q('#save-profile'));
            check(q('#pair-copy').offsetHeight && q('#pair-addresses').hidden, 'prompt immediately available');
            check(q('#first-members-list').innerText.includes('Inbox'), 'corrected member');
        """
        server=gui.create_server(self.state, desktop=True)
        with patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'):
            run_portal_scenario(self, self.root, server, scenario)
        after = profiles.load_profile(self.state)
        self.assertEqual(after['revision'], before['revision'] + 1)
        self.assertEqual([x['id'] for x in after['bases']], [x['id'] for x in before['bases']])

    def test_relative_file_card_keeps_other_topics_usable_and_does_not_offer_an_extra_base(self):
        relative = dict(id='base1', name='Склад', mode='file', connection=r'copies\store')
        saved = profiles.save_profile(self.state, view(relative), expected_revision=1)
        scenario = r"""
            await click(q('#catalogue-list button.catalogue-title'));
            const topic=q('#case-topic'), copy=q('#posting-copy');
            topic.value='exchange'; topic.dispatchEvent(new Event('change'));
            check(q('#case-peer-add').hidden && copy.hidden && q('#posting-hint').textContent.includes('полный путь') &&
               q('#card-edit-base').offsetHeight, 'show actionable reason without a second base');
            topic.value='slow'; topic.dispatchEvent(new Event('change'));
            check(!copy.hidden && !copy.disabled && !q('#case-day-field').hidden,'other topics remain available');
        """
        with patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_direct_exchange_from_an_active_pair_matches_cli(self):
        saved = profiles.save_profile(self.state, view(self.first, self.second), expected_revision=1)
        self._check_pair(scope(1, 2), scope(2, 2), 3)
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_direct_exchange_from_a_named_pair_does_not_add_the_active_base(self):
        ref = add_named(self.state, self.second, site(3, 'third.invalid'))
        self._check_pair(scope(2, 2, ref), scope(3, 2, ref), 4)
        self.assertEqual(profiles.load_profile(self.state), self.saved)

    def test_no_direct_exchange_if_ambiguous_or_if_the_pair_changed(self):
        saved = profiles.save_profile(self.state, view(self.first, self.second), expected_revision=1)
        third = site(3, 'third.invalid')
        request = case_prompts.request

        def update(state, data, identifier):
            if data.get('topic') == 'exchange':
                profiles.save_profile(state, view(self.first, third), expected_revision=saved['revision'])
            return request(state, data, identifier)

        scenario = r"""
            await click(q('#catalogue-list button.catalogue-title'));
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{sent=t;}}});
            await click(q('#pair-copy'));
            check(!sent && !q('#pair-prompt').value && q('#pair-status').textContent.includes('изменились'),
                  'refuse a stale pair');
        """
        with (patch.object(case_prompts,'request',side_effect=update),
              patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i')):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
        self.assertEqual(profiles.load_profile(self.state)['revision'], 3)
        profiles.save_profile(self.state, view(self.first, self.second, third), expected_revision=3)
        with patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), r"""
                await click(q('#catalogue-list button.catalogue-title'));
                check(q('#pair-actions').hidden && q('#first-members-list').children.length===3,'no guessed pair');
            """)

    def test_large_profile_keeps_the_match_and_supports_exact_connection_paste(self):
        members = [site(i, f'lab{i:03}.invalid') for i in range(1, 101)]
        saved = profiles.save_profile(self.state, dict(view(*members), name='Учебная группа'), expected_revision=1)
        scenario = r"""
            const edit=(field,v)=>{field.value=v;field.dispatchEvent(new Event('input',{bubbles:true}))};
            const enter=async field=>{
              field.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true}));
              for(let i=0;i<200 && tab('sources').disabled;i++) await new Promise(r=>setTimeout(r,25));
            };
            const list=q('#first-members-list'), filter=q('#first-member-filter'), count=q('#first-members-count');
            edit(q('#catalogue-filter'),'lab099');
            await click(q('#catalogue-list button.catalogue-title'));
            check(filter.value==='lab099' && count.textContent==='1 из 100' && document.activeElement===filter,
                  'use the search text from the catalogue');
            check(!q('#first-base-saved').offsetHeight && !q('#pair-copy').offsetHeight, 'no repeat success or guessed pair');
            edit(filter,'no-such-member');
            check(list.hidden && !q('#first-members-empty').hidden, 'empty result');
            await click(q('#first-members-clear'));
            check(filter.value==='' && count.textContent==='100 из 100' && list.scrollHeight>list.clientHeight, 'bounded list');
            edit(filter,'Srvr="lab098.invalid";Ref="copy";');
            await enter(filter);
            const subtitle=()=>q('#sources-subtitle').textContent;
            check(subtitle().includes('lab098.invalid') && !q('#card-save').offsetHeight, 'open precise match');
            const change=q('#card-participant-filter');
            edit(change,'lab0');
            await enter(change);
            check(subtitle().includes('lab098.invalid') && document.activeElement===q('#card-participants select'),
              'no silent switch among several matches');
            edit(change,'copy lab100');
            await enter(change);
            check(subtitle().includes('lab100.invalid') && !q('#card-save').offsetHeight,
                  'switch by two search terms without saving');
            const topic=q('#case-topic');
            topic.value='exchange'; topic.dispatchEvent(new Event('change'));
            for(let i=0;i<150 && q('#case-peer-fields').hidden;i++) await new Promise(r=>setTimeout(r,25));
            edit(q('#case-peer-search'),'Srvr="lab017.invalid";Ref="copy";');
            check(q('#case-peer').selectedOptions[0].text.includes('lab017.invalid') && !q('#posting-copy').disabled,
                  'exact pasted connection finds the intended counterpart');
            const date=q('#case-day'), article=q('#case-guide'), back=q('#knowledge-back-measurement');
            edit(date,'2026-01-30');
            const partnerFilter=q('#case-peer-search').value, peer=q('#case-peer').value;
            await click(article);
            check(q('#knowledge-guide-library').src.endsWith('#card=PLAYBOOK-EXCHANGE-TWO-BASES&from=connections') && back.textContent==='К карточке базы',
                  'exchange opens a specific article');
            await click(back);
            check(document.activeElement===article && q('#case-peer-search').value===partnerFilter &&
                  q('#case-peer').value===peer && date.value==='2026-01-30' && !q('#posting-copy').disabled,
                  'the exact pair, filter, day and focus survive the article');
            for (const [key,code] of Object.entries({
              posting:'PLAYBOOK-SLOW-DOCUMENT-POSTING',access:'PLAYBOOK-ERP-ACCESS-UPDATE',
              month:'PLAYBOOK-ERP-MONTH-CLOSE',item:'PLAYBOOK-SLOW-FORM', locks:'KB-TJ-TLOCK'})) {
              topic.value=key;topic.dispatchEvent(new Event('change'));
              await click(article);
              check(q('#knowledge-guide-library').src.endsWith('#card='+code+'&from=connections'), 'matching article for '+key);
              await click(back);
              check(topic.value===key, 'topic survives the article');
            }
            topic.value='slow';topic.dispatchEvent(new Event('change'));
            check(article.hidden, 'no guessed cause for a generic symptom');
        """
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
            ras.assert_not_called()
            capture.assert_not_called()
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_yesterday_is_one_calendar_day_at_copy_even_if_portal_was_open_at_midnight(self):
        from test_bsp_posting import registration
        saved = profiles.save_profile(self.state, registration(), expected_revision=1)
        scenario = r"""
            const NativeDate=window.Date;
            let now='2024-02-29T23:59:58';
            window.Date=class extends NativeDate {
              constructor(...args){ super(...(args.length ? args : [now])); }
            };
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{sent=text}}});
            try {
              await click(q('#catalogue-list button.catalogue-title'));
              const period=q('#posting-period'), calendar=q('#case-day'), shortcuts=q('#case-day-shortcuts');
              period.value='date'; period.dispatchEvent(new Event('change'));
              calendar.value='2024-01-11'; calendar.dispatchEvent(new Event('input'));
              period.value='yesterday'; period.dispatchEvent(new Event('change'));
              check(shortcuts.hidden && q('#case-day-field').hidden && !sent, 'no calendar or implicit copy');
              now='2024-03-01T00:01:02';
              await click(q('#posting-copy'));
              check(sent.includes('days=1, through_day=2024-02-29') && !sent.includes('2024-01-11') &&
                    q('#posting-status').textContent.includes('29.02.2024'),'yesterday fixed at copy after midnight');
              now='2025-01-01T00:01:00';
              await click(q('#card-measurements'));
              const copy=q('#saved-request-postings');
              check(!copy.hidden && copy.textContent.includes('Вчера'),'empty history reuses chosen period');
              await click(copy);
              check(sent.includes('days=1, through_day=2024-12-31'),'previous calendar year');
              const topic=q('#case-topic');
              topic.value='item'; topic.dispatchEvent(new Event('change'));
              check(!shortcuts.hidden && !calendar.value && q('#posting-period-field').hidden,'optional day is clear');
              await click(shortcuts.querySelector('[data-days-ago="1"]'));
              check(calendar.value==='2024-12-31' && !q('#posting-prompt').value,'yesterday without data access');
              await click(q('#posting-copy'));
              check(sent.includes('2024-12-31') && !sent.includes('through_day='),'selected day in other topic');
              await click(shortcuts.querySelector('[data-days-ago="0"]'));
              check(calendar.value==='2025-01-01' && !q('#posting-prompt').value,'today replaces prior request');
              calendar.value=''; calendar.dispatchEvent(new Event('input'));
              await click(q('#posting-copy'));
              check(!sent.includes('2025-01-01') && !sent.includes('2024-12-31'),'unknown day stays optional');
            } finally { window.Date=NativeDate; }
        """
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
            ras.assert_not_called()
            capture.assert_not_called()
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_terminal_yesterday_and_optional_short_days_preserve_explicit_request_contract(self):
        from datetime import datetime
        from test_bsp_posting import registration
        saved = profiles.save_profile(self.state, registration(), expected_revision=1)
        selected = dict(profile_revision=saved['revision'], reference=None, base_id=saved['bases'][0]['id'])
        expected = portal_observation.posting_request(self.state, dict(selected, days=1, through_day='2024-02-29'))
        with (patch('src.techexpert.terminal_setup.datetime') as clock, patch.object(rac.RacClient, 'execute') as ras,
              patch.object(bsp_posting_session, 'capture') as capture):
            clock.now.return_value = datetime(2024, 3, 1, 0, 5)
            messages = io.StringIO()
            terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('11\n1\n6\n0\n'), messages)
            terminal.run()
            self.assertIn(expected['text'], messages.getvalue())
            terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('ВчЕрА\nсегодня\n\n2024-01-01\n'), messages)
            self.assertEqual([terminal.case_day('Дата') for _ in range(4)],
                             ['2024-02-29','2024-03-01',None,'2024-01-01'])
            ras.assert_not_called()
            capture.assert_not_called()
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_calendar_request_and_cli_agree_without_reading_sources(self):
        from test_bsp_posting import registration
        saved = profiles.save_profile(self.state, registration(), expected_revision=1)
        selected = dict(profile_revision=saved['revision'], reference=None, base_id=saved['bases'][0]['id'])
        query = dict(selected, through_day='2026-01-30', days=1)
        template = portal_observation.posting_request(self.state, query)['text']
        self.assertIn('days=1, through_day=2026-01-30', template)
        with self.assertRaises(InputError):
            portal_observation.posting_request(self.state, dict(query, days=7))
        with self.assertRaises(InputError):
            portal_observation.posting_request(self.state, dict(query, through_day='2099-12-31'))
        with patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture:
            messages = io.StringIO()
            terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('11\n1\n5\n2026-01-30\n0\n'), messages)
            terminal.run()
            self.assertIn(template, messages.getvalue())
            ras.assert_not_called()
            capture.assert_not_called()
        self.assertEqual(profiles.load_profile(self.state), saved)

    def test_two_members_in_one_profile_and_different_complaints_keep_scope(self):
        self.saved = profiles.save_profile(self.state, view(self.first, self.second), expected_revision=1)
        primary, peer = scope(1, 2), scope(2, 2)
        data = dict(topic='exchange', selection=primary, peer=peer, day=None)
        self.assertEqual([x['selection'] for x in case_prompts.participants(self.state, primary)], [peer])
        text = case_prompts.prepare(self.state, data)['text']
        self.assertIn('база №1 из 2', text)
        self.assertIn('база №2 из 2', text)
        output = io.StringIO()
        terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('1\n1\n\n'), output)
        terminal.prepare_case_request()
        self.assertIn(text, output.getvalue())
        for topic in ('item', 'month', 'access', 'slow'):
            result = case_prompts.prepare(self.state, dict(data, topic=topic, peer=None))['text']
            self.assertIn('база №1 из 2', result)
            self.assertNotIn('база №2 из 2', result)

    def _exchange_after_change(self, scenario, change):
        ref = add_named(self.state, self.second)
        request = case_prompts.request
        changes = []

        def intercept(state, data, investigation_id=None):
            if data.get('topic') == 'exchange' and not changes:
                changes.append(change(ref))
            return request(state, data, investigation_id)

        setup = r"""
            const current = [...document.querySelectorAll('#catalogue-list button.catalogue-title')].find(
              b => b.getAttribute('aria-label').includes('first.invalid'));
            await click(current);
            const topic=q('#case-topic'), peer=q('#case-peer'), copy=q('#posting-copy'), day=q('#case-day');
            topic.value='exchange'; topic.dispatchEvent(new Event('change'));
            for(let i=0;i<100 && q('#case-peer-fields').hidden;i++) await new Promise(r=>setTimeout(r,25));
            check(!copy.disabled && peer.selectedOptions[0].text.includes('second.invalid'), 'original pair ready');
            day.value='2026-01-30';day.dispatchEvent(new Event('input'));
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{sent=t;}}});
            await click(copy);
            check(!sent && !q('#posting-prompt').value && day.value==='2026-01-30' && topic.value==='exchange',
              'keep the day and complaint without sending an obsolete request');
            check(q('#card-newer').hidden && q('#posting-status').textContent.includes('Вторая база'),
              'explain the change of the second base next to the button');
        """
        with (patch.object(case_prompts, 'request', side_effect=intercept),
              patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), setup + scenario)
        self.assertEqual(len(changes), 1)
        self.assertEqual(profiles.load_profile(self.state), self.saved)
        ras.assert_not_called()
        capture.assert_not_called()

    def _rename_peer(self, ref):
        selection = profile_setup.inspect(self.state, connection_id=ref['connection_id'])['selection']
        edit = dict(view=dict(view(self.second), name='Новое название'))
        planned = profile_setup.preview(self.state, dict(selection=selection, edit=edit))
        return profile_setup.apply(self.state, planned['plan'], expected_sha256=planned['plan_sha256'])

    def test_changed_partner_can_be_reviewed_and_copied_again_without_reopening_the_primary(self):
        self._exchange_after_change(r"""
            check(!copy.disabled && peer.selectedOptions[0].text.includes('Новое название'),
                  'update the visible option only');
            await click(copy);
            check(sent.includes('версия профиля 3') && sent.includes('2026-01-30') &&
               !sent.includes('версия профиля 2'), 'resubmit only the reviewed pair');
        """, self._rename_peer)

    def test_replacing_the_only_partner_never_preselects_the_new_address(self):
        def replace(ref):
            directory = profile_catalogue.listing(self.state)
            profile_catalogue.archive(self.state, ref, expected_revision=directory['catalogue_revision'])
            return add_named(self.state, site(3, 'third.invalid'))

        self._exchange_after_change(r"""
            check(copy.disabled && !peer.value && peer.options.length===2, 'do not switch to a different participant');
            peer.selectedIndex=1;peer.dispatchEvent(new Event('change'));
            check(!copy.disabled && peer.selectedOptions[0].text.includes('third.invalid'),'explicit new selection');
        """, replace)

    def test_terminal_asks_to_review_the_changed_peer_while_keeping_the_day(self):
        ref = add_named(self.state, self.second)
        actual = case_prompts.prepare
        calls = []

        def intercept(state, data, identifier):
            if not calls:
                self._rename_peer(ref)
            calls.append(data)
            return actual(state, data, identifier)

        output = io.StringIO()
        terminal = TerminalSetup(SetupProfile(self.state), io.StringIO('1\n1\n2026-01-30\n1\n'), output)
        with patch.object(case_prompts, 'prepare', side_effect=intercept):
            terminal.prepare_case_request()
        self.assertIn('Вторая база изменилась', output.getvalue())
        self.assertIn('Новое название', output.getvalue())
        self.assertIn('версия профиля 3', output.getvalue())
        self.assertEqual([x['day'] for x in calls], ['2026-01-30'] * 2)
        self.assertEqual([x['peer']['profile_revision'] for x in calls], [2, 3])

    def test_add_exchange_peer_from_card_keeps_the_day_and_original_profile(self):
        scenario = r"""
            const open=q('#catalogue-list button.catalogue-title');
            await click(open);
            const topic=q('#case-topic'), day=q('#case-day'), copy=q('#posting-copy');
            const add=q('#case-peer-add'), peer=q('#case-peer');
            const setDay=()=>{day.value='2026-01-30';day.dispatchEvent(new Event('input'));};
            const exchange=async()=>{
              topic.value='exchange';topic.dispatchEvent(new Event('change'));
              for(let i=0;i<100 && add.hidden;i++) await new Promise(r=>setTimeout(r,25));
              check(!add.hidden && copy.hidden && copy.disabled,'one base offers a direct path to registration');
              setDay();
            };
            await exchange();
            await click(add);
            check(shown('welcome') && q('#welcome-heading').textContent.includes('обмена'), 'the selected scenario stays visible');
            await click(q('#welcome-to-catalogue'));
            await click(q('#catalogue-list button.catalogue-title'));
            check(topic.value!=='exchange' && !day.value, 'cancelling never selects the next editor');
            await exchange();
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{sent=t;}}});
            await click(add);
            await click(q('#first-manual'));
            q('#manual-short-address').value='Srvr="second.invalid";Ref="copy";';
            await click(q('#manual-short button[type="submit"]'));
            check(shown('sources') && topic.value==='exchange' && day.value==='2026-01-30',
                  'return to exchange after creating a second connection');
            check(!sent && !copy.hidden && !copy.disabled && add.hidden &&
                  peer.selectedOptions[0].text.includes('first.invalid') && q('#sources-subtitle').textContent.includes('second.invalid'),
                  'explicit new connection and original participant are retained without copying');
            await click(copy);
            check(sent.includes('2026-01-30') && sent.includes('обмен'), 'employee can request the exact exchange');
        """
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
            ras.assert_not_called()
            capture.assert_not_called()
        self.assertEqual(profiles.load_profile(self.state), self.saved)
        self.assertEqual(len(profile_catalogue.listing(self.state)['connections']), 1)

    def test_new_exchange_peer_does_not_replace_a_changed_primary(self):
        request = case_prompts.request
        changes = []

        def intercept(state, data, investigation_id=None):
            if (data.get('participants_for') or {}).get('reference') and not changes:
                changes.append(profiles.save_profile(state, view(site(1, 'other.invalid')), expected_revision=1))
            return request(state, data, investigation_id)

        scenario = r"""
            await click(q('#catalogue-list button.catalogue-title'));
            const topic=q('#case-topic'), add=q('#case-peer-add');
            topic.value='exchange';topic.dispatchEvent(new Event('change'));
            for(let i=0;i<100 && add.hidden;i++) await new Promise(r=>setTimeout(r,25));
            await click(add);
            await click(q('#first-manual'));
            q('#manual-short-address').value='Srvr="second.invalid";Ref="copy";';
            await click(q('#manual-short button[type="submit"]'));
            check(shown('sources') && topic.value==='exchange' && !q('#case-peer').value &&
                  q('#posting-copy').disabled && !q('#posting-prompt').value &&
                  q('#posting-status').textContent.includes('изменилась'), 'no fallback to an unrelated connection');
        """
        with (patch.object(case_prompts, 'request', side_effect=intercept),
              patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i')):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
        self.assertEqual(len(changes), 1)
        self.assertEqual(profiles.load_profile(self.state), changes[0])

    def test_terminal_add_exchange_peer_from_filtered_starter_or_address(self):
        starter = self.root/'staff.v8i'
        starter.write_text('[Original]\nConnect=Srvr="first.invalid";Ref="copy";\nID=first\n'
                           '[Other]\nConnect=Srvr="second.invalid";Ref="copy";\nID=second\n', encoding='utf-8-sig')
        for label, inputs in (('starter', '1\n1\n'), ('address', '2\nSrvr="second.invalid";Ref="copy";\n')):
            with self.subTest(label=label):
                state = self.root / label
                first = profiles.save_profile(state, view(self.first))
                output = io.StringIO()
                with (patch.object(discovery, 'default_starter_path', return_value=starter),
                      patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
                    terminal = TerminalSetup(SetupProfile(state), io.StringIO('1\n' + inputs + '1\n2026-01-30\n'), output)
                    terminal.prepare_case_request()
                    ras.assert_not_called()
                    capture.assert_not_called()
                self.assertEqual(profiles.load_profile(state), first)
                other, = profile_catalogue.listing(state)['connections']
                peer = dict(reference=other['reference'], base_id=other['bases'][0]['id'],
                            profile_revision=other['reference']['profile_revision'])
                result = case_prompts.prepare(state, dict(topic='exchange', selection=scope(1), peer=peer, day='2026-01-30'))
                self.assertIn(result['text'], output.getvalue())
                self.assertIn('PLAYBOOK-EXCHANGE-TWO-BASES', output.getvalue())

    def test_terminal_declines_duplicate_or_cancelled_exchange_peer(self):
        for answers in ['1\n0\n', '1\n2\nSrvr="FIRST.invalid";Ref="COPY";\n',
                        '1\n2\nSrvr="second.invalid";Ref="copy";\n0\n']:
            with patch.object(discovery, 'inspect_default_starter') as reader:
                terminal = TerminalSetup(SetupProfile(self.state), io.StringIO(answers), io.StringIO())
                terminal.prepare_case_request()
                reader.assert_not_called()
            self.assertEqual(profiles.load_profile(self.state), self.saved)
            self.assertFalse(profile_catalogue.listing(self.state)['connections'])

    def test_removed_partner_clears_the_obsolete_choice(self):
        def remove(ref):
            directory = profile_catalogue.listing(self.state)
            profile_catalogue.archive(self.state, ref, expected_revision=directory['catalogue_revision'])

        self._exchange_after_change(r"""
            check(copy.disabled && !peer.value && q('#case-peer-fields').hidden, 'empty peer list');
            const missing=q('#posting-status').textContent;
            await click(q('#case-guide'));
            check(q('#knowledge-guide-library').src.endsWith('#card=PLAYBOOK-EXCHANGE-TWO-BASES&from=connections'), 'guide available without a second base');
            await click(q('#knowledge-back-measurement'));
            check(copy.disabled && !peer.value && q('#posting-status').textContent===missing, 'guide never creates a pair');
        """, remove)

    def test_employee_selects_partner_by_alias_and_can_switch_to_a_single_form(self):
        ref = add_named(self.state, self.second, *[site(i, f'extra{i}.invalid') for i in range(3, 12)])
        expected = case_prompts.prepare(self.state, dict(topic='exchange', selection=scope(1),
                                                       peer=scope(2, 2, ref), day='2026-01-30'))['text']
        scenario = r"""
            const current = [...document.querySelectorAll('#catalogue-list button.catalogue-title')].find(
              b => b.getAttribute('aria-label').includes('first.invalid'));
            await click(current);
            const topic=q('#case-topic'), period=q('#posting-period'), copy=q('#posting-copy');
            check(topic.value==='posting' && !q('#posting-details').hidden, 'posting initially offers explicit setup');
            topic.value='exchange'; topic.dispatchEvent(new Event('change'));
            for(let i=0;i<100 && q('#case-peer-fields').hidden;i++) await new Promise(r=>setTimeout(r,25));
            check(!q('#case-peer-fields').hidden && !q('#case-peer-search-field').hidden && copy.disabled &&
              q('#posting-details').hidden && q('#posting-period-field').hidden, 'no preselection among ten connections');
            const input = q('#case-peer-search'), calendar=q('#case-day');
            input.value='second.invalid';input.dispatchEvent(new Event('input'));
            check(!copy.disabled && q('#case-peer').selectedOptions[0].text.includes('second.invalid'),
              'one matching participant without another click');
            calendar.value='2026-01-30';calendar.dispatchEvent(new Event('input'));
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{sent=t;}}});
            await click(copy);
            check(sent===EXPECTED && q('#posting-prompt').hidden,'only the selected pair in the prompt');
            input.value='nothing';input.dispatchEvent(new Event('input'));
            check(copy.disabled && !q('#posting-prompt').value,'no hidden peer remains selected');
            topic.value='item'; topic.dispatchEvent(new Event('change'));
            check(!calendar.value && q('#case-peer-fields').hidden && !copy.disabled, 'clear the previous scope');
            await click(copy);
            check(sent.includes('карточки номенклатуры') && !sent.includes('2026-01-30') &&
              !sent.includes('подключение REF'), 'independent prompt for the selected base');
            topic.value='posting'; topic.dispatchEvent(new Event('change'));
            period.value='date'; period.dispatchEvent(new Event('change'));
            await click(copy);
            check(q('#posting-status').textContent.includes('дату') && !q('#posting-prompt').value,
              'invalid date blocks lookup and copy');
        """.replace('EXPECTED', repr(expected)).replace('REF', ref['connection_id'])
        with (patch.object(discovery, 'default_starter_path', return_value=self.root/'absent.v8i'),
              patch.object(rac.RacClient, 'execute') as ras, patch.object(bsp_posting_session, 'capture') as capture):
            run_portal_scenario(self, self.root, gui.create_server(self.state, desktop=True), scenario)
        capture.assert_not_called()
        ras.assert_not_called()
        self.assertEqual(profiles.load_profile(self.state), self.saved)
