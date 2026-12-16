"""A paste from a different desktop must not silently select the wrong profile."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src.techexpert import (case_prompts, investigations, investigation_profiles, investigation_task,
                            portal_handoff, portal_observation, profile_catalogue, profile_setup, profiles)


def base(number=1, host='example.invalid'):
    return dict(id='base'+str(number), name='ERP', mode='server', connection='Srvr='+host+';Ref=copy;')


def view(*rows):
    return dict(schema_version=1, name='ERP', sources=[], bases=list(rows))


def scope(number=1, ref=None, revision=1):
    return dict(profile_revision=ref['profile_revision'] if ref else revision,
                reference=ref, base_id='base'+str(number))


def ask(state, first, second=None, case=None):
    topic = 'exchange' if second is not None else 'slow'
    return case_prompts.prepare(state, dict(topic=topic, selection=first, peer=second,
                                           day='2024-02-29'), case)['text']


def add_named(state, *bases):
    selection = profile_setup.inspect(state, connection_id='new')['selection']
    planned = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view(*bases))))
    saved = profile_setup.apply(state, planned['plan'], expected_sha256=planned['plan_sha256'])
    return {key: saved[key] for key in ('space_id', 'executor', 'connection_id', 'profile_revision', 'profile_sha256')}


def portal(state, body=None, *, auth=True, desktop=True, case=None, session=None):
    """Call the HTTP handler with in-memory streams only."""
    from io import BytesIO
    import json
    from threading import Lock
    from types import SimpleNamespace
    from src.techexpert import gui

    server = SimpleNamespace(state_dir=state, server_port=1234, origin='http://127.0.0.1:1234',
                             token='fixture', session_available=session or (lambda **kw: True), profile_lock=Lock(),
                             browse_saved_measurements=desktop, investigation_id=case,
                             section='sources', switch_workspace=None, path_picker_enabled=False)
    request = 'GET /' if body is None else 'POST /api/base-request'
    raw = body if isinstance(body, bytes) else b'' if body is None else json.dumps(body).encode()
    headers = [request + ' HTTP/1.0', 'Host: 127.0.0.1:1234', 'Origin: ' + server.origin,
               'Content-Type: application/json', 'Content-Length: ' + str(len(raw))]
    if auth:
        headers.append('Authorization: Bearer ' + server.token)
    incoming = BytesIO(('\r\n'.join(headers) + '\r\n\r\n').encode() + raw)
    outgoing = BytesIO()
    transport = SimpleNamespace(makefile=lambda *_: incoming, sendall=outgoing.write,
                                settimeout=lambda *_: None, shutdown=lambda *_: None)
    gui.InitHandler(transport, ('127.0.0.1', 1235), server)
    head, payload = outgoing.getvalue().split(b'\r\n\r\n', 1)
    return int(head.split()[1]), payload.decode() if body is None else json.loads(payload)


class PortalHandoffTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.state = self.root / 'первый выбор'
        self.other = self.root / 'второй выбор'
        self.saved = profiles.save_profile(self.state, view(base()))
        profiles.save_profile(self.other, view(base(host='second.invalid')))

    def rejected(self, why, function, *args):
        with self.assertRaises(investigation_task.TaskError) as caught:
            function(*args)
        self.assertEqual(caught.exception.reason, why)

    def submit(self, state, text, key='pick', **extra):
        return investigation_task.record(state, dict(operation_key=key, text=text, **extra))['data']

    def test_equal_display_name_revision_and_ordinal_do_not_select_another_workspace(self):
        prompt = ask(self.state, scope())
        self.assertNotEqual(prompt, ask(self.other, scope()))
        self.assertNotIn('invalid', prompt)
        self.assertNotIn(str(self.state), prompt)
        self.assertIn(portal_handoff.label(self.state), prompt)
        before = list(self.other.rglob('*'))
        self.rejected('portal_workspace_mismatch', self.submit, self.other, prompt)
        self.rejected('portal_workspace_mismatch', investigations.create, self.other, dict(task=prompt))
        self.assertEqual(before, list(self.other.rglob('*')))
        self.assertEqual(investigations.create(self.state, dict(task=prompt))['profile_snapshot'], self.saved)

    def test_mcp_rejects_another_workspace_before_spooling_the_prompt(self):
        from src.techexpert import kernel, mcp_server, mcp_tools

        text = ask(self.state, scope()).replace('\n', '\r\n')
        request = dict(name=mcp_tools.CONTEXT_TASK, arguments=dict(operation_key='paste', text=text))
        for profile in ('full', 'context'):
            for version in (mcp_tools.MODERN, mcp_tools.LEGACY):
                with self.subTest(profile=profile, version=version):
                    server = mcp_server.Server(self.other, None, None, profile=profile)
                    with patch.object(kernel, 'invoke', return_value={}) as invoke, server.pool:
                        server.launch(1, request, version)
                        reply, entry = server.outgoing.get(timeout=5)
                        server._release(entry)
                    invoke.assert_not_called()
                    result = reply['result']
                    self.assertTrue(result['isError'])
                    self.assertEqual(result['structuredContent']['stop_reason'], 'portal_workspace_mismatch')

    def test_fresh_task_refuses_replaced_active_and_preserves_receipt_for_retry(self):
        text = ask(self.state, scope())
        first = self.submit(self.state, text)
        profiles.save_profile(self.state, view(base(host='now.invalid')), expected_revision=1)
        retry = self.submit(self.state, text)
        self.assertTrue(retry['replayed'])
        self.assertEqual(first['investigation_id'], retry['investigation_id'])
        self.rejected('portal_selection_changed', self.submit, self.state, text, 'new-pick')
        self.assertEqual(investigations.read_for_display(self.state, first['investigation_id'])['profile_snapshot'], self.saved)

    def test_typical_paste_and_truncated_or_edited_selection(self):
        text = ask(self.state, scope())
        for damaged in (text[:-5], text.splitlines()[0], text.splitlines()[-1], text+'\n'+text,
                        text.replace('база №1', 'база №2'), text.replace('2024-02-29', '2024-03-01')):
            self.rejected('portal_selection_changed', self.submit, self.state, damaged)
        result = self.submit(self.state, 'Проверьте\n'+text.replace('\n','\r\n')+'\nДополнение к жалобе')
        self.assertTrue(result['profile_available'])
        self.assertTrue(self.submit(self.state, 'Долго открывается документ.', 'manual')['profile_available'])

    def test_named_connection_pins_its_own_snapshot_without_changing_the_active_profile(self):
        ref = add_named(self.state, base(2, 'selected.invalid'))
        text = ask(self.state, scope(2, ref))
        result = self.submit(self.state, text)
        doc = investigations.read_for_display(self.state, result['investigation_id'])
        self.assertEqual(doc['profile_snapshot'], profile_catalogue.resolve(self.state, ref))
        self.assertEqual(profiles.load_profile(self.state), self.saved)
        context = dict(investigation_id=doc['investigation_id'], expected_revision=1)
        with self.assertRaises(investigation_task.TaskError) as error:
            self.submit(self.state, ask(self.state, scope()), 'other-base', context=context)
        self.assertEqual('portal_profile_mismatch', error.exception.reason)

    def test_a_checked_journal_request_keeps_the_selected_named_profile_and_part(self):
        from src.techexpert import profile_journals

        folder = self.root / 'private-journal'
        folder.mkdir()
        fixtures = Path(__file__).parent / 'fixtures' / 'native-jr'
        (folder / '1Cv8.lgf').write_bytes((fixtures / '1Cv8.lgf').read_bytes())
        part = (fixtures / '20261116000000.lgp').read_bytes()
        (folder / '20261116000000.lgp').write_bytes(part)
        (folder / '20261115000000.lgp').write_bytes(part)
        selected_bases = view(base(2, 'source-private.invalid'), base(3, 'second-private.invalid'))
        selected_bases['sources'] = [
            dict(id='other-jr', type='jr', path=str(self.root / 'separate'), host='', base_ids=['base2']),
            dict(id='selected-jr', type='jr', path=str(folder), host='', base_ids=['base3'],
                 settings=dict(platform_version='8.3.27.2074')),
        ]

        def plan(connection):
            selected = profile_setup.inspect(self.state, connection_id=connection)['selection']
            return profile_setup.preview(self.state, dict(selection=selected, edit=dict(view=selected_bases)))

        first = plan('new')
        applied = profile_setup.apply(self.state, first['plan'], expected_sha256=first['plan_sha256'])
        ref = {key: applied[key] for key in ('space_id', 'executor', 'connection_id', 'profile_revision', 'profile_sha256')}
        saved = profile_catalogue.resolve(self.state, ref)
        checked = plan(ref['connection_id'])
        result = profile_setup.check(self.state, checked['plan'], expected_sha256=checked['plan_sha256'],
                                     source_id='selected-jr')
        newer, older = result['journal_choice']['parts']
        self.assertEqual(older['key'], '20261115000000')
        text = older['request']
        self.assertIn('"source":"j2"', text)
        self.assertIn('"rotation":"20261115000000"', text)
        self.assertIn(profile_journals.selection_sha256(saved, 'j2'), text)
        self.assertNotIn(str(folder), text)
        self.assertNotIn('private.invalid', text)
        self.rejected('portal_selection_changed', self.submit, self.state,
                      text.replace(older['key'], newer['key']))
        self.rejected('portal_workspace_mismatch', self.submit, self.other, text)
        found = self.submit(self.state, text)
        doc = investigations.read_for_display(self.state, found['investigation_id'])
        self.assertEqual(doc['profile_snapshot'], saved)
        self.assertEqual(profiles.load_profile(self.state), self.saved)
        self.assertEqual(portal_handoff.public_wording(text, lambda *args: 'masked'), 'Разбор журнала регистрации')
        selected_bases['name'] = 'Новая ревизия подключения'
        newer_plan = plan(ref['connection_id'])
        profile_setup.apply(self.state, newer_plan['plan'], expected_sha256=newer_plan['plan_sha256'])
        self.rejected('portal_selection_changed', self.submit, self.state, text, 'stale-part')

    def test_both_exchange_orders_keep_active_and_allow_explicit_secondary_binding(self):
        ref = add_named(self.state, base(2, 'selected.invalid'))
        first, second = scope(), scope(2, ref)
        for i, pair in enumerate(((first,second),(second,first))):
            result = self.submit(self.state, ask(self.state, *pair), 'pair-'+str(i))
            self.assertEqual(result['portal_exchange_selection'], 'keep_current_and_bind_named')
            doc = investigations.read_for_display(self.state, result['investigation_id'])
            self.assertEqual(doc['profile_snapshot'], self.saved)
            plan = investigation_profiles.preview(self.state, dict(investigation_id=doc['investigation_id'],
                expected_revision=1, references=[ref], keep_current_profile=True))
            self.assertEqual(len(plan['connections']), 2)
        text = ask(self.state, first, second)
        profile_catalogue.archive(self.state, ref, expected_revision=profile_catalogue.listing(self.state)['catalogue_revision'])
        self.rejected('portal_selection_changed', self.submit, self.state, text, 'new-connection')

    def test_pair_of_named_connections_does_not_import_an_unrelated_active_base(self):
        a = add_named(self.state, base(2, 'first.invalid'))
        b = add_named(self.state, base(3, 'second.invalid'))
        result = self.submit(self.state, ask(self.state, scope(2,a), scope(3,b)))
        self.assertEqual(result['portal_exchange_selection'], 'bind_both_named')
        plan = investigation_profiles.preview(self.state, dict(investigation_id=result['investigation_id'],
            expected_revision=1, references=[a,b]))
        self.assertEqual(len(plan['connections']), 2)
        self.assertEqual(profiles.load_profile(self.state), self.saved)

    def test_case_request_must_match_case_and_revision(self):
        original = self.submit(self.state, 'Жалоба', 'start')
        case = original['investigation_id']
        text = ask(self.state, scope(), case=case)
        self.rejected('portal_investigation_mismatch', self.submit, self.state, text)
        new = self.submit(self.state, text, 'right', context=dict(investigation_id=case, expected_revision=1))
        self.assertEqual(new['revision'],2)
        with self.assertRaises(investigation_task.TaskError) as error:
            self.submit(self.state, text, 'stale', context=dict(investigation_id=case, expected_revision=2))
        self.assertEqual(error.exception.reason, 'portal_investigation_mismatch')

    def test_historical_measurement_only_checks_scope_without_creating_or_touching_an_investigation(self):
        with patch.object(portal_observation.portal_client_measurements, 'read', return_value={}):
            text = portal_observation.saved_measurement_request(self.state, dict(kind='client_ui',
                reference=dict(artifact_id='a'*32, report_sha256='1'*64)))['text']
        before = list(self.state.rglob('*'))
        result = self.submit(self.state, text)
        self.assertTrue(result['portal_measurement_verified_only'])
        self.assertFalse(result['evidence_verified'] or result['investigation_changed'])
        self.assertEqual(before,list(self.state.rglob('*')))
        self.rejected('portal_workspace_mismatch', self.submit, self.other, text)
        self.rejected('portal_measurement_only', investigations.create, self.state, dict(task=text))
        self.rejected('portal_selection_changed', self.submit, self.state,text.replace('a'*32,'b'*32))

    def test_first_measurement_is_prepared_only_by_the_authenticated_desktop_action(self):
        body = dict(first_measurement=True)
        with (patch.object(profiles, 'load_profile', side_effect=AssertionError('unexpected profile read')),
              patch.object(portal_handoff, 'label', side_effect=AssertionError('unexpected workspace label')),
              patch.object(portal_handoff, 'mark', side_effect=AssertionError('unexpected handoff'))):
            self.assertEqual(portal(self.state, auth=False)[0], 200)
            self.assertEqual(portal(self.state, body, auth=False)[0], 401)
            self.assertEqual(portal(self.state, body, desktop=False)[0], 400)
            for invalid in (False, 1, 'true', None):
                self.assertEqual(portal(self.state, dict(first_measurement=invalid))[0], 400)
            self.assertEqual(portal(self.state, dict(body, selection=scope()))[0], 400)
        before = list(self.state.rglob('*'))
        status, result = portal(self.state, body)
        self.assertEqual(status, 200)
        self.assertEqual(set(result), {'text'})
        self.assertEqual(before, list(self.state.rglob('*')))
        self.assertEqual(result, portal_observation.first_measurement_request(self.state))
        self.assertIn('версия профиля 1', result['text'])
        self.assertNotIn('invalid', result['text'])
        self.assertNotIn(str(self.state), result['text'])

    def test_first_measurement_is_bound_to_the_active_profile_at_copy_time(self):
        text = portal_observation.first_measurement_request(self.state)['text']
        self.rejected('portal_workspace_mismatch', self.submit, self.other, text)
        self.assertTrue(self.submit(self.state, text)['profile_available'])
        ref = add_named(self.state, base(2, 'selected.invalid'))
        other = self.submit(self.state, ask(self.state, scope(2, ref)), 'other')
        context = dict(investigation_id=other['investigation_id'], expected_revision=1)
        self.rejected('portal_profile_mismatch', investigation_task.record, self.state,
                      dict(operation_key='wrong-case', text=text, context=context))
        self.assertEqual(investigations.read_for_display(self.state, other['investigation_id'])['revision'], 1)
        profiles.save_profile(self.state, view(base(host='updated.invalid')), expected_revision=1)
        self.rejected('portal_selection_changed', self.submit, self.state, text, 'new-pick')
        self.rejected('portal_selection_changed', investigations.create, self.state, dict(task=text))
        self.assertTrue(self.submit(self.state, text)['replayed'])

    def test_empty_selection_never_picks_a_named_or_later_active_profile(self):
        state = self.root / 'без текущего подключения'
        ref = add_named(state, base(2, 'named.invalid'))
        named = self.submit(state, ask(state, scope(2, ref)), 'named')
        with (patch.object(profile_catalogue, 'listing', side_effect=AssertionError('looked for another profile')),
              patch.object(investigations, 'load_profile', side_effect=AssertionError('late profile lookup'))):
            status, result = portal(state, dict(first_measurement=True))
            self.assertEqual(status, 200)
            text = result['text']
            self.assertIn('Текущее подключение не выбрано', text)
            self.assertNotIn(ref['connection_id'], text)
            self.assertFalse(self.submit(state, text)['profile_available'])
            self.assertIsNone(investigations.create(state, dict(task=text))['profile_snapshot'])
        context = dict(investigation_id=named['investigation_id'], expected_revision=1)
        self.rejected('portal_profile_mismatch', investigation_task.record, state,
                      dict(operation_key='other', text=text, context=context))
        active = profiles.save_profile(state, view(base()))
        self.rejected('portal_selection_changed', self.submit, state, text, 'later')
        self.assertEqual(investigations.create(state, dict(task='Новая задача'))['profile_snapshot'], active)

    def test_legacy_first_measurement_without_a_profile_pin_rejects_new_notes(self):
        text = 'Запрос ТехЭксперта · Найди медленный пример.'
        digest = portal_handoff._signature(self.state, [], text)
        old = f'{text}\n[ТЭ1:{portal_handoff.label(self.state)}:w:{len(text)}:{digest}]'
        self.rejected('portal_selection_changed', self.submit, self.state, old)
        self.rejected('portal_selection_changed', investigations.create, self.state, dict(task=old))

    def test_initial_topic_is_an_authenticated_standalone_action_with_a_strict_body(self):
        state = self.root / 'empty'
        body = dict(initial_topic='долго проводится заказ клиента')
        with patch.object(portal_observation, 'initial_topic_request', side_effect=AssertionError('unexpected copy')):
            self.assertEqual(portal(state, body, auth=False)[0], 401)
            self.assertEqual(portal(state, body, desktop=False)[0], 400)
            self.assertEqual(portal(state, body, case='a' * 32)[0], 400)
            self.assertEqual(portal(state, body, session=lambda **kw: False)[0], 410)
            for additional in (dict(first_measurement=True), dict(selection=scope()), dict(topic='slow')):
                self.assertEqual(portal(state, dict(body, **additional))[0], 400)
            repeated = '{"initial_topic":"первый выбор","initial_topic":"второй выбор"}'.encode()
            self.assertEqual(portal(state, repeated)[0], 400)
        live = True

        def expire(*args):
            nonlocal live
            live = False
            return dict(text='no-longer-available')

        with patch.object(portal_observation, 'initial_topic_request', side_effect=expire):
            status, response = portal(state, body, session=lambda **kw: live)
            self.assertEqual(status, 410)
            self.assertNotIn('no-longer-available', str(response))
        self.assertFalse(state.exists())

    def test_initial_topic_copies_a_quote_without_reading_sources_or_writing_state(self):
        state = self.root / 'empty'
        topic = 'долго проводится заказ клиента'
        with (patch.object(profile_catalogue, 'listing', side_effect=AssertionError('opened another profile')),
              patch.object(portal_observation, 'saved_measurements', side_effect=AssertionError('read measurements'))):
            status, response = portal(state, dict(initial_topic=topic))
            self.assertEqual(status, 200)
            self.assertEqual(set(response), {'text'})
            self.assertEqual(response, portal_observation.initial_topic_request(state, topic))
            text = response['text']
            self.assertIn('«' + topic + '»', text)
            self.assertIn('только для подбора статей', text)
            self.assertIn('один источник', text)
            self.assertIn('не подключайся', text)
            self.assertIn('не запускай сбор', text)
            self.assertEqual(portal_handoff.check_workspace(state, text)[2], 'u')
            self.assertIs(portal_handoff.selected_profile(state, text), portal_handoff.NO_PROFILE)
            self.assertFalse(state.exists())
        self.rejected('portal_selection_changed', portal_handoff.selected_profile, state, text.replace('заказ', 'отчёт'))
        self.rejected('portal_selection_changed', portal_handoff.selected_profile, state, text.splitlines()[0])
        self.rejected('portal_workspace_mismatch', portal_handoff.selected_profile, self.other, text)
        self.assertFalse(self.submit(state, text)['profile_available'])
        profiles.save_profile(state, view(base()))
        self.rejected('portal_selection_changed', self.submit, state, text, 'late-profile')
        status, response = portal(state, dict(initial_topic=topic))
        self.assertEqual(status, 400)
        self.assertIn('Обновите страницу', str(response))
        self.assertNotIn(topic, str(response))
        with patch.object(profiles, 'load_profile', side_effect=[None, self.saved]):
            self.assertEqual(portal(state, dict(initial_topic=topic))[0], 400)

    def test_initial_topic_accepts_only_short_russian_search_phrases_and_keeps_errors_private(self):
        state = self.root / 'empty'
        for topic in ('Сбой', 'ЁЖИ', 'Ошибка SQL-1?', 'а ' + 'x' * 158, ' '.join(['шаг'] * 16)):
            with self.subTest(topic=topic):
                self.assertEqual(portal(state, dict(initial_topic=topic))[0], 200)
        invalid = [None, False, 1, [], {}, '', 'да', 'English alone', '1С', 'слово?', 'а ' + 'x' * 159,
                   ' '.join(['шаг'] * 17), 'сбой\nзаказа', 'сбой\tзаказа', 'имя@сервер', 'Заказ, клиент',
                   'File=C:/каталог', 'Чек ☂', 'сбой K', 'Строка [ТЭ1:замена]']
        invalid += ['Мой ' + name + ' private' for name in
                    ('ПАРОЛЬ', 'логин', 'токен', 'секрет', 'Password', 'PWD', 'Token', 'secret', 'authorization')]
        with (patch.object(profiles, 'load_profile', side_effect=AssertionError('read profile before validation')),
              patch.object(portal_handoff, 'mark', side_effect=AssertionError('copied invalid topic'))):
            for topic in invalid:
                with self.subTest(topic=topic):
                    status, result = portal(state, dict(initial_topic=topic))
                    self.assertEqual(status, 400)
                    self.assertNotIn('private', str(result))
        self.assertFalse(state.exists())

    def test_initial_topic_is_replaced_in_the_public_draft(self):
        from src.techexpert import incident_drafts
        from src.techexpert.inputs import InputError

        state = self.root / 'empty'
        topic = 'Не открывается ЧастнаяФорма44'
        text = portal_observation.initial_topic_request(state, topic)['text']
        case = investigations.create(state, dict(task='После обеда.\r\n' + text.replace('\n', '\r\n')))
        draft = incident_drafts.prepare(state, case['investigation_id'])
        preview = Path(draft['local_preview_path']).read_text(encoding='utf-8')
        self.assertIn('Вопрос о работе 1С', draft['body'])
        for hidden in ('ЧастнаяФорма44', 'ТЭ1:', 'Жалоба сотрудника', 'не запускай сбор'):
            self.assertNotIn(hidden, draft['title'] + draft['body'] + preview)
        self.assertIn(topic, investigations.load(state, case['investigation_id'])['task'])
        stripped = text.split(' · ', 1)[1].splitlines()[0]
        self.assertTrue(portal_handoff.has_private_fields(stripped))
        with self.assertRaises(InputError):
            portal_handoff.public_wording(stripped, lambda *_: 'hidden')
