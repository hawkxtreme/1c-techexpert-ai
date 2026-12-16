"""Search starter registrations in a fresh portal and when adding to an existing catalogue."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from portal_browser import run_portal_scenario
from src.techexpert.profile_resources import effective_profile
from src.techexpert import discovery, gui, profile_catalogue, profile_setup, profiles


SEARCH = r"""
const field = q('#first-filter'), list = q('#first-candidates'), count = q('#first-count');
check(shown('welcome') && list.children.length === 120, 'starter preview did not open');
check(q('#first-discover').hidden, 'duplicate list button still visible');
function query(text, expected) {
  field.value = text;
  field.dispatchEvent(new Event('input', {bubbles:true}));
  check(list.children.length === expected, 'wrong number of rows for ' + text);
  check(count.textContent === 'Найдено ' + expected + ' из 120', 'wrong result count for ' + text);
}
const address = list.children[96].querySelector('.connection-address').textContent;
check(address === 'ERP-DEMO-DEV / erp_copy_training2', 'unexpected displayed address');
query(address, 1);
check(list.querySelector('strong').textContent === 'Вчерашняя копия ERP', 'wrong matching base');
check(!list.querySelector('button').disabled && shown('welcome'), 'unique match selected automatically');
check(list.querySelector('button').classList.contains('primary'), 'unique choice not highlighted');
query('erp_copy_training2 ERP-DEMO-DEV', 1);
query('Srvr=ERP-DEMO-DEV;Ref=erp_copy_training2', 1);
query('Srvr="ERP-DEMO-DEV";Ref="erp_copy_training2";', 1);
query('  Ref = "erp_copy_training2" ; Srvr = "erp-demo-dev:1541" ; ', 1);
query('Srvr="ERP-DEMO-DEV:1551";Ref="erp_copy_training2";', 0);
query('File="C:\\Учебная папка\\Локальная";', 1);
query('WS="https://PORTAL.invalid/Staff";', 1);
check(list.textContent.includes('веб-публикация'), 'publication identified');
query('Srvr="host-a,host-b";Ref="staff cluster";', 1);
query('вчерашняя копия', 1);
query('отсутствующая-база', 0);
check(q('#first-head').hidden && !q('#first-filter-clear').hidden, 'empty result actions');
q('#first-filter-clear').click();
check(!field.value && document.activeElement === field, 'reset failed to restore search focus');
check(list.children.length === 120 && !q('#first-head').hidden && q('#first-filter-clear').hidden,
  'reset failed to restore the full starter list');
"""


class PortalStarterSearchTests(unittest.TestCase):
    def test_clean_starter_can_search_and_prepare_a_question_without_selecting_a_base(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            before = profile_catalogue.listing(state)
            starter = root / 'synthetic.v8i'
            starter.write_text('[Продажи]\nConnect=Srvr="demo.invalid";Ref="orders";', encoding='utf-8-sig')
            server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
            with patch.object(discovery, 'default_starter_path', return_value=starter):
                run_portal_scenario(self, root, server, r"""
                    const filter = q('#first-filter'), articles = q('#first-knowledge');
                    const button = q('#first-topic-copy'), out = q('#first-topic-request');
                    const enter = value => {
                        filter.value = value;
                        filter.dispatchEvent(new Event('input',{bubbles:true}));
                    };
                    let copied = '';
                    Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async t=>{copied=t;}}});
                    check(button.hidden && out.hidden, 'no initial topic');
                    enter('При проведении, форма зависает!');
                    check(!button.hidden && !articles.hidden && !copied, 'two explicit actions');
                    await click(articles);
                    const url=q('#knowledge-library').getAttribute('src');
                    const words = url ? new URLSearchParams(new URL(url,location.href).hash.slice(1)).get('q') :
                                        q('#knowledge-query').value;
                    check(words==='При проведении форма зависает' && !copied, 'lookup only');
                    const ask = q('#knowledge-topic-copy'), fallback = q('#knowledge-topic-request');
                    const label = q('#knowledge-topic-label'), status = q('#knowledge-topic-status');
                    check(!ask.hidden && label.textContent.includes(words) && status.hidden, 'original topic shown');
                    await click(ask);
                    check(copied.includes(words) && copied.includes(':u:') && !copied.includes('demo.invalid') &&
                          shown('knowledge') && fallback.hidden && !fallback.value && !status.hidden, 'copy from reader');
                    const saved = navigator.clipboard.writeText;
                    navigator.clipboard.writeText=async()=>{throw new Error('denied')};
                    await click(ask);
                    check(!fallback.hidden && fallback.value.includes(words) && document.activeElement===fallback,
                          'reader supports keyboard copy');
                    navigator.clipboard.writeText=saved;
                    copied = '';
                    await click(q('#knowledge-back-search'));
                    check(ask.hidden && fallback.hidden && !fallback.value && !label.textContent && status.hidden,
                          'no topic or request after leaving the reader');
                    check(filter.value==='При проведении, форма зависает!' && document.activeElement===filter, 'query retained');
                    await click(button);
                    check(copied.includes('При проведении форма зависает') && copied.includes(':u:') &&
                          !copied.includes('demo.invalid') && out.hidden && !out.value, 'current unbound prompt');
                    navigator.clipboard.writeText=async()=>{throw new Error('denied')};
                    enter('Тормозит…');
                    await click(button);
                    check(!out.hidden && out.value.includes('Тормозит') && !out.value.includes('форма зависает') &&
                          out.selectionEnd===out.value.length, 'visible fallback');
                    for (const value of ['Продажи','пароль от сайта','C:\\Logs\\12.lgp','Srvr="host";Ref="orders";','']) {
                        enter(value);
                        check(button.hidden && articles.hidden && out.hidden && !out.value, 'old prompt cleared');
                    }
                    await click(q('#first-group-toggle'));
                    enter('Долго открывается документ');
                    check(button.hidden && articles.hidden, 'group selections stay separate');
                """)
            self.assertEqual(profile_catalogue.listing(state), before)
            self.assertIsNone(profiles.load_profile(state))

    def test_card_folder_and_file_pickers_both_receive_pointer_clicks(self):
        from src.techexpert import windows_path_picker

        for kind, title, picker in [('jr', 'Журнал регистрации', 'jr-lgd'),
                                    ('tj', 'Технологический журнал', 'tj-file')]:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / 'state'
                server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
                server.path_picker_enabled = True
                scenario = r'''
                    await click(q('#first-no-base'));
                    await click([...document.querySelectorAll('button')].find(
                        el=>el.getClientRects().length && el.textContent.trim().startsWith(TITLE)));
                    const input = q('#card-journal-path');
                    input.value = PATH;
                    input.dispatchEvent(new Event('input',{bubbles:true}));
                    input.dispatchEvent(new Event('change',{bubbles:true}));
                    const box = q('#source-list details[data-source-type="KIND"]');
                    const buttons = [...box.querySelectorAll('[data-pick-path]')].filter(el=>el.offsetWidth);
                    check(buttons.length===2, 'two journal path controls');
                    for (const button of buttons) {
                      button.scrollIntoView({block:'center',behavior:'instant'});
                      const rect = button.getBoundingClientRect();
                      for (const ratio of [.12,.5,.88]) {
                        const at = document.elementFromPoint(rect.left + rect.width * ratio, rect.top + rect.height/2);
                        check(at?.closest('button')===button, 'another control covers '+button.innerText);
                      }
                      await click(document.elementFromPoint(rect.left + rect.width/2, rect.top + rect.height/2));
                      check(box.querySelector('[data-source-path]').value===PATH, 'cancel preserves the path');
                    }
                '''.replace('TITLE', json.dumps(title)).replace('KIND', kind).replace(
                    'PATH', json.dumps(str(root / ('1Cv8Log' if kind == 'jr' else 'Данные ТЖ'))))
                with patch.object(discovery, 'default_starter_path', return_value=root / 'missing.v8i'), \
                     patch.object(windows_path_picker, 'choose', return_value={'status':'cancelled'}) as choose:
                    run_portal_scenario(self, root, server, scenario)
                self.assertEqual([call.args[0] for call in choose.call_args_list], ['folder', picker])
                self.assertIsNone(profiles.load_profile(state))

    def test_save_draft_before_choosing_an_infobase_and_continue_from_the_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            journal = root / 'После смены' / '1Cv8Log'
            create = r'''
                await click(q('#first-no-base'));
                const jr = [...document.querySelectorAll('button')].find(
                    e=>e.getClientRects().length && e.textContent.trim().startsWith('Журнал регистрации'));
                await click(jr);
                const input = q('#card-journal-path');
                input.value = DIRECTORY;
                input.dispatchEvent(new Event('input',{bubbles:true}));
                input.dispatchEvent(new Event('change',{bubbles:true}));
                const draft = q('#card-draft');
                check(draft.getClientRects().length && !draft.disabled, 'can save a draft from the source card');
                await click(draft);
                check(draft.hidden && !q('#card-save').disabled, 'can still save profile separately');
                check(q('#card-save-status').innerText.includes('Профиль не изменён'), 'nearby feedback');
            '''
            resume = r'''
                const open = q('#resume-draft');
                check(open.getClientRects().length && !open.disabled, 'continue offered on restart');
                check(shown('welcome') && q('.steps').hidden && q('#save-draft').hidden,
                      'the draft does not replace the ordinary start with the advanced editor');
                check(q('#manual-short-address').getClientRects().length && !q('#manual-short-address').value,
                      'the symptom field stays available and empty');
                const inputTopic = q('#manual-short-address');
                inputTopic.value = 'Долго записывается заказ';
                inputTopic.dispatchEvent(new Event('input',{bubbles:true}));
                let asked = 0;
                window.confirm = () => { asked++; return false; };
                await click(open);
                check(asked === 1 && shown('welcome') && inputTopic.value === 'Долго записывается заказ',
                      'cancelling keeps a different complaint intact');
                inputTopic.value = '';
                inputTopic.dispatchEvent(new Event('input',{bubbles:true}));
                await click(tab('observation'));
                check(q('#draft-tools').hidden, 'the draft is not part of measurements');
                await click(tab('sources'));
                check(open.getClientRects().length, 'the offer survives switching tabs');
                await click(open);
                const input = q('#source-list details[data-source-type="jr"] [data-source-path]');
                check(shown('sources') && input && input.value===DIRECTORY && input.getClientRects().length,
                      'the one source and its path are visible immediately');
                check(open.hidden && q('#card-draft').hidden, 'no repeat action');
                check(!q('#card-save').disabled && q('#card-save').getClientRects().length, 'can apply');
                await click(q('#card-save'));
            '''
            with patch.object(discovery, 'default_starter_path', return_value=root / 'missing.v8i'):
                for script in (create, resume):
                    self.assertIsNone(profiles.load_profile(state))
                    run_portal_scenario(self, root, gui.create_server(state, first_starter=True,
                                        discover_starter_on_open=True, desktop=True),
                                        script.replace('DIRECTORY', json.dumps(str(journal))))
            view = effective_profile(profiles.load_profile(state))
            self.assertEqual([b['mode'] for b in view['bases']], ['unknown'])
            self.assertEqual([(x['type'], x['path']) for x in view['sources']], [('jr', str(journal))])
            self.assertFalse(journal.exists())

    def test_resuming_setup_does_not_hide_the_starter_or_existing_connections(self):
        for named in (False, True):
            with self.subTest(named=named), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / 'state'
                starter = root / 'ibases.v8i'
                missing = root / 'missing.v8i'
                create = r'''
                    await click(q('#first-no-base'));
                    await click(q('#card-advanced'));
                    const name = q('#environment-name');
                    name.value = 'Черновик без известной ИБ';
                    name.dispatchEvent(new Event('input', {bubbles:true}));
                    await click(q('#save-draft'));
                    check(q('#draft-status').innerText.includes('Черновик сохранён'), 'saved draft');
                '''
                with patch.object(discovery, 'default_starter_path', return_value=missing):
                    run_portal_scenario(self, root, gui.create_server(state, first_starter=True,
                                        discover_starter_on_open=True, desktop=True), create)
                starter.write_text('[Тестовая копия]\nConnect=Srvr="server";Ref="sample";', encoding='utf-8-sig')
                if named:
                    base = dict(id='sample', name='Sample', mode='file', connection=str(root / 'unused'))
                    view = dict(schema_version=1, name='Sample', bases=[base], sources=[])
                    selection = profile_setup.inspect(state, connection_id='new')['selection']
                    plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view)))
                    profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
                before = profile_catalogue.listing(state)
                resume = r'''
                    const resume = q('#resume-draft');
                    check(resume.getClientRects().length && !resume.disabled, 'one action to resume');
                    check(q('.steps').hidden && q('#save-draft').hidden, 'no advanced controls');
                    check(resume.getBoundingClientRect().bottom < innerHeight, 'visible on desktop');
                    check(!document.body.innerText.includes('Черновик без известной ИБ'), 'contents stay private');
                    if (NAMED) {
                      check(shown('catalogue') && q('#catalogue-list').innerText.includes('Sample'),
                            'other saved connections remain accessible');
                    } else {
                      check(shown('welcome') && q('#first-candidates').innerText.includes('Тестовая копия'),
                            'list remains accessible');
                      await click(q('#first-group-toggle'));
                      await click(q('[data-first-pick]'));
                      let asked = 0;
                      window.confirm = () => { asked++; return false; };
                      await click(resume);
                      check(asked === 1 && q('[data-first-pick]').checked, 'keep new selection on cancel');
                      window.confirm = () => true;
                    }
                    await click(resume);
                    check(shown('bases') && q('#environment-name').value === 'Черновик без известной ИБ',
                          'only the requested form was restored');
                    check(q('#resume-draft').hidden && !q('#save-draft').hidden, 'return to editor controls');
                    check(q('#draft-status').innerText.includes('Черновик открыт'), 'feedback');
                '''
                with patch.object(discovery, 'default_starter_path', return_value=starter):
                    run_portal_scenario(self, root, gui.create_server(state, first_starter=True,
                                        discover_starter_on_open=True, desktop=True),
                                        resume.replace('NAMED', json.dumps(named)))
                self.assertEqual(profile_catalogue.listing(state), before)
                self.assertIsNone(profiles.load_profile(state))

    def test_native_journal_directory_or_part_requires_an_explicit_source_choice(self):
        for starter_exists, part in ((True, '20261125000000.lgp'), (False, '1Cv8.LGF'), (True, '')):
            with self.subTest(starter_exists=starter_exists, part=part), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / 'state'
                starter = root / 'synthetic.v8i'
                if starter_exists:
                    starter.write_text('[Продажи]\nConnect=Srvr="demo.invalid";Ref="orders";', encoding='utf-8-sig')
                folder = root / 'Рабочая копия' / '1Cv8Log'
                path = str(folder / part) if part else str(folder)
                scenario = r"""
                    const input=q(HAS_LIST?'#first-filter':'#manual-short-address');
                    const options=q(HAS_LIST?'#first-source-choices':'#manual-source-choices');
                    function paste(value) {
                        input.focus(); input.value=value;
                        input.dispatchEvent(new Event('input',{bubbles:true}));
                    }
                    paste('C:\\1Cv8.lgf');
                    check(!options.hidden && options.innerText.includes('не сохранён') &&
                          options.querySelectorAll('button').length===1, 'no drive-wide parent');
                    paste('\\\\lab.invalid\\share\\20260101000000.lgp');
                    check(options.innerText.includes('не сохранён'), 'no share-wide parent');
                    paste('"'+PATH+'"');
                    const action = options.querySelector('button');
                    check(!options.hidden && action.innerText.toLowerCase().includes('журнал'),
                          'journal offered');
                    if (PART) check(options.innerText.includes(DIRECTORY) && options.innerText.includes('LGF') &&
                                    options.querySelectorAll('button').length===1, 'parent displayed before save');
                    input.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true}));
                    check(shown('welcome') && document.activeElement===action, 'Enter only focuses the action');
                    await click(action);
                    check(shown('sources') && q('#source-list details[data-source-type="jr"] [data-source-path]').value===DIRECTORY,
                          'only the exact journal directory is saved');
                """.replace('HAS_LIST', json.dumps(starter_exists)).replace('PART', json.dumps(bool(part))).replace(
                    'PATH', json.dumps(path)).replace('DIRECTORY', json.dumps(str(folder)))
                with patch.object(discovery, 'default_starter_path', return_value=starter), \
                     patch.object(discovery, 'inspect_ras', side_effect=AssertionError('unexpected network')):
                    run_portal_scenario(self, root, gui.create_server(state, first_starter=True,
                                        discover_starter_on_open=True, desktop=True), scenario)
                view = effective_profile(profiles.load_profile(state))
                self.assertEqual([(b['mode'], b['connection']) for b in view['bases']], [('unknown', '')])
                self.assertEqual([(s['type'], s['path']) for s in view['sources']], [('jr', str(folder))])
                self.assertFalse(folder.exists())

    def test_long_starter_titles_keep_distinct_identity_and_provenance(self):
        from src.techexpert import profile_resources, update_state
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / 'long.v8i'
            names = ['Обычная', 'А' * 120, 'Длинное ' * 16 + 'один' + 'я' * 65, 'Длинное ' * 16 + 'два' + 'я' * 65]
            path.write_text(''.join(f'[{name}]\nConnect=Srvr="a.invalid";Ref="orders{i}";\n'
                                    for i,name in enumerate(names)),encoding='utf-8-sig')
            result = discovery.inspect_starter(path)
            labels = [base['name'] for base in result['bases']]
            self.assertEqual(labels[:2],names[:2])
            self.assertEqual(len(set(labels)),4)
            bulk = discovery.match_starter_lines(result['bases'], names[2], registrations=result['registrations'])
            self.assertEqual(len(bulk), 1)
            self.assertIn(result['bases'][2]['id'], bulk[0].values())
            self.assertTrue(all(len(name) <= 120 for name in labels))
            self.assertFalse(result['connections_opened'])
            chosen = dict(schema_version=1,name='test',bases=result['bases'],sources=[])
            graph = profile_resources.compose_profile(None,chosen,base_registrations=result['registrations'])['profile']
            state = root / 'state'
            profiles.save_profile(state,graph,expected_revision=0)
            loaded = profiles.load_profile(state)
            self.assertEqual([b['registrations'][0]['entry_name'] for b in loaded['bases']],names)
            self.assertIn(3, update_state.inspect_state(state)['schemata']['profile-source-types'])

    def test_read_file_explicitly_after_default_starter_was_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            starter = root / 'synthetic.v8i'
            inspect_starter = discovery.inspect_default_starter

            def starter_appears_after_initial_check():
                snapshot = inspect_starter()
                self.assertEqual(snapshot['status'], 'missing')
                starter.write_text('[Restored]\nConnect=Srvr="demo";Ref="restored";', encoding='utf-8-sig')
                return snapshot

            with patch.object(discovery, 'default_starter_path', return_value=starter), \
                    patch.object(discovery, 'inspect_default_starter', side_effect=starter_appears_after_initial_check):
                server = gui.create_server(state, first_starter=True, discover_starter_on_open=True)
                run_portal_scenario(self, root, server, r"""
check(shown('welcome') && q('#first-results').hidden, 'unexpected standard list');
check(!q('#first-select-file').hidden && q('#first-discover').hidden, 'missing file recovery action');
await click(q('#first-select-file'));
check(shown('bases') && q('#starter-panel').open, 'editable file selection hidden');
await click(q('#read-starter'));
check(!q('#starter-results').hidden && q('#starter-candidates strong').textContent === 'Restored',
  'explicit read did not load the newly available file');
""")
            self.assertIsNone(profiles.load_profile(state))

    def test_exact_file_search_accepts_a_database_file_and_preserves_posix_case(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            starter = root / 'synthetic.v8i'
            starter.write_text(
                '[Учёт склада]\nConnect=File="C:\\Lab\\Orders";\nID=windows\n'
                '[Архив склада]\nConnect=File="C:\\Lab\\Orders2";\nID=other\n'
                '[Основной Linux]\nConnect=File="/var/lib/onec/Orders";\nID=main\n'
                '[Другой Linux]\nConnect=File="/var/lib/onec/orders";\nID=lower\n',
                encoding='utf-8-sig')
            server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
            with patch.object(discovery, 'default_starter_path', return_value=starter):
                run_portal_scenario(self, root, server, r"""
                    const filter = q('#first-filter'), list = q('#first-candidates');
                    const enter = value => {
                        filter.value = value;
                        filter.dispatchEvent(new Event('input',{bubbles:true}));
                        return [...list.querySelectorAll('li strong')].map(e=>e.textContent);
                    };
                    const matches = (query,label) => {
                        const options = enter(query);
                        check(options.length===1 && options[0]===label, 'wrong exact file match for ' + query);
                    };
                    matches('File="/var/lib/onec/Orders";', 'Основной Linux');
                    matches('File="/var/lib/onec/orders";', 'Другой Linux');
                    check(!enter('File="/var/lib/onec/ORDERS";').length, 'case mismatch yielded a different base');
                    matches('/var/lib/onec/Orders/1Cv8.1CD', 'Основной Linux');
                    matches('File="C:\\LAB\\Orders\\1Cv8.1CD";', 'Учёт склада');
                    matches('C:\\LAB\\Orders\\1Cv8.1CD', 'Учёт склада');
                    matches('учет склад', 'Учёт склада');
                """)
            self.assertIsNone(profiles.load_profile(state))

    def test_find_displayed_address_before_selecting_a_base(self):
        for named in (False, True):
            with self.subTest(existing_catalogue=named), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / 'state'
                starter = root / 'synthetic.v8i'
                rows = [f'[Учебная база {i:03d}]\nConnect=Srvr="ERP-DEMO-DEV";Ref="demo_{i:03d}";'
                        for i in range(1, 121)]
                rows[117] = '[Кластер]\nConnect=Srvr="host-a,host-b";Ref="staff cluster";'
                rows[118] = '[Опубликованная база]\nConnect=WS="https://portal.invalid/Staff";'
                rows[119] = '[Учебный файл]\nConnect=File="C:\\Учебная папка\\Локальная";'
                rows[96] = '[Вчерашняя копия ERP]\nConnect=Srvr="ERP-DEMO-DEV";Ref="erp_copy_training2";'
                starter.write_text('\n'.join(rows), encoding='utf-8-sig')
                scenario = SEARCH
                if named:
                    base = dict(id='sample', name='Sample', mode='file', connection=str(root / 'unused'))
                    view = dict(schema_version=1, name='Sample', bases=[base], sources=[])
                    selection = profile_setup.inspect(state, connection_id='new')['selection']
                    plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view)))
                    profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
                    scenario = "check(shown('catalogue'), 'expected catalogue'); await click(q('#catalogue-add'));\n" + SEARCH
                catalogue = profile_catalogue.listing(state)
                with patch.object(discovery, 'default_starter_path', return_value=starter):
                    server = gui.create_server(state, first_starter=True, discover_starter_on_open=True)
                    run_portal_scenario(self, root, server, scenario)
                self.assertIsNone(profiles.load_profile(state))
                self.assertEqual(profile_catalogue.listing(state), catalogue)

    def test_group_row_click_preview_keyboard_and_copy_are_separate_from_save(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state, starter = root / 'state', root / 'participants.v8i'
            starter.write_text('\n'.join(f'[База {n:03}]\nConnect=Srvr="training.invalid";Ref="unit_{n:03}";'
                                          for n in range(130)), encoding='utf-8-sig')
            scenario = r"""
                const filter = q('#first-filter'), toggle = q('#first-group-toggle'), save = q('#first-group-save');
                const marked = q('#first-marked-count'), preview = q('#first-marked-peek');
                const search = text => { filter.focus();filter.value=text;filter.dispatchEvent(new Event('input',{bubbles:true})); };
                const title = () => q('#first-candidates strong');
                title().click();
                check(shown('welcome') && save.disabled, 'click on single mode title must not register the base');
                await click(toggle);
                search('unit_042');
                const range=document.createRange(), selection=window.getSelection();
                range.selectNodeContents(title());selection.removeAllRanges();selection.addRange(range);
                title().click();
                check(!q('#first-candidates input').checked, 'text selection does not toggle the row');
                selection.removeAllRanges();
                title().click();
                check(preview.textContent.includes('042') && marked.textContent.includes('1') && !save.disabled,
                      'the selected name remains next to the count');
                check(filter.selectionStart===0 && filter.selectionEnd===filter.value.length &&
                      document.activeElement===filter,'the next name replaces the previous filter');
                search('unit_125');
                check(preview.textContent.includes('042')&&!q('#first-candidates input').checked,'keep the first selection visible');
                filter.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true}));
                check(preview.textContent.includes('042')&&preview.textContent.includes('125') &&
                      filter.selectionStart===0 && filter.selectionEnd===filter.value.length,'Enter marks only the single match');
                q('#first-candidates label').click();
                check(!q('#first-candidates input').checked && !preview.textContent.includes('125'),'no double toggle from the label');
                q('#first-candidates .connection-address').click();
                check(q('#first-candidates input').checked,'address toggles one row');
                await click(toggle);
                check(preview.textContent==='' && q('#first-group-bar').hidden && shown('welcome'),'cancel clears the preview');
            """
            with patch.object(discovery, 'default_starter_path', return_value=starter):
                run_portal_scenario(self, root, gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True), scenario)
            self.assertFalse((state / 'profiles' / 'current.json').exists())

    def test_choose_exchange_participants_across_filters_and_open_either_base(self):
        for named in (False, True):
            with self.subTest(named=named), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state, starter = root / 'state', root / 'participants.v8i'
                rows = [f'[База {n:03}]\nConnect=Srvr="training.invalid";Ref="unit_{n:03}";'
                        for n in range(150)]
                starter.write_text('\n'.join(rows), encoding='utf-8-sig')
                before = None
                if named:
                    base = dict(id='original', name='Отдельная база', mode='file', connection=str(root / 'unused'))
                    view = dict(schema_version=1, name=base['name'], bases=[base], sources=[])
                    selection = profile_setup.inspect(state, connection_id='new')['selection']
                    plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view)))
                    profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
                    before = profile_catalogue.listing(state)['connections'][0]
                scenario = r"""
                    check(q('#first-candidates').children.length === 150, 'full starter expected');
                    await click(q('#first-group-toggle'));
                    const filter = q('#first-filter'), save = q('#first-group-save');
                    check(!save.hidden && save.disabled, 'nothing selected by default');
                    function search(text) { filter.value=text; filter.dispatchEvent(new Event('input',{bubbles:true})); }
                    for (const text of ['unit_105','unit_014','unit_047']) {
                      search(text); const box=q('#first-candidates [type=checkbox]');
                      check(!box.checked, 'only explicitly marked rows are selected');
                      box.click();
                    }
                    search('no matches');
                    check(q('#first-candidates').hidden && q('#first-marked-count').textContent.includes('3'),
                          'selection survived an empty filter');
                    q('#first-marked summary').click();
                    [...q('#first-marked-list').querySelectorAll('button')].find(x => x.getAttribute('aria-label').includes('014')).click();
                    search('unit_105');
                    check(q('#first-candidates input').checked && q('#first-marked-count').textContent.includes('2'), 'unmark across filters');
                    await click(save);
                    check(shown('first-card') && q('#first-members-list').children.length===2 && q('#first-source-summary').hidden,
                          'saved group has two real participants');
                    const members=[...q('#first-members-list').querySelectorAll('button')];
                    check(members.map(x=>x.textContent).join('|')==='База 105|База 047','preserve chosen participants and order');
                    await click(members[1]);
                    check(shown('sources') && q('#sources-heading').textContent==='База 047','opened second base in group');
                    await click(q('#card-to-catalogue'));
                    const group=[...q('#catalogue-list').querySelectorAll('.catalogue-title')].find(x=>x.textContent.includes('105'));
                    await click(group);
                    check(shown('first-card') && !q('#first-members').hidden,'reopen group from catalogue');
                    await click(q('#first-members-list button'));
                    check(q('#sources-heading').textContent==='База 105','opened first base from saved group');
                """
                if named:
                    scenario = "await click(q('#catalogue-add'));\n" + scenario
                with patch.object(discovery, 'default_starter_path', return_value=starter), \
                     patch.object(discovery, 'inspect_ras', side_effect=AssertionError('unexpected network')):
                    run_portal_scenario(self, root, gui.create_server(state, first_starter=True, discover_starter_on_open=True), scenario)
                if named:
                    entries = profile_catalogue.listing(state)['connections']
                    self.assertIn(before, entries)
                    self.assertIsNone(profiles.load_profile(state))
                    group, = (item for item in entries if item['name'] != before['name'])
                    saved = profile_catalogue.resolve(state, group['reference'])
                else:
                    saved = profiles.load_profile(state)
                self.assertEqual([base['name'] for base in saved['bases']], ['База 105','База 047'])
                self.assertEqual([len(base['registrations']) for base in saved['bases']], [1,1])

    def test_desktop_file_picker_is_next_to_search_and_explicit_selection_wins_over_a_similar_base(self):
        from src.techexpert import windows_path_picker

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state, starter = root / 'state', root / 'startup.v8i'
            path = root / 'Снимок.JSON'
            starter.write_text(f'[{path}]\nConnect=Srvr="a.invalid";Ref="orders";\n'
                               '[Вторая]\nConnect=Srvr="b.invalid";Ref="test";', encoding='utf-8-sig')
            server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
            server.path_picker_enabled = True
            results = [{'status':'cancelled'}, {'status':'selected', 'path':str(path)}]
            with patch.object(discovery, 'default_starter_path', return_value=starter), \
                 patch.object(windows_path_picker, 'choose', side_effect=results) as choose:
                run_portal_scenario(self, root, server, r"""
                    const filter=q('#first-filter'), pick=q('#first-lookup [data-pick-path="source-file"]');
                    const options=q('#first-source-choices'), list=q('#first-candidates');
                    check(pick && pick.offsetHeight,'the first screen already has a file picker');
                    await click(q('#first-group-toggle'));
                    check(pick.hidden, 'a picker cannot replace a group');
                    await click(q('#first-group-toggle'));
                    filter.value='orders'; filter.dispatchEvent(new Event('input'));
                    await click(pick);
                    check(filter.value==='orders' && !list.hidden && list.children.length===1 && options.hidden,
                          'cancel preserves the original filter and matches');
                    filter.value=PATH; filter.dispatchEvent(new Event('input'));
                    check(!list.hidden && list.children.length===1 && options.hidden, 'typed match stays a search');
                    await click(pick);
                    check(list.hidden && !options.hidden && options.querySelectorAll('button').length===3 &&
                          !options.innerText.includes('Папка') && shown('welcome'),
                          'deliberate file selection never opens a similarly named base or offers a folder');
                    await click(options.querySelector('button'));
                    check(shown('sources') && q('#sources-heading').textContent==='Источники без базы',
                          'only the requested file is configured');
                """.replace('PATH', json.dumps(str(path))))
            self.assertEqual([call.args[0] for call in choose.call_args_list], ['source-file'] * 2)
            view = effective_profile(profiles.load_profile(state))
            self.assertEqual([(b['mode'], b['connection']) for b in view['bases']], [('unknown', '')])
            self.assertEqual([(s['type'], s['path']) for s in view['sources']], [('apdex', str(path))])

    def test_first_filter_offers_a_file_without_rereading_or_choosing_an_unrelated_starter(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state, starter = root / 'state', root / 'startup.v8i'
            path = root / 'Готовый Отчёт.JSON'
            starter.write_text('[Обмен]\nConnect=Srvr="a.invalid";Ref="orders";', encoding='utf-8-sig')
            scenario = r"""
                const field=q('#first-filter'), options=q('#first-source-choices');
                function find(text) {
                    field.focus(); field.value=text; field.dispatchEvent(new Event('input',{bubbles:true}));
                }
                function enter(extra={}) {
                    field.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true,...extra}));
                }
                find('orders'); check(options.hidden,'regular search kept');
                find('report.json'); check(options.hidden,'relative filenames stay search terms');
                find('"'+PATH+'"');
                check(!options.hidden && options.innerText.includes('Готовый Отчёт.JSON') &&
                      options.querySelectorAll('button').length===4, 'file offers three types and a folder');
                enter({isComposing:true}); enter({ctrlKey:true});
                check(document.activeElement===field && shown('welcome'), 'modified keys do nothing');
                enter();check(document.activeElement===options.querySelector('button') && shown('welcome'),
                      'Enter points to the choice without saving');
                find(PATH+'.lgd');
                check(!options.innerText.includes('APDEX') && options.innerText.includes('Журнал регистрации'),
                      'no leftover choices for the previous path');
                find(PATH);await click(q('#first-group-toggle'));
                check(options.hidden, 'never replace a group with one file');
                await click(q('#first-group-toggle'));
                await click(q('#first-manual'));
                check(options.hidden && q('#manual-short-address').value===PATH,'can use the same path manually');
                await click(q('#manual-short-close'));
                check(!options.hidden,'choices restored on cancel');
                q('#first-filter-clear').click();
                check(options.hidden && !options.querySelector('button'),'clearing forgets the previous shortcut');
                find('"'+PATH+'"');
                await click([...options.querySelectorAll('button')].find(e=>e.innerText.includes('APDEX')));
                check(shown('sources') && q('#sources-heading').textContent==='Источники без базы' &&
                      q('#source-list details[data-source-type="apdex"] [data-source-path]').value===PATH,
                      'the exact file is saved, not an arbitrary base');
            """.replace('PATH', json.dumps(str(path)))
            with patch.object(discovery, 'default_starter_path', return_value=starter), \
                 patch.object(discovery, 'inspect_ras', side_effect=AssertionError('unexpected network')):
                run_portal_scenario(self, root, gui.create_server(state, first_starter=True,
                                                                  discover_starter_on_open=True), scenario)
            view = effective_profile(profiles.load_profile(state))
            self.assertEqual([(b['mode'], b['connection']) for b in view['bases']], [('unknown', '')])
            self.assertEqual([(s['type'], s['path']) for s in view['sources']], [('apdex', str(path))])
            self.assertFalse(path.exists())

    def test_paste_participants_review_unresolved_lines_and_save_only_explicit_matches(self):
        for named in (False, True):
            with self.subTest(named=named), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state, starter = root / 'state', root / 'participants.v8i'
                starter.write_text('[Отправитель]\nConnect=Srvr="a.invalid";Ref="orders";\n'
                                   '[Приёмник]\nConnect=Srvr="b.invalid";Ref="orders";\n'
                                   '[Архив]\nConnect=Srvr="a.invalid";Ref="archive";', encoding='utf-8-sig')
                if named:
                    base = dict(id='solo', name='Отдельная', mode='file', connection=str(root / 'unused'))
                    selection = profile_setup.inspect(state, connection_id='new')['selection']
                    plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=dict(
                        schema_version=1, name='Отдельная', bases=[base], sources=[]))))
                    profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
                scenario = r"""
                    const filter=q('#first-filter'), save=q('#first-group-save'), field=q('#first-bulk-input');
                    function paste(value) {
                        const transfer=new DataTransfer();
                        transfer.setData('text/plain',value);
                        filter.dispatchEvent(new ClipboardEvent('paste',{bubbles:true,cancelable:true,clipboardData:transfer}));
                    }
                    paste('Отправитель\nSrvr="a.invalid:1541";Ref="orders";'); await ready();
                    check(q('#first-marked-list').children.length===1 && !save.disabled && q('#first-marked').open,
                          'two spellings mark the same registration once');
                    await click(q('#first-bulk-open'));
                    field.value='Приёмник\norders\nНеизвестный';
                    field.dispatchEvent(new Event('input',{bubbles:true}));
                    await click(q('#first-bulk-match'));
                    const status=q('#first-bulk-status').textContent;
                    check(status.includes('строк 2') && status.includes('строках 3') && save.disabled,
                          'ambiguity and missing matches are reported before saving');
                    check(!q('#first-bulk-partial').hidden && q('#first-marked-list').children.length===1,
                          'partial matches have not been accepted');
                    await click(q('#first-bulk-partial'));
                    check(q('#first-marked-list').children.length===2 && !save.disabled && shown('welcome'),
                          'only the reviewed matches join previous selection');
                    await click(save);
                    check(shown('first-card') && q('#first-members-list').children.length===2,
                          'saved exactly the explicitly chosen participants');
                """
                if named:
                    scenario = "await click(q('#catalogue-add'));\n" + scenario
                with patch.object(discovery, 'default_starter_path', return_value=starter), \
                     patch.object(discovery, 'inspect_ras', side_effect=AssertionError('unexpected network')):
                    run_portal_scenario(self, root, gui.create_server(state, first_starter=True,
                                                                      discover_starter_on_open=True), scenario)
                if named:
                    entries = profile_catalogue.listing(state)['connections']
                    self.assertEqual(len(entries), 2)
                    group, = (item for item in entries if item['name'] != 'Отдельная')
                    saved = profile_catalogue.resolve(state, group['reference'])
                else:
                    saved = profiles.load_profile(state)
                self.assertEqual([base['name'] for base in saved['bases']], ['Отправитель', 'Приёмник'])

    def test_zero_match_complaint_reuses_only_the_selected_text_and_returns_to_the_same_search(self):
        for catalogue in (False, True):
            with self.subTest(catalogue=catalogue), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / 'state'
                starter = root / 'words.v8i'
                starter.write_text('[Совпавшая база]\nConnect=Srvr="demo.invalid";Ref="orders";\n'
                                   '[Вторая]\nConnect=Srvr="demo.invalid";Ref="other";', encoding='utf-8-sig')
                if catalogue:
                    base = dict(id='sample', name='Совпавшая база', mode='file', connection=str(root / 'unused'))
                    view = dict(schema_version=1, name='Совпавшая база', bases=[base], sources=[])
                    selection = profile_setup.inspect(state, connection_id='new')['selection']
                    plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view)))
                    profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
                before = profile_catalogue.listing(state)
                scenario = r"""
                    const kind=CATALOGUE ? 'catalogue' : 'first', view=CATALOGUE ? 'catalogue' : 'welcome';
                    const field=q('#'+kind+'-filter'), open=q('#'+kind+'-knowledge'), back=q('#knowledge-back-search');
                    const title='долго проводится заказ клиента';
                    function find(value) {
                        field.focus();field.value=value;field.dispatchEvent(new Event('input',{bubbles:true}));
                    }
                    function enter(extra={}) {
                        field.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true,...extra}));
                    }
                    for(const value of ['Совпавшая база','пароль от базы','C:\\Моя папка\\отчёт.json',
                                        'логин пользователя','Srvr=lab;Ref="Моя база";','слово','отчёт 1.json']) {
                        find(value);check(open.hidden,'not a complaint shortcut');
                    }
                    find(title);
                    if(!CATALOGUE) {
                        await click(q('#first-group-toggle')); check(open.hidden,'never interfere with exchange');
                        await click(q('#first-group-toggle'));
                    }
                    check(!open.hidden && shown(view),'first offer only');
                    enter({isComposing:true});enter({repeat:true});enter({ctrlKey:true});
                    check(shown(view),'no implicit query');
                    if(CATALOGUE) await click(open);else {enter();await ready();}
                    check(shown('knowledge') && !back.hidden && q('#knowledge-return').hidden,'return belongs to search');
                    if (kind==='catalogue') check(q('#knowledge-topic-copy').hidden && q('#knowledge-topic-label').hidden,
                          'a saved environment cannot be silently replaced by an unbound question');
                    if(CATALOGUE) {
                        const link=new URL(q('#knowledge-library').src);
                        check(new URLSearchParams(link.hash.slice(1)).get('q')===title &&
                              new URLSearchParams(link.hash.slice(1)).get('from')==='connections' &&
                              !link.search && link.origin===location.origin, 'terms in local fragment only');
                    } else {
                        check(q('#knowledge-query').value===title && q('#knowledge-results strong').textContent.includes('заказ клиента'),
                              'fallback search uses entered words');
                    }
                    await click(back);
                    check(shown(view) && field.value===title && document.activeElement===field && !open.hidden,
                          'return to original field without retyping');
                    find('Совпавшая база');check(open.hidden,'a registration takes precedence');
                    await click(tab('knowledge'));check(back.hidden,'no leftover back button outside the shortcut');
                """.replace('CATALOGUE', json.dumps(catalogue))
                with patch.object(discovery, 'default_starter_path', return_value=starter), \
                     patch.object(discovery, 'inspect_ras', side_effect=AssertionError('unexpected network')):
                    server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
                    if catalogue:
                        run_portal_scenario(self, root, server, scenario)
                    else:
                        with patch.object(server.library, 'open', return_value={}):
                            run_portal_scenario(self, root, server, scenario)
                self.assertEqual(profile_catalogue.listing(state), before)

    def test_pasted_unlisted_address_needs_no_retyping_and_never_replaces_a_group(self):
        for pasted, expected, keyboard in (
            ('Ref="Training";Srvr="offline-example.invalid";', 'Srvr=offline-example.invalid;Ref=Training', True),
            ('File="C:\\Work\\Sample Directory";', 'C:\\Work\\Sample Directory', False),
        ):
            with self.subTest(pasted=pasted), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / 'state'
                starter = root / 'single.v8i'
                starter.write_text('[Целевая]\nConnect=Srvr="dev.invalid";Ref="orders";\n'
                                   '[Вторая]\nConnect=Srvr="second.invalid";Ref="items";', encoding='utf-8-sig')
                scenario = r"""
                    const filter=q('#first-filter'), hint=q('#first-address-hint'), add=q('#first-manual');
                    function find(value) {
                        filter.focus(); filter.value=value; filter.dispatchEvent(new Event('input',{bubbles:true}));
                    }
                    function key(key,extra={}) {
                        filter.dispatchEvent(new KeyboardEvent('keydown',{key,bubbles:true,cancelable:true,...extra}));
                    }
                    for(const value of ['random text','Srvr=dev.invalid','Ref=orders','File=relative',
                                        'Srvr=dev.invalid;Ref=missing;Pwd=test','Srvr=dev.invalid;Ref=x;Ref=y']) {
                        find(value); key('Enter'); await ready();
                        check(shown('welcome') && q('#manual-short').hidden && !add.classList.contains('primary'),
                              'unverified input cannot be saved from search');
                    }
                    check(!hint.innerText.includes('Pwd'), 'no echo');
                    find('Srvr=dev.invalid:1541;Ref=orders;');
                    check(hint.hidden && !add.classList.contains('primary'), 'existing registration wins');
                    find(PASTED);
                    check(!hint.hidden && add.classList.contains('primary') && shown('welcome'), 'preview only');
                    await click(q('#first-group-toggle'));key('Enter');
                    check(hint.hidden && !add.classList.contains('primary') && shown('welcome'), 'group protected');
                    await click(q('#first-group-toggle'));
                    find('missing');check(hint.hidden && !add.classList.contains('primary'),'previous choice cleared');
                    find(PASTED);key('Enter',{isComposing:true});key('Enter',{repeat:true});key('Enter',{ctrlKey:true});
                    check(shown('welcome') && q('#manual-short').hidden && filter.value===PASTED, 'still reviewing');
                    key('ArrowDown');check(document.activeElement===add && shown('welcome'),'focus without commit');
                    if (KEYBOARD) { filter.focus();key('Enter');await ready(); } else await click(add);
                    check(shown(KEYBOARD ? 'sources' : 'first-card'), 'address opens settings');
                """.replace('PASTED', json.dumps(pasted)).replace('KEYBOARD', json.dumps(keyboard))
                with patch.object(discovery, 'default_starter_path', return_value=starter), \
                     patch.object(discovery, 'inspect_ras', side_effect=AssertionError('unexpected network')):
                    run_portal_scenario(self, root, gui.create_server(state, first_starter=True,
                                                                      discover_starter_on_open=True,
                                                                      desktop=keyboard), scenario)
                saved = profiles.load_profile(state)
                self.assertEqual([base['connection'] for base in effective_profile(saved)['bases']], [expected])
                self.assertFalse(saved['bases'][0].get('registrations'))

    def test_keyboard_opens_only_the_exact_server_and_ref_selected_by_the_employee(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            starter = root / 'synthetic.v8i'
            starter.write_text('[Целевая]\nConnect=Srvr="dev.invalid";Ref="orders";\n'
                               '[Другая копия]\nConnect=Srvr="dev.invalid";Ref="orders_archive";\n'
                               '[Другой сервер]\nConnect=Srvr="other.invalid";Ref="orders";', encoding='utf-8-sig')
            state = root / 'state'
            scenario = r"""
                const field=q('#first-filter'), results=q('#first-candidates');
                function find(text) {
                    field.focus(); field.value=text; field.dispatchEvent(new Event('input',{bubbles:true}));
                }
                function key(name, extras={}) {
                    field.dispatchEvent(new KeyboardEvent('keydown',{key:name,bubbles:true,cancelable:true,...extras}));
                }
                find('orders'); key('Enter');
                check(shown('welcome') && results.children.length===3 && results.contains(document.activeElement),
                      'several matches only move focus');
                find('Ref="orders"; Srvr="DEV.invalid:1541";');
                check(results.children.length===1 && results.textContent.includes('Целевая'), 'exact server and ref');
                key('Enter',{isComposing:true}); key('Enter',{ctrlKey:true});
                check(shown('welcome'), 'composing and modifier keys keep the field active');
                key('ArrowDown');
                check(results.contains(document.activeElement) && shown('welcome'), 'down enters the list without saving');
                field.focus(); key('Enter'); await ready();
                check(shown('first-card'), 'one deliberate key saves and opens the unique registration');
            """
            with patch.object(discovery, 'default_starter_path', return_value=starter), \
                 patch.object(discovery, 'inspect_ras', side_effect=AssertionError('unexpected network')):
                run_portal_scenario(self, root, gui.create_server(state, first_starter=True, discover_starter_on_open=True), scenario)
            self.assertEqual([base['name'] for base in profiles.load_profile(state)['bases']], ['Целевая'])

    def test_staff_can_pick_and_read_a_starter_directly_from_the_empty_welcome_page(self):
        from src.techexpert import windows_path_picker

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            starter = root / 'chosen.v8i'
            starter.write_text('[Chosen]\nConnect=Srvr="example.invalid";Ref="staff";', encoding='utf-8-sig')
            choices = [{'status':'cancelled'}, {'status':'selected', 'path':str(starter)}]
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'), \
                 patch.object(windows_path_picker, 'choose', side_effect=choices) as choose:
                server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
                server.path_picker_enabled = True
                run_portal_scenario(self, root, server, r"""
                    const pick = q('#first-select-file');
                    check(!pick.hidden, 'an unavailable standard starter offers a recovery');
                    await click(pick);
                    check(shown('welcome') && q('#first-status').textContent.includes('отмен'), 'cancel stays on welcome');
                    await click(pick);
                    check(shown('bases') && q('#starter-panel').open, 'chosen starter opens in the selector');
                    check(!q('#starter-results').hidden && q('#starter-candidates strong').textContent === 'Chosen',
                          'the explicit pick and read action displays the file immediately');
                    check(document.activeElement === q('#starter-filter') && q('#base-count').textContent === 'Выбрано 0',
                          'ready to search without selecting an infobase');
                """)
            self.assertEqual([call.args[0] for call in choose.call_args_list], ['starter','starter'])
            self.assertIsNone(profiles.load_profile(state))
