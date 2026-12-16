"""Exercise the two employee forms for pasting a 1C connection string."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from portal_browser import run_portal_scenario
from src.techexpert import discovery, gui, profiles
from src.techexpert.profile_resources import effective_profile


QUICK = r"""
    check(shown('welcome'), 'initial setup');
    await click(q('#first-manual'));
    q('#manual-short-mode').value = 'file';
    q('#manual-short-address').value = 'Srvr="example.invalid:1541";Ref="staff-demo";';
    await click(q('#manual-short button[type="submit"]'));
    check(q('#manual-short-status').textContent.includes('Тип базы расходится'), 'mismatch is explained');
    check(q('#manual-short-address').value.includes('staff-demo'), 'mismatch preserves input');
    q('#manual-short-mode').value = 'unknown';
    await click(q('#manual-short button[type="submit"]'));
    check(shown('first-card'), 'short form opens the saved base');
"""

ADVANCED = r"""
    await click(q('#first-advanced'));
    check(shown('bases'), 'open multi-base editor');
    q('#add-base').closest('details').open = true;
    q('#manual-name').value = 'Test file base';
    q('#manual-connection').value = 'File="C:\\Local Test\\Base";';
    await click(q('#add-base'));
    check(q('#manual-status').textContent.includes('Test file base'), 'base added to the draft');
    check(q('#manual-connection').value === '', 'successful addition clears the editor');
    await click(q('[data-step="review"]'));
    await click(q('#save-profile'));
    check(q('#close-helper').textContent==='Вернуться в чат' && q('#review-sub').textContent.includes('чат'),
          'the chat wizard still returns to the conversation');
"""


class PortalManualConnectionTest(unittest.TestCase):
    def run_form(self, script):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            server = gui.create_server(state, first_starter=True)
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'), \
                 patch.object(discovery, 'inspect_ras', side_effect=AssertionError('manual form contacted RAS')):
                run_portal_scenario(self, root, server, script)
            return effective_profile(profiles.load_profile(state))['bases'][0]

    def test_return_from_agent_updates_saved_card_and_protects_local_edit(self):
        from src.techexpert import profile_catalogue, profile_setup

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            server = gui.create_server(state, first_starter=True)
            list_saved = profile_catalogue.listing
            changes = iter(('C:/captured-first', 'C:/captured-latest'))

            def listing_with_agent_change(state_dir, *, for_portal=False):
                if profiles.load_profile(state_dir):
                    path = next(changes, None)
                    if path:
                        opened = profile_setup.inspect(state_dir)
                        view = opened['editor']['view']
                        view['sources'] = [dict(id='tj-saved', type='tj', path=path, host='',
                                                base_ids=[view['bases'][0]['id']], settings={})]
                        plan = profile_setup.preview(state_dir, dict(selection=opened['selection'], edit={'view':view}))
                        profile_setup.apply(state_dir, plan['plan'], expected_sha256=plan['plan_sha256'])
                return list_saved(state_dir, for_portal=for_portal)

            scenario = QUICK + r"""
                async function waitFor(test) {
                  for (let n=0; n<120 && !test(); n++) await new Promise(resolve=>setTimeout(resolve,30));
                  check(test(), 'the expected update was not shown');
                }
                function returnFromChat() {
                  window.dispatchEvent(new Event('blur'));
                  window.dispatchEvent(new Event('focus'));
                }
                const summary = q('#first-source-summary');
                summary.open = true;
                summary.querySelector('summary').focus();
                returnFromChat();
                await waitFor(()=>!q('#first-refresh-status').hidden);
                check(summary.open && document.activeElement===summary.querySelector('summary'), 'keep the expanded section and keyboard position');
                check(q('#first-base-sources dd').textContent.includes('Требует проверки'), 'the saved source is visible without a source check');
                await click(q('#first-edit'));
                const path = q('[data-source-path=tj-saved]');
                check(path.value==='C:/captured-first', 'the editor uses the revision shown in the card');
                path.focus();
                path.value='C:/pending-employee-edit';
                path.dispatchEvent(new Event('input',{bubbles:true}));
                returnFromChat();
                await waitFor(()=>!q('#card-newer').hidden);
                check(q('#card-newer-status').textContent.includes('Ваш ввод') && path.value==='C:/pending-employee-edit' &&
                      document.activeElement===path, 'a concurrent save leaves the employee input and focus intact');
                window.confirm=()=>{throw new Error('Unexpected browser dialog while reopening this card');};
                await click(q('#card-open-latest'));
                check(!q('#card-latest-choice').hidden && document.activeElement===q('#card-keep-input'),
                      'put the reversible choice first in the current card');
                await click(q('#card-keep-input'));
                check(path.isConnected && path.value==='C:/pending-employee-edit' && document.activeElement===path,
                      'continuing restores focus and preserves the draft');
                await click(q('#card-open-latest'));
                const realFetch=window.fetch;
                window.fetch=(url,options)=>url==='/api/profile'
                  ? Promise.resolve(new Response(JSON.stringify({error:'Версия временно недоступна'}), {status:409}))
                  : realFetch(url,options);
                await click(q('#card-replace-input'));
                window.fetch=realFetch;
                check(q('#card-newer-status').getAttribute('role')==='alert' && !q('#card-latest-choice').hidden &&
                      path.isConnected && path.value==='C:/pending-employee-edit', 'failed read retains input and retry');
                await click(q('#card-replace-input'));
                check(q('[data-source-path=tj-saved]').value==='C:/captured-latest' && q('#card-save').disabled &&
                      q('#card-newer').hidden, 'confirmed retry loads the exact revision');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'), \
                 patch.object(discovery, 'inspect_ras', side_effect=AssertionError('a return contacted RAS')), \
                 patch.object(profile_catalogue, 'listing', side_effect=listing_with_agent_change):
                run_portal_scenario(self, root, server, scenario)
            saved = profiles.load_profile(state)
            self.assertEqual(saved['revision'], 3)
            self.assertEqual(effective_profile(saved)['sources'][0]['path'], 'C:/captured-latest')

    def test_transfer_one_source_path_only_when_both_editors_changed_independent_settings(self):
        from src.techexpert import profile_catalogue, profile_setup

        for named, overlap in ((False,False),(False,True),(True,False),(True,True)):
            with self.subTest(named=named,overlap=overlap), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / 'state'
                source = dict(id='files', type='source', path='C:/original', host='', base_ids=['sample'],
                              settings=dict(kind='catalog'))
                first = dict(schema_version=1, name='Рабочая', sources=[source],
                             bases=[dict(id='sample', name='Рабочая', mode='file', connection=str(root / 'sample'))])
                connection = None

                def save(view, target):
                    if target is None:
                        return profiles.save_profile(state, view)
                    selection = profile_setup.inspect(state,connection_id=target)['selection']
                    plan = profile_setup.preview(state, dict(selection=selection, edit={'view':view}))
                    return profile_setup.apply(state, plan['plan'],expected_sha256=plan['plan_sha256'])

                list_saved = profile_catalogue.listing
                if named:
                    active = save(dict(schema_version=1,name='Другая',sources=[],bases=[
                        dict(id='unrelated',name='Другая',mode='file',connection=str(root/'other'))]),None)
                    save(first,'new')
                    reference = list_saved(state)['connections'][0]['reference']
                    connection = reference['connection_id']
                    initial_revision = profile_catalogue.resolve(state,reference)['revision']
                else:
                    initial_revision = save(first,None)['revision']

                reads = 0

                def concurrent_change(state_dir, *, for_portal=False):
                    nonlocal reads
                    reads += 1
                    if reads == 2:
                        update = dict(first, name='Общее новое название')
                        if overlap:
                            update['sources'] = [dict(source,path='C:/external')]
                        save(update,connection)
                    return list_saved(state_dir, for_portal=for_portal)

                script = r"""
                    const open=[...q('#catalogue-list').querySelectorAll('button.catalogue-title')].find(x=>x.textContent.includes('Рабочая'));
                    await click(open);
                    await click(q('#source-status-nav [data-source-pane=files]'));
                    const path=q('[data-source-path=files]');
                    path.value='C:/employee';path.dispatchEvent(new Event('input',{bubbles:true}));
                    window.dispatchEvent(new Event('blur'));window.dispatchEvent(new Event('focus'));
                    for (let i=0;i<120 && q('#card-newer').hidden;i++) await new Promise(resolve=>setTimeout(resolve,30));
                    check(!q('#card-carry-input').hidden && path.value==='C:/employee','carry action available for one edited input');
                    await click(q('#card-carry-input'));
                    if (OVERLAP) {
                      check(!q('#card-newer').hidden && q('#card-newer-status').textContent.includes('тоже изменились') &&
                            path.isConnected && path.value==='C:/employee','concurrent change keeps both inputs intact');
                    } else {
                      check(q('#card-newer').hidden && !q('#card-save').disabled && q('[data-source-path=files]').value==='C:/employee' &&
                            q('#card-save-status').textContent.includes('перенесён'), 'latest checked version has an editable draft');
                      await click(q('#card-save'));
                      check(q('#card-save').disabled && q('#card-save-status').textContent.includes('сохранены'), 'explicit save of transferred edit');
                    }
                """.replace('OVERLAP',str(overlap).lower())
                with patch.object(discovery, 'default_starter_path', return_value=root/'missing.v8i'), \
                     patch.object(profile_catalogue, 'listing', side_effect=concurrent_change):
                    run_portal_scenario(self, root, gui.create_server(state, desktop=True), script)
                if named:
                    self.assertEqual(profiles.load_profile(state), active)
                    ref=list_saved(state)['connections'][0]['reference']
                    stored=profile_catalogue.resolve(state,ref)
                else:
                    stored=profiles.load_profile(state)
                self.assertEqual(stored['name'],'Общее новое название')
                self.assertEqual(stored['sources'][0]['path'], 'C:/external' if overlap else 'C:/employee')
                self.assertEqual(stored['revision'],initial_revision + (1 if overlap else 2))

    def test_clean_named_card_opens_new_revision_without_changing_active_profile(self):
        from src.techexpert import profile_catalogue, profile_setup

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            base = dict(id='sample', name='Активная', mode='file', connection=str(root / 'active'))
            active = profiles.save_profile(state, dict(schema_version=1, name='Активная', bases=[base], sources=[]))
            member = dict(id='named', name='Отдельная', mode='file', connection=str(root / 'named'))
            source = dict(id='named-log', type='tj', path='C:/saved-first', host='', base_ids=['named'], settings={})
            first = dict(schema_version=1, name='Отдельная', bases=[member], sources=[source])

            def set_named(connection_id, view):
                selection = profile_setup.inspect(state, connection_id=connection_id)['selection']
                plan = profile_setup.preview(state, dict(selection=selection, edit={'view':view}))
                profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])

            set_named('new', first)
            list_saved = profile_catalogue.listing
            connection = list_saved(state)['connections'][0]['reference']['connection_id']
            reads = 0

            def listing_with_second_revision(state_dir, *, for_portal=False):
                nonlocal reads
                reads += 1
                if reads == 2:
                    set_named(connection, {**first, 'sources':[{**source, 'path':'C:/saved-latest'}]})
                return list_saved(state_dir, for_portal=for_portal)

            scenario = r"""
                const open = [...q('#catalogue-list').querySelectorAll('button.catalogue-title')]
                  .find(button=>button.textContent.includes('Отдельная'));
                await click(open);
                check(q('[data-source-path=named-log]').value==='C:/saved-first', 'initial named revision');
                window.confirm=()=>{throw new Error('Unchanged settings prompted for discard');};
                window.dispatchEvent(new Event('blur'));
                window.dispatchEvent(new Event('focus'));
                for (let n=0; n<120 && q('#card-newer').hidden; n++) await new Promise(resolve=>setTimeout(resolve,30));
                check(!q('#card-newer').hidden, 'the newer named version is offered');
                await click(q('#card-open-latest'));
                check(q('[data-source-path=named-log]').value==='C:/saved-latest' && q('#card-newer').hidden &&
                      q('#card-save').disabled, 'one action opens the saved named revision');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'), \
                 patch.object(profile_catalogue, 'listing', side_effect=listing_with_second_revision):
                run_portal_scenario(self, root, gui.create_server(state), scenario)
            self.assertEqual(profiles.load_profile(state), active)

    def test_return_to_catalogue_keeps_filter_and_opens_latest_revision(self):
        from src.techexpert import profile_catalogue, profile_setup

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            base = dict(id='sample', name='Проверка', mode='server', connection='Srvr=example.invalid;Ref=sample')
            profiles.save_profile(state, dict(schema_version=1, name='Проверка', bases=[base], sources=[]))
            server = gui.create_server(state, desktop=True)
            list_saved = profile_catalogue.listing
            reads = 0

            def listing_after_edit(state_dir, *, for_portal=False):
                nonlocal reads
                reads += 1
                if reads == 2:
                    opened = profile_setup.inspect(state_dir)
                    view = opened['editor']['view']
                    view['sources'].append(dict(id='tj-list', type='tj', path='C:/captured', host='', base_ids=['sample'], settings={}))
                    plan = profile_setup.preview(state_dir, dict(selection=opened['selection'], edit={'view':view}))
                    profile_setup.apply(state_dir, plan['plan'], expected_sha256=plan['plan_sha256'])
                return list_saved(state_dir, for_portal=for_portal)

            scenario = r"""
                const filter = q('#catalogue-filter');
                filter.value='пров';
                filter.dispatchEvent(new Event('input',{bubbles:true}));
                const remove = q('#catalogue-list .removal-toggle');
                await click(remove);
                const fetchOriginal = window.fetch.bind(window);
                let readNewList = false;
                window.fetch = async (...args) => {
                  const response = await fetchOriginal(...args);
                  if (args[0] === '/api/profile-catalogue') {
                    await response.clone().json();
                    readNewList = true;
                  }
                  return response;
                };
                window.dispatchEvent(new Event('blur'));
                window.dispatchEvent(new Event('focus'));
                for (let n=0; n<120 && !readNewList; n++) await new Promise(resolve=>setTimeout(resolve,30));
                check(readNewList && !q('#catalogue-list .catalogue-removal').hidden &&
                      !q('#catalogue-list').textContent.includes('Технологический журнал'),
                      'the list stays in place during an explicit removal decision');
                await click(remove);
                check(q('#catalogue-list .catalogue-removal').hidden, 'the removal has been cancelled');
                filter.focus();
                window.dispatchEvent(new Event('blur'));
                window.dispatchEvent(new Event('focus'));
                for (let n=0; n<120 && !q('#catalogue-list').textContent.includes('Технологический журнал'); n++)
                  await new Promise(resolve=>setTimeout(resolve,30));
                check(q('#catalogue-list').textContent.includes('Технологический журнал') && filter.value==='пров' &&
                      document.activeElement===filter, 'the current list keeps the search and its keyboard focus');
                await click(q('#catalogue-list .catalogue-title'));
                check(q('[data-source-path=tj-list]').value==='C:/captured' && q('#card-save').disabled,
                      'the list opens the latest revision without a browser reload');
            """
            with patch.object(profile_catalogue, 'listing', side_effect=listing_after_edit):
                run_portal_scenario(self, root, server, scenario)
            self.assertEqual(profiles.load_profile(state)['revision'], 2)

    def test_desktop_without_catalogue_keeps_the_existing_completion(self):
        from src.techexpert import profile_catalogue

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            server = gui.create_server(state, first_starter=True, desktop=True)
            with patch.object(profile_catalogue, 'listing', side_effect=ValueError('Catalogue unavailable')):
                run_portal_scenario(self, root, server, ADVANCED)
            self.assertEqual(profiles.load_profile(state)['revision'], 1)

    def test_desktop_save_returns_to_current_catalogue_and_allows_another_edit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
            scenario = r"""
                window.close = () => { throw new Error('desktop must remain open'); };
                window.confirm = () => { throw new Error('saved edits must not need discarding'); };
                const input = q('#manual-short-address');
                input.value = 'Srvr="demo.invalid:1541";Ref="staff-demo";';
                input.dispatchEvent(new Event('input',{bubbles:true}));
                await click(q('#manual-short button[type=submit]'));
                check(shown('sources'), 'the manually added server opens in its card');
                for (const name of ['Учебная бухгалтерия', 'Бухгалтерия для проверки']) {
                    await click(q('#card-edit-base'));
                    const field = q('#base-list details[data-edit-base] input');
                    field.value = name;
                    field.dispatchEvent(new Event('input',{bubbles:true}));
                    await click(q('[data-step=review]'));
                    check(shown('review') && !q('#save-profile').hidden, 'the current edit can be saved');
                    await click(q('#save-profile'));
                    const done = q('#close-helper');
                    check(!done.hidden && done.textContent==='Мои базы' &&
                          !q('#review-sub').textContent.includes('чат'), 'desktop completion stays in the portal');
                    if (name === 'Учебная бухгалтерия') {
                        const request = window.fetch;
                        window.fetch = (url, options) => url === '/api/profile-catalogue'
                            ? Promise.resolve(new Response(JSON.stringify({error:'Список временно недоступен'}), {status:503}))
                            : request(url, options);
                        await click(done);
                        window.fetch = request;
                        check(shown('review') && !done.hidden && q('#save-profile').hidden &&
                              q('#save-status').getAttribute('role')==='alert', 'retry only the failed list reload');
                    }
                    await click(done);
                    const row = q('#catalogue-list li');
                    check(shown('catalogue') && row && !row.hidden && row.innerText.includes(name),
                          'the refreshed list includes the updated name');
                    await click(row.querySelector('button.catalogue-title'));
                    check(shown('sources') && q('#sources-heading').textContent.includes(name) &&
                          q('#card-save').disabled, 'reopen a clean, current copy of the saved base');
                }
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'), \
                 patch.object(discovery, 'inspect_ras', side_effect=AssertionError('editing contacted RAS')):
                run_portal_scenario(self, root, server, scenario)
            profile = profiles.load_profile(state)
            self.assertEqual(profile['revision'], 3)
            self.assertEqual(effective_profile(profile)['bases'][0]['name'], 'Бухгалтерия для проверки')

    def test_empty_desktop_finds_help_and_rejects_credentials_before_any_request(self):
        from src.techexpert import profile_catalogue
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            before = profile_catalogue.listing(state)
            server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, server, r"""
                    const input=q('#manual-short-address'), submit=q('#manual-short button[type=submit]');
                    const back=q('#knowledge-back-search'), form=q('#manual-short');
                    const enter = value => {
                        input.focus(); input.value=value;
                        input.dispatchEvent(new Event('input',{bubbles:true}));
                    };
                    check(q('#welcome-heading').textContent.includes('Что случилось'), 'empty desktop landing');
                    let sent=0;
                    const fetch=window.fetch;
                    window.fetch=(...args)=>{sent++;return fetch(...args);};
                    for(const value of ['Srvr="demo";Ref="orders";Pwd="refused";', 'пароль от сайта',
                                        'https://demo:secret@example.invalid/', 'token=refused']) {
                        enter(value);
                        form.requestSubmit();
                        await ready();
                        check(sent===0 && shown('welcome') && q('#manual-short-status').textContent.includes('парол'),
                              'no requests with credentials');
                    }
                    window.fetch=fetch;
                    for(const topic of ['блокировки', 'долго проводится заказ клиента']) {
                        enter(topic+'.');
                        check(shown('welcome') && submit.textContent.includes('Найти'), 'only offer a search');
                        input.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true}));
                        await ready();
                        const article=q('#knowledge-library').getAttribute('src');
                        const query=article ? new URLSearchParams(new URL(article, location.href).hash.slice(1)).get('q') :
                            q('#knowledge-query').value;
                        check(shown('knowledge') && !back.hidden && query===topic, 'find in one step');
                        const ask = q('#knowledge-topic-copy'), label = q('#knowledge-topic-label');
                        check(!ask.hidden && label.textContent.includes(topic), 'copy the visible question directly');
                        await click(back);
                        check(ask.hidden && !label.textContent && !q('#knowledge-topic-request').value,
                              'back clears the previous question');
                        check(shown('welcome') && document.activeElement===input && input.value===topic+'.', 'return to phrase');
                    }
                    enter('Srvr="example.invalid";Ref="orders";');
                    check(submit.textContent.includes('Добавить') && shown('welcome'), 'preview connection without saving');
                """)
            self.assertEqual(profile_catalogue.listing(state), before)

    def test_copy_topic_from_unconfigured_desktop_is_explicit_and_clears_the_previous_question(self):
        from src.techexpert import profile_catalogue
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            before = profile_catalogue.listing(state)
            server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, server, r"""
                    const input=q('#manual-short-address'), copy=q('#start-topic-copy'), out=q('#start-topic-request');
                    let text='';
                    Object.defineProperty(navigator,'clipboard',{value:{writeText:async value=>{text=value;}}});
                    const enter = value => {
                        input.focus(); input.value=value;
                        input.dispatchEvent(new Event('input',{bubbles:true}));
                    };
                    check(copy.hidden && out.hidden,'no extra action without a complaint');
                    const topic='долго проводится заказ клиента';
                    enter(topic);
                    check(!copy.hidden && !text && out.hidden, 'offer a question without transmitting');
                    await click(copy);
                    check(text.includes(topic) && text.includes(':u:') && out.hidden && !out.value, 'copy for empty workspace');
                    enter('Srvr="example.invalid";Ref="orders";');
                    check(copy.hidden && !out.value && out.hidden, 'connection is never a complaint');
                    enter('пароль от сайта');
                    check(copy.hidden && !out.value, 'no offer for credentials');
                    enter('блокировки');
                    navigator.clipboard.writeText=async()=>{throw new Error('denied');};
                    await click(copy);
                    check(!out.hidden && out.value.includes('блокировки') && !out.value.includes(topic) &&
                         out.selectionStart===0 && out.selectionEnd===out.value.length,'fallback selects the current topic');
                    enter('');
                    check(copy.hidden && out.hidden && !out.value, 'editing clears the previous copy');
                """)
            self.assertEqual(profile_catalogue.listing(state), before)

    def test_missing_starter_offers_address_and_folder_without_opening_a_database(self):
        from src.techexpert import windows_path_picker

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            folder = root / 'Training file'
            measurement = root / 'selected.json'
            responses = [{'status':'selected', 'path':str(measurement)}, {'status':'cancelled'}, {'status':'selected', 'path':str(folder)}]
            server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
            server.path_picker_enabled = True
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'), \
                 patch.object(windows_path_picker, 'choose', side_effect=responses) as choose:
                run_portal_scenario(self, root, server, r"""
                    const address = q('#manual-short-address'), options = q('#manual-short-options');
                    const picker = q('#manual-short [data-pick-path="folder"]');
                    check(!q('#manual-short').hidden && q('#first-manual').hidden && !options.open,
                          'one address field is available on arrival');
                    check(!q('#first-select-file').hidden && !q('#first-no-base').hidden, 'alternative entries remain available');
                    await click(q('#manual-short [data-pick-path="source-file"]'));
                    check(address.value.endsWith('selected.json') && !q('#manual-source-choices').hidden &&
                          q('#manual-source-choices').innerText.includes('APDEX'), 'the selected file shows the same choices as a paste');
                    address.value = 'WS="https://staff.invalid/publication";';
                    address.dispatchEvent(new Event('input',{bubbles:true}));
                    await click(q('#manual-short button[type=submit]'));
                    check(options.open && document.activeElement === q('#manual-short-name') &&
                      address.value.includes('publication'), 'prompt for the missing name while retaining the address');
                    q('#manual-short-mode').value = 'server';
                    await click(picker);
                    check(address.value.includes('publication') && q('#manual-short-mode').value === 'server',
                          'cancelling the folder picker leaves the form intact');
                    await click(picker);
                    check(q('#manual-short-mode').value === 'file' && address.value.endsWith('Training file'),
                          'the selected folder sets the file mode');
                    await click(q('#manual-short button[type=submit]'));
                    check(shown('sources') && q('#sources-heading').textContent.includes('Training file') &&
                          q('#card-save-status').textContent.includes('База сохранена') && q('#empty-sources').hidden,
                          'standalone setup opens the saved base and its source choices directly');
                """)
            self.assertEqual([call.args[0] for call in choose.call_args_list], ['source-file', 'folder', 'folder'])
            base = effective_profile(profiles.load_profile(state))['bases'][0]
            self.assertEqual((base['mode'], base['connection'], base['name']), ('file', str(folder), 'Training file'))

    def test_source_paste_offers_a_configuration_without_registering_a_file_database(self):
        for descriptor in (False, True):
            with self.subTest(descriptor=descriptor), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / 'state'
                source = root / 'Новый проект' / 'src' / 'cf'
                entry = source / 'Configuration.xml' if descriptor else source
                server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
                scenario = r"""
                    const input=q('#manual-short-address'), field=q('#manual-source-choices');
                    function paste(value){input.value=value;input.dispatchEvent(new Event('input',{bubbles:true}));}
                    paste('D:/Configuration.xml');
                    check(!field.hidden && field.innerText.includes('отдельную папку') &&
                          !field.innerText.includes('Исходники 1С'), 'reject implicit drive root');
                    paste('D:/project/src/cf2');
                    check(field.hidden, 'require an exact path component');
                    paste('"'+ENTRY+'"');
                    const first=field.querySelector('button');
                    check(!field.hidden && first.innerText.includes('Исходники 1С'), 'offer a source first');
                    check(field.innerText.includes('Папка файловой базы 1С')===CHOICE, 'only a folder could be a base');
                    paste(ENTRY+'.partial');
                    await click(first);
                    check(field.hidden && shown('welcome'), 'stale choice must not save');
                    paste(ENTRY);
                    await click(field.querySelector('button'));
                    check(shown('sources') && q('#card-save').disabled &&
                          q('#card-save-status').textContent.includes('сохранены'), 'saved without a connection');
                """
                with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                    run_portal_scenario(self, root, server, scenario.replace('ENTRY', json.dumps(str(entry))).replace('CHOICE', json.dumps(not descriptor)))
                view = effective_profile(profiles.load_profile(state))
                self.assertEqual([(b['mode'], b['connection']) for b in view['bases']], [('unknown', '')])
                row, = view['sources']
                self.assertEqual((row['type'], row['path'], row['settings']['kind']), ('source', str(source), 'catalog'))
                self.assertFalse(source.exists())

    def test_known_file_offers_a_source_without_creating_a_file_infobase(self):
        for guided in (False, True):
            with self.subTest(guided=guided), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / 'state'
                source = root / 'future.json'
                server = gui.create_server(state, first_starter=True, discover_starter_on_open=True, desktop=True)
                opening = r"""
                    await click(q('#first-no-base'));
                    check(shown('sources') && q('#sources-heading').textContent==='Какой источник у вас есть?' &&
                          q('#card-save').disabled && getComputedStyle(q('.source-work')).display==='none',
                          'starting with a source has one visible choice and no pending write');
                    await click(q('#source-status-nav [data-source-pane="apdex"]'));
                    const input=q('#card-journal-path');
                    check(document.activeElement===input,'the source choice focuses the JSON path');
                    input.value=PATH;
                    input.dispatchEvent(new Event('input',{bubbles:true}));
                    await click(q('#card-save'));
                """ if guided else r"""
                    const input=q('#manual-short-address'), chooser=q('#manual-source-choices');
                    check(q('#manual-short-address-label').textContent.includes('путь к файлу'), 'file entry is visible at arrival');
                    input.focus();
                    input.value=PATH;
                    input.dispatchEvent(new Event('input',{bubbles:true}));
                    check(!chooser.hidden && document.activeElement===input &&
                          chooser.innerText.includes('Папка файловой базы 1С'), 'input alone offers choices and preserves the caret');
                    input.dispatchEvent(new KeyboardEvent('keydown',{key:'Enter',bubbles:true,cancelable:true}));
                    check(chooser.contains(document.activeElement),'Enter goes to the first offered choice');
                    input.focus();
                    input.value=PATH+'.partial';
                    input.dispatchEvent(new Event('input',{bubbles:true}));
                    check(chooser.hidden, 'an edited suffix removes the prior choices');
                    input.value=PATH;
                    input.dispatchEvent(new Event('input',{bubbles:true}));
                    const apdex=[...chooser.querySelectorAll('button')].find(e=>e.innerText.includes('APDEX'));
                    await click(apdex);
                """
                finish = r"""
                    check(shown('sources') && q('#sources-heading').textContent==='Источники без базы' &&
                          q('#source-list details[data-source-type="apdex"] [data-source-path]').value===PATH &&
                          q('#card-save').disabled && q('#card-save-status').textContent.includes('сохранены'),
                          'the confirmation stays with the saved source');
                    await click(q('#card-to-catalogue'));
                    const row=q('#catalogue-list li'), filter=q('#catalogue-filter');
                    check(row.innerText.includes('Файл замеров APDEX') && row.innerText.includes('Без привязки к базе') &&
                          !row.innerText.includes('тип пока неизвестен'), 'the saved connection identifies its source without a fictitious infobase');
                    filter.value='apdex'; filter.dispatchEvent(new Event('input'));
                    check(!row.hidden, 'search accepts source types');
                    filter.value='несуществующий'; filter.dispatchEvent(new Event('input'));
                    check(row.hidden, 'unrelated names stay out of the results');
                """
                with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                    run_portal_scenario(self, root, server, (opening+finish).replace('PATH', json.dumps(str(source))))
                view = effective_profile(profiles.load_profile(state))
                self.assertEqual([(b['mode'],b['connection']) for b in view['bases']], [('unknown','')])
                self.assertEqual([(s['type'],s['path']) for s in view['sources']], [('apdex',str(source))])
                self.assertFalse(source.exists())

    def test_quick_form_infers_server_from_one_paste(self):
        base = self.run_form(QUICK)
        self.assertEqual((base['mode'], base['connection']), ('server', 'Srvr=example.invalid:1541;Ref=staff-demo'))
        self.assertEqual(base['name'], 'staff-demo')

    def test_advanced_form_infers_file_from_one_paste(self):
        base = self.run_form(ADVANCED)
        self.assertEqual((base['mode'], base['connection']), ('file', r'C:\Local Test\Base'))
        self.assertEqual(base['name'], 'Test file base')
