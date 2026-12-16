"""Exercise the employee's source editor in an isolated Chromium profile."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from portal_browser import run_portal_scenario
from src.techexpert import discovery, gui, profile_catalogue, profile_setup


SCENARIO = r"""
    check(shown('catalogue'), 'initial catalogue');
    const open = () => click(q('#catalogue-list button'));
    await open();
    check(shown('sources'), 'open named connection');
    const path = () => q('[data-source-path="logs"]');
    const original = path().value;
    path().closest('details').open = true;
    path().value = original + '-edited';
    path().dispatchEvent(new Event('input', {bubbles:true}));
    let prompts = 0, discard = false;
    window.confirm = () => { prompts++; return discard; };
    for (const section of ['knowledge', 'observation']) {
      await click(tab(section));
      check(shown(section), 'open ' + section);
      await click(tab('sources'));
      check(shown('sources') && path().value === original + '-edited'
          && path().closest('details').open, 'restore source editor from ' + section);
    }
    check(!prompts, 'section change prompted');
    await click(q('#card-to-catalogue'));
    check(prompts === 1 && shown('sources') && path().value === original + '-edited', 'cancel discard');
    discard = true;
    await click(tab('sources'));
    check(prompts === 2 && shown('catalogue'), 'explicitly discard');
    await open();
    check(path().value === original, 'reopened old saved path');
    await click(q('#card-to-catalogue'));
    check(prompts === 2 && shown('catalogue'), 'clean exit prompted');
    await click(q('#catalogue-add'));
    await click(q('#welcome-to-catalogue'));
    check(prompts === 2 && shown('catalogue'), 'empty new connection prompted');
    await click(q('#catalogue-add'));
    await click(q('#first-manual'));
    q('#manual-short-name').value = 'New connection';
    discard = false;
    await click(q('#welcome-to-catalogue'));
    check(prompts === 3 && shown('welcome') && q('#manual-short-name').value === 'New connection',
      'unfinished manual connection lost');
    await click(q('#manual-short-close'));
    await click(q('#welcome-to-catalogue'));
    check(prompts === 3 && shown('catalogue'), 'cancelled manual connection prompted');
"""


class PortalNavigationTest(unittest.TestCase):
    def test_model_categories_open_from_catalogue_and_failed_refresh_hides_stale_permissions(self):
        from src.techexpert import context_policy, investigations, profiles

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            base = dict(id='sample', name='Sample', mode='file', connection=str(root / 'base'))
            profile = dict(schema_version=1, name='Synthetic profile', bases=[base], sources=[])
            profiles.save_profile(state, profile, expected_revision=0)
            case = investigations.create(state, dict(task='Synthetic lock waits'))
            key, categories = case['investigation_id'], ['lock_waits', 'jr']
            preview = context_policy.plan(state, key, 1, categories, 8192)
            context_policy.save(state, key, 1, categories, 8192, preview['plan_sha256'])
            before = context_policy.show(state, key, 1)
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, gui.create_server(state), r"""
                    const pane=q('#storage-panel'), list=q('#model-context-categories'), details=q('#storage-settings');
                    const name=q('#model-context-profile'), message=q('#storage-message');
                    check(shown('catalogue') && !pane.open && pane.closest('#catalogue-storage'), 'first screen');
                    const toggled = new Promise(resolve => pane.addEventListener('toggle', resolve, {once:true}));
                    await click(pane.querySelector('summary'));
                    await toggled;
                    await ready();
                    check(pane.open && !details.hidden && name.textContent==='Synthetic profile', 'active profile');
                    check(list.children.length===2 && list.textContent.includes('Ожидания на блокировках') &&
                          list.textContent.includes('Журнал регистрации'), 'only allowed categories');
                    const savedFetch=window.fetch;
                    window.fetch=async()=>{throw new Error('test failure')};
                    await click(q('#storage-refresh'));
                    check(details.hidden && !list.textContent && !name.textContent &&
                          message.getAttribute('role')==='alert' && message.textContent.includes('Обновить сведения'),
                          'the previous view must not remain after a failed refresh');
                    window.fetch=savedFetch;
                    await click(q('#storage-refresh'));
                    check(!details.hidden && list.children.length===2 && message.hidden, 'retry restores view');
                    await click(q('#catalogue-list button'));
                    check(shown('sources') && !pane.open && pane.closest('#setup-utilities'), 'close on context switch');
                    check(document.querySelectorAll('#storage-panel').length===1, 'single storage panel');
                """)
            self.assertEqual(context_policy.show(state, key, 1), before)

    def test_return_to_named_editor_and_explicit_discard(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            base = dict(id='sample', name='Sample', mode='file', connection=str(root / 'base'))
            source = dict(id='logs', type='tj', path=str(root / 'saved'), host='', base_ids=['sample'])
            profile = dict(schema_version=1, name='Sample', bases=[base], sources=[source])
            selection = profile_setup.inspect(state, connection_id='new')['selection']
            plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=profile)))
            profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
            catalogue = profile_catalogue.listing(state)
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, gui.create_server(state), SCENARIO)
            self.assertEqual(profile_catalogue.listing(state), catalogue)

    def test_default_card_only_saves_changes_and_discards_to_the_last_saved_revision(self):
        from src.techexpert import profiles
        from src.techexpert.profile_resources import effective_profile

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            base = dict(id='sample', name='Получатель', mode='file', connection=str(root / 'base'))
            source = dict(id='logs', type='tj', path=str(root / 'saved'), host='', base_ids=['sample'])
            original = profiles.save_profile(state, dict(schema_version=1, name='Получатель', bases=[base], sources=[source]),
                                             expected_revision=0)
            scenario = r"""
                const open = () => click(q('#catalogue-list button.catalogue-title'));
                const path = () => q('[data-source-path="logs"]'), save = q('#card-save');
                function change(value) {
                  path().value = value;
                  path().dispatchEvent(new Event('input',{bubbles:true}));
                }
                await open();
                const original = path().value;
                check(save.disabled, 'fresh default card offers no pointless save');
                await click(save);
                let consent = false, prompts = 0;
                window.confirm = () => { prompts++; return consent; };
                change(original + '-draft');
                check(!save.disabled, 'a real source edit enables saving');
                await click(q('#card-to-catalogue'));
                check(prompts === 1 && shown('sources') && path().value.endsWith('-draft'), 'cancel preserves a default-card edit');
                consent = true;
                await click(q('#card-to-catalogue'));
                await open();
                check(path().value === original && save.disabled, 'discard returns to the saved value');
                change(original + '-kept');
                await click(save);
                check(save.disabled && q('#card-save-status').textContent.includes('сохранены'), 'save confirmation and clean state');
                await click(save);
                change(original + '-discard-again');
                await click(q('#card-to-catalogue'));
                await open();
                check(path().value === original + '-kept' && save.disabled, 'the latest saved revision is the discard baseline');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario)
            saved = profiles.load_profile(state)
            self.assertEqual(saved['revision'], original['revision'] + 1)
            self.assertEqual(effective_profile(saved)['sources'][0]['path'], str(root / 'saved') + '-kept')

    def test_empty_server_card_displays_the_saved_address_and_opens_that_base_for_editing(self):
        from src.techexpert import profiles

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            base = dict(id='sample', name='Интеграция', mode='server', connection='Srvr="sample.invalid:1541";Ref="orders/east"')
            original = profiles.save_profile(state, dict(schema_version=1, name='Интеграция', bases=[base], sources=[]),
                                             expected_revision=0)
            scenario = r"""
                await click(q('#catalogue-list button.catalogue-title'));
                const panel = q('#card-base-overview');
                check(panel && !panel.hidden, 'an empty card displays its saved connection');
                const fields = Object.fromEntries([...panel.querySelectorAll('dl > div')].map(row =>
                  [row.querySelector('dt').textContent, row.querySelector('dd').textContent]));
                check(fields['Сервер 1С'] === 'sample.invalid:1541' && fields['Имя базы на сервере'] === 'orders/east',
                      'show server, port and reference separately without guessing');
                check(q('#card-save').disabled, 'viewing the connection must leave it clean');
                await click(q('#card-edit-base'));
                const detail = q('details[data-edit-base="sample"]');
                check(shown('bases') && detail.open && detail.contains(document.activeElement),
                      'edit lands on this base, including keyboard focus');
                await click(q('#editor-to-catalogue'));
                check(shown('catalogue'), 'can return without saving or testing a connection');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'), \
                 patch.object(discovery, 'inspect_ras', side_effect=AssertionError('viewing a base contacted RAS')):
                run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario)
            self.assertEqual(profiles.load_profile(state), original)

    def test_removing_a_connection_confirms_in_place_and_keeps_the_filtered_list(self):
        from src.techexpert import profiles

        for remove_named in (False, True):
            with self.subTest(named=remove_named), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / 'state'
                for named, name in ((False,'Обмен · отправитель'),(True,'Обмен · получатель')):
                    view = dict(schema_version=1, name=name, sources=[], bases=[
                        dict(id='base', name=name, mode='file', connection=str(root / name))])
                    if named:
                        selection = profile_setup.inspect(state, connection_id='new')['selection']
                        plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view)))
                        profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
                    else:
                        profiles.save_profile(state, view, expected_revision=0)
                title = 'получатель' if remove_named else 'отправитель'
                scenario = r"""
                    const filter = q('#catalogue-filter'), list = q('#catalogue-list');
                    check(list.children.length === 2, 'two connections before removal');
                    filter.value = 'обмен';
                    filter.dispatchEvent(new Event('input'));
                    const row = [...list.children].find(r=>r.querySelector('button.catalogue-title').textContent.includes('__TITLE__'));
                    const remove = row.querySelector('button[aria-label^="Убрать из списка"]');
                    const confirm = row.querySelector('.catalogue-removal button');
                    const prompt = confirm.parentElement;
                    check(prompt.hidden && remove.getAttribute('aria-expanded') === 'false', 'start closed');
                    remove.click(); remove.click();
                    check(list.children.length === 2 && prompt.hidden && remove.textContent === 'Убрать из списка',
                          'a double-click cannot archive or clear a connection');
                    await click(remove);
                    check(!prompt.hidden && prompt.textContent.includes('Сохранённые замеры') &&
                          remove.textContent === 'Отмена' && document.activeElement === remove, 'separate confirmation');
                    check(confirm.getBoundingClientRect().right < remove.getBoundingClientRect().left,
                          'the confirmation cannot scroll under the first click');
                    confirm.focus();
                    confirm.dispatchEvent(new KeyboardEvent('keydown', {key:'Escape', bubbles:true}));
                    check(prompt.hidden && document.activeElement === remove, 'escape cancels in place');
                    await click(remove);
                    filter.dispatchEvent(new Event('input'));
                    confirm.click();
                    check(prompt.hidden && list.children.length === 2, 'filter closes and invalidates confirmation');
                    await click(remove);
                    await click(confirm);
                    check(list.children.length === 1 && filter.value === 'обмен', 'update the same filtered list in place');
                    check(q('#catalogue-status').textContent.includes('убрано') && q('#catalogue-status').textContent.includes('__TITLE__'),
                          'confirm the selected connection was removed');
                    check(document.activeElement === list.querySelector('.catalogue-title'), 'focus the remaining matching item');
                """.replace('__TITLE__', title)
                with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                    run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario)
                listing = profile_catalogue.listing(state)
                self.assertEqual(len(listing['connections']), 0 if remove_named else 1)
                self.assertEqual(listing['active_profile'] is not None, remove_named)

    def test_return_from_a_new_card_reveals_it_after_a_different_catalogue_search(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            base = dict(id='sample', name='Исходное', mode='file', connection=str(root / 'first'))
            selected = profile_setup.inspect(state, connection_id='new')['selection']
            plan = profile_setup.preview(state, dict(selection=selected, edit=dict(view={
                'schema_version':1,'name':'Исходное','bases':[base],'sources':[]})))
            profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
            scenario = r"""
                const filter = q('#catalogue-filter');
                filter.value = 'Исходное'; filter.dispatchEvent(new Event('input'));
                await click(q('#catalogue-add')); await click(q('#first-manual'));
                q('#manual-short-address').value = 'Srvr="sample.invalid";Ref="fresh";';
                await click(q('#manual-short button[type=submit]'));
                check(shown('sources') && q('#sources-heading').textContent.includes('fresh'),
                      'the saved named connection opens its settings');
                await click(q('#card-to-catalogue'));
                const visible = [...q('#catalogue-list').children].filter(row=>!row.hidden);
                check(visible.some(row=>row.querySelector('.catalogue-title').textContent==='fresh'), 'the newly saved card is visible');
                check(document.activeElement.classList.contains('catalogue-title') && document.activeElement.textContent==='fresh',
                      'focus follows the new registration by its exact id');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario)
            self.assertEqual(len(profile_catalogue.listing(state)['connections']), 2)

    def test_retry_after_a_confirmed_removal_only_reads_the_list(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            base = dict(id='sample', name='Временное', mode='file', connection=str(root / 'folder'))
            selection = profile_setup.inspect(state, connection_id='new')['selection']
            plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view={
                'schema_version':1,'name':'Временное','bases':[base],'sources':[]})))
            profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
            scenario = r"""
                const originalFetch = window.fetch.bind(window);
                let writes = 0, interruptRead = true;
                window.fetch = async (route, options) => {
                  if (route === '/api/catalogue-editor' && JSON.parse(options.body).action === 'archive') writes++;
                  if (route === '/api/profile-catalogue' && options.method === 'GET' && writes && interruptRead) {
                    interruptRead = false;
                    throw new Error('test interruption');
                  }
                  return originalFetch(route, options);
                };
                const remove = q('#catalogue-list button[aria-label^="Убрать из списка"]');
                await click(remove); await click(q('#catalogue-list .catalogue-removal button'));
                check(writes === 1 && remove.textContent === 'Обновить список' && q('#catalogue-status').textContent.includes('убрано'),
                      'preserve a successful removal while a refresh fails');
                await click(remove);
                check(writes === 1 && !q('#catalogue-list').children.length, 'retry reads the catalogue without writing again');
                check(q('#catalogue-add').textContent === 'Добавить базу' && document.activeElement === q('#catalogue-add'),
                      'empty catalogue offers a focused first action');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario)
            self.assertEqual(profile_catalogue.listing(state)['connections'], [])
