"""Verify the bases selected for an exchange remain identifiable across filters."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from portal_browser import run_portal_scenario
from src.techexpert import discovery, gui, investigations, profile_catalogue, profile_setup, profiles
from src.techexpert.profile_resources import effective_profile


class PortalExchangeSelectionTests(unittest.TestCase):
    def test_large_group_previews_matching_addresses_and_keeps_actions_together(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            profiles.save_profile(state, dict(schema_version=1, name='Площадки', sources=[], bases=[
                dict(id=f'lab{i}', name='Учебная ERP', mode='server', connection=f'Srvr=lab{i:03}.invalid;Ref=copy')
                for i in range(1, 101)]), expected_revision=0)
            original = profiles.load_profile(state)
            scenario = r"""
                const row = q('#catalogue-list li'), field = q('#catalogue-filter');
                const preview = () => [...row.querySelectorAll('.connection-address')].map(e=>e.textContent);
                const find = value => { field.value=value;field.dispatchEvent(new Event('input',{bubbles:true})); };
                check(preview().length===2 && row.textContent.includes('Баз в группе · 100'), 'compact all members');
                find('lab099.invalid');
                check(preview().length===1 && preview()[0].includes('lab099.invalid'), 'match the actual address');
                const toggle=row.querySelector('.removal-toggle');
                await click(toggle);
                const controls=row.querySelector('.catalogue-removal');
                check(!controls.hidden && controls.textContent.includes('вся группа') &&
                      controls.getBoundingClientRect().bottom-toggle.getBoundingClientRect().top<280, 'actions stay together');
                find('Srvr=lab017.invalid;Ref=copy;');
                check(controls.hidden && preview().length===1 && preview()[0].includes('lab017.invalid'), 'exact address');
                find('Площадки');
                check(preview().length===2 && !row.hidden, 'group name is searchable');
                find('');
                await click(row.querySelector('.catalogue-title'));
                check(q('#first-members-list').children.length===100, 'all members remain available in the card');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario)
            self.assertEqual(profiles.load_profile(state), original)

    def test_select_two_same_name_connections_and_apply_with_filters(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            for host in ('sender.invalid', 'receiver.invalid'):
                view = dict(schema_version=1, name='ERP', sources=[], bases=[
                    dict(id='base', name='ERP', mode='server', connection=f'Srvr={host};Ref=copy')])
                selection = profile_setup.inspect(state, connection_id='new')['selection']
                plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view)))
                profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
            target = investigations.create(state, {'task':'Проверить обмен'})
            other = investigations.create(state, {'task':'Другое обращение'})
            expected = [entry['reference'] for entry in profile_catalogue.listing(state)['connections']]
            scenario = """
                check(shown('catalogue'), 'expected connection catalogue');
                const filter = q('#catalogue-filter'), preview = q('#catalogue-selected-bases');
                for (const host of ['sender.invalid', 'receiver.invalid']) {
                    filter.value = host; filter.dispatchEvent(new Event('input'));
                    const rows = [...q('#catalogue-list').children].filter(row => !row.hidden);
                    check(rows.length === 1 && rows[0].textContent.includes(host), 'filter scope');
                    await click(rows[0].querySelector('input[type=checkbox]'));
                }
                check(!preview.hidden && preview.children.length === 2, 'selected list should be visible before applying');
                check(preview.textContent.includes('sender.invalid / copy') && preview.textContent.includes('receiver.invalid / copy'),
                      'both addresses must be visible while the earlier row is filtered out');
                await click(tab('knowledge')); await click(tab('sources'));
                check(!preview.hidden && preview.children.length === 2, 'tab switch lost one of the selections');
                const receiver = [...q('#catalogue-list').children].find(row => !row.hidden);
                const open = receiver.querySelector('button[aria-label^="Открыть карточку"]');
                await click(open);
                check(shown('sources'), 'open the receiver card');
                await click(q('#card-to-catalogue'));
                check(filter.value === 'receiver.invalid' && !preview.hidden && preview.children.length === 2,
                      'inspecting one card must keep the filter and both exact exchange selections');
                check(document.activeElement.getAttribute('aria-label')?.includes('receiver.invalid'),
                      'return focus to the inspected connection');
                check(document.activeElement.textContent === 'ERP', 'open the card through its displayed name');
                await click(q('#catalogue-use'));
                check(q('#catalogue-use').disabled && preview.hidden, 'completed binding should leave no pending changes');
                check(q('#catalogue-status').textContent.includes('сохранены'), 'save confirmation');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, gui.create_server(state, investigation_id=target['investigation_id']), scenario)
            saved = investigations.load(state, target['investigation_id'])
            self.assertCountEqual([member['reference'] for member in saved['profile_connections']['members']], expected)
            self.assertEqual(investigations.load(state, other['investigation_id']), other)

    def test_catalogue_shows_one_location_per_base_and_keeps_distinct_aliases_searchable(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            view = dict(schema_version=1, name='Контур обмена', sources=[], bases=[
                dict(id='first', name='ERP_COPY', mode='server', connection='Srvr=first.invalid;Ref=erp_copy'),
                dict(id='second', name='Получатель', mode='server', connection='Srvr=second.invalid;Ref=remote'),
                dict(id='third', name='erp', mode='server', connection='Srvr=third.invalid;Ref=erp_new'),
                dict(id='file', name='Archive', mode='file', connection='C:/Samples/Archive')])
            selection = profile_setup.inspect(state, connection_id='new')['selection']
            plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view)))
            profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
            scenario = r"""
                check(shown('catalogue'), 'open the saved list');
                const row = q('#catalogue-list .candidate');
                const addresses = [...row.querySelectorAll('.connection-address')].map(node=>node.textContent);
                check(addresses.length === 4, 'each exchange participant has its own address line');
                check(addresses.includes('first.invalid / erp_copy'), 'matching infobase name is already in its address');
                check(addresses.includes('Получатель · second.invalid / remote'), 'keep the chosen label');
                check(addresses.includes('erp · third.invalid / erp_new'), 'similar names are distinct');
                check(addresses.some(address=>address.replaceAll('\\\\','/') === 'C:/Samples/Archive'), 'show the file path once');
                const filter = q('#catalogue-filter');
                for (const term of ['получатель','erp_copy','second.invalid','archive',
                                    'Srvr="first.invalid";Ref="ERP_COPY";', 'File="C:/Samples/Archive";']) {
                    filter.value=term;
                    filter.dispatchEvent(new Event('input'));
                    check(!row.hidden, 'search accepts the base label and its address');
                }
                filter.value='Srvr="first.invalid";Ref="remote";';
                filter.dispatchEvent(new Event('input'));
                check(row.hidden, 'host and ref must describe the same base in the exchange');
                filter.value=''; filter.dispatchEvent(new Event('input'));
                await click(row.querySelector('.catalogue-title'));
                await click([...q('#first-members-list').querySelectorAll('button')].find(
                    button => button.getAttribute('aria-label').includes('first.invalid')));
                const switcher=q('#card-participants select');
                check(switcher && switcher.options.length===4, 'list every member of this connection');
                switcher.value=[...switcher.options].find(option => option.textContent==='Archive').value;
                switcher.dispatchEvent(new Event('change', {bubbles:true}));
                check(q('#sources-heading').textContent==='Archive' && q('#card-save').disabled &&
                      !q('#source-status-nav [data-source-pane=sql]'), 'switch to a file base without editing or exposing SQL');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario)

    def test_two_participants_switch_in_place_and_save_input_only_for_the_edited_source(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            view = dict(schema_version=1, name='Обмен', bases=[], sources=[])
            for role in ('sender', 'receiver'):
                view['bases'].append(dict(id=role, name='ERP', mode='server', connection=f'Srvr={role}.invalid;Ref=copy'))
                view['sources'].append(dict(id=role+'-apdex', type='apdex', path=f'C:/Pilot/{role}.json',
                                            host='', base_ids=[role], settings={}))
            original = profiles.save_profile(state, view)
            scenario = r"""
                await click(q('#catalogue-list button.catalogue-title'));
                await click([...q('#first-members-list').querySelectorAll('button')].find(
                    button => button.getAttribute('aria-label').includes('sender.invalid')));
                const peer = () => q('#card-participants button');
                const path = () => q('#source-list details:not([hidden]) [data-source-path]');
                check(peer().textContent.includes('receiver.invalid') && path().value.includes('sender'),
                      'disambiguate same-name exchange participants');
                path().value = 'C:/Pilot/sender-edited.json';
                path().dispatchEvent(new Event('input', {bubbles:true}));
                await click(peer());
                check(path().value.includes('receiver.json') && peer().textContent.includes('sender.invalid'),
                      'open the same source type on the second participant');
                check(q('#card-save-status').textContent.includes('несохран') && !q('#card-save').disabled &&
                      document.activeElement === q('#sources-heading'), 'keep the shared draft and heading focus');
                await click(peer());
                check(path().value === 'C:/Pilot/sender-edited.json', 'retain input on its own base');
                await click(q('#card-save'));
                check(q('#card-save').disabled, 'saved the edited profile');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario)
            saved = profiles.load_profile(state)
            self.assertEqual(saved['revision'], original['revision'] + 1)
            paths = {source['id']:source['path'] for source in effective_profile(saved)['sources']}
            self.assertEqual(paths, {'sender-apdex':'C:/Pilot/sender-edited.json','receiver-apdex':'C:/Pilot/receiver.json'})

    def test_return_drops_only_the_connection_archived_during_inspection(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            for name in ('Получатель','Отправитель'):
                view = dict(schema_version=1, name=name, sources=[], bases=[
                    dict(id='base', name=name, mode='file', connection=str(root / name))])
                selection = profile_setup.inspect(state, connection_id='new')['selection']
                plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=view)))
                profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
            target = investigations.create(state, {'task':'Проверить обмен'})
            original = profile_catalogue.listing(state)
            refs = {entry['name']:entry['reference'] for entry in original['connections']}
            inspect = profile_setup.inspect

            def inspect_while_another_employee_archives(*args, **kwargs):
                result = inspect(*args, **kwargs)
                if kwargs.get('connection_id') == refs['Получатель']['connection_id']:
                    profile_catalogue.archive(state, refs['Отправитель'], expected_revision=original['catalogue_revision'])
                return result

            scenario = r"""
                const rows = [...q('#catalogue-list').children];
                for (const row of rows) await click(row.querySelector('input'));
                const receiver = rows.find(row => row.textContent.includes('Получатель'));
                await click(receiver.querySelector('button[aria-label^="Открыть карточку"]'));
                await click(q('#card-to-catalogue'));
                const remaining = q('#catalogue-list').children;
                check(remaining.length === 1 && remaining[0].querySelector('input').checked, 'keep the unchanged choice');
                check(q('#catalogue-selected').textContent === 'Выбрано 1', 'drop the archived pending choice');
                check(q('#catalogue-status').textContent.includes('изменилось или убрано'), 'explain the catalogue change');
                await click(q('#catalogue-use'));
                check(q('#catalogue-status').textContent.includes('сохранены'), 'save only the visible confirmed choice');
            """
            with patch.object(profile_setup, 'inspect', side_effect=inspect_while_another_employee_archives), \
                 patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'):
                run_portal_scenario(self, root, gui.create_server(state, investigation_id=target['investigation_id']), scenario)
            saved = investigations.load(state, target['investigation_id'])
            self.assertEqual([member['reference'] for member in saved['profile_connections']['members']], [refs['Получатель']])
