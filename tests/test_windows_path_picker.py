"""Verify the native picker contract without opening a desktop dialog."""
import base64
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch

from portal_browser import run_portal_scenario
from src.techexpert import discovery, gui, profile_catalogue, profile_setup, windows_path_picker as picker


class WindowsPathPickerTests(unittest.TestCase):
    def setUp(self):
        self.stop = threading.Event()
        self.process = MagicMock()
        self.process.returncode = 0
        self.process.poll.return_value = 0
        self.process.communicate.return_value = (b'', None)
        launcher = patch.object(picker.subprocess, 'Popen', return_value=self.process)
        self.launch = launcher.start()
        self.addCleanup(launcher.stop)
        for override in (patch.object(picker, 'os'), patch.object(picker.subprocess, 'CREATE_NO_WINDOW', 0x08000000, create=True)):
            stub = override.start()
            self.addCleanup(override.stop)
            if stub is picker.os:
                stub.name = 'nt'
                stub.environ = {'SystemRoot': 'C:/Windows'}

    def test_fixed_dialog_returns_only_the_chosen_path_or_cancel(self):
        for kind, path in (('folder', r'C:\Адрес\ERP'), ('starter', r'\\server\share\list.V8I'),
                           ('measurements', r'C:\Замеры\result.json'), ('sqlcmd', r'C:\Tools\SqlCmd.EXE'),
                           ('jr-lgd', r'C:\Журнал\1Cv8.LGD'), ('tj-file', r'C:\ТЖ\26112608.LOG'),
                           ('tj-file', r'C:\ТЖ\snapshot.txt'), ('source-file', r'C:\ТЖ\snapshot.TXT'),
                           ('source-file', r'C:\Копия\1Cv8Log\1Cv8.LGF'),
                           ('source-file', r'C:\Копия\1Cv8Log\20261125000000.lgp'),
                           ('source-file', r'C:\Замеры\result.JSON'), ('export-parent', r'C:\Выгрузки'),
                           ('export-tool', r'C:\Tools\IbCmd.EXE'), ('export-tool', r'C:\Tools\1cv8.exe')):
            with self.subTest(kind=kind):
                self.process.communicate.return_value = (path.encode('utf-8'), None)
                self.assertEqual(picker.choose(kind, self.stop), {'status': 'selected', 'path': path})
                command, = self.launch.call_args.args
                script = base64.b64decode(command[-1]).decode('utf-16-le')
                self.assertIn('-STA', command)
                self.assertNotIn(path, script)
                self.assertIn("$kind = '" + kind + "'", script)
        self.process.communicate.return_value = (b'', None)
        self.assertEqual(picker.choose('folder', self.stop), {'status': 'cancelled'})
        self.process.communicate.return_value = (b'C:\\private\\document.txt', None)
        with self.assertRaisesRegex(ValueError, 'подходящий путь'):
            picker.choose('starter', self.stop)
        self.process.communicate.return_value = (rb'C:\Tools\other.exe', None)
        for kind in ('sqlcmd', 'export-tool'):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'подходящий путь'):
                picker.choose(kind, self.stop)
        self.process.communicate.return_value = (rb'\\server\share', None)
        with self.assertRaisesRegex(ValueError, 'локальный путь'):
            picker.choose('export-parent', self.stop)

    def test_journal_dialogs_reject_a_different_file_type(self):
        self.process.communicate.return_value = (rb'C:\Other\data.csv', None)
        for kind in ('tj-file', 'jr-lgd', 'source-file'):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, 'подходящий путь'):
                picker.choose(kind, self.stop)

    def test_unavailable_stopped_and_unrecognized_requests(self):
        with self.assertRaisesRegex(ValueError, 'Выберите'):
            picker.choose('freeform', self.stop)
        self.stop.set()
        with self.assertRaisesRegex(ValueError, 'завершён'):
            picker.choose('folder', self.stop)
        self.stop.clear()
        picker.os.name = 'posix'
        with self.assertRaisesRegex(ValueError, 'вручную'):
            picker.choose('folder', self.stop)
        self.launch.assert_not_called()
        picker.os.name = 'nt'
        self.process.returncode = 2
        with self.assertRaisesRegex(ValueError, 'вручную'):
            picker.choose('folder', self.stop)
        self.launch.side_effect = OSError
        with self.assertRaisesRegex(ValueError, 'вручную'):
            picker.choose('folder', self.stop)

    def test_deadline_kills_only_the_open_dialog_process(self):
        self.process.poll.return_value = None
        self.process.communicate.side_effect = [picker.subprocess.TimeoutExpired('dialog', .5), (b'', None)]
        with patch.object(picker.time, 'monotonic', side_effect=[0, 0, picker.TIMEOUT]):
            with self.assertRaisesRegex(ValueError, 'Время выбора истекло'):
                picker.choose('folder', self.stop)
        self.process.kill.assert_called_once()


class PathPickerBrowserTests(unittest.TestCase):
    def test_sqlcmd_paths_do_not_launch_a_client_or_include_unselected_names(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory).resolve()
            executable = folder / ('sqlcmd.exe' if os.name == 'nt' else 'sqlcmd')
            executable.write_bytes(b'local candidate')
            executable.chmod(0o700)
            with patch.object(os, 'get_exec_path', return_value=['relative', str(folder), str(folder)]), \
                 patch.dict(os.environ, {'ProgramFiles': '', 'ProgramFiles(x86)': '', 'ProgramW6432': ''}), \
                 patch('subprocess.Popen', side_effect=AssertionError('discovery cannot execute a file')):
                self.assertEqual(discovery.sqlcmd_paths(), [str(executable)])

    @unittest.skipUnless(os.name == 'nt', 'Windows platform directories')
    def test_rac_discovers_fixed_local_installations_and_only_resolves_on_execution(self):
        from src.techexpert import rac

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            bins = []
            for version in ('8.3.27.199','8.3.27.2074','unknown'):
                target = folder / '1cv8' / version / 'bin' / 'rac.exe'
                target.parent.mkdir(parents=True)
                target.write_bytes(b'local candidate')
                bins.append(str(target))
            with patch.dict(os.environ, {'ProgramFiles':str(folder), 'ProgramFiles(x86)':'', 'ProgramW6432':str(folder)}), \
                 patch.object(os, 'get_exec_path', return_value=['relative']), \
                 patch('subprocess.Popen', side_effect=AssertionError('discovery cannot launch programs')):
                self.assertEqual(discovery.rac_paths(), [bins[1], bins[0]])
                with patch.object(discovery, 'rac_paths', wraps=discovery.rac_paths) as paths, \
                     patch.object(rac, 'run_bounded', side_effect=[(0,b'8.3.27.2074',b''),(0,b'',b'')]) as run:
                    client = rac.RacClient('example.invalid:1545')
                    client.command('clusters')
                    paths.assert_not_called()
                    client.execute('clusters')
                    self.assertEqual(client.scope['client_executable'], bins[1])
                    self.assertTrue(all(call.args[0][0] == bins[1] for call in run.call_args_list))
                    self.assertEqual(rac.RacClient('example.invalid:1545', executable=bins[0]).command('clusters')[0], bins[0])
                    self.assertEqual(rac.RacClient('example.invalid:1545', docker_container='synthetic').command('clusters')[0], 'docker')
                    paths.assert_called_once()

    def test_gui_selects_a_local_rac_without_connecting_to_a_cluster(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            paths = ['C:/platform/8.3.27.2074/bin/rac.exe','C:/platform/8.3.27.1688/bin/rac.exe']
            scenario = r"""
                await click(q('#first-ras'));
                const box=q('#ras-client-choice'), field=q('#rac-executable');
                field.closest('details').open=true;
                await click([...box.querySelectorAll('button')].find(x=>x.textContent.includes('Найти RAC')));
                const select=box.querySelector('select');
                check(select.options.length===3 && document.activeElement===select, 'discovered paths offered with focus');
                select.selectedIndex=2; select.dispatchEvent(new Event('change'));
                check(field.value.endsWith('8.3.27.1688/bin/rac.exe'), 'employee can choose an alternative installation');
            """
            with patch.object(discovery, 'default_starter_path', return_value=root/'missing.v8i'), \
                 patch.object(discovery, 'rac_paths', return_value=paths), \
                 patch.object(discovery, 'inspect_ras', side_effect=AssertionError('local selection contacted a cluster')):
                run_portal_scenario(self, root, gui.create_server(root/'state', desktop=True), scenario)

    def test_unsupported_sqlcmd_can_be_selected_inline_without_another_source_check(self):
        self._sqlcmd_recovery('unsupported_client_profile')

    def test_missing_sqlcmd_offers_a_client_instead_of_reporting_server_rights(self):
        self._sqlcmd_recovery('sqlcmd_not_found')

    def _sqlcmd_recovery(self, reason):
        from src.techexpert import setup_profile

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            base = dict(id='sample', name='Sample', mode='server', connection='Srvr=lab.invalid;Ref=training')
            source = dict(id='sqltest', type='sql', path='', host='sql.invalid', base_ids=['sample'],
                          settings=dict(engine='sqlserver', port=1433, databases={'sample':'training'}))
            selection = profile_setup.inspect(state, connection_id='new')['selection']
            plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=dict(
                schema_version=1, name='Sample', bases=[base], sources=[source]))))
            profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
            catalogue = profile_catalogue.listing(state)
            server = gui.create_server(state, desktop=True)
            server.path_picker_enabled = True
            options = ['C:/Tools/old/sqlcmd.exe', 'C:/Tools/new/sqlcmd.exe']
            scenario = r"""
                await click(q('#catalogue-list button.catalogue-title'));
                await click(q('#source-status-nav [data-source-pane=sqltest]'));
                const section=q('[data-source-id=sqltest]');
                const recovery=section.querySelector('[data-change-sqlcmd]');
                check(recovery.hidden,'no recovery before the first check');
                await click(section.querySelector('[data-check-source]'));
                check(!recovery.hidden && section.querySelector('[data-source-check-status]').textContent.includes('SQLCMD'),
                      'the specific recovery is next to the failed check');
                if (MISSING) {
                    check(recovery.textContent.includes('Найти SQLCMD') &&
                          section.querySelector('[data-source-check-status]').textContent.includes('Запрос к серверу не отправлялся'),
                          'missing local tool does not diagnose the server');
                }
                await click(recovery);
                const find=section.querySelector('[data-find-sqlcmd]');
                const select=document.getElementById(find.getAttribute('aria-controls'));
                const input=section.querySelector('input[placeholder=sqlcmd]');
                check(select.options.length===3 && document.activeElement===select && !input.value,
                      'the employee chooses among paths before a draft changes');
                select.value='C:/Tools/new/sqlcmd.exe';
                select.dispatchEvent(new Event('change',{bubbles:true}));
                check(input.value===select.value && document.activeElement===input && recovery.hidden,'use the new local draft');
                await click(section.querySelector('[data-pick-path=sqlcmd]'));
                check(input.value==='C:/Tools/new/sqlcmd.exe','cancelling the Windows dialog preserves the choice');
            """
            scenario = scenario.replace('MISSING', 'true' if reason == 'sqlcmd_not_found' else 'false')
            with patch.object(discovery, 'sqlcmd_paths', return_value=options) as find, \
                 patch.object(picker, 'choose', return_value={'status':'cancelled'}) as choose, \
                 patch.object(setup_profile, 'check_source', return_value={'status':'unavailable','reason':reason}) as probe:
                run_portal_scenario(self, root, server, scenario)
                find.assert_called_once_with()
                self.assertEqual(choose.call_args.args[0], 'sqlcmd')
                probe.assert_called_once()
            self.assertEqual(profile_catalogue.listing(state), catalogue)

    def test_employee_selects_one_journal_file_for_the_displayed_base(self):
        from src.techexpert import profiles
        from src.techexpert.profile_resources import effective_profile

        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            base = dict(id='sample', name='Test', mode='server', connection='Srvr=example.invalid;Ref=sample')
            profiles.save_profile(state, dict(schema_version=1, name='Test', bases=[base], sources=[]))
            server = gui.create_server(state, desktop=True)
            server.path_picker_enabled = True
            files = [root / '26112608.log', root / '1Cv8.lgd']
            results = [{'status':'cancelled'}, *({'status':'selected', 'path':str(path)} for path in files)]
            with patch.object(picker, 'choose', side_effect=results) as choose:
                run_portal_scenario(self, root, server, r"""
                    await click(q('#catalogue-list button.catalogue-title'));
                    const pane = kind => {
                      const source = q('#source-list > [data-source-type="'+kind+'"]');
                      const target = source?.dataset.sourceId || kind;
                      return click(q('#source-status-nav [data-source-pane="'+target+'"]'));
                    };
                    const button = q('#card-new-journal-file');
                    await pane('tj');
                    await click(button);
                    check(!button.hidden && !q('#source-list details') && q('#card-save').disabled, 'cancel leaves no draft');
                    await click(button);
                    let visible = q('#source-list > [data-source-id]:not([hidden])');
                    check(visible.querySelector('[data-source-path]').value.endsWith('26112608.log') &&
                          visible.querySelector('[data-pick-path=tj-file]'), 'native TJ file can be replaced in the same card');
                    await pane('jr');
                    check(!button.hidden && button.textContent.includes('LGD'), 'registration log offers its own format');
                    await click(button);
                    visible = q('#source-list > [data-source-id]:not([hidden])');
                    check(visible.querySelector('[data-source-path]').value.endsWith('1Cv8.lgd') &&
                          visible.querySelector('[data-pick-path=jr-lgd]'), 'standalone LGD file in the correct card');
                    await pane('tj');
                    await pane('jr');
                    visible = q('#source-list > [data-source-id]:not([hidden])');
                    check(document.activeElement === visible.querySelector(':scope > summary'),
                          'switching past a hidden journal focuses the visible source');
                    await click(q('#card-save'));
                """)
            self.assertEqual([call.args[0] for call in choose.call_args_list], ['tj-file','tj-file','jr-lgd'])
            view = effective_profile(profiles.load_profile(state))
            self.assertEqual([(source['type'], source['path']) for source in view['sources']],
                             [('tj', str(files[0])), ('jr', str(files[1]))])

    def test_picker_updates_the_editable_field_without_reading_or_saving(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            base = dict(id='sample', name='Sample', mode='file', connection=str(root / 'base'))
            sources = [dict(id=key, type=kind, path=str(root / key), host='', base_ids=['sample'])
                       for key, kind in (('logs', 'tj'), ('journal', 'jr'), ('measure', 'apdex'), ('code', 'source'))]
            profile = dict(schema_version=1, name='Sample', bases=[base], sources=sources)
            selection = profile_setup.inspect(state, connection_id='new')['selection']
            plan = profile_setup.preview(state, dict(selection=selection, edit=dict(view=profile)))
            profile_setup.apply(state, plan['plan'], expected_sha256=plan['plan_sha256'])
            catalogue = profile_catalogue.listing(state)
            server = gui.create_server(state, desktop=True)
            server.path_picker_enabled = True
            replies = [{'status': 'selected', 'path': 'C:/Example/logs'}, {'status': 'cancelled'},
                       {'status': 'selected', 'path': 'C:/Example/result.json'},
                       {'status': 'selected', 'path': 'C:/Example/local-git'},
                       {'status': 'selected', 'path': 'C:/Example/list.v8i'}]
            with patch.object(discovery, 'default_starter_path', return_value=root / 'absent.v8i'), \
                 patch.object(picker, 'choose', side_effect=replies) as choose:
                run_portal_scenario(self, root, server, SCENARIO)
                self.assertEqual([call.args[0] for call in choose.call_args_list],
                                 ['folder', 'folder', 'measurements', 'folder', 'starter'])
            self.assertEqual(profile_catalogue.listing(state), catalogue)


SCENARIO = r"""
    await click(q('#catalogue-list button'));
    const field = id => q('[data-source-path="' + id + '"]');
    const card = id => field(id).closest('details');
    const button = id => field(id).parentNode.querySelector('[data-pick-path]');
    check(q('#read-starter').previousElementSibling.dataset.pickPath === 'starter', 'list file picker');
    check(button('journal').dataset.pickPath === 'folder', 'journal folder');
    check(button('measure').dataset.pickPath === 'measurements', 'JSON file picker');
    check(button('code').dataset.pickPath === 'folder', 'source folder');
    card('logs').open = true;
    await click(button('logs'));
    check(field('logs').value === 'C:/Example/logs', 'selection did not fill field');
    await click(button('logs'));
    check(field('logs').value === 'C:/Example/logs', 'cancel overwrote existing path');
    card('measure').open = true;
    await click(button('measure'));
    check(field('measure').value === 'C:/Example/result.json', 'selected measurements path');
    const mode = (id, value) => {
      const select = [...card(id).querySelectorAll('select')].find(
        node => [...node.options].some(option => option.value === value));
      check(Boolean(select), 'option missing ' + value);
      select.value = value;
      select.dispatchEvent(new Event('change', {bubbles:true}));
    };
    mode('logs', 'sftp');
    check(!button('logs') && !field('logs').disabled, 'SFTP must stay manual');
    mode('code', 'git');
    check(button('code').dataset.pickPath === 'folder' && !field('code').disabled, 'Git supports a local picker and manual entry');
    await click(button('code'));
    check(field('code').value === 'C:/Example/local-git', 'selecting the local worktree fills the field');
    field('code').value = 'https://git.example.invalid/enterprise.git';
    field('code').dispatchEvent(new Event('input',{bubbles:true}));
    check(field('code').value === 'https://git.example.invalid/enterprise.git' && !field('code').readOnly,
          'the employee can still enter a Git URL without fetching or saving');
    window.confirm = () => true;
    await click(q('#card-to-catalogue'));
    await click(q('#catalogue-add'));
    await click(q('#first-advanced'));
    const starter = q('#starter-path');
    starter.closest('details').open = true;
    check(starter.getClientRects().length > 0, 'starter path is not visible');
    await click(q('[data-pick-path="starter"]'));
    check(starter.value === 'C:/Example/list.v8i', 'selected starter path');
    check(q('#starter-results').hidden, 'starter was read without a separate action');
"""
