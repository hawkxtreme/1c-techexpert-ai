"""Check local source paths and native format hints from an explicit selection."""
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest.mock import patch
from xml.sax.saxutils import quoteattr


FIXTURES = Path(__file__).resolve().parent / 'fixtures'
ROOT = FIXTURES.parents[1]


class ProfileFileTests(unittest.TestCase):
    def _checked_zip(self, path, kind='tj'):
        from src.techexpert import profile_files, setup_profile

        item = dict(kind=kind, id='log', path=str(path))
        result = profile_files.inspect(dict(items=[item]))['items'][0]
        self.assertNotIn('archive', result)
        self.assertNotIn('header_notes', result)
        self.assertEqual(result['status'], 'archive_selection_required')
        with patch.object(zipfile.ZipFile, 'open', side_effect=AssertionError('unexpected decompression')):
            setup_profile._archive_handoff(result, item)
        return result

    def test_zip_source_preview_lists_members_without_paths_in_request(self):
        import hashlib
        from src.techexpert import input_files, input_intake

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            path = folder / 'private.zip'
            with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED) as z:
                z.writestr('folder/a.log', b'record')
                z.writestr('folder/ignored.bsl', b'secret')
                z.writestr('folder/other.json', b'{}')
            row = self._checked_zip(path)
            data = row['archive']
            plan = input_intake.catalogue(input_files.normalize([dict(path=str(path), kind='zip')]))
            self.assertEqual(data['sha256'], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertEqual(data['expanded_bytes'], plan['expanded_bytes'])
            self.assertEqual(len(data['members']), 3)
            self.assertEqual(data['members'][0]['selection'], 'm1')
            self.assertTrue(all(not item['selection'] for item in data['members'][1:]))
            self.assertNotRegex(data['request'], 'private|folder|secret')
            self.assertIn(data['sha256'], data['request'])
            self.assertEqual([path], list(folder.iterdir()))
            with zipfile.ZipFile(path, 'a') as z:
                z.writestr('0/new.log', b'abc')
            other = self._checked_zip(path)['archive']
            self.assertNotEqual(data['request'], other['request'])
            self.assertEqual(other['members'][1]['selection'], 'm2')

    def test_zip_journal_requires_own_dictionary_and_rejects_live_sidecar(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'journal.zip'
            with zipfile.ZipFile(path, 'w') as z:
                for name in ['a/1Cv8.lgf', 'a/20261116000000.lgp', 'b/20261116000000.lgp',
                             'c/1Cv8.lgd', 'c/1Cv8.lgd-wal', 'd/base.lgd']:
                    z.writestr(name, b'sample')
            data = self._checked_zip(path, 'jr')['archive']
            self.assertEqual([item['selection'] for item in data['members']], ['', 'm1, m2', '', '', '', 'm6'])
            self.assertIn('16.11.2026', data['members'][1]['label'])
            self.assertNotIn('20261116', data['request'])
            self.assertIn('20 минут', data['request'])

    def test_zip_preview_limits_and_ambiguous_names_do_not_leak_into_setup(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'private.zip'
            for names in (['../outside.log'], ['nested.zip'], ['a.log','A.log'],
                          ['hidden\u202e.log'], [f'folder/{i}.log' for i in range(129)]):
                with self.subTest(count=len(names)):
                    with zipfile.ZipFile(path, 'w') as z:
                        for name in names:
                            z.writestr(name, b'secret')
                    result = self._checked_zip(path)
                    self.assertNotIn('archive', result)
                    self.assertEqual(result['status'], 'archive_preview_unavailable')
                    self.assertNotRegex(json.dumps(result), 'hidden|outside|secret|private')
            with zipfile.ZipFile(path, 'w'):
                pass
            empty = self._checked_zip(path)
            self.assertEqual(empty['archive']['members'], [])
            self.assertFalse(empty['archive']['request'])

    def test_zip_source_preview_stays_local(self):
        from src.techexpert import input_zip, setup_profile

        with patch.object(input_zip, 'inspect', side_effect=AssertionError('unexpected network')):
            row = dict(kind='tj', status='archive_selection_required')
            setup_profile._archive_handoff(row, dict(kind='tj', path='//server/share/test.zip'))
            self.assertNotIn('archive', row)
            self.assertEqual(row['status'], 'separate_access_required')

    def _inspect_tj(self, *samples):
        from src.techexpert import profile_files

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            for i, raw in enumerate(samples):
                (folder / f'{i}.log').write_bytes(raw)
            with patch.object(profile_files, '_peek', wraps=profile_files._peek) as peek:
                result = profile_files.inspect(dict(items=[dict(kind='tj', id='log', path=work)]))
            row = result['items'][0]
            self.assertFalse(result['collection_started'] or row['coverage_verified'])
            self.assertEqual(peek.call_count, min(len(samples), profile_files.HEADER_LIMIT))
            self.assertNotIn(work, json.dumps(result))
            return row

    def test_log_hints_separate_empty_files_and_hide_values(self):
        row = self._inspect_tj(b'', b'\xef\xbb\xbf', b'bad',
            b'20:39.674000-47,DBMSSQL,0,process=private,SessionID=private,Sql="secret,Context=secret"\r\n'
            b'20:39.678000-48,CALL,0,Context=private\n')
        self.assertEqual(row['status'], 'partial_headers')
        self.assertEqual(row['recognized_headers'], 1)
        self.assertEqual(row['empty_files'], 2)
        self.assertEqual(row['sample_events'], ['DBMSSQL'])
        self.assertEqual(row['sample_fields'], ['SessionID', 'Sql', 'process'])
        text = ' '.join(row['header_notes'])
        self.assertIn('пустых 2', text)
        self.assertIn('не распознано 1', text)
        self.assertIn('Период', text)
        self.assertNotRegex(json.dumps(row), 'secret|private|Context|20:39|CALL')

    def test_log_hints_only_show_known_names_from_complete_lines(self):
        row = self._inspect_tj(
            b'00:00.000000-1,EXCP,0,Context=unfinished',
            b'00:00.000000-1,SCALL,0,Sql="broken\nCALL"\n',
            b'00:00.000000-1,CALL,0,Sql=\xff\n',
            b'00:00.000000-1,PrivateEvent,0,PrivateField=abc,SessionID=1,SessionID=2\n',
            b'79:80.000000-1,DBMSSQL,0,Sql=oops\n')
        self.assertEqual(row['sample_events'], [])
        self.assertEqual(row['sample_fields'], [])
        self.assertNotRegex(json.dumps(row), 'Private|oops|Sql')
        self.assertIn('не определены', ' '.join(row['header_notes']))

    def test_log_hints_json_and_mixed_headers_with_sampling_limit(self):
        line = b'{"name":"CALL","ts":"2026-11-07T18:12:53.010000","depth":"1","duration":"5","Context":"private"}\n'
        text = b'2026-11-07T18:12:53.010000-42,TLOCK,0,process=private\n'
        row = self._inspect_tj(line, text)
        self.assertEqual(row['status'], 'mixed_tj_headers')
        self.assertEqual(row['sample_events'], ['CALL', 'TLOCK'])
        self.assertEqual(row['sample_fields'], ['Context', 'process'])
        self.assertNotIn('private', json.dumps(row))
        limited = self._inspect_tj(*([line] * 10))
        self.assertTrue(limited['sampling_limited'])
        self.assertIn('выбороч', ' '.join(limited['header_notes']).lower())
        self.assertEqual(limited['headers_checked'], 8)
        self.assertEqual(limited['format'], 'tj_json_iso')

    def test_log_hints_distinguish_empty_sampling_from_missing_data(self):
        row = self._inspect_tj(b'', b'\xef\xbb\xbf')
        self.assertEqual(row['status'], 'header_unrecognized')
        self.assertEqual(row['empty_files'], 2)
        self.assertIn('нет записей', row['header_title'])
        self.assertIn('пустых 2', ' '.join(row['header_notes']))
        mixed = self._inspect_tj(b'', b'00:00.000000-1,DBMSSQL,0\n')
        self.assertIn('часть файлов пустая', mixed['header_title'])
        self.assertNotIn('header_title', self._inspect_tj(b'', b'bad'))
        self.assertNotIn('header_notes', self._inspect_tj())

    def test_journal_dates_are_filename_hints_only_and_do_not_expand_sample(self):
        from datetime import date, timedelta
        from src.techexpert import profile_files

        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            item = dict(kind='jr',id='log',path=str(folder),platform_version='8.3.27.2074')
            shutil.copyfile(FIXTURES/'native-jr'/'1Cv8.lgf',folder/'1Cv8.lgf')
            for n in range(44):
                stamp = (date(2026,11,30)-timedelta(days=n)).strftime('%Y%m%d000000')
                shutil.copyfile(FIXTURES/'native-jr'/'20261116000000.lgp',folder/(stamp+'.lgp'))
            def checked(**extra):
                return profile_files.inspect(dict(items=[dict(item,**extra)]))['items'][0]

            with patch.object(profile_files,'_peek',wraps=profile_files._peek) as peek:
                found = checked()
            self.assertEqual(peek.call_count,profile_files.HEADER_LIMIT)
            self.assertIn('8 из 45', ' '.join(found['header_notes']))
            self.assertIn('Период', ' '.join(found['header_notes']))
            self.assertNotIn('sample_events', found)
            self.assertEqual(found['status'],'select_journal_parts')
            self.assertEqual(found['rotation_names'][4],'20261126000000')
            self.assertEqual(len(found['rotation_names']),44)
            self.assertFalse(found['coverage_verified'])
            self.assertNotIn('rotation_names',checked(platform_version='8.3.27.1989'))
            self.assertNotIn('rotation_names',checked(utc_offset='-00:00'))
            for name in ('20260229000000','20261130006000','not-a-rotation','２０２６１１２６００００００'):
                with self.subTest(name=name):
                    invalid = folder/(name+'.lgp')
                    shutil.copyfile(FIXTURES/'native-jr'/'20261116000000.lgp',invalid)
                    try:
                        self.assertNotIn('rotation_names',checked())
                    finally:
                        invalid.unlink()

    def test_network_journal_offers_only_a_request_and_never_opens_the_share(self):
        from src.techexpert import profile_files, setup_profile
        item = dict(kind='jr', id='log', path=r'\\example.invalid\logs\1Cv8Log',platform_version='8.3.27.2074')
        with patch.object(profile_files,'_chain',side_effect=AssertionError('unexpected network access')):
            row, = profile_files.inspect(dict(items=[item]))['items']
        self.assertEqual(row['status'],'separate_access_required')
        setup_profile._journal_handoff(row,item)
        info = row['journal_choice']
        self.assertEqual([x['key'] for x in info['parts']],['latest'])
        self.assertIn('не открывалась', info['note'])
        self.assertNotIn('example.invalid',str(info))
        self.assertNotIn('rotation_names',row)


    @unittest.skipUnless(os.name == 'nt', 'Windows UNC path rules')
    def test_selected_unc_journal_path_admission_and_bounded_inventory_retry(self):
        from src.techexpert import profile_files, profile_journals

        folder = r'\\journal-host\archive\1Cv8Log'
        with self.assertRaisesRegex(profile_files._ObservationError, 'separate_access_required'):
            profile_files._ordinary_path(folder)
        root = profile_files._ordinary_path(folder, allow_unc=True)
        self.assertEqual(root, Path(folder))
        for path in (r'\\?\UNC\journal-host\archive\1Cv8Log', r'\\journal-host\archive\..\outside'):
            with self.assertRaises(profile_files._ObservationError):
                profile_files._ordinary_path(path, allow_unc=True)
        changed = profile_files._ObservationError('changed_during_check')
        with patch.object(profile_files, '_entries', side_effect=[changed, ([], False)]) as scan:
            self.assertEqual(profile_journals._files(root, 'jr', directory=True), [])
        self.assertEqual(scan.call_count, 2)

    @unittest.skipUnless(os.name == 'nt', 'Windows UNC path rules')
    def test_explicit_smb_tj_check_only_reads_the_selected_header(self):
        from types import SimpleNamespace
        import stat
        from src.techexpert import profile_files

        path = Path(r'\\journal-host\archive\tj\ibcmd_27_26111509.log')
        data = b'{"ts":"2026-11-15T09:10:00.000000","duration":"2","name":"SDBL","depth":"1"}\r\n'
        with patch.object(type(path), 'lstat', return_value=SimpleNamespace(st_mode=stat.S_IFREG)), \
                patch.object(profile_files, '_chain') as ancestry, patch.object(profile_files, '_peek', return_value=data) as peek:
            result = profile_files.inspect(dict(items=[dict(id='tj', kind='tj', path=str(path))], read_windows_share=True))
        ancestry.assert_called_once_with(path)
        peek.assert_called_once_with(path)
        row, = result['items']
        self.assertEqual((row['status'], row['transport'], row['format']), ('header_seen', 'smb', 'tj_json_iso'))
        self.assertEqual(result['scope'], 'selected_filesystem_metadata_and_sample_headers')
        self.assertEqual(row['headers_checked'], 1)
        self.assertFalse(row['coverage_verified'])

    @unittest.skipUnless(os.name == 'nt', 'Windows UNC path rules')
    def test_explicit_smb_jr_check_offers_dates_from_the_selected_folder(self):
        import stat
        from types import SimpleNamespace
        from src.techexpert import profile_files, setup_profile

        folder = Path(r'\\journal-host\archive\1Cv8Log')
        item = dict(kind='jr', id='log', path=str(folder), platform_version='8.3.27.2074')
        dictionary = folder / '1Cv8.lgf'
        older = folder / '20261116000000.lgp'
        latest = folder / '20261117000000.lgp'
        header = (FIXTURES / 'native-jr' / '1Cv8.lgf').read_bytes()[:profile_files.PREFIX_BYTES]
        changed = profile_files._ObservationError('changed_during_check')
        with patch.object(type(folder), 'lstat', return_value=SimpleNamespace(st_mode=stat.S_IFDIR)), \
                patch.object(profile_files, '_chain') as ancestry, \
                patch.object(profile_files, '_entries', side_effect=[changed, ([dictionary, older, latest], False)]) as entries, \
                patch.object(profile_files, '_peek', return_value=header) as peek:
            result = profile_files.inspect(dict(items=[item], read_windows_share=True))
        ancestry.assert_called_once_with(folder)
        self.assertEqual([call.args for call in entries.call_args_list],
                         [(folder, profile_files.ENTRY_LIMIT)] * 2)
        self.assertEqual([call.args[0] for call in peek.call_args_list], [dictionary, older, latest])
        row, = result['items']
        self.assertEqual((row['status'], row['transport'], row['format']), ('header_seen', 'smb', 'jr_sequential'))
        self.assertFalse(row['coverage_verified'] or result['collection_started'])
        setup_profile._journal_handoff(row, item)
        self.assertEqual([item['key'] for item in row['journal_choice']['parts']],
                         ['20261117000000', '20261116000000'])
        self.assertIn('Период записей ещё не проверен', row['journal_choice']['note'])
        self.assertNotIn(str(folder), str(row))

    def test_tj_format_suggestion_requires_consistent_recognized_headers(self):
        from src.techexpert import native_tj, profile_files

        observed = dict(status='header_seen', format='tj_json_iso', recognized_headers=2, headers_checked=2)
        suggestion = profile_files.suggest_tj_settings(observed, {'platform_version': native_tj.WINDOWS_SERVER_VERSION})
        self.assertEqual(suggestion['settings'], dict(format=native_tj.JSON_FORMAT, timestamp_format='iso'))
        self.assertEqual(suggestion['basis'], 'sample_headers')
        mixed = dict(observed, status='partial_headers', recognized_headers=1)
        self.assertIsNone(profile_files.suggest_tj_settings(mixed, {}))
        self.assertEqual(profile_files.suggest_tj_settings(observed, {'timestamp_format': 'minute'})['status'], 'different')
        iso = dict(observed, format='tj_iso')
        self.assertEqual(profile_files.suggest_tj_settings(iso,
                         {'platform_version': native_tj.WINDOWS_SERVER_VERSION})['status'], 'unsupported')

    def test_source_folder_uses_only_unambiguous_local_markers(self):
        from src.techexpert import profile_files

        with tempfile.TemporaryDirectory() as work, patch('os.scandir', side_effect=AssertionError('recursive scan')):
            root = Path(work)
            selected = lambda path: profile_files.select_source_folder(str(path))
            self.assertEqual(selected(root), dict(status='selected', path=str(root)))
            explained = lambda path: profile_files.select_source_folder(str(path), explain=True)
            self.assertIn('не найден Configuration.xml', explained(root)['message'])
            self.assertIn('Не удалось проверить', explained(root / 'missing')['message'])
            export = root / 'src' / 'cf'
            export.mkdir(parents=True)
            (export / 'Configuration.xml').touch()
            self.assertEqual(selected(root)['path'], str(export))
            self.assertIn('найден Configuration.xml', explained(export)['message'])
            self.assertEqual(selected(root / 'src')['path'], str(export))
            self.assertEqual(selected(export), dict(status='selected', path=str(export)))
            nested = root / 'src' / 'src' / 'cf'
            nested.mkdir(parents=True)
            (nested / 'Configuration.xml').touch()
            ambiguous = selected(root / 'src')
            self.assertEqual(ambiguous['path'], str(root / 'src'))
            self.assertIn('несколько', ambiguous['message'])
            (root / 'Configuration.xml').touch()
            self.assertEqual(selected(root), dict(status='selected', path=str(root)))
            with patch.object(profile_files, '_chain', side_effect=AssertionError('remote lookup')):
                remote = r'\\\\lab.invalid\share\src'
                self.assertEqual(selected(remote), dict(status='selected', path=remote))

    def test_tj_lookup_lists_only_local_declared_paths_without_reading_them(self):
        from src.techexpert import logcfg_discovery, profile_files

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            connection = f'File="{root / "base"}";'
            paths = [root / name for name in ('ТЖ клиента', 'second')]
            locations = [*map(str, paths), str(paths[0]), 'relative/logs', str(root / 'token=credential')]
            rules = ''.join(f'<log location={quoteattr(path)}/>' for path in locations)
            raw = ('<config xmlns="http://v8.1c.ru/v8/tech-log">' + rules + '</config>').encode()
            request = profile_files.from_bases([dict(id='ib', mode='file', connection=connection),
                dict(id='server', mode='server', connection='Srvr=host;Ref=Orders')], kind='file_tj')
            observed = dict(status='found', platform_version='8.3.27.1989')
            with patch.object(logcfg_discovery, 'observe_file', return_value=(observed, dict(raw=raw))) as lookup, \
                    patch.object(profile_files, '_chain', side_effect=AssertionError('unexpected log path probe')):
                result = profile_files.inspect(request)
            self.assertEqual(lookup.call_count, 1)
            self.assertEqual(lookup.call_args.args, (connection,))
            row, = result['items']
            self.assertEqual(row['status'], 'logcfg_locations_found')
            self.assertEqual(row['candidate_paths'], list(map(str, paths)))
            self.assertEqual(row['unresolved_locations'], 2)
            self.assertEqual(row['platform_version'], '8.3.27.1989')
            self.assertEqual(row['headers_checked'], 0)
            self.assertFalse(row['coverage_verified'])

    def test_file_journal_discovery_preserves_a_literal_directory_name(self):
        from src.techexpert import profile_files

        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp) / 'Orders'
            base.mkdir()
            (base / '1Cv8.1CD').touch()
            request = dict(items=[dict(id='selected', kind='file_jr', path=str(base) + ' ')])
            row, = profile_files.inspect(request)['items']
            self.assertEqual(row['status'], 'unsupported_path' if os.name == 'nt' else 'not_found')

    def test_file_infobase_suggests_only_a_checked_journal_under_its_root(self):
        from src.techexpert import profile_files

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base = root / 'Orders'
            base.mkdir()
            (base / '1Cv8.1CD').write_bytes(b'private infobase bytes')
            journal = base / '1Cv8Log'
            shutil.copytree(FIXTURES / 'native-jr', journal)
            request = dict(items=[dict(id='orders', kind='file_jr', path=str(base)),
                                  dict(id='missing', kind='file_jr', path=str(root / 'Missing'))])
            with patch.object(profile_files, '_peek', wraps=profile_files._peek) as peek:
                found, missing = profile_files.inspect(request)['items']
                self.assertTrue(peek.call_args_list)
                self.assertTrue(all(call.args[0].parent == journal for call in peek.call_args_list))
            self.assertEqual(found['status'], 'header_seen')
            self.assertEqual(found['format'], 'jr_sequential')
            self.assertEqual(found['candidate_path'], str(journal))
            self.assertFalse(found['coverage_verified'])
            self.assertEqual(missing['status'], 'not_found')
            self.assertIsNone(missing['candidate_path'])
            self.assertNotIn('private infobase bytes', json.dumps(found))
            self.assertEqual(found['version_status'], 'unknown')
            (journal / '1Cv8.lgf').write_bytes(b'wrong dictionary')
            blocked = profile_files.inspect(request)['items'][0]
            self.assertEqual(blocked['status'], 'header_unrecognized')
            self.assertIsNone(blocked['candidate_path'])

    def test_configured_paths_keep_format_location_and_snapshot_requirements_distinct(self):
        from src.techexpert import profile_files

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            sqlite = root / '1Cv8.lgd'
            with sqlite3.connect(sqlite) as database:
                database.execute('create table example (name text)')
            database.close()
            from src.techexpert import setup_profile

            item = dict(kind='jr', id='log', path=str(sqlite))
            row, = profile_files.inspect(dict(items=[item]))['items']
            setup_profile._journal_handoff(row, item)
            self.assertEqual(row['journal_choice']['parts'], [
                dict(key='provided_snapshot', label='Готовый снимок LGD')])
            self.assertIn('UTC', row['journal_choice']['note'])
            self.assertIn('подходящие события', row['journal_choice']['request'])
            conflicted = dict(item, utc_offset='+03:00')
            row, = profile_files.inspect(dict(items=[conflicted]))['items']
            setup_profile._journal_handoff(row, conflicted)
            self.assertEqual(row['time_status'], 'offset_conflicts_with_utc')
            self.assertNotIn('journal_choice', row)
            (root / '1Cv8.lgd-wal').write_bytes(b'not read')
            tj = root / 'tech' / 'rphost_1'
            tj.mkdir(parents=True)
            shutil.copyfile(FIXTURES / 'native-tj' / 'folders-minute.txt', tj / '26111610.log')
            request = dict(items=[
                dict(id='jw', kind='jr', path=str(sqlite)),
                dict(id='tj', kind='tj', path=str(tj.parent)),
                dict(id='away', kind='tj', path='//file.invalid/shared/tj'),
                dict(id='git', kind='source', path='https://git.invalid/project', source_kind='git'),
            ])
            result = profile_files.inspect(request)
            states = {row['id']: row for row in result['items']}
            self.assertEqual(states['jw']['status'], 'snapshot_required')
            self.assertEqual(states['jw']['format'], 'jr_sqlite')
            self.assertEqual(states['tj']['status'], 'header_seen')
            self.assertEqual(states['tj']['format'], 'tj_minute')
            self.assertEqual(states['away']['status'], 'separate_access_required')
            self.assertEqual(states['git']['status'], 'separate_access_required')
            self.assertFalse(result['collection_started'])

    def test_source_selection_skips_unselected_modes_and_remote_settings(self):
        from src.techexpert import profile_files

        chosen = profile_files.from_bases([
            dict(id='local', mode='file', connection='D:/Orders'),
            dict(id='server', mode='server', connection='Srvr=host;Ref=Orders'),
            dict(id='unknown', mode='unknown', connection=''),
            dict(id='missing-address', mode='file', connection=''),
        ])
        self.assertEqual(chosen, dict(items=[dict(id='local', kind='file_jr', path='D:/Orders')]))

    def test_find_journals_resolves_saved_and_explicit_resource_profiles(self):
        from src.techexpert import profile_resources, profiles

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / 'state'
            profile = profile_resources.upgrade_profile(dict(schema_version=1, name='File infobase', bases=[
                dict(id='a', name='Orders', mode='file', connection=str(root / 'missing'))], sources=[]))
            profiles.save_profile(state, profile, expected_revision=0)
            choice = root / 'profile.json'
            choice.write_text(json.dumps(profile), encoding='utf-8')
            legacy = root / 'legacy.json'
            legacy.write_text(json.dumps(dict(schema_version=1, name='Legacy infobase', bases=[
                dict(id='a', name='Orders', mode='file', connection='File="' + str(root / 'missing') + '";')],
                sources=[])), encoding='utf-8')
            command = [sys.executable, '-B', '-X', 'utf8', str(ROOT / 'techexpert.py'), '--state-dir', str(state),
                       'profile-files', '--find-journals']
            for extra in ([], [str(choice)], [str(legacy)]):
                completed = subprocess.run(command + extra, capture_output=True, timeout=30)
                self.assertEqual(completed.returncode, 0, completed.stdout)
                row, = json.loads(completed.stdout)['data']['items']
                self.assertEqual((row['id'], row['status']), ('a', 'not_found'))
            self.assertEqual(profiles.load_profile(state)['revision'], 1)
