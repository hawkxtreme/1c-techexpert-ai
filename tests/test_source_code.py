import importlib
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class SourceCodeTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.source_code'), 'source snapshot/search is missing')
        self.api=importlib.import_module('src.techexpert.source_code')

    def test_posting_shortcut_pins_three_paths_without_reading_the_source(self):
        from src.techexpert import capabilities, context_intake
        from src.techexpert.inputs import InputError

        base = dict(schema_version=1, operation_key='scope', executor_id='test', operation='source.snapshot')
        for label, name in [('customer_order', 'ЗаказКлиента'), ('sales_invoice', 'РеализацияТоваровУслуг')]:
            for root in ('.', 'src/cf'):
                plan = dict(document_kind=label, configuration_root=root)
                expected = sorted((Path(root) / rel).as_posix() for rel in (
                    'Configuration.xml', f'Documents/{name}.xml', f'Documents/{name}/Ext/ObjectModule.bsl'))
                args = dict(path='unavailable', posting=plan)
                exact = dict(path='unavailable', paths=expected)
                normalized = capabilities.normalize_request(dict(base, arguments=args))
                self.assertEqual(normalized, capabilities.normalize_request(dict(base, arguments=exact)))
                selector = dict(source='c1', posting=plan)
                spec = dict(base, arguments=dict(profile_source=selector),
                            context=dict(investigation_id='a'*32, expected_revision=1))
                saved = context_intake.prepare(spec)
                self.assertEqual(saved['arguments']['profile_source'], dict(source='c1', paths=expected, encoding='utf-8'))
                self.assertEqual(context_intake.reader_capability(saved), 19)
                self.assertNotIn('paths', selector)

        invalid = [dict(posting=plan, paths=['Configuration.xml']), dict(posting={}),
                   dict(posting=dict(plan, document_kind='other')),
                   dict(posting=dict(plan, document_kind='../Документ')),
                   dict(posting=dict(plan, configuration_root='src/cf/../other')),
                   dict(posting=dict(plan, extra=True))]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(InputError):
                capabilities.normalize_request(dict(base, arguments=dict(value, path='unavailable')))
        for value in invalid + [{}]:
            with self.subTest(profile=value), self.assertRaises(InputError):
                context_intake.prepare(dict(spec, arguments=dict(profile_source=dict(value, source='c1'))))

    def test_posting_catalog_does_not_expand_a_file_slot_into_a_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'src'
            files = self.api.posting_paths('customer_order', '.')
            for name in files:
                member = source / name
                member.parent.mkdir(parents=True, exist_ok=True)
                if name.endswith('.bsl'):
                    member.mkdir()
                    (member / 'extra.bsl').write_text('private', encoding='utf-8')
                else:
                    member.write_text('<root/>', encoding='utf-8')
            with self.assertRaisesRegex(ValueError, 'regular file'):
                self.api.snapshot_source(root/'state', source, paths=files)
            self.assertFalse((root/'state'/'artifacts').exists())

    def test_posting_git_pins_the_commit_and_refuses_a_directory_in_a_file_slot(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'git'
            source.mkdir()
            def git(*args):
                return subprocess.run(['git', '-C', str(source), *args], check=True, capture_output=True).stdout
            git('init', '-q')
            names = self.api.posting_paths('sales_invoice', 'src/cf')
            for name in names:
                file = source / name
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text('First' if name.endswith('.bsl') else '<xml/>', encoding='utf-8')
            (source / 'unrelated.bsl').write_text('Unrelated', encoding='utf-8')
            def commit():
                git('add', '.')
                git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'fixture')
                return git('rev-parse', 'HEAD').decode('ascii').strip()
            first = commit()
            module = source / next(name for name in names if name.endswith('.bsl'))
            module.unlink()
            module.mkdir()
            (module / 'extra.bsl').write_text('Second', encoding='utf-8')
            second = commit()
            state = root / 'state'
            report = self.api.snapshot_source(state, source, paths=names, kind='git', ref=first)
            self.assertEqual([x['path'] for x in report['result']['files']], names)
            self.assertEqual(report['result']['origin']['commit'], first)
            self.assertEqual(self.api.search_source(state, report['artifact_id'], 'First')['total_matches'], 1)
            with self.assertRaises(ValueError):
                self.api.snapshot_source(state, source, paths=names, kind='git', ref=second)

    def test_cli_posting_document_selects_exact_members_and_never_falls_back_to_full_capture(self):
        import json

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'project'
            expected = self.api.posting_paths('customer_order', 'src/cf')
            for path in expected:
                file = source / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text('handler' if path.endswith('.bsl') else '<xml/>', encoding='utf-8')
            (source / 'outside.bsl').write_text('private', encoding='utf-8')
            cmd = [sys.executable, '-B', '-X', 'utf8', str(Path(__file__).resolve().parents[1] / 'techexpert.py'),
                   '--state-dir', str(root / 'state'), 'source-snapshot', str(source)]
            def run(*options):
                return subprocess.run([*cmd, *options], cwd=root, capture_output=True, timeout=30)
            choose = ['--posting-document', 'customer_order']
            for args in [choose, ['--configuration-root', 'src/cf'], [*choose, '--include', 'outside.bsl']]:
                self.assertNotEqual(run(*args).returncode, 0)
            self.assertFalse((root / 'state' / 'artifacts').exists())
            result = run(*choose, '--configuration-root', 'src/cf')
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = json.loads(result.stdout)['result']['files']
            self.assertEqual([row['path'] for row in rows], expected)

    def test_physical_lines_are_identical_for_local_and_protected_search(self):
        from hashlib import sha256
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            source = path / 'source'
            source.mkdir()
            for codec, header in [('utf-8', '\ufeff// A\u2028B\u2029C\x85D'), ('cp1251', '// A\vB\fC')]:
                with self.subTest(codec=codec):
                    rows = [header + '\r\n', 'Кэш = 1;\r', '\r\n', 'Кэш = 2;\n', 'Кэш = 3;']
                    raw = ''.join(rows).encode(codec)
                    (source / 'A.bsl').write_bytes(raw)
                    state = path / codec
                    report = self.api.snapshot_source(state, source, encoding=codec)
                    saved = report['artifact_id']
                    (source / 'A.bsl').write_bytes(b'changed')
                    protected, count = self.api.search_coordinates(state, report, 'КЭШ', offset=0, limit=3)
                    matches = self.api.search_source(state, saved, 'КЭШ')['matches']
                    self.assertEqual([x['line'] for x in matches], [2, 4, 5])
                    self.assertEqual([dict(member=x['member'], line=x['line']) for x in matches], protected)
                    self.assertEqual(count, 3)
                    opened = self.api.read_source(state, saved, 'A.bsl')
                    self.assertEqual(opened['total_lines'], len(rows))
                    self.assertEqual(opened['lines'][0]['text'], header.lstrip('\ufeff'))
                    self.assertEqual(opened['lines'][2]['text'], '')
                    for index, (text, line) in enumerate(zip(rows, opened['lines'], strict=True)):
                        data = text.encode(codec)
                        start = len(''.join(rows[:index]).encode(codec))
                        self.assertEqual((line['byte_start'], line['byte_end']), (start, start+len(data)))
                        self.assertEqual(line['excerpt_sha256'], sha256(data).hexdigest())
                        self.assertEqual(raw[line['byte_start']:line['byte_end']], data)
                    for hit in matches:
                        line = opened['lines'][hit['line']-1]
                        self.assertEqual({name: hit[name] for name in line}, line)

    def test_read_source_member_pins_the_file_even_when_a_long_line_is_clipped(self):
        from hashlib import sha256
        from src.techexpert.inputs import InputError
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            source = path / 'source'
            source.mkdir()
            raw = ('я' * 3100 + 'Запрос\r\n').encode('utf-8-sig')
            (source / 'A.bsl').write_bytes(b'')
            (source / 'B.bsl').write_bytes(raw)
            state = path / 'state'
            saved = self.api.snapshot_source(state, source)['artifact_id']
            empty = self.api.read_source(state, saved, member='file:1')
            self.assertEqual((empty['total_lines'], empty['lines']), (0, []))
            result = self.api.read_source(state, saved, member='file:2')
            self.assertEqual(result['path'], 'B.bsl')
            self.assertEqual(result['total_lines'], 1)
            line, = result['lines']
            match, = self.api.search_source(state, saved, 'запрос')['matches']
            self.assertEqual((len(match['text']), len(line['text'])), (1000, 2000))
            for hit in (match, line):
                self.assertTrue(hit['truncated'])
                self.assertEqual(hit['member'], 'file:2')
                self.assertEqual((hit['byte_start'], hit['byte_end']), (0, len(raw)))
                self.assertEqual(hit['excerpt_sha256'], sha256(raw).hexdigest())
            result = self.api.search_source(state, saved, 'запрос')
            self.assertTrue(result['truncated'])
            self.assertEqual(result['total_matches'], 1)
            for kwargs in ({}, {'member': 'file:0'}, {'member': 'file:01'}, {'member': 'file:3'},
                           {'member': 'file:1', 'path': 'B.bsl'}, {'member': '../B.bsl'}):
                with self.assertRaises(InputError):
                    self.api.read_source(state, saved, **kwargs)

    def test_member_and_path_require_the_retained_index_even_after_the_selected_entry(self):
        from unittest.mock import patch
        from src.techexpert.inputs import InputError
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            source = path / 'source'
            source.mkdir()
            for name in ('A.bsl', 'B.bsl'):
                (source / name).write_bytes(b'First')
            state = path / 'state'
            report = self.api.snapshot_source(state, source)
            report['result']['files'][1]['bytes'] += 1
            with patch.object(self.api, 'load_artifact', return_value=report):
                with self.assertRaises(InputError):
                    self.api.read_source(state, report['artifact_id'], 'A.bsl')
                with self.assertRaises(InputError):
                    self.api.saved_member(state, report, 'file:1')
                with self.assertRaises(InputError):
                    self.api.search_source(state, report['artifact_id'], 'First', limit=1)

    def test_source_line_ranges_stream_over_blank_lines_and_keep_the_final_terminator(self):
        from itertools import islice
        ranges = self.api.line_ranges(b'\r\n\n\rX\n' + b'\n' * 100000)
        self.assertIs(iter(ranges), ranges)
        self.assertEqual(list(islice(ranges, 4)), [(0, 0, 2), (2, 2, 3), (3, 3, 4), (4, 5, 6)])
        self.assertEqual(sum(1 for _ in ranges), 100000)
        self.assertEqual(list(self.api.line_ranges(b'abc')), [(0, 3, 3)])
        self.assertEqual(list(self.api.line_ranges(b'')), [])

    def test_catalog_snapshot_survives_edits_and_returns_exact_lines(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);source=root/'src';source.mkdir()
            (source/'Module.bsl').write_text('// header\nЗапрос.Выполнить();\n',encoding='utf-8-sig')
            (source/'Configuration.xml').write_text('<Configuration><Properties><Version>1.0</Version></Properties></Configuration>',encoding='utf-8')
            report=self.api.snapshot_source(root/'state',source)
            (source/'Module.bsl').write_text('changed',encoding='utf-8')
            found=self.api.search_source(root/'state',report['artifact_id'],'Выполнить')
            self.assertEqual(found['matches'][0]['line'],2)
            read=self.api.read_source(root/'state',report['artifact_id'],'Module.bsl',start=2,limit=1)
            self.assertEqual(read['lines'][0]['text'],'Запрос.Выполнить();')
            self.assertTrue(read['integrity_verified'])
            self.assertEqual(report['result']['working_version_match'],'unknown')

    def test_catalog_selection_keeps_configuration_and_requested_subtree_within_byte_limit(self):
        from src.techexpert.artifacts import read_artifact_request

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'src'
            forms = source / 'Forms'
            forms.mkdir(parents=True)
            (source / 'Configuration.xml').write_text(
                '<Configuration><Properties><Version>2.5</Version></Properties></Configuration>', encoding='utf-8')
            (forms / 'Card.bsl').write_text('Selected', encoding='utf-8')
            (forms / 'Card.xml').write_text('<Form/>', encoding='utf-8')
            with (source / 'Unrelated.bsl').open('wb') as stream:
                stream.truncate(self.api.MAX_BYTES)

            state = root / 'state'
            with self.assertRaisesRegex(ValueError, '8 MiB'):
                self.api.snapshot_source(state, source)
            report = self.api.snapshot_source(state, source,
                paths=['Forms/', 'Configuration.xml', 'Forms/Card.bsl', 'Forms'])
            selection = ['Configuration.xml', 'Forms', 'Forms/Card.bsl']
            self.assertEqual(report['result']['origin']['paths'], selection)
            self.assertEqual(read_artifact_request(state, report['artifact_id'])['paths'], selection)
            self.assertEqual(report['result']['observed_versions'][0]['version'], '2.5')
            self.assertEqual([row['path'] for row in report['result']['files']],
                             ['Configuration.xml', 'Forms/Card.bsl', 'Forms/Card.xml'])
            with self.assertRaisesRegex(ValueError, 'outside the captured source scope'):
                self.api.read_source(state, report['artifact_id'], 'Unrelated.bsl')

    def test_snapshot_retains_configuration_name_version_and_localized_titles(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'src'
            source.mkdir()
            (source / 'Configuration.xml').write_text("""
                <MetaDataObject xmlns="urn:md" xmlns:v8="urn:values">
                    <Other><Properties><Name>Другая</Name><Version>0.1</Version></Properties></Other>
                    <Configuration><Properties>
                        <Name>УправлениеПредприятием</Name><Version>2.5.27.70</Version>
                        <Synonym>
                            <v8:item><v8:lang>ru</v8:lang><v8:content>1С:ERP Управление предприятием 2</v8:content></v8:item>
                            <v8:item><v8:lang>en</v8:lang><v8:content>1C:ERP 2 (Enterprise Resource Management)</v8:content></v8:item>
                        </Synonym>
                    </Properties></Configuration>
                </MetaDataObject>
            """, encoding='utf-8')

            result = self.api.snapshot_source(root / 'state', source)['result']
            self.assertEqual(result['observed_versions'], [dict(path='Configuration.xml', version='2.5.27.70')])
            self.assertEqual(result['observed_configurations'], [dict(
                path='Configuration.xml',
                source_record_id=result['files'][0]['source_record_id'],
                configuration_name='УправлениеПредприятием',
                configuration_version='2.5.27.70',
                synonyms=[dict(language='ru', title='1С:ERP Управление предприятием 2'),
                          dict(language='en', title='1C:ERP 2 (Enterprise Resource Management)')])])
            self.assertEqual(result['working_version_match'], 'unknown')

    def test_explicit_source_scope_rejects_empty_missing_and_outside_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'src'
            source.mkdir()
            (source / 'Module.bsl').write_text('source', encoding='utf-8')
            for paths in ([], ['.'], ['../src/Module.bsl'], ['.git/Module.bsl'],
                          ['Module.bsl', 'Missing.bsl'], ['Module.bsl'] * 33):
                with self.subTest(paths=paths), self.assertRaises(ValueError):
                    self.api.snapshot_source(root / 'state', source, paths=paths)
            self.assertFalse((root / 'state').exists())

    def test_selected_catalog_does_not_follow_linked_ancestors(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'src'
            source.mkdir()
            outside = root / 'outside'
            outside.mkdir()
            (outside / 'External.bsl').write_text('external', encoding='utf-8')
            link = source / 'Alias'
            if os.name == 'nt':
                subprocess.run(['cmd.exe', '/d', '/c', 'mklink', '/J', str(link), str(outside)],
                               check=True, capture_output=True)
            else:
                link.symlink_to(outside, target_is_directory=True)
            try:
                with self.assertRaisesRegex(ValueError, 'linked input'):
                    self.api.snapshot_source(root / 'state', source, paths=['Alias/External.bsl'])
                self.assertFalse((root / 'state').exists())
            finally:
                if os.name == 'nt':
                    link.rmdir()
                else:
                    link.unlink()

    def test_git_snapshots_commit_not_mutable_worktree(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);source=root/'repo';source.mkdir()
            def git(*args):
                return subprocess.run(['git','-c','core.hooksPath=/dev/null','-C',str(source),*args],check=True,capture_output=True)
            git('init','-q');(source/'Module.bsl').write_text('original\n',encoding='utf-8')
            git('add','Module.bsl');git('-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','test fixture')
            (source/'Module.bsl').write_text('changed\n',encoding='utf-8')
            report=self.api.snapshot_source(root/'state',source,kind='git')
            self.assertEqual(self.api.read_source(root/'state',report['artifact_id'],'Module.bsl')['lines'][0]['text'],'original')
            self.assertFalse(report['result']['origin']['working_tree_included'])

    def test_git_selection_is_literal_and_keeps_only_the_requested_commit_members(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'repo'
            selected = source / 'Forms'
            selected.mkdir(parents=True)
            (selected / 'Карточка[1].bsl').write_text('original', encoding='utf-8')
            (selected / 'Карточка1.bsl').write_text('outside', encoding='utf-8')
            (source / 'Common').mkdir()
            (source / 'Common' / 'Helper.bsl').write_text('helper', encoding='utf-8')
            with (source / 'Unrelated.bsl').open('wb') as stream:
                stream.truncate(self.api.MAX_BYTES)

            def git(*args):
                return subprocess.run(['git', '-c', 'core.hooksPath=/dev/null', '-C', str(source), *args],
                                      check=True, capture_output=True).stdout

            git('init', '-q')
            git('add', '.')
            git('-c', 'user.name=Test', '-c', 'user.email=test@example.invalid', 'commit', '-qm', 'fixture')
            commit = git('rev-parse', 'HEAD').decode('ascii').strip()
            (selected / 'Карточка[1].bsl').write_text('changed', encoding='utf-8')

            state = root / 'state'
            with self.assertRaisesRegex(ValueError, '8 MiB'):
                self.api.snapshot_source(state, source, kind='git')
            report = self.api.snapshot_source(state, selected, kind='git', ref=commit,
                                              paths=['Forms/Карточка[1].bsl', 'Common'])
            self.assertEqual(report['result']['origin']['commit'], commit)
            self.assertEqual([row['path'] for row in report['result']['files']],
                             ['Common/Helper.bsl', 'Forms/Карточка[1].bsl'])
            lines = self.api.read_source(state, report['artifact_id'], 'Forms/Карточка[1].bsl')['lines']
            self.assertEqual(lines[0]['text'], 'original')
            with self.assertRaisesRegex(ValueError, 'no supported XML/BSL files'):
                self.api.snapshot_source(state, source, kind='git', paths=['Forms/Missing.bsl'])

    def test_git_snapshot_does_not_execute_configured_clean_filters(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);source=root/'repo';source.mkdir();marker=root/'filter-ran'
            def git(*args):return subprocess.run(['git','-C',str(source),*args],check=True,capture_output=True)
            git('init','-q');(source/'M.bsl').write_text('original',encoding='utf-8')
            git('add','M.bsl');git('-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','fixture')
            script=root/'filter.py'
            script.write_text('import pathlib,sys\npathlib.Path('+repr(str(marker))+').write_text("ran")\nsys.stdout.write(sys.stdin.read())\n',encoding='utf-8')
            command='"'+Path(sys.executable).as_posix()+'" "'+script.as_posix()+'"'
            git('config','filter.probe.clean',command)
            (source/'.gitattributes').write_text('*.bsl filter=probe\n',encoding='utf-8')
            (source/'M.bsl').write_text('modified',encoding='utf-8')
            self.api.snapshot_source(root/'state',source,kind='git')
            self.assertFalse(marker.exists(),'read-only source snapshot executed a Git clean filter')

    def test_archive_ref_and_snapshot_path_cannot_escape(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);archive=root/'sources.zip';archive.write_bytes(b'archive')
            with self.assertRaises(ValueError):self.api.snapshot_source(root/'state',archive)
            with self.assertRaises(ValueError):self.api.snapshot_source(root/'state',root,kind='git',ref='--upload-pack=bad')
            source=root/'code';source.mkdir();(source/'M.bsl').write_text('source',encoding='utf-8')
            report=self.api.snapshot_source(root/'state',source)
            with self.assertRaises(ValueError):self.api.read_source(root/'state',report['artifact_id'],'../M.bsl')

    def test_promisor_repository_is_rejected_before_lazy_fetch(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);source=root/'repo';source.mkdir()
            subprocess.run(['git','-C',str(source),'init','-q'],check=True,capture_output=True)
            subprocess.run(['git','-C',str(source),'config','remote.origin.promisor','true'],check=True,capture_output=True)
            with self.assertRaisesRegex(ValueError,'partial|promisor'):
                self.api.snapshot_source(root/'state',source,kind='git')


if __name__=='__main__':unittest.main()
