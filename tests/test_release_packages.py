"""Update input is a bounded product package with a checked inventory."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from scripts.package_plugin import build
from src.techexpert.inputs import InputError
from src.techexpert.readiness import MANIFEST


class ReleasePackageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.release = self.root / 'valid.zip'
        build(self.release)

    def changed(self, change):
        target = self.root / 'modified.zip'
        with ZipFile(self.release) as source:
            parts = {name: source.read(name) for name in source.namelist()}
        change(parts)
        with ZipFile(target, 'w') as output:
            for name, body in parts.items():
                output.writestr(name, body)
        return target

    @unittest.skipUnless(os.name == 'nt', 'selected Windows file share')
    def test_selected_share_is_read_with_the_same_package_checks(self):
        from src.techexpert import input_files, release_packages

        selected = Path(r'\\training.invalid\releases\TechExpert.zip')
        observed = input_files.read(self.release, release_packages.ARCHIVE_LIMIT, keep=True)
        with patch.object(input_files, 'read', return_value=observed) as read:
            preview = release_packages.read_package(selected)
        read.assert_called_once_with(selected, release_packages.ARCHIVE_LIMIT, keep=True)
        self.assertEqual(preview['path'], str(selected))
        self.assertEqual(preview['identity'], observed[1])

        for path in (r'\\.\pipe\release.zip', r'\\?\UNC\training.invalid\share\release.zip',
                     r'\\training.invalid\share\..\release.zip', r'\\training.invalid\share\release.zip:stream'):
            with self.subTest(path=path), patch.object(input_files, 'read') as read:
                with self.assertRaises(InputError):
                    release_packages.read_package(path)
                read.assert_not_called()

    def test_verifies_whole_package_and_all_shipped_bytes_without_installing(self):
        from src.techexpert.context_disclosure import VIEWS
        from src.techexpert.operation_state import plan_schema
        from src.techexpert.release_packages import read_package
        release = read_package(self.release)
        self.assertEqual(release['path'],str(self.release))
        self.assertEqual(release['identity']['sha256'], hashlib.sha256(self.release.read_bytes()).hexdigest())
        self.assertEqual(release['metadata']['version'], json.loads(release['files']['plugin.json'])['version'])
        self.assertEqual(set(self.root.iterdir()), {self.release})

        program_readers = {
            plan_schema(dict(operation='code.context', arguments=dict(
                scope=dict(views=[dict(kind=kind, attachment='A-1')]))))
            for kind in VIEWS
        }
        self.assertEqual(program_readers - set(release['context_program_schemas']), set())

    def test_build_rejects_an_oversized_member_before_creating_an_archive(self):
        from src.techexpert import release_packages

        target = self.root / 'oversized.zip'
        member_limit = release_packages.package_member_byte_limit
        bibliography = 'docs/knowledge-reading.json'

        def reduced_bibliography_limit(name):
            return 1 if name == bibliography else member_limit(name)

        with patch.object(release_packages, 'package_member_byte_limit', side_effect=reduced_bibliography_limit):
            with self.assertRaisesRegex(ValueError, 'Update size limit exceeded.*knowledge-reading'):
                build(target)
        self.assertFalse(target.exists())

    def test_unexpected_package_entry_is_rejected_even_when_inventory_is_intact(self):
        from src.techexpert.release_packages import read_package
        altered = self.changed(lambda parts: parts.update({'unrecognized-package-content.dat': b'sample'}))
        with self.assertRaisesRegex(InputError, 'package member'):
            read_package(altered)

    def test_integrity_failure_is_distinct_from_all_members_present(self):
        from src.techexpert.release_packages import read_package
        altered = self.changed(lambda parts: parts.update({'skills/setup-and-access/SKILL.md': b'edited'}))
        with self.assertRaisesRegex(InputError, 'digest'):
            read_package(altered)

    def test_rehashed_bundle_still_requires_known_local_plugin_entrypoint(self):
        from src.techexpert.release_packages import read_package
        def runtime(parts):
            configuration=json.loads(parts['.mcp.json'])
            configuration['mcpServers']['techexpert']['command']='another-runner'
            parts['.mcp.json']=json.dumps(configuration).encode()
            inventory=json.loads(parts[MANIFEST])
            inventory['members']['.mcp.json']=hashlib.sha256(parts['.mcp.json']).hexdigest()
            parts[MANIFEST]=json.dumps(inventory).encode()
        with self.assertRaisesRegex(InputError,'MCP configuration'):
            read_package(self.changed(runtime))

    def test_still_reads_earlier_packages_with_the_same_scoped_entrypoint_twice(self):
        from src.techexpert.release_packages import read_package

        def repeat_environment_passthrough(parts):
            name = 'mcp.json'
            manifest = json.loads(parts[name])
            manifest['mcpServers']['techexpert']['env_vars'] = ['TECHEXPERT_STATE_DIR']
            parts[name] = json.dumps(manifest).encode()
            inventory = json.loads(parts[MANIFEST])
            inventory['members'][name] = hashlib.sha256(parts[name]).hexdigest()
            parts[MANIFEST] = json.dumps(inventory).encode()

        earlier = self.changed(repeat_environment_passthrough)
        self.assertEqual(read_package(earlier)['path'], str(earlier))

    def test_runtime_environment_must_match_between_package_entrypoints(self):
        from src.techexpert.release_packages import read_package

        def legacy_compatibility_entry(parts):
            name = '.mcp.json'
            manifest = json.loads(parts[name])
            server = manifest['mcpServers']['techexpert']
            server.pop('env', None)
            parts[name] = json.dumps(manifest).encode()
            inventory = json.loads(parts[MANIFEST])
            inventory['members'][name] = hashlib.sha256(parts[name]).hexdigest()
            parts[MANIFEST] = json.dumps(inventory).encode()

        with self.assertRaisesRegex(InputError, 'MCP configuration'):
            read_package(self.changed(legacy_compatibility_entry))

    def test_reports_runtime_and_knowledge_edits_separately(self):
        from src.techexpert.release_packages import read_package, compare_packages
        def knowledge_revision(parts):
            name = 'knowledge/index.json'
            book = json.loads(parts[name])
            book['revision'] = 'updated-test-knowledge'
            parts[name] = json.dumps(book).encode()
            inventory = json.loads(parts[MANIFEST])
            inventory['members'][name] = hashlib.sha256(parts[name]).hexdigest()
            parts[MANIFEST] = json.dumps(inventory).encode()
        candidate = read_package(self.changed(knowledge_revision))
        report = compare_packages(read_package(self.release), candidate)
        self.assertEqual(report['kind'], 'knowledge_only')
        self.assertEqual(report['components']['knowledge']['changed'], ['knowledge/index.json'])
        self.assertEqual(report['components']['runtime']['changed'], [])
