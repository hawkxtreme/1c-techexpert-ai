import json
import re
import hashlib
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class PackageTests(unittest.TestCase):
    def test_skill_examples_and_operations_match_the_shipped_catalogue(self):
        from src.techexpert.capabilities import catalogue

        registry = catalogue()
        available = {op['id']: op for op in registry['operations']}
        declared = set()
        for path in sorted((ROOT / 'skills').glob('*/SKILL.md')):
            with self.subTest(skill=path.parent.name):
                text = path.read_text(encoding='utf-8-sig')
                _, header, contract = text.partition('## Контрольные случаи и границы применения')
                self.assertTrue(header)
                self.assertIn(f"схему каталога {registry['schema_version']}.", contract)
                for label in ('Для начала', 'Порядок и результат', 'Успешный случай',
                              'Неполные данные', 'Ошибочный вход', 'Навык неприменим'):
                    self.assertRegex(contract, rf'\*\*{label}\*\* — \S.+')
                line = next(s for s in contract.splitlines() if s.startswith('Доступные варианты — '))
                operations = re.findall(r'`([^`]+)`', line)
                self.assertTrue(operations)
                self.assertEqual(len(set(operations)), len(operations))
                for operation in operations:
                    self.assertIn(operation, available)
                    for key in ('input_schema', 'output_schema', 'data_schema'):
                        self.assertIsInstance(available[operation][key], dict)
                declared.update(operations)
        self.assertEqual(declared, set(available))

    def test_packaging_refuses_stale_knowledge_catalogue(self):
        from shutil import copytree
        from unittest.mock import patch

        from scripts import package_plugin
        from src.techexpert.knowledge import load_library

        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            copytree(ROOT / "knowledge", folder / "knowledge")
            (folder / "README.md").write_bytes((ROOT / "README.md").read_bytes())
            readme = folder / "knowledge/README.md"
            current = load_library(folder / "knowledge")["revision"]
            content = readme.read_text(encoding="utf-8")
            self.assertIn(f"`{current}`", content)
            readme.write_text(content.replace(f"`{current}`", "`previous-edition`", 1), encoding="utf-8")
            archive = folder / "stale.zip"
            with patch.object(package_plugin, "ROOT", folder):
                with self.assertRaisesRegex(ValueError, "refresh the knowledge catalogues"):
                    package_plugin.build(archive)
            self.assertFalse(archive.exists())

    def test_portable_package_runs_from_other_directory_without_private_files(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            package = folder / 'plugin.zip'
            build = subprocess.run([sys.executable, str(ROOT / 'scripts/package_plugin.py'), str(package)],
                                   cwd=folder, capture_output=True, text=True, encoding='utf-8', timeout=20)
            self.assertEqual(build.returncode, 0, build.stderr)
            with zipfile.ZipFile(package) as archive:
                names = archive.namelist()
                self.assertIn('.codex-plugin/plugin.json', names)
                self.assertIn('skills/techexpert/SKILL.md', names)
                self.assertIn('evaluations/sc01-codex-skill.md', names)
                self.assertIn('scripts/sc01_blind.py', names)
                self.assertFalse(any('.local/' in name or '__pycache__/' in name or name.startswith('.git/') for name in names))
                archive.extractall(folder / 'unpacked')
            run = subprocess.run([sys.executable, str(folder / 'unpacked/techexpert.py'), '--state-dir', str(folder / 'state'), 'demo'],
                                 cwd=folder, capture_output=True, text=True, encoding='utf-8', timeout=20)
            self.assertEqual(run.returncode, 0, run.stderr)
            report = json.loads(run.stdout)
            self.assertEqual(report['durations_seconds']['execution'], 2460)
            self.assertTrue((folder / 'unpacked/src/techexpert/assets/init.html').is_file())
            for command,key in ((['templates'],'templates'),(['source-help','jr'],'expected_format')):
                checked=subprocess.run([sys.executable,str(folder/'unpacked/techexpert.py'),*command],cwd=folder,capture_output=True,encoding='utf-8',timeout=20)
                self.assertEqual(checked.returncode,0,checked.stdout+checked.stderr)
                self.assertIn(key,json.loads(checked.stdout))
            help_result=subprocess.run([sys.executable,str(folder/'unpacked/scripts/sc01_blind.py'),'--help'],
                cwd=folder,capture_output=True,encoding='utf-8',timeout=20)
            self.assertEqual(help_result.returncode,0,help_result.stdout+help_result.stderr)
            # Native input remains outside the installed package, as in a real deployment.
            log=folder/'external-tj.txt'
            log.write_bytes((ROOT/'tests/fixtures/native-tj/plain-iso.txt').read_bytes())
            manifest=json.loads((ROOT/'examples/sc01/case.json').read_text(encoding='utf-8'))
            manifest['origin']='provided'
            manifest['sources']=[dict(path=str(log),format='1c-tj-text-v1',platform_version='8.3.27.1989',
                encoding='utf-8',placement='plain',timestamp_format='iso',utc_offset='+03:00')]
            case=folder/'native.json'
            case.write_text(json.dumps(manifest),encoding='utf-8')
            native=subprocess.run([sys.executable,str(folder/'unpacked/techexpert.py'),'--state-dir',
                str(folder/'state'),'analyze',str(case)],cwd=folder,capture_output=True,
                text=True,encoding='utf-8',timeout=20)
            self.assertEqual(native.returncode,0,native.stdout+native.stderr)
            native_report=json.loads(native.stdout)
            self.assertEqual(native_report['native_observations']['event_count'],2)
            self.assertIsNone(native_report['durations_seconds']['execution'])
            # Controlled real fixture and the verified probe sources also travel
            # with the bundle; neither needs this checkout or the platform to read.
            packaged=folder/'unpacked'
            receipt=json.loads((packaged/'examples/sc01/lifecycle-probe/verification.json').read_text(encoding='utf-8'))
            for name, digest in receipt['configuration_source_sha256'].items():
                member=packaged/'examples/sc01/lifecycle-probe'/name
                self.assertEqual(hashlib.sha256(member.read_bytes()).hexdigest(),digest)
            linked=subprocess.run([sys.executable,str(packaged/'techexpert.py'),'--state-dir',str(folder/'state'),
                'analyze',str(packaged/'tests/fixtures/job-lifecycle/completed.json')],cwd=folder,
                capture_output=True,encoding='utf-8',timeout=20)
            self.assertEqual(linked.returncode,0,linked.stdout+linked.stderr)
            linked_report=json.loads(linked.stdout)
            self.assertEqual(linked_report['job_correlation']['native_link']['status'],'established')
            self.assertEqual(linked_report['job_correlation']['native_link']['linked_count'],4)
            self.assertEqual(linked_report['durations_seconds'],dict(queue=None,execution=2,total=None))
            receipt=json.loads((packaged/'examples/sc01/order-load-probe/verification.json').read_text(encoding='utf-8'))
            for name,digest in receipt['configuration_source_sha256'].items():
                self.assertEqual(hashlib.sha256((packaged/'examples/sc01/order-load-probe'/name).read_bytes()).hexdigest(),digest)
            cases=[]
            for variant,count in (('baseline',200),('cached',10)):
                process=subprocess.run([sys.executable,str(packaged/'techexpert.py'),'--state-dir',str(folder/'state'),
                    'analyze',str(packaged/'tests/fixtures/order-load'/(variant+'.json'))],cwd=folder,
                    capture_output=True,encoding='utf-8',timeout=20)
                self.assertEqual(process.returncode,0,process.stdout+process.stderr)
                item=json.loads(process.stdout);cases.append(item['case_id'])
                self.assertEqual(item['order_load']['status'],'observed')
                self.assertEqual(item['order_load']['external_calls']['count'],count)
                self.assertEqual(item['order_load']['result_validation']['actual_count'],200)
            comparison=subprocess.run([sys.executable,str(packaged/'techexpert.py'),'--state-dir',str(folder/'state'),
                'compare','--before',cases[0],'--after',cases[1]],cwd=folder,capture_output=True,encoding='utf-8',timeout=20)
            self.assertEqual(comparison.returncode,0,comparison.stdout+comparison.stderr)
            result=json.loads(comparison.stdout)
            self.assertEqual(result['status'],'not_verified')  # one public pair is not five independent repeats
            self.assertEqual(result['performance']['status'],'inconclusive')
            self.assertEqual(result['result_correctness']['status'],'matches_expected')


if __name__ == '__main__':
    unittest.main()
