"""Portal routing stays private across initial, edited and previously saved incident drafts."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from src.techexpert import (case_prompts, incident_drafts as drafts, investigations,
                            portal_handoff, portal_observation, profile_catalogue, profile_setup, profiles)
from src.techexpert.inputs import InputError


class IncidentPortalRequests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.state = Path(folder.name)
        base = dict(id='base', name='PrivateBase', mode='server', connection='Srvr=first.invalid;Ref=copy;')
        source = dict(id='measurements', type='apdex', path=str(self.state/'private.json'),
                      base_ids=['base'], settings={})
        self.profile = profiles.save_profile(self.state, dict(schema_version=1, name='PrivateProfile',
                                                             bases=[base], sources=[source]))
        self.selection = dict(reference=None, profile_revision=1, base_id='base')

    def test_exchange_keeps_a_subject_and_employee_additions_without_internal_references(self):
        selection = profile_setup.inspect(self.state, connection_id='new')['selection']
        peer = dict(self.profile['bases'][0], connection='Srvr=second.invalid;Ref=copy;')
        view = dict(schema_version=1, name='OtherProfile', bases=[peer], sources=[])
        preview = profile_setup.preview(self.state, dict(selection=selection, edit=dict(view=view)))
        profile_setup.apply(self.state, preview['plan'], expected_sha256=preview['plan_sha256'])
        ref = profile_catalogue.listing(self.state)['connections'][0]['reference']
        other = dict(reference=ref, profile_revision=ref['profile_revision'], base_id='base')
        prompt = case_prompts.prepare(self.state, dict(topic='exchange', selection=other,
                                                     peer=self.selection, day=None))['text']
        task = 'Зависло после отправки.\r\n' + prompt.replace('\n', '\r\n') + '\r\nПовтор в обед. password=private-pass'
        case = investigations.create(self.state, dict(task=task))
        draft = drafts.prepare(self.state, case['investigation_id'])
        self.assertIn('Задержка или ошибка обмена', draft['title'])
        self.assertIn('Повтор в обед.', draft['body'])
        self.assertTrue(draft['requires_human_review'])
        self.assertFalse(draft['published'])
        self.assertTrue(draft['redactions']['portal_handoff'])
        destination = self.state/'review.zip'
        drafts.export(self.state, draft['draft_id'], destination, expected_sha256=draft['preview_sha256'])
        with ZipFile(destination) as archive:
            public = b''.join(archive.read(name) for name in archive.namelist()).decode()
        public += Path(draft['local_preview_path']).read_text(encoding='utf-8')
        for internal in ('[ТЭ1:', 'Запрос ТехЭксперта', ref['connection_id'], 'private-pass', 'first.invalid',
                         portal_handoff.label(self.state), prompt.splitlines()[-1][-65:-1]):
            self.assertNotIn(internal, public)
        self.assertEqual(investigations.load(self.state, case['investigation_id'])['task'], task)

    def test_edited_text_and_old_style_references_are_cleaned_before_review(self):
        case = investigations.create(self.state, dict(task='Медленный отчёт'))
        first = drafts.prepare(self.state, case['investigation_id'])
        self.assertEqual(drafts._load(self.state, first['draft_id'])[2]['sanitizer_version'], 12)
        self.assertEqual(first, drafts.prepare(self.state, case['investigation_id']))
        prompt = case_prompts.file_request(self.state, dict(selection=self.selection, source_id='measurements'))['text']
        fields = f"Обращение {case['investigation_id']}, Сохранённое подключение {'e'*32}, registration_sha256={'c'*64}"
        second = drafts.edit(self.state, first['draft_id'], title='Медленные операции',
                             body=prompt+'\n'+fields, expected_sha256=first['preview_sha256'])
        self.assertIn('Медленные операции по замерам из файла', second['body'])
        self.assertNotEqual(first['preview_sha256'], second['preview_sha256'])
        for value in (case['investigation_id'], 'e'*32, 'c'*64, 'selection_sha256=', '[ТЭ1:'):
            self.assertNotIn(value, second['body'])
        with self.assertRaisesRegex(InputError, 'preview'):
            drafts.export(self.state, first['draft_id'], self.state/'stale.zip', expected_sha256=first['preview_sha256'])
        self.assertFalse((self.state/'stale.zip').exists())
        self.assertEqual(drafts.prepare(self.state, case['investigation_id']), second)
        for incomplete in (prompt.splitlines()[0], prompt.splitlines()[-1], prompt[:-5]):
            with self.assertRaises(InputError):
                drafts.edit(self.state, second['draft_id'], title=incomplete, body=second['body'],
                            expected_sha256=second['preview_sha256'])
        self.assertEqual(drafts.preview(self.state, second['draft_id']), second)

    def test_json_excerpt_has_a_public_subject_without_the_routing_line_or_selection_hash(self):
        from src.techexpert.artifacts import save_artifact

        prompt = case_prompts.file_request(self.state, dict(selection=self.selection, source_id='measurements'))['text']
        raw = json.dumps(dict(message=prompt.replace('\n', '\r\n'), password='private-pass')).encode()
        artifact = save_artifact(self.state, 'test', {}, [('observation.json', raw)], {})
        iid = investigations.create(self.state, dict(task='Медленные операции'))['investigation_id']
        investigations.revise(self.state, iid, dict(
            attachments=[dict(id='A-file', kind='artifact', target_id=artifact['artifact_id'])],
            evidence=[dict(id='E-file', attachment='A-file', record='s1')]), expected_revision=1)
        result = drafts.prepare(self.state, iid, evidence_ids=['E-file'])
        excerpt = next(f['text'] for f in result['files'] if f['path'].startswith('evidence/'))
        self.assertIn('Медленные операции по замерам из файла', excerpt)
        self.assertNotIn(prompt.split('selection_sha256=')[1].split()[0], excerpt)
        self.assertNotIn('private-pass', excerpt)
        self.assertNotIn('selection_sha256=', result['body'])
        self.assertNotIn('[ТЭ1:', result['body'])

    def test_reprepare_preserves_the_old_sealed_preview_without_reusing_its_approval(self):
        prompt = portal_observation.first_measurement_request(self.state)['text']
        iid = investigations.create(self.state, dict(task=prompt))['investigation_id']
        with patch.object(portal_handoff, 'has_private_fields', return_value=False):
            old = drafts.prepare(self.state, iid)
        previous = Path(old['local_preview_path'])
        before = previous.read_bytes()
        self.assertIn('[ТЭ1:', old['body'])
        with self.assertRaises(InputError):
            drafts.preview(self.state, old['draft_id'])
        with self.assertRaises(InputError):
            drafts.export(self.state, old['draft_id'], self.state/'old.zip', expected_sha256=old['preview_sha256'])
        self.assertFalse((self.state/'old.zip').exists())
        clean = drafts.prepare(self.state, iid)
        self.assertIn('Поиск медленной операции', clean['title'])
        self.assertNotIn('[ТЭ1:', json.dumps(clean, ensure_ascii=False))
        self.assertNotEqual(clean['draft_id'], old['draft_id'])
        self.assertNotEqual(clean['preview_sha256'], old['preview_sha256'])
        with self.assertRaisesRegex(InputError, 'preview'):
            drafts.export(self.state, clean['draft_id'], self.state/'old.zip', expected_sha256=old['preview_sha256'])
        self.assertEqual(drafts._load(self.state, clean['draft_id'])[2]['sanitizer_version'], 13)
        self.assertEqual(previous.read_bytes(), before)
        self.assertEqual(clean, drafts.prepare(self.state, iid))
