"""Prepare an operational APDEX target from selected local evidence."""
import json
from pathlib import Path
import tempfile
import unittest

from src.techexpert import artifacts, context_disclosure, context_intake, context_policy, investigations
from src.techexpert import case_impact, operations, source_code, storage
from src.techexpert.inputs import InputError
from src.techexpert.update_state import inspect_state


START = '2026-11-16T10:00:00Z'
END = '2026-11-16T10:05:00Z'
PRIVATE = 'private-operation-context'
XML = '''<MetaDataObject xmlns="http://v8.1c.ru/8.3/MDClasses" version="2.20">
<Configuration><Properties><Name>private-operation-context</Name></Properties><ChildObjects>
<Catalog>КлючевыеОперации</Catalog><InformationRegister>ЗамерыВремени</InformationRegister>
<CommonModule>ОценкаПроизводительности</CommonModule></ChildObjects></Configuration></MetaDataObject>'''


class ApdexPreparationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root / 'state'
        self.doc = investigations.create(self.state, dict(task='Prepare key operation measurements'))

    def request(self, action, key, arguments):
        return dict(schema_version=1, operation=action, operation_key=key, executor_id='test-harness',
                    arguments=arguments, context=dict(investigation_id=self.doc['investigation_id'],
                                                      expected_revision=self.doc['revision']))

    def prepare(self, key, **options):
        return self.request('apdex.prepare', key, dict(investigation_id=self.doc['investigation_id'],
            revision=self.doc['revision'], operation=PRIVATE, **options))

    def intake(self, operation, key, args, *, empty=False):
        result = context_intake.acquire(self.state, context_intake.prepare(self.request(operation, key, args)))
        if empty:
            self.assertEqual((result['status'], result['stop_reason'], result['attachment_status']),
                             ('partial', 'apdex_empty', 'attached'))
        else:
            self.assertEqual(result['status'], 'succeeded', result)
        self.assertNotIn(PRIVATE, json.dumps(result))
        self.doc = investigations.load(self.state, self.doc['investigation_id'])
        return result['attachment']['id'], result['data']['material']['id']

    def posting_sample(self, items, *, episode=None, **options):
        from src.techexpert import apdex_recorded
        if episode:
            self.doc = investigations.create(self.state, dict(task='Проведение', episode=episode))
        path = self.root / (PRIVATE + '.json')
        rows = [dict(id=PRIVATE + str(index), operation=operation, started_at=stamp, duration_seconds=duration,
                     success=ok, extra=PRIVATE) for index, (operation, stamp, duration, ok) in enumerate(items)]
        path.write_text(json.dumps(rows, ensure_ascii=False), encoding='utf-8')
        attachment, target = self.intake('apdex.import', 'selected-postings', dict(measurements=str(path),
                                                                                 inventory_only=True, **options), empty=not rows)
        iid, revision = self.doc['investigation_id'], self.doc['revision']
        scope = dict(investigation_id=iid, revision=revision, attachment=attachment, kind=apdex_recorded.SUMMARY_VIEW)
        self.assertEqual(context_disclosure.read(self.state, scope)['stop_reason'], 'context_policy_required')
        permit = (self.state, iid, revision, ['apdex'], 8192)
        context_policy.save(*permit, context_policy.plan(*permit)['plan_sha256'])
        return scope, target

    def test_summary_separates_posting_actions_and_suppresses_identifiers(self):
        from src.techexpert import apdex_recorded
        order = 'Заказ клиента, команда «Провести»'
        sale = 'Реализация товаров и услуг, команда «Провести»'
        close = order.replace('Провести', 'Провести и закрыть')
        rows = [(order, START, 1200, True), (order, START, 1199.999, False), (order, START, 1199.999, True),
                (order, START, None, False), (close, START, 1, True), (sale, START, 2, True),
                (sale.replace('Провести','Провести и закрыть'), START, 0, False),
                (PRIVATE, START, 1199, True), (sale, END, 5, True)]
        scope, _ = self.posting_sample(rows, start=START, end=END)
        response = context_disclosure.read(self.state, scope)
        self.assertEqual(response['status'], 'succeeded', response)
        self.assertNotIn(PRIVATE, json.dumps(response))
        data = response['data']
        self.assertEqual(data['status'], 'observed')
        self.assertIsNone(data['native_posting_day'])
        self.assertEqual([data[key] for key in ('matched_count', 'unknown_duration', 'excluded_by_duration',
                                                'unclassified_count', 'under_minutes')], [5, 1, 1, 1, 20])
        self.assertEqual(len(data['groups']), 4)
        self.assertEqual([item['count'] for item in data['groups']], [2, 1, 1, 1])
        self.assertEqual([item['reported_failures'] for item in data['groups']], [1, 0, 0, 1])
        self.assertEqual(data['groups'][0]['slowest']['evidence']['id'], 's1:r2')
        for group in data['groups']:
            example = group['slowest']
            detail = dict(scope, kind=apdex_recorded.RECORD_VIEW, record=example['evidence']['id'])
            self.assertEqual(context_disclosure.read(self.state, detail)['data']['record'], example)
            self.assertEqual(example['evidence']['source_sha256'], data['source_sha256'])
        self.assertEqual(context_disclosure.read(self.state, dict(scope, under_minutes=1))['data']['matched_count'], 3)
        for option in (dict(under_minutes=21), dict(limit=1), dict(record='s1:r2'), dict(offset=1)):
            with self.assertRaises(InputError):
                context_disclosure.validate_request(dict(scope, **option))
        from src.techexpert import kernel
        call = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(scope)))
        self.assertEqual(call['exit_code'], 0, call)
        self.assertIn(apdex_recorded.SUMMARY_READER, inspect_state(self.state)['schemata']['context-disclosure'])

    def test_summary_respects_saved_episode_and_exact_operation_when_narrowing(self):
        order = 'Заказ клиента, команда «Провести»'
        sale = 'Реализация товаров и услуг, команда «Провести»'
        rows = [(order, START, 0.1, True), (order, END, 900, False), (sale, START, 880, True)]
        scope, _ = self.posting_sample(rows, episode=dict(start=START, end=END, utc_offset='+00:00'), operation=order)
        data = context_disclosure.read(self.state, scope)['data']
        self.assertEqual((data['matched_count'], data['groups'][0]['slowest']['duration_seconds']), (1, 0.1))
        self.assertTrue(data['operation_filter_applied'])
        outside = dict(scope, window=dict(start=END, end='2026-11-16T10:06:00Z'))
        narrowed = context_disclosure.read(self.state, outside)['data']
        self.assertEqual(narrowed['status'], 'outside_window')
        self.assertTrue(narrowed['disjoint_windows'])
        self.assertEqual(narrowed['groups'], [])

    def test_summary_separates_ineligible_and_unclassified_rows_and_blocks_changed_bytes(self):
        scope, target = self.posting_sample([(PRIVATE, START, 1200, True), (PRIVATE, END, 6, True)])
        self.assertEqual(context_disclosure.read(self.state, scope)['data']['status'], 'no_recognized_postings')
        only_long = dict(scope, window=dict(start=START, end=END))
        self.assertEqual(context_disclosure.read(self.state, only_long)['data']['status'], 'no_eligible_duration')
        report = artifacts.load_artifact(self.state, target)
        source = artifacts.source_path(artifacts.artifact_folder(self.state, target), report['sources'][0], kind='apdex')
        source.write_bytes(b'[]')
        self.assertEqual(context_disclosure.read(self.state, scope)['stop_reason'], 'context_evidence_unavailable')

    def test_summary_program_pins_reader_and_respects_shorter_duration_limit(self):
        import io
        from src.techexpert import kernel
        order = 'Заказ клиента, команда «Провести»'
        scope, _ = self.posting_sample([(order, START, 60, True), (order, END, 59, True)])
        selection = {key: scope[key] for key in ('attachment', 'kind')}
        program = 'return api("context.read", ' + json.dumps(selection) + ')["data"]["matched_count"]'
        args = dict(program=program, scope=dict(views=[dict(selection, under_minutes=1)]))
        path = self.root / 'program.json'
        path.write_text(json.dumps(self.request('code.context', 'posting-program', args)), encoding='utf-8')
        for replayed in (False, True):
            stream = io.StringIO()
            kernel.emit(kernel.invoke(self.state, 'run', dict(request=str(path))), stream)
            run = json.loads(stream.getvalue())
            self.assertEqual(run['status'], 'succeeded', run)
            self.assertEqual((run['data']['value'], run['replayed']), (1, replayed))
        self.assertIn(31, inspect_state(self.state)['schemata']['context-program'])

    def test_summary_empty_file_has_no_invented_day_or_measurement(self):
        scope, _ = self.posting_sample([])
        data = context_disclosure.read(self.state, scope)['data']
        self.assertEqual((data['status'], data['groups'], data['native_posting_day']), ('empty_import', [], None))

    def test_individual_apdex_durations_filter_scope_before_ranking_and_keep_only_typed_fields(self):
        from src.techexpert import apdex_recorded
        selected = self.root / (PRIVATE + '.json')
        name = PRIVATE + ', команда «Провести»'
        def row(index, seconds, *, stamp=START, operation=name, success=True):
            return dict(id=PRIVATE+str(index), operation=operation, started_at=stamp, duration_seconds=seconds,
                        success=success, extra_confidential=PRIVATE)
        rows = [row(1, 1200), row(2, 13.875), row(3, None), row(4, 13.875, success=False), row(5, 550, stamp=END),
                row(6, 105, operation='Чужая операция'), row(7, 1201)]
        selected.write_text(json.dumps(rows, ensure_ascii=False), encoding='utf-8')
        attachment, _ = self.intake('apdex.import', 'selected-apdex-rows',
                                    dict(measurements=str(selected), inventory_only=True, operation=name, start=START, end=END))
        iid, revision = self.doc['investigation_id'], self.doc['revision']
        scope = dict(investigation_id=iid, revision=revision, attachment=attachment)
        def read(kind, **options):
            return context_disclosure.read(self.state, dict(scope, kind=kind, **options))
        self.assertEqual(read(apdex_recorded.RANK_VIEW)['stop_reason'], 'context_policy_required')
        permit = (self.state, iid, revision, ['apdex'], 8192)
        context_policy.save(*permit, context_policy.plan(*permit)['plan_sha256'])
        first = read(apdex_recorded.RANK_VIEW, limit=1)
        self.assertEqual(first['status'], 'succeeded', first)
        self.assertNotIn(PRIVATE, json.dumps(first))
        summary = first['data']
        self.assertEqual((summary['under_minutes'],summary['matched_count'],summary['excluded_by_duration'],
                          summary['unknown_duration'],summary['next_offset']), (20, 2, 2, 1, 1))
        self.assertEqual(summary['records'][0]['evidence']['id'], 's1:r2')
        second = read(apdex_recorded.RANK_VIEW, offset=1)['data']['records'][0]
        self.assertEqual((second['evidence']['id'],second['reported_success'],second['action']), ('s1:r4',False,'post'))
        self.assertEqual(second['document_kind'],'other')
        self.assertEqual(second['operation_alias'],summary['records'][0]['operation_alias'])
        self.assertEqual(read(apdex_recorded.RECORD_VIEW, record='s1:r2')['data']['record'], summary['records'][0])
        for record in ('s1:r1','s1:r3','s1:r5','s1:r6'):
            self.assertEqual(read(apdex_recorded.RECORD_VIEW,record=record)['stop_reason'],'context_evidence_unavailable')
        self.assertEqual(read(apdex_recorded.RANK_VIEW,window=dict(start=END,end='2026-11-16T10:06:00Z'))['data']['matched_count'],0)
        with self.assertRaises(InputError):
            context_disclosure.validate_request(dict(scope, kind=apdex_recorded.RECORD_VIEW,record='s2:r2'))

    def test_group_only_the_same_row_of_the_same_file_and_profile(self):
        from src.techexpert import portal_jr_measurements as jr
        def identify(digest='a', number=1, scope='same', profile='same', report=None, record=None):
            data = dict(evidence=dict(row_index=number, id=record or f's1:r{number}', source_sha256=digest * 64))
            return jr._file_row_key(dict(sources=[dict(sha256=(report or digest) * 64)]),data,scope,profile)
        reference = identify()
        self.assertEqual(reference,identify())
        for other in (identify('b'),identify(number=2),identify(scope='other'),identify(profile='other')):
            self.assertNotEqual(reference,other)
        for kwargs in (dict(number=0),dict(report='b'),dict(record='s1:r2')):
            with self.assertRaises(InputError):
                identify(**kwargs)

    def test_save_only_the_selected_sealed_page_with_no_new_disclosure(self):
        import subprocess
        import sys
        from unittest.mock import patch
        from src.techexpert import apdex_recorded, portal_jr_measurements as journal, portal_observation

        selected = self.root / 'page.json'
        selected.write_text(json.dumps([
            dict(id=f'{PRIVATE}-{i}', operation='Заказ клиента, команда «Провести»', started_at=START,
                 duration_seconds=duration, success=True)
            for i, duration in enumerate((59.999, 300.0, 620.706, 1200.0, 60.0))]), encoding='utf-8')
        attachment, artifact = self.intake('apdex.import', 'portal-page', dict(measurements=str(selected), inventory_only=True))
        iid, revision = self.doc['investigation_id'], self.doc['revision']

        def permission(categories):
            args = (self.state, iid, revision, categories, 8192)
            context_policy.save(*args, context_policy.plan(*args)['plan_sha256'])

        def command(*args):
            product = Path(__file__).resolve().parents[1] / 'techexpert.py'
            result = subprocess.run([sys.executable, '-B', '-X', 'utf8', str(product), '--state-dir', str(self.state), *map(str, args)],
                                    capture_output=True, encoding='utf-8', timeout=40)
            self.assertNotIn(PRIVATE, result.stdout + result.stderr)
            return result.returncode, json.loads(result.stdout)

        permission(['apdex'])
        code, reply = command('context-read', iid, '--revision', revision, apdex_recorded.RANK_VIEW,
                              '--attachment', attachment, '--under-minutes', 20, '--offset', 0, '--limit', 2)
        self.assertEqual(code, 0, reply)
        call = reply['kernel_call_id']
        self.assertEqual(reply['data']['matched_count'], 4)
        self.assertEqual(portal_observation.saved_measurements(self.state, None)['rows'], [])
        receipts = set((self.state / 'context-disclosure').rglob('*.json'))
        with self.assertRaises(InputError):
            journal.save(self.state, iid, revision, call, expected_kind=journal.APDEX_KIND)
        with self.assertRaises(InputError):
            journal.save_apdex_page(self.state, iid, revision + 1, call)
        with patch.object(journal, '_MAX_PINS', 1), self.assertRaises(InputError):
            journal.save_apdex_page(self.state, iid, revision, call)
        self.assertEqual(journal.candidates(self.state), ([], 0))
        code, saved = command('kernel-call', call, '--save-apdex-page-for', iid, '--revision', revision)
        self.assertEqual(code, 0, saved)
        self.assertEqual(saved, dict(status='saved', kind=journal.APDEX_KIND, count=2, next_offset=2))
        with patch.object(journal, '_MAX_PINS', 2):
            self.assertEqual(journal.save_apdex_page(self.state, iid, revision, call), saved)
        self.assertEqual(receipts, set((self.state / 'context-disclosure').rglob('*.json')))
        self.assertIn(35, inspect_state(self.state)['schemata']['context-disclosure'])
        rows = portal_observation.saved_measurements(self.state, None, duration_mode='min5')['rows']
        self.assertEqual(sorted(row['duration_ms'] for row in rows), [300000, 620706])
        self.assertEqual(len(portal_observation.saved_measurements(self.state, None)['rows']), 2)
        for row in rows:
            self.assertEqual(row['origin'], 'measurement_file')
            self.assertNotIn('base_scope', row)
            detail = journal.read(self.state, row['reference'], expected_kind=journal.APDEX_KIND)
            number = 3 if row['duration_ms'] == 620706 else 2
            self.assertEqual(detail['row_index'], number)
            request = portal_observation.saved_measurement_request(self.state, dict(kind=row['kind'], reference=row['reference']))
            self.assertIn('apdex-measurement', request['text'])
            self.assertIn(f's1:r{number}', request['text'])
            self.assertNotIn(PRIVATE, request['text'])
        self.assertNotEqual(rows[0]['reference'], rows[1]['reference'])
        # A rehashed reference to an otherwise valid row outside this page still fails the sealed membership check.
        pin = journal._pin(self.state, rows[0]['reference']['measurement_id'])
        forged = dict(pin, page_record='s1:r5')
        forged_key = journal._identifier(forged)
        with patch.object(journal, '_pin', return_value=forged):
            with self.assertRaises(InputError):
                journal.read(self.state, dict(measurement_id=forged_key), expected_kind=journal.APDEX_KIND)
            with self.assertRaises(InputError):
                journal.recorded_duration(self.state, forged_key, expected_kind=journal.APDEX_KIND)
        source = artifacts.source_path(artifacts.artifact_folder(self.state, artifact),
                                       artifacts.load_artifact(self.state, artifact)['sources'][0])
        raw = source.read_bytes()
        source.write_bytes(raw + b' ')
        with self.assertRaises(InputError):
            journal.save_apdex_page(self.state, iid, revision, call)
        with self.assertRaises(InputError):
            journal.read(self.state, rows[0]['reference'], expected_kind=journal.APDEX_KIND)
        source.write_bytes(raw)
        permission(['jr'])
        self.assertEqual(portal_observation.saved_measurements(self.state, None)['rows'], [])
        with self.assertRaises(InputError):
            journal.save_apdex_page(self.state, iid, revision, call)
        with self.assertRaises(InputError):
            journal.read(self.state, rows[0]['reference'], expected_kind=journal.APDEX_KIND, for_chat=True)

    def _save_ranked_pages(self, *offsets, limit=8):
        from src.techexpert import apdex_recorded, kernel, portal_jr_measurements as journal
        items = [('Заказ клиента, команда «Провести»', START, 60 + i * 60, True) for i in range(8)]
        scope, _ = self.posting_sample(items)
        for offset in offsets:
            selection = dict(scope, kind=apdex_recorded.RANK_VIEW, limit=limit, offset=offset)
            call = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(selection)))
            self.assertEqual(call['exit_code'], 0, call)
            journal.save_apdex_page(self.state, scope['investigation_id'], scope['revision'], call['call_id'])
        return scope

    def test_ranked_page_and_single_record_link_match_only_for_the_identical_selection(self):
        from src.techexpert import apdex_recorded, kernel, portal_jr_measurements as journal, portal_observation

        scope = self._save_ranked_pages(0, limit=2)
        rows = portal_observation.saved_measurements(self.state, None)['rows']
        self.assertEqual(len({r['handoff_key'] for r in rows}), 2)
        first = rows[0]
        address = journal.read(self.state, first['reference'], expected_kind=journal.APDEX_KIND, for_chat=True)
        self.assertNotIn('handoff_key', address)
        call = kernel.invoke(self.state, 'context-read', dict(selection=context_disclosure.compact(address)))
        self.assertEqual(call['exit_code'], 0)
        pin = journal.save(self.state, scope['investigation_id'], scope['revision'], call['call_id'],
                           expected_kind=journal.APDEX_KIND)
        again = portal_observation.saved_measurements(self.state, None)['rows']
        single, = (r for r in again if r['reference'] == pin['reference'])
        self.assertNotEqual(first['reference'], single['reference'])
        self.assertEqual(first['handoff_key'], single['handoff_key'])
        self.assertEqual(len(again), 3)
        self.assertEqual(address['kind'], apdex_recorded.RECORD_VIEW)
        self.assertEqual(journal.read(self.state, single['reference'], expected_kind=journal.APDEX_KIND,
                                      for_chat=True), address)
        for key, changed in [('revision', address['revision'] + 1), ('investigation_id', 'b' * 32),
                             ('attachment', 'A-99'), ('record', 's1:r998')]:
            alternative = dict(address, **{key:changed})
            self.assertNotEqual(journal._handoff_key(alternative, alternative['attachment'], alternative['record']),
                                first['handoff_key'])

    def test_ranked_list_shares_one_reply_but_rechecks_before_delivery(self):
        from unittest.mock import patch
        from src.techexpert import portal_jr_measurements as journal, portal_observation

        self._save_ranked_pages(0)
        with (patch.object(journal, '_verified', wraps=journal._verified) as opened,
              patch.object(journal, '_apdex_detail', wraps=journal._apdex_detail) as detail):
            page = portal_observation.saved_measurements(self.state, None, duration_mode='min5')
            self.assertEqual(sorted(row['duration_ms'] for row in page['rows']), [300000, 360000, 420000, 480000])
            self.assertEqual(detail.call_count, 4)
            self.assertEqual(opened.call_count, 2)
            self.assertEqual(page['unavailable'], 0)
            again = portal_observation.saved_measurements(self.state, None, duration_mode='min1')
            self.assertEqual(len(again['rows']), 8)
            self.assertEqual(opened.call_count, 4)
            journal.read(self.state, again['rows'][0]['reference'], expected_kind=journal.APDEX_KIND)
            self.assertEqual(opened.call_count, 5)

    def test_permission_change_during_ranked_list_withholds_every_affected_row(self):
        from unittest.mock import patch
        from src.techexpert import portal_jr_measurements as journal, portal_observation

        scope = self._save_ranked_pages(0)
        original = journal._apdex_detail
        changed = False

        def revoke(*args):
            nonlocal changed
            detail = original(*args)
            if not changed:
                permission = (self.state, scope['investigation_id'], scope['revision'], ['jr'], 8192)
                context_policy.save(*permission, context_policy.plan(*permission)['plan_sha256'])
                changed = True
            return detail

        with patch.object(journal, '_apdex_detail', side_effect=revoke):
            page = portal_observation.saved_measurements(self.state, None, duration_mode='20')
        self.assertTrue(changed)
        self.assertEqual(page['rows'], [])
        self.assertEqual(page['unavailable'], 8)
        self.assertEqual(portal_observation.saved_measurements(self.state, None)['rows'], [])

    def test_replaced_ranked_result_does_not_invalidate_an_unrelated_page(self):
        from unittest.mock import patch
        from src.techexpert import portal_jr_measurements as journal, portal_observation, kernel

        self._save_ranked_pages(0, 4, limit=4)
        original = journal.RankedPages.detail
        changed = []

        def replace(reader, key):
            detail = original(reader, key)
            if not changed:
                pin = journal._pin(self.state, key)
                response = kernel.folder(self.state, pin['call_id']) / 'response.json'
                response.write_bytes(response.read_bytes() + b' ')
                changed.append(key)
            return detail

        with patch.object(journal.RankedPages, 'detail', replace):
            page = portal_observation.saved_measurements(self.state, None, duration_mode='20')
        self.assertEqual(len(changed), 1)
        self.assertEqual(len(page['rows']), 4)
        self.assertEqual(page['unavailable'], 4)
        self.assertNotIn(changed[0], [row['reference']['measurement_id'] for row in page['rows']])

    def test_pinned_apdex_measurement_rechecks_the_file_and_current_permission(self):
        import subprocess
        import sys
        from src.techexpert import apdex_recorded, portal_jr_measurements, portal_observation

        selected = self.root / 'measurements.json'
        selected.write_text(json.dumps([dict(id=PRIVATE, operation='Заказ клиента, команда «Провести»',
            started_at=START, duration_seconds=13.875, success=True)]), encoding='utf-8')
        attachment, artifact = self.intake('apdex.import', 'apdex-for-portal', dict(measurements=str(selected), inventory_only=True))
        iid, revision = self.doc['investigation_id'], self.doc['revision']
        def permission(categories):
            args=(self.state,iid,revision,categories,8192)
            context_policy.save(*args,context_policy.plan(*args)['plan_sha256'])
        permission(['apdex'])
        product=Path(__file__).resolve().parents[1]/'techexpert.py'
        def cli(*args):
            action=subprocess.run([sys.executable,'-B','-X','utf8',str(product),'--state-dir',str(self.state),*map(str,args)],
                                  capture_output=True,encoding='utf-8',timeout=40)
            self.assertNotIn(PRIVATE,action.stdout+action.stderr)
            return action.returncode,json.loads(action.stdout)
        code, result=cli('context-read',iid,'--revision',revision,apdex_recorded.RECORD_VIEW,'--attachment',attachment,'--record','s1:r1')
        self.assertEqual(code,0,result)
        code, saved=cli('kernel-call',result['kernel_call_id'],'--save-apdex-measurement-for',iid,'--revision',revision)
        self.assertEqual(code,0,saved)
        row, = portal_observation.saved_measurements(self.state,None,duration_mode='20')['rows']
        self.assertEqual((row['title'],row['duration_ms'],row['kind']),('Заказ клиента · Провести',13875,'apdex_measurement'))
        receipt=portal_observation.saved_measurement_request(self.state,dict(kind=row['kind'],reference=saved['reference']))
        self.assertIn('s1:r1',receipt['text'])
        self.assertNotIn(PRIVATE,receipt['text'])
        self.assertNotEqual(cli('kernel-call',result['kernel_call_id'],'--save-jr-measurement-for',iid,'--revision',revision)[0],0)
        detail=lambda:portal_jr_measurements.read(self.state,saved['reference'],expected_kind=portal_jr_measurements.APDEX_KIND)
        self.assertEqual(detail()['row_index'],1)
        self.assertEqual((row['origin'], detail()['origin']), ('measurement_file', 'measurement_file'))
        self.assertEqual(row['file_row_key'], detail()['file_row_key'])
        self.assertNotIn('episode_key', row)
        self.assertNotIn('base_scope', row)
        source=artifacts.source_path(artifacts.artifact_folder(self.state,artifact),artifacts.load_artifact(self.state,artifact)['sources'][0])
        raw=source.read_bytes()
        source.write_bytes(raw+b' ')
        with self.assertRaises(InputError):
            detail()
        source.write_bytes(raw)
        permission(['jr'])
        self.assertEqual(portal_observation.saved_measurements(self.state,None,duration_mode='20')['rows'],[])
        with self.assertRaises(InputError):
            portal_observation.saved_measurement_request(self.state,dict(kind=row['kind'],reference=saved['reference']))

    def test_prepare_reads_retained_execution_with_bounds_and_pins_the_case(self):
        fixture = Path(__file__).parent / 'fixtures/order-load/cached.json'
        case = storage.investigate(fixture, self.state)
        iid = self.doc['investigation_id']
        self.doc = investigations.revise(self.state, iid, dict(attachments=[
            dict(id='A-execution', kind='case', target_id=case['case_id'])]), expected_revision=1)
        request = self.prepare('execution-target', measurement_attachments=['A-execution'], target_seconds=3)
        completed = operations.run(self.state, request)
        self.assertEqual(completed['status'], 'succeeded', completed)
        report = completed['data']['result']
        sample = report['measurements']
        self.assertEqual(sample['profile'], 'saved_case_execution')
        self.assertEqual((sample['selected'], sample['uncertain_bounds']), (1, 1))
        self.assertEqual(sample['duration_seconds']['median'], 3)
        self.assertIsNone(sample['score_at_target'])
        proof, = sample['execution_evidence']
        self.assertEqual(proof['bounds_seconds'], [2, 4])
        self.assertEqual(proof['case_id'], case['case_id'])
        self.assertEqual(proof['records'][0]['sha256'], case['metrics'][1]['evidence'][0]['sha256'])
        self.assertEqual([(item['kind'], item['id']) for item in report['dependencies']], [('cases', case['case_id'])])
        self.assertTrue(operations.run(self.state, request)['replayed'])
        label, artifact_id = self.intake('apdex.prepare', 'execution-target-at-upper-bound', dict(
            investigation_id=iid, revision=self.doc['revision'], operation=PRIVATE,
            measurement_attachments=['A-execution'], target_seconds=4))
        reached = artifacts.load_artifact(self.state, artifact_id)['result']['measurements']
        self.assertEqual(reached['score_at_target'], 1)
        selection = dict(investigation_id=iid, revision=self.doc['revision'], attachment=label, kind='apdex-setup')
        self.assertEqual(context_disclosure.read(self.state, selection)['stop_reason'], 'context_policy_required')
        permission = (self.state, iid, self.doc['revision'], ['apdex'], 4096)
        context_policy.save(*permission, context_policy.plan(*permission)['plan_sha256'])
        view = context_disclosure.read(self.state, selection)['data']['measurements']
        self.assertEqual(view['profile'], 'saved_case_execution')
        self.assertNotIn('execution_evidence', view)
        self.assertNotIn(case['case_id'], json.dumps(view))
        self.assertIn(2, inspect_state(self.state)['schemata']['apdex-preparation'])
        _, digest = storage.load_case(self.state, case['case_id'], with_digest=True)
        impact = case_impact.observed(self.state, case, digest, 's2')
        affected, = [row for row in impact['investigations'] if row['revision'] == self.doc['revision']]
        self.assertEqual(affected['attachments'], ['A-execution', label])
        source = self.state / 'cases' / case['case_id'] / 'sources/s2.bin'
        source.write_bytes(source.read_bytes() + b' ')
        with self.assertRaises(InputError):
            operations.result(self.state, completed['run_id'])

    def test_recorded_cancellation_counts_as_an_unsuccessful_attempt(self):
        fixture = Path(__file__).parent / 'fixtures/order-load/cached.json'
        manifest = json.loads(fixture.read_text(encoding='utf-8'))
        for source in manifest['sources']:
            source['path'] = str((fixture.parent / source['path']).resolve())
        controller = next(source for source in manifest['sources'] if source.get('role') == 'controller')
        capture = json.loads(Path(controller['path']).read_text(encoding='utf-8'))
        capture['final_job_snapshot']['job_state_code'] = 'canceled'
        controller['path'] = str(self.root / 'canceled-controller.json')
        storage.write_json(Path(controller['path']), capture)
        path = self.root / 'canceled.json'
        storage.write_json(path, manifest)
        case = storage.investigate(path, self.state)
        self.assertEqual(case['job_correlation']['job_lifecycle']['state'], 'canceled')
        self.doc = investigations.revise(self.state, self.doc['investigation_id'], dict(attachments=[
            dict(id='A-canceled', kind='case', target_id=case['case_id'])]), expected_revision=1)
        result = operations.run(self.state, self.prepare('canceled-attempt',
            measurement_attachments=['A-canceled'], target_seconds=4))['data']['result']['measurements']
        self.assertEqual(result['apdex'], dict(satisfied=0, tolerating=0, frustrated=1, unknown=0))
        self.assertEqual(result['score_at_target'], 0)

    def test_prepares_from_configuration_and_measurements_without_inventing_a_target(self):
        export = self.root / PRIVATE
        export.mkdir()
        metadata = export / 'Configuration.xml'
        metadata.write_text(XML, encoding='utf-8')
        revision = self.doc['revision']
        iid = self.doc['investigation_id']
        comparison = (self.state, iid, revision, ['comparison'], 4096)
        context_policy.save(*comparison, context_policy.plan(*comparison)['plan_sha256'])
        cfg, source_id = self.intake('source.snapshot', 'selected-config', dict(path=str(export)))
        measurements = self.root / (PRIVATE + '.json')
        measurements.write_text(json.dumps([
            dict(id='r1', operation=PRIVATE, started_at=START, duration_seconds=3, success=True),
            dict(id='r2', operation=PRIVATE, started_at='2026-11-16T10:01:00Z', duration_seconds=7, success=True),
            dict(id='r3', operation=PRIVATE, started_at='2026-11-16T10:02:00Z', duration_seconds=None, success=False),
            dict(id='r4', operation=PRIVATE, started_at=END, duration_seconds=20, success=True),
            dict(id='r5', operation='other operation', started_at=START, duration_seconds=60, success=True),
        ]), encoding='utf-8')
        samples, artifact_id = self.intake('apdex.import', 'inventory-without-target',
            dict(measurements=str(measurements), inventory_only=True))
        imported = artifacts.load_artifact(self.state, artifact_id)['result']
        self.assertEqual(imported['operation_count'], 2)
        self.assertIsNone(imported['target_seconds'])
        self.assertIsNone(imported['score'])
        assessment = dict(summary='Cause still requires TЖ evidence', cause_state='insufficient_data',
                          evidence=[], limitations=[], recommendations=[], references=[])
        self.doc = investigations.revise(self.state, iid, dict(assessment=assessment),
                                          expected_revision=self.doc['revision'])

        base = dict(configuration=cfg, measurement_attachments=[samples], baseline_window=dict(start=START, end=END),
                    priority='high', configuration_access='unavailable')
        incomplete = operations.run(self.state, self.prepare('missing-target', **base))
        self.assertEqual(incomplete['status'], 'succeeded', incomplete)
        data = incomplete['data']['result']
        self.assertEqual(data['configuration']['status'], 'markers_declared')
        self.assertEqual(data['configuration']['runtime_availability'], 'unknown')
        self.assertEqual(data['measurements']['duration_seconds']['median'], 5)
        self.assertEqual(data['measurements']['selected'], 3)
        self.assertIsNone(data['measurements']['score_at_target'])
        self.assertIn('choose_target', data['next_actions'])
        self.assertEqual(data['configuration_responsibility'], 'administrator')

        request = self.prepare('chosen-target', **base, target_seconds=4, target_score=.8,
            boundary=dict(start='Start background operation', end='Completion with committed result'),
            target_reason=PRIVATE, verification_window=dict(start=END, end='2026-11-16T10:10:00Z'))
        prepared = context_intake.prepare(request)
        result = context_intake.acquire(self.state, prepared)
        self.assertEqual(result['status'], 'succeeded', result)
        self.assertEqual(set(result['data']), {'material'})
        self.assertNotIn(PRIVATE, json.dumps(result))
        link = result['attachment']
        linked = investigations.load(self.state, iid)
        self.assertEqual(linked['assessment'], self.doc['assessment'])
        self.assertEqual(linked['analysis_basis_sha256'], self.doc['analysis_basis_sha256'])
        selection = dict(investigation_id=iid, revision=link['revision'], attachment=link['id'], kind='apdex-setup')
        self.assertEqual(context_disclosure.read(self.state, selection)['stop_reason'], 'context_category_not_allowed')
        permission = (self.state, iid, self.doc['revision'], ['comparison', 'apdex'], 4096)
        context_policy.save(*permission, context_policy.plan(*permission)['plan_sha256'])
        opened = context_disclosure.read(self.state, selection)
        self.assertEqual(opened['status'], 'succeeded', opened)
        self.assertEqual(opened['disclosure']['category'], 'apdex')
        safe = opened['data']
        self.assertEqual(safe['measurements']['score_at_target'], .5)
        self.assertEqual(safe['goal'], dict(target_seconds=4, target_score=.8, threshold_origin='caller_selected'))
        self.assertTrue(safe['windows']['verification_selected'])
        self.assertNotIn(PRIVATE, json.dumps(opened))
        self.assertNotIn(START, json.dumps(opened))
        metadata.unlink()
        measurements.unlink()
        replay = context_intake.acquire(self.state, prepared)
        self.assertTrue(replay['replayed'])
        self.assertEqual(replay['attachment'], link)
        self.assertEqual(context_disclosure.read(self.state, selection)['data'], safe)
        saved = self.state / 'artifacts' / source_id / 'sources' / 's1.bin'
        saved.write_bytes(saved.read_bytes() + b' ')
        self.assertEqual(context_disclosure.read(self.state, selection)['stop_reason'], 'context_evidence_unavailable')
        with self.assertRaises(InputError):
            operations.result(self.state, result['run_id'])

    def test_unrelated_text_and_ambiguous_exports_are_not_capability_proof(self):
        export = self.root / 'configuration'
        export.mkdir()
        empty = XML.replace('<ChildObjects>', '<Ignored>').replace('</ChildObjects>', '</Ignored>')
        (export / 'Configuration.xml').write_text(empty, encoding='utf-8')
        reports = [source_code.snapshot_source(self.state, export)]
        nested = export / 'other'
        nested.mkdir()
        (nested / 'Configuration.xml').write_text(XML, encoding='utf-8')
        reports.append(source_code.snapshot_source(self.state, export))
        attachments = [dict(id=f'A-export-{i}', kind='artifact', target_id=report['artifact_id'])
                       for i, report in enumerate(reports)]
        self.doc = investigations.revise(self.state, self.doc['investigation_id'], dict(attachments=attachments),
                                          expected_revision=1)
        for index, status in enumerate(('markers_not_found', 'ambiguous_export')):
            with self.subTest(status=status):
                result = operations.run(self.state, self.prepare(f'config-{index}', configuration=attachments[index]['id']))
                self.assertEqual(result['status'], 'succeeded', result)
                found = result['data']['result']
                self.assertEqual(found['configuration']['status'], status)
                self.assertEqual(found['configuration']['runtime_availability'], 'unknown')
                self.assertEqual(found['measurements']['status'], 'not_selected')

        request = self.prepare('overlapping', baseline_window=dict(start=START, end=END),
                               verification_window=dict(start=START, end=END))
        prepared = operations.run(self.state, request)['data']['result']
        self.assertEqual(prepared['windows']['relation'], 'overlap')
        self.assertIn('review_window_selection', prepared['next_actions'])
