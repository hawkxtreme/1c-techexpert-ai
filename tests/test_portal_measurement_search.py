"""Search the values that the employee sees in the desktop measurement list."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from portal_browser import run_portal_scenario
from src.techexpert import artifacts, gui, os_metrics, os_probe, portal_handoff, portal_jr_measurements, portal_observation
from src.techexpert.inputs import InputError


SCENARIO = r"""
    await click(tab('observation'));
    const list = q('#saved-measurement-list');
    const input = q('#saved-measurement-filter');
    const search = value => {
      input.value = value;
      input.dispatchEvent(new Event('input'));
    };
    check(list.children.length === 2, 'two identically titled stage measurements');
    search('этап 17,209');
    check(list.children.length === 1 && list.textContent.includes('17,209 с'), 'search by title and displayed duration');
    await click(list.querySelector('button'));
    check(!q('#saved-jr-stage').hidden && q('#saved-stage-elapsed').textContent === '17,209 с', 'open the matched duration');
    await click(q('#saved-measurement-back'));
    check(input.value === 'этап 17,209' && list.children.length === 1, 'keep the filter when returning');
    search('22.11.2026');
    check(list.children.length === 1 && list.textContent.includes('1 мин 20,125 с'), 'search by displayed local date');
    search('несуществующий запрос');
    check(list.hidden && !q('#saved-measurement-empty').hidden, 'empty result remains clear');
"""


def stub_client_rows(clients):
    def saved_rows(_state, projections):
        records = {kind: clients if kind == 'client_ui' else [] for kind in projections}
        return records, dict.fromkeys((None, *records), 0)

    return patch.object(artifacts, 'saved_rows', side_effect=saved_rows)


class PortalMeasurementSearchTest(unittest.TestCase):
    def os_capture(self, root, *, extra_devices=0, dated=True):
        queue = lambda value: os_probe.metric('disk.avg_queue', 'E:', value, 'requests')
        metrics = [queue(0), os_probe.metric('disk.read_latency', 'E:', None, 'seconds')]
        metrics += [os_probe.metric('disk.avg_queue', f'V{i:02}', 0, 'requests') for i in range(extra_devices)]
        data = dict(schema_version=1, profile='os-metrics-v1', node='Тестовый узел <A>',
                    role='terminal', scope='windows_host', observed_hostname='fixture-host',
                    plan=os_probe.plan(3, 1, 200000), status='completed',
                    samples=[dict(elapsed_seconds=0, metrics=metrics),
                             dict(elapsed_seconds=1, metrics=[queue(None)]),
                             dict(elapsed_seconds=1.2, metrics=[]),
                             dict(elapsed_seconds=3, metrics=[queue(2)])])
        if dated:
            data.update(started_at='2026-12-14T09:00:00Z', finished_at='2026-12-14T09:00:03Z')
        selected = root / 'selected.json'
        selected.write_text(json.dumps(data), encoding='utf-8-sig')
        return os_metrics.import_os(root / 'state', selected)

    def test_os_capture_is_passive_and_pins_report_and_source(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            report = self.os_capture(root, extra_devices=24, dated=False)
            state = root / 'state'
            row, = portal_observation.saved_measurements(state, None, duration_mode='work')['rows']
            reference = row['reference']
            self.assertEqual(row['kind'], 'os_metrics')
            self.assertIsNone(row['measured_at'])
            self.assertNotIn('duration_ms', row)
            self.assertNotIn('base_scope', row)
            for mode in ('20', 'min1', 'min5'):
                with self.subTest(mode=mode):
                    filtered = portal_observation.saved_measurements(state, None, duration_mode=mode)
                    self.assertEqual(filtered['rows'], [])
                    self.assertTrue(filtered['filtered_out'])
            data = portal_observation.saved_os_measurement(state, reference)
            self.assertEqual(data['coverage'], 'incomplete')
            self.assertIsNone(data['started_at'])
            self.assertEqual(data['observed_samples'], data['expected_samples'])
            self.assertEqual(data['covered_plan_points'], 3)
            self.assertEqual(data['missing_samples'], 1)
            disk = data['objects'][0]
            self.assertEqual(disk['label'], 'Диск · E:')
            queue, latency = disk['readings']
            self.assertEqual((queue['mean'], queue['maximum'], queue['known'], queue['unknown']), (1, 2, 2, 1))
            self.assertIsNone(latency['mean'])
            self.assertEqual((latency['absent'], latency['unknown']), (3, 1))
            self.assertEqual(len(data['objects']), 24)
            second = portal_observation.saved_os_measurement(state, reference, offset=data['next_offset'])
            self.assertEqual(len(second['objects']), 1)
            self.assertEqual(second['previous_offset'], 0)
            self.assertIsNone(second['next_offset'])
            request = dict(kind=row['kind'], reference=reference)
            prompt = portal_observation.saved_measurement_request(state, request)['text']
            self.assertIn(reference['artifact_id'], prompt)
            self.assertIn(reference['report_sha256'], prompt)
            self.assertNotIn('fixture-host', prompt)
            self.assertNotIn('Тестовый узел', prompt)
            self.assertIn('os-window', prompt)
            self.assertNotIn(reference['artifact_id'], portal_handoff.public_wording(prompt, lambda *_: '[ID]'))
            legacy = f"Выбран замер ОС {reference['artifact_id']} с SHA-256 отчёта {reference['report_sha256']}."
            public = portal_handoff.public_wording(legacy, lambda *_: '[ID]')
            self.assertNotIn(reference['artifact_id'], public)
            self.assertNotIn(reference['report_sha256'], public)
            changed = dict(reference, report_sha256='0'*64)
            with self.assertRaises(InputError):
                portal_observation.saved_os_measurement(state, changed)
            # Browsing uses checked report receipts only. Details and copied handoff recheck evidence.
            folder = artifacts.artifact_folder(state, report['artifact_id'])
            (folder / 'sources' / 's1.bin').write_bytes(b'changed')
            self.assertEqual(portal_observation.saved_os_rows(state), ([row], 0))
            with self.assertRaisesRegex(InputError, 'Не удалось проверить сохранённый замер ОС'):
                portal_observation.saved_measurement_request(state, request)

    def test_employee_opens_os_counters_from_measurements(self):
        scenario = r"""
            await click(tab('observation'));
            const list=q('#saved-measurement-list'), search=q('#saved-measurement-filter');
            search.value='Тестовый узел';
            search.dispatchEvent(new Event('input'));
            check(list.children.length===1 && list.textContent.includes('Отсчётов 4') &&
                  !list.textContent.includes('Длительность не измерена'), 'show capture as a source window');
            await click(list.querySelector('button'));
            check(!q('#saved-os-measurement').hidden && q('#saved-measurement-chart').hidden &&
                  q('#saved-os-title').textContent.includes('<A>'), 'open a retained capture directly');
            const window=q('#saved-os-window').textContent;
            check(window.includes('3 из 4 точек по плану') && window.includes('Записано отсчётов4'),
                  'show occupied plan points separately from recorded samples');
            const readings=q('#saved-os-readings');
            check(readings.textContent.includes('Нет показаний') && readings.textContent.includes('3 без счётчика'),
                  'show unknown values and missing objects separately');
            await click(q('#saved-os-next'));
            check(q('#saved-os-object-title').textContent === 'Диск · V23' && !q('#saved-os-prev').hidden,
                  'use next object page without manual entry');
            await click(q('#saved-os-prev'));
            check(q('#saved-os-object-title').textContent === 'Диск · E:', 'return to first device');
            await click(q('#selected-measurement-copy'));
            const field=q('#selected-measurement-request');
            for (let i=0;i<80 && !field.value;i++) await new Promise(resolve=>setTimeout(resolve,25));
            check(field.value.includes('Выбран замер ОС') && field.value.includes('os-window') &&
                  !field.value.includes('fixture-host'), 'copy a checked reference without the captured values');
            await click(q('#saved-measurement-back'));
            check(search.value==='Тестовый узел' && document.activeElement===list.querySelector('button'), 'restore search and focus');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            self.os_capture(root, extra_devices=24)
            run_portal_scenario(self, root, gui.create_server(root / 'state', desktop=True), scenario)

    def test_opens_saved_clock_under_os_without_repeating_the_query(self):
        from test_os_metrics import save_clock_fixture

        scenario = r"""
            await click(tab('observation'));
            const kind = q('#saved-measurement-origin');
            kind.value = 'os';
            kind.dispatchEvent(new Event('change'));
            const list = q('#saved-measurement-list');
            check(list.children.length === 1 && list.textContent.includes('Часы Windows') &&
                  list.textContent.includes('Отсчётов 5'), 'show the saved clock under system measurements');
            await click(list.querySelector('button'));
            const values = q('#saved-clock-values').textContent;
            check(!q('#saved-clock-measurement').hidden && q('#saved-os-measurement').hidden &&
                  q('#saved-measurement-chart').hidden && values.includes('UTC+03:00') &&
                  values.includes('от -0,435 до +0,580 с'), 'show conservative saved bounds and UTC offset');
            check(q('#saved-clock-scope').textContent.includes('архивного журнала'), 'keep the timing scope visible');
            await click(q('#selected-measurement-copy'));
            const field = q('#selected-measurement-request');
            for (let i=0;i<80 && !field.value;i++) await new Promise(resolve=>setTimeout(resolve,25));
            check(field.value.includes('SHA-256 отчёта') && field.value.includes('сохранённое наблюдение') &&
                  !field.value.includes('clock-test.invalid'), 'copy a pinned request without host data');
            await click(q('#saved-measurement-back'));
            check(kind.value === 'os' && document.activeElement === list.querySelector('button'), 'restore source and focus');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            state = root / 'state'
            report = save_clock_fixture(state)
            shown = portal_observation.saved_measurements(state, None, duration_mode='20')
            self.assertEqual(shown['rows'], [])
            self.assertTrue(shown['filtered_out'])
            with patch.object(os_metrics, '_read_windows_peer_time', side_effect=AssertionError('opened a remote endpoint')):
                run_portal_scenario(self, root, gui.create_server(state, desktop=True), scenario)
                _, digest = artifacts.checked_record(state, report['artifact_id'])
                reference = dict(artifact_id=report['artifact_id'], report_sha256=digest)
                self.assertEqual(portal_observation.saved_clock_measurement(state, reference)['samples'], 5)
                request = portal_observation.saved_measurement_request(state, dict(kind='os_clock', reference=reference))['text']
                self.assertEqual(portal_handoff.public_wording(request, lambda *_: 'private'), 'Разбор сохранённого замера 1С')
                folder = artifacts.artifact_folder(state, report['artifact_id'])
                source = artifacts.source_path(folder, report['sources'][0], kind='os_clock')
                source.write_bytes(b'changed')
                with self.assertRaises(InputError):
                    portal_observation.saved_clock_measurement(state, reference)

    def test_posting_uses_verified_classification_not_title_and_never_blends_commands(self):
        journal = portal_jr_measurements
        codes = [('customer_order','post'), ('customer_order','post_and_close'), ('sales_invoice','post'),
                 ('sales_invoice','post_and_close'), ('other','post'), ('sales_invoice','other')]
        candidates = [(f'2026-11-30T12:00:0{i}Z', journal.APDEX_KIND, f'{i:064x}') for i in range(len(codes))]

        def detail(state, reference, **options):
            index = int(reference['measurement_id'], 16)
            doc, command = codes[index]
            return dict(title='Заказ клиента · Провести', document_kind=doc, action=command, duration_ms=81000,
                        origin='measurement_file', file_row_key=str(index), started_at_utc='2026-11-30T10:00:00Z')

        with (tempfile.TemporaryDirectory() as work, patch.object(journal, 'candidates', return_value=(candidates, 0)),
              patch.object(journal, 'read', side_effect=detail)):
            result = portal_observation.saved_measurements(Path(work), None)
        self.assertEqual([r.get('posting_operation') for r in result['rows']],
                         [None, None, 'sales_invoice.post_and_close', 'sales_invoice.post',
                          'customer_order.post_and_close', 'customer_order.post'])

        def page(state, before, *, duration_mode=None):
            rows = result['rows'][3:] if before else result['rows'][:3]
            return dict(available=True, rows=rows, duration_mode=duration_mode, unavailable=0,
                        before=None if before else ['2026-11-30T12:00:03Z','3'*64])

        scenario = r"""
            await click(tab('observation'));
            const op=q('#saved-posting-operation'), list=q('#saved-measurement-list');
            const change=v=>{op.value=v;op.dispatchEvent(new Event('change'));};
            check(op.getClientRects().length && !op.value && list.children.length===3,'operation choice');
            change('sales_invoice');
            for(let i=0;i<100 && !q('#saved-measurement-more').hidden;i++)
              await new Promise(resolve=>setTimeout(resolve,30));
            check(list.children.length===2,'second matching page included');
            change('sales_invoice.post');
            check(list.children.length===1,'exclude post and close');
            change('customer_order');
            check(list.children.length===2,'two commands only for the selected document');
            change('customer_order.post_and_close');
            check(list.children.length===1,'only post and close');
            check(!q('#saved-measurement-clear').hidden,'visible reset');
            await click(q('#saved-measurement-clear'));
            check(!op.value && list.children.length===6,'unknown operations remain accessible on reset');
        """
        with tempfile.TemporaryDirectory() as work, patch.object(portal_observation, 'saved_measurements', side_effect=page):
            root = Path(work)
            run_portal_scenario(self, root, gui.create_server(root / 'state', desktop=True), scenario)

    def test_day_choice_includes_earlier_matches_and_keeps_filters_on_reset(self):
        def row(day, index):
            return dict(kind=portal_jr_measurements.KIND, title=f'Этап {index}', operations=[], status='observed',
                        duration_ms=305000, start_local=f'2026-11-{day:02}T23:59:59', ended_at='2026-12-01T04:30:00Z',
                        reference=dict(measurement_id=f'{index:064x}'))

        def page(_state, before, *, duration_mode=None):
            index = int(before[0]) if before else 0
            rows = [row(26, index)] if index<2 else [row(27, 2), row(28, 3), row(29, 4), row(26, 5)]
            return dict(available=True, rows=rows, duration_mode=duration_mode, unavailable=0,
                        before=[str(index+1),'f'*64] if index<2 else None)

        scenario = r"""
            await click(tab('observation'));
            const dates=q('#saved-days'), list=q('#saved-measurement-list'), count=q('#saved-count');
            const waitFor = async (test, note) => {
              for(let i=0;i<150&&!test();i++) await new Promise(resolve=>setTimeout(resolve,30));
              check(test(),note);
            };
            const first=dates.querySelector('[data-day-key="2026-11-26"]');
            check(!dates.hidden && first.textContent==='26.11.2026' && count.textContent.includes('более ранние'),
                  'offer the day in the journal even when the save date differs');
            await click(first);
            await waitFor(()=>list.children.length===3,'look past a first match without a second click');
            check(count.textContent==='Показано 3' && !list.textContent.includes('Этап 2') &&
                  q('#saved-day-more').hidden===false && dates.querySelector('[aria-pressed=true]').textContent==='26.11.2026',
                  'retain the chosen day as the history grows');
            const select=q('#saved-day-more');
            select.value='2026-11-27';
            select.dispatchEvent(new Event('change'));
            check(list.children.length===1 && list.textContent.includes('Этап 2'),'choose any remaining day');
            const filter=q('#saved-measurement-filter');
            filter.value='Этап 4';
            filter.dispatchEvent(new Event('input'));
            check(list.hidden && q('#saved-measurement-empty').textContent.includes('27.11.2026'),
                  'keep the chosen day visible in the empty result');
            await click(dates.querySelector('button'));
            check(list.children.length===1 && list.textContent.includes('Этап 4') && filter.value==='Этап 4',
                  'all days retains the typed operation');
            await click(q('#saved-measurement-clear'));
            check(list.children.length===6 && !filter.value,'reset returns every available day');
        """
        with tempfile.TemporaryDirectory() as work, patch.object(portal_observation, 'saved_measurements', side_effect=page):
            root = Path(work)
            run_portal_scenario(self, root, gui.create_server(root / 'state', desktop=True), scenario)

    def test_duration_floor_checks_saved_time_before_opening_an_older_journal_row(self):
        journal = portal_jr_measurements
        durations = [60_000, 300_000, 1_199_999, 1_200_000] + [59_999] * 132
        candidates = [(f'2026-11-30T12:{i//60:02}:{i%60:02}Z', journal.KIND, f'{i:064x}')
                      for i in range(len(durations))]

        def recorded(state, key, *, expected_kind):
            return durations[int(key, 16)]

        def detail(state, reference, **options):
            ms = durations[int(reference['measurement_id'], 16)]
            return dict(title='Этап', start_local='2026-11-30T12:01:00', duration_ms=ms)

        with (tempfile.TemporaryDirectory() as work, patch.object(journal, 'candidates', return_value=(candidates, 0)),
              patch.object(journal, 'recorded_duration', side_effect=recorded),
              patch.object(journal, 'read', side_effect=detail) as read):
            for mode, expected in [('min1', [1_199_999, 300_000, 60_000]), ('min5', [1_199_999, 300_000])]:
                read.reset_mock()
                first = portal_observation.saved_measurements(Path(work), None, duration_mode=mode)
                self.assertEqual(first['rows'], [])
                self.assertTrue(first['filtered_out'])
                read.assert_not_called()
                older = portal_observation.saved_measurements(Path(work), first['before'], duration_mode=mode)
                self.assertEqual([row['duration_ms'] for row in older['rows']], expected)
                self.assertIsNone(older['before'])
                self.assertEqual(read.call_count, len(expected))

    def test_duration_floor_controls_filter_client_seconds_and_reset_to_work(self):
        clients = []
        for i, seconds in enumerate([None, 0, 59.999, 60, 299.999, 300, 1199.999, 1200, 1201]):
            stamp = f'2026-12-01T10:00:{i:02}Z'
            timing = None if seconds is None else dict(basis='reported_wall_clock', seconds=seconds)
            clients.append((stamp, dict(kind='client_ui', title=f'Замер {i}', operations=[], timing=timing,
                                        reference=dict(artifact_id=f'{i:032x}'), ended_at=stamp, status='observed')))
        with (tempfile.TemporaryDirectory() as work,
              stub_client_rows(clients)):
            root = Path(work)
            for mode, expected in [('min1', [6, 5, 4, 3]), ('min5', [6, 5])]:
                page = portal_observation.saved_measurements(root / 'state', None, duration_mode=mode)
                self.assertEqual([row['title'] for row in page['rows']], [f'Замер {i}' for i in expected])
            scenario = r"""
                await click(tab('observation'));
                const list=q('#saved-measurement-list'), duration=q('#saved-measurement-duration');
                const count = async n => {
                    for(let i=0;i<100 && list.children.length!==n;i++) await new Promise(r=>setTimeout(r,35));
                    check(list.children.length===n,'expected '+n+' measurements, got '+list.children.length+' for '+duration.value);
                };
                await count(7);
                for(const [mode, n] of [['min1',4],['min5',2]]) {
                    duration.value=mode;
                    duration.dispatchEvent(new Event('change'));
                    await ready();
                    await count(n);
                    check(list.textContent.includes('Замер 5') && list.textContent.includes('Замер 6'),
                          'five minutes and the last millisecond below twenty are inside');
                }
                const filter=q('#saved-measurement-filter');
                filter.value='Недоступный этап';
                filter.dispatchEvent(new Event('input'));
                await count(0);
                check(q('#saved-measurement-empty').textContent.includes('5 минут'), 'explain the active lower limit');
                await click(q('#saved-measurement-clear'));
                await count(7);
                check(duration.value==='work' && !filter.value,'reset returns to the working catalogue');
            """
            run_portal_scenario(self, root, gui.create_server(root / 'state', desktop=True), scenario)

    def test_working_catalogue_filters_before_paging_and_preserves_history(self):
        def client(index, seconds):
            stamp = f'2026-12-01T10:{index // 60:02}:{index % 60:02}Z'
            timing = None if seconds is None else dict(basis='reported_wall_clock', seconds=seconds)
            return stamp, dict(kind='client_ui', title=str(index), timing=timing, ready_seconds=.01,
                               reference=dict(artifact_id=f'{index:032x}'))

        clients = [client(0, 0), client(1, 1199.999), client(2, None)]
        clients.extend(client(index, 1200 if index % 2 else 1201) for index in range(3, 128))
        with tempfile.TemporaryDirectory() as work, stub_client_rows(clients):
            state = Path(work)
            first = portal_observation.saved_measurements(state, None, duration_mode='work')
            self.assertEqual([row['title'] for row in first['rows']], ['2', '1', '0'])
            self.assertIsNone(first['before'])
            self.assertTrue(first['filtered_out'])
            strict = portal_observation.saved_measurements(state, None, duration_mode='20')
            self.assertEqual([row['title'] for row in strict['rows']], ['1', '0'])
            self.assertIsNone(strict['before'])
            archived = portal_observation.saved_measurements(state, None, duration_mode='')
            self.assertEqual(len(archived['rows']), 24)
            self.assertEqual(archived['rows'][0]['title'], '127')
            self.assertEqual(portal_observation.saved_measurements(state, None)['rows'], archived['rows'])
            later = portal_observation.saved_measurements(state, archived['before'], duration_mode='')
            self.assertEqual(later['rows'][0]['title'], '103')

    def test_filtered_journal_skips_long_details_and_resumes_at_the_last_examined_pin(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            keys = [format(i, '064x') for i in range(132)]
            kind = portal_jr_measurements.KIND
            registered = [('2026-01-01T10:00:00+00:00', kind, key) for key in keys]
            def duration(_state, key, *, expected_kind):
                self.assertEqual(expected_kind, kind)
                return 1_199_999 if key in keys[:2] else 1_200_000
            def detail(_state, reference, *, expected_kind, verify_source=True):
                self.assertFalse(verify_source, "the list reads the sealed short result")
                key = reference['measurement_id']
                self.assertIn(key, keys[:2])
                return dict(title='Этап', start_local='2026-01-01T10:00:00',
                            duration_ms=duration(_state, key, expected_kind=expected_kind))
            with patch.object(portal_jr_measurements, 'candidates', return_value=(registered, 0)), \
                 patch.object(portal_jr_measurements, 'recorded_duration', side_effect=duration) as timing, \
                 patch.object(portal_jr_measurements, 'read', side_effect=detail) as read:
                first = portal_observation.saved_measurements(state, None, duration_mode='20')
                self.assertEqual(first['rows'], [])
                self.assertTrue(first['filtered_out'])
                self.assertEqual(timing.call_count, portal_observation._MAX_JOURNAL_DURATION_SCAN)
                read.assert_not_called()
                second = portal_observation.saved_measurements(state, first['before'], duration_mode='20')
                self.assertEqual([r['reference']['measurement_id'] for r in second['rows']], keys[:2][::-1])
                self.assertIsNone(second['before'])
                self.assertEqual((timing.call_count, read.call_count), (len(keys), 2))

    def test_portal_switches_between_filtered_and_archived_server_pages(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True)
            stamp = '2026-12-01T10:00:00Z'
            row = dict(kind='client_ui', title='Архивный замер', operations=[], status='observed',
                       ended_at=stamp, timing=dict(basis='reported_wall_clock', seconds=1200),
                       reference=dict(artifact_id='a' * 32))
            scenario = r"""
                await click(tab('observation'));
                const list = q('#saved-measurement-list'), duration = q('#saved-measurement-duration');
                const first = q('#saved-measurement-first'), empty = q('#saved-measurement-empty');
                check(list.hidden && first.hidden && !empty.hidden && !q('#saved-measurement-duration-field').hidden,
                      'the filtered history remains distinguishable from a new employee workspace');
                duration.value = '';
                duration.dispatchEvent(new Event('change'));
                await ready();
                check(list.children.length === 1 && list.textContent.includes('Архивный замер'),
                      'requesting the archive loads the actual unfiltered server page');
                await click(q('#saved-measurement-clear'));
                check(list.hidden && duration.value === 'work' && document.activeElement === duration,
                      'return to the working page immediately excludes the long item and retains keyboard focus');
            """
            with stub_client_rows([(stamp, row)]):
                run_portal_scenario(self, root, server, scenario)

    def test_employee_sorts_loaded_rows_after_filters_and_unknown_durations_stay_last(self):
        stamp = '2026-11-30T12:52:26.064Z'
        records = [dict(kind='apdex_measurement', title=label, origin='measurement_file', file_row_key=key * 64,
                        ended_at=stamp, event_at=stamp, operations=[], duration_ms=amount,
                        reference=dict(measurement_id=letter * 64))
                   for label, amount, key, letter in [('Быстрая',120,'a','a'), ('Граница',1200000,'b','b'),
                       ('Долгая',620706,'c','c'), ('Долгая',620706,'c','d'), ('Равная',620706,'e','e')]]
        records.insert(1, dict(kind='client_ui', title='Без времени', status='partial', ended_at=stamp,
                               timing=dict(seconds=None), operations=[],reference=dict(artifact_id='a'*32)))
        page = dict(available=True, rows=records, before=['older'], unavailable=0)
        scenario = r"""
            const list=q('#saved-measurement-list'), order=q('#saved-measurement-longest'),
                  source=q('#saved-measurement-origin'), note=q('#saved-order-note');
            const titles=()=>[...list.querySelectorAll('button')].map(e=>e.innerText.split('\n')[0]).join('/');
            check(!order.hidden && note.hidden && !list.innerText.includes('Граница'),'default duration limit stays in force');
            const initial=titles();
            await click(order);
            check(titles()==='Долгая/Равная/Быстрая/Без времени' && !note.hidden &&
                  list.firstElementChild.innerText.includes('2 сохранения'),'stable order of visible groups only');
            source.value='measurement_file';source.dispatchEvent(new Event('change'));
            check(titles()==='Долгая/Равная/Быстрая' && order.getAttribute('aria-pressed')==='true','keep order across filters');
            source.value='';source.dispatchEvent(new Event('change'));
            await click(order);
            check(titles()===initial && note.hidden && order.getAttribute('aria-pressed')==='false','return to the original order');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True, section='measurements')
            with patch.object(portal_observation, 'saved_measurements', return_value=page):
                run_portal_scenario(self, root, server, scenario)

    def test_requested_measurements_open_directly_and_all_duration_labels_fit(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True, section='measurements')
            stamp = '2026-12-01T10:00:00Z'
            row = dict(kind='client_ui', title='Короткий замер', operations=[], status='observed',
                       ended_at=stamp, timing=dict(basis='observed_ready', seconds=2),
                       reference=dict(artifact_id='a' * 32))
            scenario = r"""
                const list = q('#saved-measurement-list'), duration = q('#saved-measurement-duration');
                check(tab('observation').getAttribute('aria-current') === 'page' && list.children.length === 1,
                      'the explicitly requested workplace opens on the saved measurements');
                const style = getComputedStyle(duration), metrics = document.createElement('canvas').getContext('2d');
                metrics.font = style.font;
                for (const option of duration.options) {
                  check(metrics.measureText(option.textContent).width + parseFloat(style.paddingLeft) +
                        parseFloat(style.paddingRight) + 22 <= duration.clientWidth,
                        'the desktop employee can read each duration filter in full');
                }
            """
            with stub_client_rows([(stamp, row)]):
                run_portal_scenario(self, root, server, scenario)

    def test_first_visible_measurement_opens_during_desktop_startup(self):
        stamp = '2026-11-30T11:01:08.841Z'
        reference = dict(measurement_id='a' * 64)
        title = 'Заказ клиента · Провести'
        row = dict(kind='apdex_measurement', title=title, origin='bsp_register',
                   ended_at=stamp, event_at=stamp, operations=[], duration_ms=113388, reference=reference)
        detail = dict(title=title, origin='bsp_register', reported_success=True, started_at_utc=stamp,
                      document_kind='customer_order', action='post', duration_ms=113388,
                      maximum_per_key=11, under_seconds=1200, recorded_day='2026-11-30',
                      row_index=3, source_sha256='e' * 64)
        page = dict(available=True, rows=[row], before=None, unavailable=0)
        scenario = r"""
            const pause = millis => new Promise(resolve => setTimeout(resolve, millis));
            const fetchPage = window.fetch.bind(window);
            window.fetch = async (target, options) => {
                if (new URL(target, location.href).pathname === '/api/profile-draft') await pause(800);
                return fetchPage(target, options);
            };
            const first = () => q('#saved-measurement-list button.measurement-open');
            for (let attempt = 0; attempt < 150 && (!first() || first().disabled); attempt++) await pause(20);
            const button = first();
            check(button && !button.disabled, 'the first measurement is available');
            await click(button);
            check(!q('#saved-apdex').hidden && q('#saved-apdex-duration').textContent === '1 мин 53,388 с',
                  'the first click opens the saved measurement without a retry');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True, section='measurements')
            with (patch.object(portal_observation, 'saved_measurements', return_value=page),
                  patch.object(portal_jr_measurements, 'read', return_value=detail) as read):
                run_portal_scenario(self, root, server, scenario, wait_for_startup=False)
            read.assert_called_once_with(server.state_dir, reference, expected_kind=portal_jr_measurements.APDEX_KIND)

    def test_repeated_save_labels_only_match_the_same_verified_chat_destination(self):
        stamp = '2026-11-30T12:52:26.064Z'
        records = [dict(kind='apdex_measurement', title='Заказ клиента · Провести', origin='bsp_register',
                        ended_at='2026-12-01T10:0' + minute + ':00Z', event_at=stamp, operations=[],
                        episode_key='c' * 64, handoff_key=key * 64, duration_ms=620706,
                        reference=dict(measurement_id=letter * 64))
                   for minute, key, letter in [('3','c','a'), ('2','c','b'), ('1','a','e')]]
        page = dict(available=True, rows=records, before=None, unavailable=0)
        detail = dict(title='Заказ клиента · Провести', origin='bsp_register', reported_success=True,
                      episode_key='c' * 64, started_at_utc=stamp,
                      document_kind='customer_order', action='post', duration_ms=620706,
                      maximum_per_key=11, under_seconds=1200, recorded_day='2026-11-30',
                      row_index=1, source_sha256='e' * 64)
        scenario = r"""
            await click(tab('observation'));
            const list=q('#saved-measurement-list');
            check(list.children.length===1 && list.textContent.includes('3 сохранения'), 'one episode');
            await click(list.querySelector('button'));
            const select=q('#saved-apdex-edition');
            check(select.options.length===3 && select.selectedIndex===0, 'all saves are available');
            check(select.options[0].textContent.includes('последнее'), 'latest is marked');
            check(select.options[1].textContent.includes('ссылка как у №1'), 'same request label');
            check(!select.options[2].textContent.includes('ссылка как'), 'distinct destination is independent');
            check(!select.textContent.includes('c'.repeat(16)), 'internal key is not a label');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True)
            with (patch.object(portal_observation, 'saved_measurements', return_value=page),
                  patch.object(portal_jr_measurements, 'read', return_value=detail)):
                run_portal_scenario(self, root, server, scenario)

    def test_repeat_reads_share_a_row_and_the_chat_link_follows_the_selected_save(self):
        stamp = '2026-11-30T12:52:26.064Z'
        records = [dict(kind='apdex_measurement', title='Заказ клиента · Провести', origin='bsp_register',
                        ended_at='2026-12-01T10:0' + minute + ':00Z', event_at=stamp, operations=[],
                        episode_key=episode * 64, duration_ms=620706, reference=dict(measurement_id=letter * 64))
                   for minute, episode, letter in [('3','c','a'), ('2','d','b'), ('1','c','e')]]
        page = dict(available=True, rows=records, before=None, unavailable=0)
        def detail(_state, reference, *, expected_kind, for_chat=False, **kwargs):
            key = reference['measurement_id'][0]
            if for_chat:
                return dict(investigation_id=key * 32, revision=2, kind='apdex-measurement',
                            attachment='A-1', record='s1:r1')
            return dict(title='Заказ клиента · Провести', origin='bsp_register', reported_success=True,
                        episode_key=('d' if key == 'b' else 'c') * 64, started_at_utc=stamp,
                        document_kind='customer_order', action='post', duration_ms=620706,
                        maximum_per_key=11, under_seconds=1200, recorded_day='2026-11-30',
                        row_index=1, source_sha256=key * 64)
        scenario = r"""
            await click(tab('observation'));
            const list=q('#saved-measurement-list');
            check(list.children.length === 2 && list.firstElementChild.textContent.includes('2 сохранения'),
                  'group only the same registered episode across two saves');
            await click(list.querySelector('button'));
            const select=q('#saved-apdex-edition');
            check(select.options.length===2 && select.selectedIndex===0, 'most recent save is selected');
            select.selectedIndex=1;
            select.dispatchEvent(new Event('change'));
            for(let attempt=0;attempt<80&&!q('#saved-apdex-evidence').textContent.includes('eeeee');attempt++)
              await new Promise(resolve=>setTimeout(resolve,30));
            check(select.selectedIndex===1 && q('#saved-apdex-evidence').textContent.includes('eeeee'),
                  'the earlier save has its own verified evidence');
            const guide=q('#saved-measurement-guide');
            const visible = el => {
              const bounds=el.getBoundingClientRect();
              return bounds.height>0 && bounds.top>=tab('knowledge').getBoundingClientRect().bottom &&
                     bounds.bottom<=innerHeight+1 && bounds.right<=innerWidth+1;
            };
            check(visible(guide) && guide.dataset.guide==='posting',
                  'the guide is next to the actions above the evidence');
            await click(guide);
            check(!q('#knowledge-return').hidden && tab('knowledge').getAttribute('aria-current')==='page',
                  'an article opened from the selected measurement has a direct return');
            await click(q('#knowledge-back-measurement'));
            check(visible(q('#observation-heading')) && visible(guide) && document.activeElement===guide &&
                  select.selectedIndex===1 && q('#saved-apdex-evidence').textContent.includes('eeeee'),
                  'returning from the guide keeps the heading clear of the toolbar and the same earlier save');
            let sent='';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{sent=text;}}});
            await click(q('#selected-measurement-copy'));
            for(let attempt=0;attempt<100&&!sent;attempt++)
              await new Promise(resolve=>setTimeout(resolve,30));
            check(sent.includes('e'.repeat(32)), 'request addresses the specific earlier investigation');
            await click(q('#saved-measurement-back'));
            await click(list.lastElementChild.querySelector('button'));
            check(q('#saved-apdex-editions').hidden, 'the unrelated same-duration record stands alone');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True)
            with (patch.object(portal_observation, 'saved_measurements', return_value=page),
                  patch.object(portal_jr_measurements, 'read', side_effect=detail)):
                run_portal_scenario(self, root, server, scenario)

    def test_repeat_file_rows_never_merge_with_a_register_or_another_source_row(self):
        stamp = '2026-11-30T12:52:26.064Z'
        records = [dict(kind='apdex_measurement', title='Заказ клиента · Провести', origin='measurement_file',
                        ended_at=stamp, event_at=stamp, operations=[], file_row_key=key * 64,
                        duration_ms=620706, reference=dict(measurement_id=letter * 64))
                   for key, letter in [('a','a'), ('a','b'), ('c','c')]]
        native = dict(records[-1],origin='bsp_register',episode_key='a'*64,reference=dict(measurement_id='d'*64))
        native.pop('file_row_key')
        page = dict(available=True, rows=[*records,native], before=None, unavailable=0)
        scenario = r"""
            const list=q('#saved-measurement-list');
            check(list.children.length===3 && list.firstElementChild.textContent.includes('2 сохранения'),
                  'only the exact file rows are grouped');
            const source=q('#saved-measurement-origin');
            source.value='measurement_file';source.dispatchEvent(new Event('change'));
            check(list.children.length===2 && !list.innerText.includes('Регистр БСП'), 'two independent file rows');
            source.value='bsp_register';source.dispatchEvent(new Event('change'));
            check(list.children.length===1 && !list.innerText.includes('2 сохранения'), 'register stays independent');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True, section='measurements')
            with patch.object(portal_observation, 'saved_measurements', return_value=page):
                run_portal_scenario(self, root, server, scenario)

    def test_pick_a_confirmed_base_without_attributing_imported_files(self):
        stamp = '2026-11-30T12:52:26.064Z'
        records = [dict(kind='apdex_measurement', title='Заказ клиента · Провести', origin=origin,
                        ended_at=stamp, event_at=stamp, operations=[], duration_ms=620706,
                        reference=dict(measurement_id=letter * 64))
                   for origin, letter in [('bsp_register', 'a'), ('bsp_register', 'b'), ('measurement_file', 'c')]]
        records[0]['base_scope'] = dict(label='ERP · alpha.invalid', key='a' * 64)
        records[1]['base_scope'] = dict(label='ERP · beta.invalid', key='b' * 64)
        page = dict(available=True, rows=records, before=None, unavailable=0)
        scenario = r"""
            await click(tab('observation'));
            const list=q('#saved-measurement-list'), select=q('#saved-measurement-base');
            const change=value=>{select.value=value;select.dispatchEvent(new Event('change'));};
            const input=q('#saved-measurement-filter');
            check(!q('#saved-measurement-base-field').hidden && select.options.length===4,'two bases plus unknown');
            input.value='alpha'; input.dispatchEvent(new Event('input'));
            check(list.children.length===1 && list.textContent.includes('alpha.invalid'), 'find base by name');
            await click(q('#saved-measurement-clear'));
            change('b'.repeat(64));
            check(list.children.length===1 && list.textContent.includes('beta.invalid'), 'pick exact source registration');
            const source=q('#saved-measurement-origin');
            source.value='measurement_file';source.dispatchEvent(new Event('change'));
            check(list.hidden && !q('#saved-measurement-empty').hidden &&
                  q('#saved-measurement-empty').textContent.includes('привязк'), 'file has no proven base');
            const separate=q('#saved-show-files');
            check(separate.offsetHeight && select.value==='b'.repeat(64), 'explicit action, no automatic widening');
            input.value='нет такой операции';input.dispatchEvent(new Event('input'));
            check(separate.hidden,'no shortcut to a file that cannot match the active text filter');
            input.value='заказ';input.dispatchEvent(new Event('input'));
            await click(separate);
            check(select.value==='unknown' && source.value==='measurement_file' && input.value==='заказ' &&
                  list.children.length===1 && document.activeElement===list.querySelector('button') &&
                  separate.hidden && q('#saved-empty-actions').hidden,
                  'one action changes only the base selection and focuses the first file');
            await click(q('#saved-measurement-clear'));
            check(!select.value && !source.value && list.children.length===3,'reset the full scope');
            change('unknown');
            check(list.children.length===1 && list.textContent.includes('Файл замеров') &&
                  !list.textContent.includes('invalid'), 'keep unassigned file measurements separate');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True)
            with patch.object(portal_observation, 'saved_measurements', return_value=page):
                run_portal_scenario(self, root, server, scenario)

    def test_equal_timings_can_be_selected_by_verified_origin_and_reset(self):
        stamp = '2026-11-30T12:52:26.064Z'
        records = [dict(kind='apdex_measurement', title='Заказ клиента · Провести', origin=origin,
                        ended_at=stamp, event_at=stamp, operations=[], duration_ms=620706,
                        reference=dict(measurement_id=letter * 64))
                   for origin, letter in [('bsp_register', 'a'), ('measurement_file', 'b')]]
        page = dict(available=True, rows=records, before=None, unavailable=0)
        scenario = r"""
            await click(tab('observation'));
            const list=q('#saved-measurement-list'), source=q('#saved-measurement-origin');
            const change=value=>{source.value=value;source.dispatchEvent(new Event('change'));};
            check(list.children.length === 2 && list.textContent.includes('Регистр БСП') &&
                  list.textContent.includes('Файл замеров'), 'two origins for the same duration stay distinct');
            check(!q('#saved-measurement-origin-field').hidden &&
                  [...source.options].filter(o=>!o.hidden).length===3, 'only available origins are offered');
            change('bsp_register');
            check(list.children.length===1 && list.textContent.includes('Регистр БСП') &&
                  !list.textContent.includes('Файл замеров'), 'filter direct reads without typing');
            const input=q('#saved-measurement-filter');
            input.value='реализация';
            input.dispatchEvent(new Event('input'));
            check(list.hidden && !q('#saved-measurement-empty').hidden &&
                  q('#saved-measurement-first').hidden, 'an empty intersection is not a new installation');
            await click(q('#saved-measurement-clear'));
            check(source.value==='' && input.value==='' && list.children.length===2, 'one action restores both sources');
            change('measurement_file');
            check(list.children.length===1 && list.textContent.includes('Файл замеров'), 'select file only');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True)
            with patch.object(portal_observation, 'saved_measurements', return_value=page):
                run_portal_scenario(self, root, server, scenario)

    def test_empty_measurements_give_a_copyable_chat_request_and_refresh_once_on_return(self):
        requests = []
        def page(_state, before, *, duration_mode=None):
            requests.append(before)
            rows = [] if len(requests) == 1 else [dict(title='Готовый замер',operations=[],status='observed',
                                                       ended_at='2026-12-09T12:00:00Z',event_at=None,reference={})]
            if len(requests) == 3:
                rows.append(dict(title='Согласование заказа', operations=[], status='observed',
                                 ended_at='2026-12-09T12:15:00Z', event_at=None, reference={'test':'second'}))
            return dict(available=True,rows=rows,before=None,unavailable=0)
        scenario = r"""
            await click(tab('observation'));
            const initial = q('#saved-measurement-first');
            const prompt = q('#saved-measurement-request');
            const copy = q('#saved-measurement-copy');
            check(initial && !initial.hidden && prompt.hidden && !prompt.value && prompt.readOnly && document.activeElement === q('#observation-heading'),
                  'the empty desktop list explains the next step and receives keyboard focus');
            let sent = '';
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async text=>{sent=text;}}});
            await click(copy);
            check(sent === prompt.value && prompt.hidden && sent.includes('[ТЭ1:') && sent.includes('короче 20 минут') && !sent.includes('http') &&
                  q('#saved-request-status').textContent.includes('скопирован'), 'prepare a scoped request only on click and keep the routing line off the main page');
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{throw Error('denied');}}});
            await click(copy);
            check(document.activeElement === prompt && prompt.selectionStart === 0 && prompt.selectionEnd === prompt.value.length &&
                  q('#saved-request-status').textContent.includes(/Mac/.test(navigator.platform) ? '⌘C' : 'Ctrl+C'), 'manual selection remains usable when clipboard access is denied');
            window.dispatchEvent(new Event('blur'));
            window.dispatchEvent(new Event('focus'));
            window.dispatchEvent(new Event('focus'));
            for(let attempt=0;attempt<80&&!initial.hidden;attempt++) await new Promise(resolve=>setTimeout(resolve,30));
            check(initial.hidden && q('#saved-measurement-list').textContent.includes('Готовый замер'),
                  'a measurement saved in the chat appears when the employee returns without a refresh click');
            const filter=q('#saved-measurement-filter');
            filter.value='согласование';
            filter.dispatchEvent(new Event('input'));
            filter.focus();
            check(initial.hidden && !q('#saved-measurement-empty').hidden, 'an empty search does not offer a first-run prompt');
            window.dispatchEvent(new Event('blur')); window.dispatchEvent(new Event('focus'));
            for(let attempt=0;attempt<80&&q('#saved-measurement-list').hidden;attempt++) await new Promise(resolve=>setTimeout(resolve,30));
            check(q('#saved-measurement-list').textContent.includes('Согласование заказа') && filter.value==='согласование' &&
                  document.activeElement===filter, 'a later arrival appears under the current search without moving focus');
        """
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            server=gui.create_server(root/'state',desktop=True)
            with patch.object(portal_observation,'saved_measurements',side_effect=page):
                run_portal_scenario(self,root,server,scenario)
        self.assertEqual(requests,[None,None,None])

    def test_return_preserves_focused_measurement_and_earlier_pages(self):
        cursor = ['2026-12-07T10:00:00+00:00', 'b' * 64]
        reads = []

        def row(index):
            return dict(title='Замер ' + str(index), operations=[], status='observed', ended_at='2026-12-07T10:00:00Z',
                        event_at=None, reference={'run_id':str(index)})

        def response(_state, before, *, duration_mode=None):
            reads.append(before)
            if before == cursor:
                return dict(available=True, rows=[row(0)], before=None, unavailable=0)
            count = reads.count(None)
            recent = [row(1)] if count == 1 else [row(2), row(1)] if count == 2 else [row(3), row(2)]
            return dict(available=True, rows=recent, before=cursor, unavailable=0)

        scenario = r"""
            await click(tab('observation'));
            const list=q('#saved-measurement-list'), changed=q('#saved-measurement-changed');
            const waitFor=async test=>{
              for(let i=0;i<100&&!test();i++) await new Promise(resolve=>setTimeout(resolve,30));
              check(test(),'the expected measurement update was not shown');
            };
            const comeBack=()=>{window.dispatchEvent(new Event('blur')); window.dispatchEvent(new Event('focus'));};
            const key=list.querySelector('button').dataset.measurementKey;
            list.querySelector('button').focus();
            comeBack();
            await waitFor(()=>list.children.length===2);
            check(document.activeElement.dataset.measurementKey===key, 'preserve the same focused record when a later row arrives');
            await click(q('#saved-measurement-more'));
            const older=list.lastElementChild.querySelector('button');
            older.focus();
            comeBack();
            await waitFor(()=>changed.textContent.includes('Обновить список'));
            check(older===document.activeElement && list.children.length===3 && list.lastElementChild.textContent.includes('Замер 0'),
                  'return preserves an older page, its cursor and its focused record');
            await click(q('#saved-measurement-refresh'));
            check(list.children.length===2 && list.firstElementChild.textContent.includes('Замер 3') && changed.hidden,
                  'explicit refresh replaces the previously viewed pages with the newest verified page');
        """
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            server=gui.create_server(root/'state', desktop=True)
            with patch.object(portal_observation, 'saved_measurements', side_effect=response):
                run_portal_scenario(self,root,server,scenario)
        self.assertEqual(reads,[None,None,cursor,None,None])

    def test_equal_threads_show_distinct_work_and_return_to_current_filtered_row(self):
        def row(index, completed=None, wait=None):
            data = dict(kind=portal_jr_measurements.ACCESS_KIND, title='Обновление доступа', operations=[],
                        status='observed', ended_at='2026-11-19T12:10:00Z', start_local='2026-11-19T12:03:00',
                        duration_ms=500000, event_at=None, reference=dict(measurement_id=str(index) * 64))
            if completed is None:
                return dict(data, thread_role='controller', issued_jobs=18000)
            return dict(data, thread_role='worker', completed_jobs=completed, wait_for_new_jobs_ms=wait)
        rows = [row(1, 3082, 326123), row(2), row(3, 3120, 330500), row(4, 2082, 500001)]
        def detail(state, ref, expected_kind):
            data = rows[int(ref['measurement_id'][0])-1]
            return dict(data, counts=dict(completed_jobs=data.get('completed_jobs')),
                        phase_durations_ms=dict(wait_for_new_jobs=data.get('wait_for_new_jobs_ms')))
        scenario = r"""
            await click(tab('observation'));
            const list=q('#saved-measurement-list'), filter=q('#saved-measurement-filter');
            const find = value => {filter.value=value;filter.dispatchEvent(new Event('input'))};
            const normal = el => el.textContent.replace(/\s+/g,' ');
            const buttons = () => [...list.querySelectorAll('button.measurement-open')];
            check(buttons().length===4 && list.querySelectorAll('meter').length===2, 'only measured waits have a bar');
            check(normal(buttons()[1]).includes('18 000') && normal(buttons()[1]).includes('Управляющий'), 'identify controller');
            check(normal(buttons()[0]).includes('3 082') && normal(buttons()[0]).includes('65,2 %'), 'worker list metrics');
            check(buttons()[2].getAttribute('aria-label').includes('66,1 %'), 'speak the precise wait');
            find('3082');check(buttons().length===1, 'search count without grouping spaces');
            for (const phrase of ['3 082','65,2%', '65.2 %', 'исполняющий 65.2%']) {
                find(phrase);
                check(buttons().length===1 && normal(buttons()[0]).includes('3 082'), 'find worker by printed metric ' + phrase);
            }
            find('66.1');check(buttons().length===1, 'search percentage with a decimal point');
            await click(buttons()[0]);
            check(q('#saved-measurement-pager').hidden, 'one selected entry needs no arrows');
            await click(q('#saved-measurement-back'));
            find('исполнитель');
            check(buttons().length===3, 'filter by actual role');
            await click(buttons()[0]);
            const previous=q('#saved-measurement-prev'), next=q('#saved-measurement-next');
            const mark=()=>q('#saved-measurement-position').textContent;
            check(!q('#saved-measurement-pager').hidden && mark()==='1 из 3' &&
                  previous.getAttribute('aria-disabled')==='true', 'the pager follows this selection');
            await click(previous);
            check(mark()==='1 из 3', 'no wrap at start');
            await click(next);
            check(mark()==='2 из 3' && normal(q('#saved-access-overview')).includes('3 120') &&
                  document.activeElement===next, 'one action to see the next worker');
            await click(next);
            check(mark()==='3 из 3' && next.getAttribute('aria-disabled')==='true' &&
                  normal(q('#saved-access-overview')).includes('больше длительности'), 'inconsistent time is never a percent');
            await click(next);await click(previous);
            check(mark()==='2 из 3' && !q('#selected-measurement-request').value, 'one action back, no stale request');
            await click(q('#saved-measurement-back'));
            check(filter.value==='исполнитель' && document.activeElement===buttons()[1], 'focus follows the last viewed item');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True)
            with patch.object(portal_observation, 'saved_measurements',
                              return_value=dict(available=True, rows=rows, before=None, unavailable=0)), \
                 patch.object(portal_jr_measurements, 'read', side_effect=detail) as read:
                run_portal_scenario(self, root, server, scenario)
                self.assertEqual([x.args[1] for x in read.call_args_list], [rows[i]['reference'] for i in [2,0,2,3,2]])

    def test_access_update_opens_its_own_duration_and_counts(self):
        access = dict(title='Обновление доступа', start_local='2026-11-19T12:00:00', duration_ms=533349, thread_role='worker',
                      phase_durations_ms={'execute_jobs': 452210}, counts={'completed_jobs': 24, 'job_retries': 0})
        ref = dict(measurement_id='c' * 64)
        row = dict(kind=portal_jr_measurements.ACCESS_KIND, title=access['title'], status='observed', operations=[],
                   ended_at='2026-11-19T12:10:00Z', event_at=None, start_local=access['start_local'],
                   duration_ms=access['duration_ms'], reference=ref)
        scenario = r"""
            await click(tab('observation'));
            const list=q('#saved-measurement-list');
            const filter=q('#saved-measurement-filter');
            filter.value='доступа 53,349';
            filter.dispatchEvent(new Event('input'));
            check(list.textContent.includes('8 мин 53,349 с'), 'match the displayed application duration');
            const row = list.firstElementChild, button = row.querySelector('button'), title = row.querySelector('.measurement-summary strong');
            check(row.querySelectorAll('button,a,input').length===1 && button.contains(title) &&
                  button.contains(row.querySelector('.measurement-amount')) &&
                  row.querySelector('.measurement-amount strong').textContent==='8 мин 53,349 с',
                  'one actionable row exposes the source-specific duration');
            const bounds=button.getBoundingClientRect(), rowBounds=row.getBoundingClientRect();
            check(bounds.width>=rowBounds.width-2 && bounds.height>=rowBounds.height-2, 'the whole measurement row is actionable');
            await click(title);
            check(!q('#saved-jr-access').hidden && q('#saved-jr-stage').hidden && q('#saved-measurement-chart').hidden,
                  'only the access measurement is shown');
            const copy = q('#selected-measurement-copy'), requestField = q('#selected-measurement-request');
            check(q('#selected-measurement-field').hidden && !requestField.value, 'opening a result does not prepare a chat handoff');
            Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText:async()=>{throw Error('disabled');}}});
            await click(copy);
            for (let n=0;n<100 && !requestField.value;n++) await new Promise(resolve=>setTimeout(resolve,30));
            check(requestField.value==='Запрос только для выбранного замера' && document.activeElement===requestField &&
                  requestField.selectionStart===0 && requestField.selectionEnd===requestField.value.length &&
                  q('#selected-measurement-status').textContent.includes('Ctrl+C'), 'copy fallback selects the verified request');
            check(q('#saved-access-duration').textContent==='8 мин 53,349 с' &&
                  q('#saved-access-role').textContent==='Исполняющий поток', 'show the elapsed time for one thread');
            await click(q('#saved-access-details summary'));
            check(q('#saved-access-details').open && q('#saved-access-values').textContent.includes('7 мин 32,21 с') &&
                  q('#saved-access-values').textContent.includes('Выполнено заданий24') &&
                  q('#saved-access-values').textContent.includes('Повторов из-за ошибок0'), 'show just the recorded counters including zero');
            window.dispatchEvent(new Event('blur')); window.dispatchEvent(new Event('focus'));
            check(!q('#saved-jr-access').hidden && q('#saved-access-duration').textContent==='8 мин 53,349 с',
                  'return from chat keeps the open measurement on screen');
            await click(q('#saved-measurement-back'));
            for(let n=0;n<100&&list.children.length!==2;n++)await new Promise(resolve=>setTimeout(resolve,30));
            check(q('#selected-measurement-field').hidden && !requestField.value, 'return removes the prepared handoff');
            check(q('#saved-jr-access').hidden && filter.value==='доступа 53,349' && list.children.length===2 &&
                  document.activeElement===list.lastElementChild.querySelector('button'), 'update on return to the list and preserve the original measurement focus');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root / 'state', desktop=True)
            newer = dict(row, reference={'measurement_id':'d' * 64})
            pages = [dict(available=True, rows=rows, before=None, unavailable=0) for rows in ([row], [newer, row])]
            with patch.object(portal_observation, 'saved_measurements', side_effect=pages) as listing, \
                 patch.object(portal_observation, 'saved_measurement_request', return_value={'text':'Запрос только для выбранного замера'}) as ask, \
                 patch.object(portal_jr_measurements, 'read', return_value=access) as read:
                run_portal_scenario(self, root, server, scenario)
                read.assert_called_once_with(server.state_dir, ref, expected_kind=portal_jr_measurements.ACCESS_KIND)
                ask.assert_called_once_with(server.state_dir, dict(kind=portal_jr_measurements.ACCESS_KIND, reference=ref))
                self.assertEqual(listing.call_count, 2)

    def test_find_the_right_stage_by_displayed_duration_or_local_date(self):
        stages = {
            'a' * 64: dict(start_local='2026-11-19T12:00:00', finish_local='2026-11-19T12:00:17', duration_ms=17209),
            'b' * 64: dict(start_local='2026-11-22T13:00:00', finish_local='2026-11-22T13:01:20', duration_ms=80125),
        }
        rows = [dict(kind=portal_jr_measurements.KIND, title=portal_jr_measurements.TITLE, status='observed',
                     operations=[], ended_at='2026-11-30T12:00:00Z', event_at=None, start_local=stage['start_local'],
                     duration_ms=stage['duration_ms'], reference=dict(measurement_id=key))
                for key, stage in stages.items()]

        def details(_state, reference):
            return dict(stages[reference['measurement_id']], marker_interval_seconds=None, marker_status='no_pair')

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            server = gui.create_server(root / 'state', desktop=True)
            with patch.object(portal_observation, 'saved_measurements', return_value=dict(available=True, rows=rows,
                                                                                            before=None, unavailable=0)), \
                 patch.object(portal_jr_measurements, 'read', side_effect=details):
                run_portal_scenario(self, root, server, SCENARIO)

    def test_duration_choice_finds_shorter_journal_and_client_measurements_across_pages(self):
        cursor = ['2026-12-01T10:00:00Z', 'a' * 64]
        reads = []
        def item(title, **properties):
            return dict(title=title, operations=[], status='observed', ended_at='2026-11-30T12:00:00Z',
                        start_local='2026-11-30T12:00:00', reference=dict(name=title), **properties)

        def page(_state, before, *, duration_mode=None):
            reads.append(before)
            if before is None:
                rows = [item('Ровно двадцать', kind=portal_jr_measurements.KIND, duration_ms=1_200_000),
                        item('Дольше двадцати', ready_seconds=1200.001), item('Без длительности', ready_seconds=None)]
                return dict(available=True, rows=rows, before=cursor, unavailable=0)
            self.assertEqual(before, cursor)
            rows = [item('Этап расчёта', kind=portal_jr_measurements.KIND, duration_ms=1_199_999),
                    item('Список заказов', ready_seconds=1199.9999999), item('Мгновенный ответ', ready_seconds=0)]
            return dict(available=True, rows=rows, before=None, unavailable=0)

        scenario = r"""
            await click(tab('observation'));
            const list=q('#saved-measurement-list'), duration=q('#saved-measurement-duration');
            const search=q('#saved-measurement-filter'), clear=q('#saved-measurement-clear');
            check(duration.value==='work' && clear.hidden, 'the working list is selected on entry');
            for(let n=0;n<100 && !list.textContent.includes('Этап расчёта');n++) await new Promise(resolve=>setTimeout(resolve,35));
            check(list.children.length===4 && list.textContent.includes('Длительность не измерена') &&
                  !list.textContent.includes('Ровно двадцать') && !list.textContent.includes('Дольше двадцати'),
                  'automatically find an earlier short time, label an unknown duration, and exclude the exact boundary');
            duration.value='20';
            duration.dispatchEvent(new Event('change'));
            for(let n=0;n<100 && list.hidden;n++) await new Promise(resolve=>setTimeout(resolve,35));
            check(list.children.length===3 && list.textContent.includes('Этап расчёта') &&
                  list.textContent.includes('Список заказов') && list.textContent.includes('Мгновенный ответ'),
                  'one choice finds strictly shorter observed times including zero on the earlier page');
            check(list.textContent.includes('чуть меньше 20 мин'), 'the displayed short duration never rounds up to the excluded boundary');
            check(q('#saved-measurement-more').hidden && !clear.hidden, 'search stops when the last page is reached');
            search.value='заказов';
            search.dispatchEvent(new Event('input'));
            check(list.children.length===1 && list.textContent.includes('Список заказов'), 'text narrows a duration choice');
            search.value='';
            search.dispatchEvent(new Event('input'));
            duration.value='';
            duration.dispatchEvent(new Event('change'));
            check(list.children.length===6 && list.textContent.includes('Ровно двадцать'), 'the selected archive includes all saved records');
            await click(clear);
            check(list.children.length===4 && duration.value==='work' && clear.hidden && document.activeElement===duration,
                  'restore the short working list and keyboard focus without rereading history');
        """
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            server = gui.create_server(root/'state', desktop=True)
            with patch.object(portal_observation, 'saved_measurements', side_effect=page):
                run_portal_scenario(self, root, server, scenario)
        self.assertEqual(reads, [None, cursor])

    def test_find_an_older_measurement_by_typing_once(self):
        cursor_a = ['2026-11-25T00:00:00+00:00', 'a' * 64]
        cursor_b = ['2026-11-24T00:00:00+00:00', 'b' * 64]
        requests = []

        def page(_state, before, *, duration_mode=None):
            requests.append(before)
            def row(title):
                return dict(title=title, operations=[], status='completed',
                            ended_at='2026-11-23T12:00:00Z', event_at=None, reference={})
            if before is None:
                rows = [row('Текущий замер ' + str(index)) for index in range(24)]
                return dict(available=True, rows=rows, before=cursor_a, unavailable=0)
            if before == cursor_a:
                return dict(available=True, rows=[], before=cursor_b, unavailable=1)
            self.assertEqual(before, cursor_b)
            return dict(available=True, rows=[row('Проведение реализации')], before=None, unavailable=0)

        scenario = r"""
            await click(tab('observation'));
            const list = q('#saved-measurement-list');
            const filter = q('#saved-measurement-filter');
            check(list.children.length === 24, 'one page initially');
            filter.value = 'реализации';
            filter.dispatchEvent(new Event('input'));
            for (let n = 0; n < 100 && list.hidden; n++) {
              await new Promise(resolve => setTimeout(resolve, 40));
            }
            check(list.children.length === 1 && list.textContent.includes('Проведение реализации'),
                  'typing once finds an older measurement across an empty page');
            check(q('#saved-measurement-more').hidden, 'all pages were searched');
            check(q('#saved-measurement-notice').textContent.includes('недоступ'), 'incomplete coverage stays visible');
            filter.value = '';
            filter.dispatchEvent(new Event('input'));
            check(list.children.length === 25, 'clearing search reuses loaded measurements');
        """
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            server = gui.create_server(root / 'state', desktop=True)
            with patch.object(portal_observation, 'saved_measurements', side_effect=page):
                run_portal_scenario(self, root, server, scenario)
        self.assertEqual(requests, [None, cursor_a, cursor_b])

    def test_bounded_older_search_can_continue_without_reentering_the_query(self):
        requests = []
        def page(_state, before, *, duration_mode=None):
            index = 0 if before is None else int(before[1], 16)
            requests.append(index)
            title = 'Закрытие месяца' if index == 6 else 'Проверка ' + str(index)
            row = dict(title=title, operations=[], status='completed',
                       ended_at='2026-11-23T12:00:00Z', event_at=None, reference={})
            cursor = ['2026-11-23T12:00:00+00:00', format(index + 1, '064x')]
            return dict(available=True, rows=[row], before=cursor if index < 6 else None, unavailable=0)

        scenario = r"""
            await click(tab('observation'));
            const input = q('#saved-measurement-filter'), list = q('#saved-measurement-list');
            const more = q('#saved-measurement-more'), notice = q('#saved-measurement-notice');
            async function settled() {
              for (let n = 0; n < 180 && !notice.hidden; n++) await new Promise(resolve => setTimeout(resolve, 40));
              check(notice.hidden, 'bounded search settled');
            }
            input.value = 'неверный запрос';
            input.dispatchEvent(new Event('input'));
            input.value = 'закрытие';
            input.dispatchEvent(new Event('input'));
            await settled();
            check(list.hidden && !more.hidden && more.textContent.includes('Искать'), 'allow continuing an incomplete search');
            check(q('#saved-measurement-empty').textContent.includes('пока'), 'an incomplete search is labelled');
            await click(more);
            await settled();
            check(list.children.length === 1 && list.textContent.includes('Закрытие месяца') && more.hidden,
                  'explicit continuation finds the older entry');
            await click(q('#saved-measurement-clear'));
            check(input.value === '' && document.activeElement === input && list.children.length === 7,
                  'clear search and retain already verified rows');
        """
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            server = gui.create_server(root / 'state', desktop=True)
            with patch.object(portal_observation, 'saved_measurements', side_effect=page):
                run_portal_scenario(self, root, server, scenario)
        self.assertEqual(requests, list(range(7)))
