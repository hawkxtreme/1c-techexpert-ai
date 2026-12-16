"""Chronology from two native readers, with different offsets and time precision."""

from pathlib import Path
import subprocess
import tempfile
import unittest

from src.techexpert import (investigations, observation_monitor, observation_runner as runner,
                           observation_timeline, operation_state as fs, profiles)
from portal_browser import local_chromium
from test_native_jr import DICTIONARY, HEADER, event


class EpisodePrecisionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.state = self.root / 'state'
        self.part = self.root / '20261116000000.lgp'
        self.log = self.root / 'test.log'
        (self.root / '1Cv8.lgf').write_bytes(DICTIONARY)
        self.part.write_bytes(HEADER + event())
        profiles.save_profile(self.state, dict(schema_version=1, name='Synthetic',
            bases=[dict(id='ib', name='Test', mode='unknown', connection='')],
            sources=[
                dict(id='jr', type='jr', path=str(self.root), host='', base_ids=['ib'],
                     settings=dict(platform_version='8.3.27.2074', utc_offset='+03:00')),
                dict(id='tj', type='tj', path=str(self.log), host='', base_ids=['ib'],
                     settings=dict(platform_version='8.3.27.1989', utc_offset='+00:00', timestamp_format='iso'))]))
        self.case = investigations.create(self.state, dict(task='Journal precision'))['investigation_id']
        plan = dict(operations=['Time comparison'], sources=['jr', 'tj'], metrics=[], status='proposed',
                    responsible='Operator', rollback='Stop', verification='Check the journal',
                    start='2026-11-16T08:59:45+00:00', end='2026-11-16T09:00:45+00:00',
                    duration_seconds=60, max_bytes=32 * 1024**2)
        investigations.revise(self.state, self.case, dict(observation_plan=plan), expected_revision=1)

    def episode(self, primary, lines, *, pair=True):
        self.log.write_bytes(b''.join(('2026-11-16T' + stamp + '-100,' + name + ',1\n').encode()
                                      for stamp, name in lines))
        sources = dict(jr=dict(source_id='jr', base_id='ib', member=self.part.name),
                       tj=dict(source_id='tj', base_id='ib'))
        trigger = dict(sources[primary], event='_$Job$_.Start' if primary == 'jr' else 'EXCP')
        request = dict(investigation_id=self.case, expected_revision=2, before_seconds=5,
                       after_seconds=5, step_seconds=1, trigger=trigger)
        if pair:
            request['journal_sources'] = [sources['tj' if primary == 'jr' else 'jr']]
        plan = observation_monitor.preview(self.state, request)['plan']
        run_id = fs.digest(plan)
        directory = fs.private(runner.folder(self.state, run_id))
        fs.private(directory / 'journal')
        fs.write(directory / 'plan.json', plan)
        runner._bind_case(self.state, directory, plan)
        last = (None, None)
        progress = runner._initial()
        for index, stream in enumerate([None, *plan.get('journal_sources', [])]):
            updated, notes = dict(progress), []
            sample, hit = runner._journal_step(plan, progress, updated, notes, stream, index)
            self.assertIsNotNone(sample, notes)
            if index == 0:
                self.assertIsNotNone(hit)
                updated['trigger'] = dict(hit, page=1)
            else:
                self.assertIsNone(hit)
            updated['stage'] = 'completed' if index or not pair else 'after_event'
            last = runner._commit(directory, last, updated, sample=sample, notes=notes)
            progress = last[0]['progress']
        return runner.result(self.state, run_id)

    def test_jr_trigger_cannot_order_tj_within_its_reported_second(self):
        result = self.episode('jr', [('08:59:59.999999','CALL'), ('09:00:00.999999','EXCP'),
                                     ('09:00:01.000000','CALL')])
        self.assertEqual(result['event_counts'], dict(before=1, event=1, after=1, same_reported_second=1))
        self.assertEqual([r['role'] for r in result['records']], ['before','event','same_reported_second','after'])
        timeline = observation_timeline.build(self.state, result['run_id'])
        journal = next(s for s in timeline['series'] if s['kind'] == 'journal')
        self.assertEqual([p['role'] for p in journal['points']], [r['role'] for r in result['records']])
        self.assertIn('порядок неизвестен', observation_timeline.render_html(timeline).decode())
        self.assertEqual(result, runner.result(self.state, result['run_id']))

    def test_jr_companion_is_not_known_to_precede_a_fractional_tj_trigger(self):
        result = self.episode('tj', [('09:00:00.499999','CALL'), ('09:00:00.500000','EXCP'),
                                     ('09:00:00.500001','CALL')])
        self.assertEqual(result['event_counts'], dict(before=1, event=1, after=1, same_reported_second=1))
        self.assertEqual([r['role'] for r in result['records']], ['same_reported_second','before','event','after'])
        self.assertEqual(result['records'][0]['precision_seconds'], 1)

    def test_equal_tj_timestamps_are_distinct_records_of_unknown_order(self):
        result = self.episode('tj', [('09:00:00.500000','CALL'), ('09:00:00.500000','EXCP')], pair=False)
        self.assertEqual([r['role'] for r in result['records']], ['same_reported_second','event'])

    def test_large_page_keeps_trigger_and_reports_all_omissions(self):
        rows = [('08:59:59.000000','CALL')] * runner.MAX_RESULT_ROWS + [('09:00:00.000000','EXCP')]
        result = self.episode('tj', rows, pair=False)
        self.assertEqual(len(result['records']), runner.MAX_RESULT_ROWS)
        self.assertEqual(result['omitted_records'], 1)
        self.assertEqual(result['records'][-1]['role'], 'event')
        self.assertEqual(result['event_counts']['before'], runner.MAX_RESULT_ROWS)

    def _render_slice(self, document):
        chrome = local_chromium()
        if not chrome:
            self.skipTest('Chromium is required to exercise the saved timeline')
        report = self.root / 'episode.html'
        report.write_bytes(observation_timeline.render_html(document))
        opened = subprocess.run(
            [chrome, '--headless', '--disable-gpu', '--disable-background-networking', '--no-first-run',
             '--no-default-browser-check', '--disable-extensions', '--window-size=1366,768',
             f'--user-data-dir={self.root / "browser"}', '--dump-dom', report.as_uri()],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=True)
        page = opened.stdout.decode('utf-8')
        return (page.split('<h1 id="case">', 1)[1].split('</h1>', 1)[0],
                page.split('<div id="series">', 1)[1].split('</article>', 1)[0])

    def test_jr_second_takes_priority_over_a_closer_outside_timestamp_in_the_chart(self):
        result = self.episode('jr', [('08:59:59.999999','CALL'), ('09:00:00.999999','EXCP')])
        title, selected = self._render_slice(observation_timeline.build(self.state, result['run_id']))
        self.assertEqual(title, 'Journal precision')
        self.assertIn('Исключение 1С', selected)
        self.assertIn('порядок неизвестен', selected)
        self.assertNotIn('до выбранного момента', selected)
        self.assertNotIn('после выбранного момента', selected)

    def test_untitled_chart_uses_its_own_case_id_and_keeps_late_trigger_visible(self):
        result = self.episode('tj', [('09:00:00.500000','CALL')] * 12 + [('09:00:00.500000','EXCP')], pair=False)
        document = observation_timeline.build(self.state, result['run_id'])
        title, selected = self._render_slice(dict(document, case_title='   '))
        self.assertIn(self.case, title)
        self.assertIn('Исключение 1С', selected)
        self.assertIn('порядок неизвестен', selected)
