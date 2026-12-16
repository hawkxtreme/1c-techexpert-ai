"""Render saved ERP access counters without a live journal, browser or database."""

import json
from pathlib import Path
import shutil
import subprocess
import unittest


PAGE = Path(__file__).resolve().parents[1] / 'src/techexpert/assets/init.html'
NODE = shutil.which('node')


@unittest.skipUnless(NODE, 'Node.js is required to exercise the portal JavaScript')
class AccessEmployeeTest(unittest.TestCase):
    def render(self, *rows):
        page = PAGE.read_text(encoding='utf-8')
        formatting = page[page.index('const measurementNumberFormat ='):page.index('function measurementOrigin(')]
        renderer = page[page.index('function renderAccessMeasurement('):page.index('function showMeasurementEditions(')]
        # Keep the same detail panel across selections, as in the measurements list.
        harness = r"""
            const nodes = new Map();
            function element(tag, text = '') {
              return {
                textContent:text,
                append(...items) { for (const item of items) this.textContent += item.textContent ?? item; },
                replaceChildren(...items) { this.textContent = ''; this.append(...items); },
              };
            }
            const q = key => nodes.get(key);
            for (const id of ['duration', 'role', 'start', 'details', 'values', 'overview']) nodes.set('#saved-access-' + id, element());
            const snapshots = rows.map(row => {
              renderAccessMeasurement({start_local:'2026-01-02T03:04:05', ...row});
              return [q('#saved-access-overview').textContent, q('#saved-access-values').textContent];
            });
            console.log(JSON.stringify(snapshots));
        """
        script = formatting + renderer + 'const rows = ' + json.dumps(rows) + ';\n' + harness
        result = subprocess.run([NODE, '-'], input=script, capture_output=True, encoding='utf-8', timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout.replace('\u00a0', ' '))

    def test_worker_share_uses_its_own_session_and_preserves_zero_counters(self):
        first = dict(thread_role='worker', duration_ms=500000, phase_durations_ms=dict(
            wait_for_new_jobs=326123, execute_jobs=150000), counts=dict(completed_jobs=13000, job_retries=0))
        second = dict(first, duration_ms=300000, phase_durations_ms=dict(wait_for_new_jobs=200000, execute_jobs=120000))
        (one, raw), (two, _) = self.render(first, second)
        self.assertIn('5 мин 26,123 с (65,2 % времени сеанса)', one)
        self.assertIn('2 мин 30 с', one)
        self.assertIn('Выполнено заданий — 13 000', one)
        self.assertIn('Повторов из-за ошибок0', raw)
        self.assertIn('66,7 % времени сеанса', two)
        self.assertNotIn('65,2 %', two)
        self.assertIn('Не складывайте', two)
        self.assertIn('причину задержки установить нельзя', two)

    def test_unknown_zero_and_rounded_wait_are_distinct(self):
        pairs = [(None, 1000), (0, 0), (1100, 1000), (0, 1000), (1, 10000), (9999, 10000), (1000, 1000)]
        results = self.render(*(dict(thread_role='worker', duration_ms=total, counts={},
                                     phase_durations_ms={} if wait is None else dict(wait_for_new_jobs=wait))
                                for wait, total in pairs))
        for summary, _ in results[:3]:
            self.assertIn('Доля ожидания новых заданий неизвестна', summary)
            self.assertIn('Выполнено заданий — нет данных', summary)
            self.assertNotIn('%', summary)
        self.assertIn('1,1 с', results[2][1])
        for (summary, _), expected in zip(results[3:], ['0 %', 'менее 0,1 %', 'более 99,9 %', '100 %'], strict=True):
            self.assertIn('(' + expected + ' времени сеанса)', summary)

    def test_controller_and_single_session_keep_their_own_counts(self):
        controller = dict(thread_role='controller', duration_ms=12000, counts=dict(issued_jobs=12345),
                          phase_durations_ms=dict(wait_for_available_worker=561, dispatch_jobs=5000,
                                                  process_job_results=6000, update_restrictions=440))
        single = dict(thread_role='single_session', duration_ms=7000, counts=dict(completed_jobs=0),
                      phase_durations_ms=dict(execute_jobs=4095))
        (summary, raw), (alone, _) = self.render(controller, single)
        self.assertIn('Выдано заданий — 12 345', summary)
        self.assertIn('Ожидание свободного исполнителя — 0,561 с', summary)
        self.assertIn('выдача заданий — 5 с', summary)
        self.assertIn('обработка результатов — 6 с', summary)
        self.assertIn('не доказывает потерю заданий', summary)
        self.assertIn('Обновление ограничений0,44 с', raw)
        self.assertIn('Выполнено заданий — 0', alone)
        self.assertIn('4,095 с', alone)
        self.assertNotIn('Выдано заданий', alone)
        self.assertNotIn('%', summary + alone)
