"""Verify the observation editor and its explicit launch through the portal DOM."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from portal_browser import run_portal_scenario
from src.techexpert import gui, investigations, portal_observation, profiles


SCENARIO = r"""
await ready();
const launch = q('#observation-start');
check(shown('observation') && !launch.hidden && !launch.disabled, 'reviewed launch unavailable');
check(q('#obs-overview-condition').textContent === 'Исключение 1С', 'missing journal trigger');
check(q('#obs-overview-start').textContent === 'Click open' && q('#obs-overview-end').textContent === 'Form ready',
  'trigger replaced operation boundaries');
q('#obs-editor > summary').click();
check(q('#obs-editor').open, 'settings did not open');
check(!q('#obs-conditions').open && q('#save-observation').disabled, 'saved settings must open compactly');
const source = q('#obs-sources input');
source.click();
check(launch.disabled && !q('#obs-unsaved-launch').hidden, 'changed sources still allow launch');
source.click();
check(!launch.disabled && q('#obs-unsaved-launch').hidden, 'reverted sources block launch');

const set = (id, value) => {
  const box=q('#'+id); box.value=value; box.dispatchEvent(new Event('input',{bubbles:true}));
};
check(q('#obs-start-local').type === 'datetime-local' && q('#obs-end-local').type === 'datetime-local', 'calendar controls missing');
check([...q('#obs-utc-offsets').options].some(o=>o.value==='+05:45'), 'quarter-hour zone unavailable');
q('#obs-exact-window > summary').click();
set('obs-start','2027-01-03T11:25:00.654321+05:45');
set('obs-end','2027-01-03T09:00:00.000123+03:00');
check(q('#obs-start-zone').value === '+05:45' && q('#obs-end-zone').value === '+03:00', 'separate zone offsets lost');
q('#obs-exact-window > summary').click();
set('obs-end-local','2027-01-03T09:01');
check(q('#obs-end').value === '2027-01-03T09:01:00+03:00', 'calendar failed to update only the end');
check(q('#obs-start').value === '2027-01-03T11:25:00.654321+05:45', 'untouched start lost precision');
set('obs-end-zone','+05:45');
check(!q('#obs-end-local').checkValidity() && launch.disabled, 'end before start was accepted');
set('obs-end-zone','+03:00');
check(q('#obs-end-local').checkValidity(), 'valid corrected clock still rejected');
q('#obs-next-quarter').click();
check(Date.parse(q('#obs-end').value)-Date.parse(q('#obs-start').value)===900000,'quarter-hour preset failed');

const before = Date.now();
q('#obs-next-hour').click();
const start = q('#obs-start').value, end = q('#obs-end').value;
const startMs = Date.parse(start), endMs = Date.parse(end);
check(startMs >= before - 1000 && startMs <= Date.now(), 'window does not begin now');
check(endMs - startMs === 3600000, 'window is not one hour');
for (const value of [start, end]) {
  const match = /([+-])(\d{2}):(\d{2})$/.exec(value);
  check(match, 'missing UTC offset');
  const offset = (match[1] === '-' ? -1 : 1) * (Number(match[2]) * 60 + Number(match[3]));
  check(offset === -new Date(value).getTimezoneOffset(), 'incorrect browser-local time');
}
check(launch.disabled && !q('#obs-unsaved-launch').hidden, 'changed window still allows launch');
await click(q('#refresh-observation'));
check(launch.disabled && q('#obs-start').value === start && q('#obs-end').value === end,
  'refresh enabled stale launch or discarded the draft');
launch.dispatchEvent(new MouseEvent('click', {bubbles:true}));
await ready();
q('#save-observation').focus();
await click(q('#save-observation'));
check(q('#obs-editor').open && q('#save-observation').disabled, 'saved editor closed or allows a duplicate save');
check(document.activeElement === q('#obs-save-status') && q('#obs-save-status').textContent.includes('сохранены'), 'save confirmation lost keyboard focus');
check(launch.hidden && q('#obs-unsaved-launch').hidden, 'old launch survived save');
check(q('#obs-overview-condition').hidden && !q('#obs-overview-condition').textContent, 'obsolete trigger survived save');
check(q('#obs-overview-start').textContent === 'Click open' && q('#obs-overview-end').textContent === 'Form ready',
  'operation boundaries disappeared after save');
check(q('#obs-start').value === start && q('#obs-end').value === end, 'saved window changed');
"""


class PortalObservationFormTests(unittest.TestCase):
    def test_new_plan_selects_only_a_single_saved_source(self):
        for count in (1, 2):
            with self.subTest(count=count), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                state = root / 'state'
                base = dict(id='sample', name='Sample', mode='unknown', connection='')
                sources = [dict(id='tj' + str(i), type='tj', path=str(root / ('selected' + str(i) + '.log')),
                                host='', base_ids=['sample'], settings={}) for i in range(count)]
                profiles.save_profile(state, dict(schema_version=1, name='Sample', bases=[base], sources=sources))
                case = investigations.create(state, dict(task='Plan settings'))
                server = gui.create_server(state, investigation_id=case['investigation_id'], section='observation')
                scenario = """
await ready();
check(q('#obs-editor').open && q('#obs-conditions').open, 'required empty conditions are hidden');
const choices = [...q('#obs-sources').querySelectorAll('input')];
check(choices.length === COUNT && choices.filter(x=>x.checked).length === (COUNT === 1 ? 1 : 0), 'unexpected default source');
check(q('#observation-start').hidden, 'fresh plan offered a collection');
""".replace('COUNT', str(count))
                run_portal_scenario(self, root, server, scenario)
                self.assertFalse((state / 'observation-runs').exists())

    def test_trigger_and_operation_are_separate_after_collection(self):
        from src.techexpert import observation_runner

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            case, receipt = self.prepare_plan(root, state)
            identifier = case['investigation_id']
            run = dict(run_id=receipt['plan_sha256'], investigation_id=identifier,
                       investigation_revision=case['revision'], status='completed')
            for status in ('awaiting_event', 'completed', 'expired', 'cancelled'):
                latest = dict(run, status=status, worker_lock=status == 'awaiting_event')
                with self.subTest(status=status), patch.object(observation_runner, 'latest', return_value=latest):
                    view = portal_observation.settings(state, case)
                    self.assertIsNone(view['launch'])
                    self.assertEqual(view['execution_condition'], 'Исключение 1С')
                    self.assertEqual(view['plan']['measurement']['start_condition'], 'Click open')
            with patch.object(observation_runner, 'latest', return_value=run):
                server = gui.create_server(state, investigation_id=identifier, section='observation')
                run_portal_scenario(self, root, server, """
await ready();
await click(q('#refresh-observation'));
check(q('#observation-start').hidden, 'completed run offered again');
check(q('#obs-overview-condition').textContent === 'Исключение 1С', 'event missing after completion');
check(q('#obs-overview-start').textContent === 'Click open' && q('#obs-overview-end').textContent === 'Form ready',
      'operation boundaries missing after completion');
""")
            self.assertFalse((state / 'observation-runs').exists())

    def test_direct_run_uses_only_the_matching_verified_plan(self):
        from src.techexpert import observation_runner, operation_state as fs
        from src.techexpert.inputs import InputError

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            case, ready = self.prepare_plan(root, state)
            plan = portal_observation._load(state, case)['plan']
            run = dict(run_id=ready['plan_sha256'], investigation_revision=case['revision'], status='completed')
            with patch.object(observation_runner, 'latest', return_value=run), patch.object(portal_observation, '_load', return_value=None):
                path = fs.private(observation_runner.folder(state, run['run_id'])) / 'plan.json'
                fs.write(path, plan)
                view = portal_observation.settings(state, case)
                self.assertIsNone(view['launch'])
                self.assertEqual(view['execution_condition'], 'Исключение 1С')
                self.assertEqual(view['execution_source_ids'], ['tj'])
                for changed in (dict(revision=case['revision'] + 1), dict(investigation_id='a' * 32),
                                dict(profile_sha256='0' * 64), dict(observation_plan=dict(case['observation_plan'], sources=[]))):
                    with self.subTest(fields=list(changed)):
                        other = portal_observation.settings(state, dict(case, **changed))
                        self.assertIsNone(other['execution_condition'])
                        self.assertIsNone(other['execution_source_ids'])
                fs.write(path, dict(plan, profile_sha256='1' * 64))
                with self.assertRaisesRegex(InputError, 'целостность'):
                    portal_observation.settings(state, case)

    def test_thresholds_are_distinct_from_log_event_filters(self):
        describe = portal_observation._execution_condition
        self.assertEqual(describe(dict(signal=dict(kind='os_metric', event='Загрузка CPU', minimum=77.5,
                                                   unit='percent'))), 'Загрузка CPU от 77,5 %')
        self.assertEqual(describe(dict(signal=dict(kind='os_metric', event='Средняя длина очереди диска',
                                                   minimum=2, unit='requests'))), 'Средняя длина очереди диска от 2')
        self.assertEqual(describe(dict(signal=dict(kind='sql_blocking', minimum=3, consecutive=2))),
                         'Блокирующих сеансов SQL не менее 3. Снимков подряд — 2')
        for event, expected in [('TTIMEOUT', 'Истечение времени ожидания'), ('TDEADLOCK', 'Взаимная блокировка'),
                                ('_$Transaction$_.Begin', '_$Transaction$_.Begin')]:
            self.assertEqual(describe(dict(request=dict(trigger=dict(event=event)))), expected)

    @staticmethod
    def prepare_plan(root, state):
        base = dict(id='sample', name='Sample', mode='unknown', connection='')
        source = dict(id='tj', type='tj', path=str(root / 'synthetic.log'), host='', base_ids=['sample'],
                      settings=dict(platform_version='8.3.27.1989', utc_offset='+00:00', timestamp_format='iso'))
        profiles.save_profile(state, dict(schema_version=1, name='Sample', bases=[base], sources=[source]))
        case = investigations.create(state, dict(task='Observation form'))
        identifier = case['investigation_id']
        start = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(minutes=10)
        plan = dict(start=start.isoformat(), end=(start + timedelta(minutes=10)).isoformat(),
                    duration_seconds=600, operations=['Open form'], sources=['tj'], metrics=[], max_bytes=16384,
                    responsible='Operator', rollback='Stop', verification='Check', status='proposed',
                    measurement=dict(start_condition='Click open', end_condition='Form ready'))
        case = investigations.revise(state, identifier, dict(observation_plan=plan), expected_revision=case['revision'])
        prepared = portal_observation.prepare(state, dict(investigation_id=identifier, expected_revision=case['revision'],
            trigger=dict(source_id='tj', base_id='sample', event='EXCP'), before_seconds=2, after_seconds=3,
            step_seconds=1))
        return case, prepared

    def test_fill_one_hour_and_block_unreviewed_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / 'state'
            case, _ = self.prepare_plan(root, state)
            identifier = case['investigation_id']
            server = gui.create_server(state, investigation_id=identifier, section='observation')
            with patch.object(portal_observation, 'start', side_effect=ValueError('Unexpected launch')) as launch:
                run_portal_scenario(self, root, server, SCENARIO)
                launch.assert_not_called()

            saved = investigations.read_for_display(state, identifier)
            self.assertEqual(saved['revision'], case['revision'] + 1)
            self.assertEqual(saved['observation_plan']['duration_seconds'], 3600)
            self.assertEqual(saved['observation_plan']['sources'], ['tj'])
            self.assertEqual(saved['observation_plan']['collection_state'], 'not_started')
            self.assertFalse((state / 'observation-runs').exists())
