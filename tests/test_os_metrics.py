import importlib
import importlib.util
import unittest


def save_clock_fixture(state, host='clock-test.invalid'):
    from types import SimpleNamespace
    from unittest.mock import Mock, patch
    from src.techexpert import os_metrics

    epoch = 1_800_000_000
    before = epoch * 1_000_000_000 + 420_000_000
    after = before + 15_000_000
    clock = SimpleNamespace(time_ns=Mock(side_effect=[before, after] * 5),
                            monotonic_ns=Mock(side_effect=[0, 15_000_000] * 5), sleep=Mock())
    with patch.object(os_metrics, 'os', SimpleNamespace(name='nt')), patch.object(os_metrics, 'time', clock), \
         patch.object(os_metrics, '_read_windows_peer_time', return_value=(epoch, 180)):
        return os_metrics.observe_windows_clock(state, host)


class WindowsClockTests(unittest.TestCase):
    def setUp(self):
        from pathlib import Path
        import tempfile
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.state = Path(private.name)

    def test_explicit_clock_operation_retains_epoch_resolution_and_round_trip_bounds(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from src.techexpert import capabilities, os_metrics

        epoch = 1_800_000_000
        whole_second = epoch * 1_000_000_000
        before = whole_second + 420_000_000
        after = whole_second + 435_000_000
        clock = SimpleNamespace(
            time_ns=Mock(side_effect=[before, after] * 5),
            monotonic_ns=Mock(side_effect=[0, 15_000_000] * 5),
            sleep=Mock())
        with patch.object(os_metrics, 'os', SimpleNamespace(name='nt')), patch.object(os_metrics, 'time', clock), \
             patch.object(os_metrics, '_read_windows_peer_time', return_value=(epoch, 180)) as measure:
            data, targets = capabilities.execute('os.clock', {'host': 'one.lab.invalid'}, self.state, self.state)
        self.assertEqual(measure.call_count, 5)
        self.assertTrue(all(call.args == ('one.lab.invalid',) for call in measure.call_args_list))
        self.assertEqual(targets, [{'kind': 'artifacts', 'id': data['artifact_id']}])
        self.assertEqual(data['kind'], 'os_clock')
        report = data['result']
        self.assertEqual(report['observed_samples'], 5)
        self.assertEqual(report['precision_ns'], 1_000_000_000)
        self.assertEqual(report['peer_reported_minutes_east'], 180)
        self.assertEqual(report['observed_peer_minus_local_ns'], {'lower': -435_000_000, 'upper': 580_000_000})
        self.assertFalse(report['historical_alignment_established'])
        self.assertEqual(capabilities.outcome('os.clock', data), ('succeeded', None))

    def test_local_wall_clock_jump_preserves_raw_samples_without_an_offset_range(self):
        from types import SimpleNamespace
        from unittest.mock import Mock, patch
        from src.techexpert import capabilities, os_metrics

        epoch = 1_800_000_000
        before = epoch * 1_000_000_000
        clock = SimpleNamespace(
            time_ns=Mock(side_effect=[before, before - 1_000_000_000] * 5),
            monotonic_ns=Mock(side_effect=[0, 10_000_000] * 5),
            sleep=Mock())
        with patch.object(os_metrics, 'os', SimpleNamespace(name='nt')), patch.object(os_metrics, 'time', clock), \
             patch.object(os_metrics, '_read_windows_peer_time', return_value=(epoch, None)):
            data = os_metrics.observe_windows_clock(self.state, 'one.lab.invalid')
        report = data['result']
        self.assertEqual(report['observed_samples'], 5)
        self.assertIsNone(report['observed_peer_minus_local_ns'])
        self.assertIsNone(report['peer_reported_minutes_east'])
        self.assertEqual(capabilities.outcome('os.clock', data), ('partial', 'local_clock_changed_during_check'))

    def test_clock_denial_and_wrong_platform_do_not_become_a_successful_measurement(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        from src.techexpert import capabilities, os_metrics
        from src.techexpert.inputs import InputError

        rejected = OSError('fixture')
        rejected.winerror = 5
        with patch.object(os_metrics, 'os', SimpleNamespace(name='nt')), \
             patch.object(os_metrics, '_read_windows_peer_time', side_effect=rejected) as read:
            with self.assertRaises(InputError):
                os_metrics.observe_windows_clock(self.state, 'person@one.lab.invalid')
            read.assert_not_called()
            data = os_metrics.observe_windows_clock(self.state, 'one.lab.invalid')
        read.assert_called_once_with('one.lab.invalid')
        self.assertEqual(data['result']['native_return_code'], 5)
        self.assertEqual(data['result']['observed_samples'], 0)
        self.assertIsNone(data['result']['observed_peer_minus_local_ns'])
        self.assertEqual(capabilities.outcome('os.clock', data), ('partial', 'windows_clock_access_denied'))
        with patch.object(os_metrics, 'os', SimpleNamespace(name='posix')), \
             patch.object(os_metrics, '_read_windows_peer_time') as read:
            unsupported = os_metrics.observe_windows_clock(self.state, 'one.lab.invalid')
        read.assert_not_called()
        self.assertEqual(capabilities.outcome('os.clock', unsupported), ('partial', 'windows_clock_requires_windows'))


class OsMetricsTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.os_probe'), 'OS collector is missing')
        self.probe=importlib.import_module('src.techexpert.os_probe')

    def snapshot(self,elapsed=0):
        return dict(monotonic=10+elapsed,boot_id='boot',cpu=[10+elapsed*2,0,10,80+elapsed*8,0,0,0,0,0,0],
            memory_available_bytes=100000,disks={'sda':dict(device='8:0',counters=[100+elapsed*2,0,1000+elapsed*4,100+elapsed*6,
                200+elapsed,0,2000+elapsed*2,400+elapsed*4,3,500+elapsed*2,600+elapsed*500],partition=False)},
            network={'eth0':[1000+elapsed*50,2000+elapsed*100]})

    def test_linux_queue_latency_and_rates_use_correct_units(self):
        metrics=self.probe.linux_metrics(self.snapshot(),self.snapshot(2))
        values={(r['metric'],r['instance']):r for r in metrics}
        self.assertAlmostEqual(values['disk.avg_queue','sda']['value'],.5)
        self.assertAlmostEqual(values['disk.read_latency','sda']['value'],.003)
        self.assertEqual(values['disk.read_iops','sda']['value'],2)
        self.assertEqual(values['disk.read_bytes_per_second','sda']['value'],2048)
        self.assertEqual(values['network.rx_bytes_per_second','eth0']['value'],50)
        self.assertAlmostEqual(values['cpu.busy_percent','all']['value'],20)
        self.assertEqual(values['disk.read_latency','sda']['unit'],'seconds')

    def test_warmup_resets_disappeared_devices_and_no_completed_io_remain_unknown(self):
        warm=self.probe.linux_metrics(None,self.snapshot())
        self.assertIsNone(next(x for x in warm if x['metric']=='disk.avg_queue')['value'])
        before=self.snapshot();after=self.snapshot(2)
        after['boot_id']='reboot'
        self.assertTrue(all(x['value'] is None for x in self.probe.linux_metrics(before,after) if x['metric'].endswith('iops')))
        after=self.snapshot(2);after['disks']['sda']['counters'][0]=before['disks']['sda']['counters'][0]
        self.assertIsNone(next(x for x in self.probe.linux_metrics(before,after) if x['metric']=='disk.read_latency')['value'])
        after=self.snapshot(2);after['disks']['sda']['device']='8:16'
        self.assertIsNone(next(x for x in self.probe.linux_metrics(before,after) if x['metric']=='disk.avg_queue')['value'])

    def test_defaults_limits_and_import_coverage_do_not_hide_gaps(self):
        self.assertEqual(self.probe.plan(),dict(duration_seconds=300,interval_seconds=1,max_bytes=8*1024*1024))
        for duration,interval in ((0,1),(True,1),(300,0),(300,float('nan')),(300,.1),(1,5),(3601,1)):
            with self.assertRaises(ValueError):self.probe.plan(duration,interval)
        document=dict(schema_version=1,profile='os-metrics-v1',node='host',role='onec',scope='host',
                      plan=self.probe.plan(2,1),started_at='2026-11-16T00:00:00Z',status='completed',samples=[
                          dict(elapsed_seconds=0,metrics=[dict(metric='disk.avg_queue',instance='sda',value=None,unit='requests',status='warmup')]),
                          dict(elapsed_seconds=2,metrics=[dict(metric='disk.avg_queue',instance='sda',value=3,unit='requests',status='known')])])
        summary=self.probe.summarize(document)
        self.assertEqual(summary['expected_samples'],3)
        self.assertEqual(summary['missing_samples'],1)
        self.assertEqual(summary['coverage_status'],'incomplete')
        self.assertEqual(summary['metrics'][0]['unknown'],1)
        self.assertFalse(summary['historical_incident_explained'])


if __name__=='__main__':unittest.main()
