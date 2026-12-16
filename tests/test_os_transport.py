import importlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


class OsTransportTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(importlib.util.find_spec('src.techexpert.os_metrics'), 'OS transport/import adapter is missing')
        self.api=importlib.import_module('src.techexpert.os_metrics')

    def test_transport_validates_hosts_and_never_enables_services(self):
        request=self.api.validate_request(dict(transport='ssh',host='reader@node.example',duration_seconds=5,interval_seconds=1))
        argv=self.api.ssh_command(request)
        self.assertIn('StrictHostKeyChecking=yes',argv)
        self.assertIn('BatchMode=yes',argv)
        self.assertIn('reader@node.example',argv)
        self.assertNotIn('sudo',' '.join(argv))
        for host in ('-ProxyCommand=x','host; touch /x','u@host\n','https://host','a$(whoami)'):
            with self.assertRaises(ValueError):self.api.validate_request(dict(transport='ssh',host=host))
        with self.assertRaises(ValueError):self.api.validate_request(dict(transport='winrm',host='host',password='secret'))
        with self.assertRaises(ValueError):self.api.validate_request(dict(transport='ssh',host='host',port=True))

    def test_ssh_uses_explicit_identity_and_known_hosts_without_disabling_verification(self):
        r=self.api.validate_request(dict(transport='ssh',host='reader@localhost',identity_file='D:/lab/id',known_hosts_file='D:/lab/known_hosts'))
        command=self.api.ssh_command(r)
        self.assertIn('-i',command)
        self.assertIn('D:/lab/id',command)
        self.assertIn('UserKnownHostsFile="D:/lab/known_hosts"',command)
        self.assertIn('StrictHostKeyChecking=yes',command)
        with self.assertRaises(ValueError):self.api.validate_request(dict(transport='ssh',host='node',identity_file='key\nProxyCommand=bad'))

    @unittest.skipUnless(os.name == 'nt', 'Windows PowerShell transport')
    def test_winrm_authentication_refusal_is_reported_without_driver_text(self):
        request = dict(transport='winrm', host='node.example')
        cases = (
            ('AccessDenied', r'current Windows account \(AccessDenied\)'),
            ('ExplicitCredentialsRequired', r'client could not use.*\(ExplicitCredentialsRequired\)'),
            ('CannotConnect', r'could not be opened \(CannotConnect\)'),
        )
        for error_id, message in cases:
            error = f'private error detail\n+ FullyQualifiedErrorId : {error_id},PSSessionStateBroken'.encode()
            with self.subTest(error_id=error_id), tempfile.TemporaryDirectory() as temp:
                with patch.object(self.api, 'run_bounded', return_value=(1, b'', error)):
                    with self.assertRaisesRegex(ValueError, message) as refused:
                        self.api.collect_os(Path(temp), request)
                self.assertNotIn('private error detail', str(refused.exception))

    @unittest.skipUnless(os.name == 'nt', 'Windows PowerShell transport')
    def test_winrm_check_distinguishes_port_and_account_and_never_runs_the_collector(self):
        cases = (
            (b'winrm_session_verified Negotiate', 'winrm_session_verified', None),
            (b'winrm_session_verified Kerberos', 'winrm_session_verified', None),
            (b'winrm_port_refused', 'unavailable', 'winrm_port_refused'),
            (b'winrm_account_required', 'unavailable', 'winrm_account_required'),
            (b'winrm_access_denied', 'access_denied', 'winrm_access_denied'),
            (b'private runner detail', 'unavailable', 'winrm_session_unavailable'),
        )
        for marker, status, reason in cases:
            with self.subTest(marker=marker), patch.object(
                    self.api, '_run_winrm', return_value=(0, marker + b'\r\n', b'private driver details')) as run:
                result = self.api.check_winrm('node.example', port=5986, use_ssl=True)
                self.assertEqual(result['status'], status)
                self.assertEqual(result.get('reason'), reason)
                if status == 'winrm_session_verified':
                    self.assertEqual(result['authentication'], marker.decode('ascii').split()[1])
                script = run.call_args.args[0]
                self.assertIn("New-PSSession -ComputerName 'node.example' -Port 5986 -Authentication Negotiate -UseSSL", script)
                self.assertIn("New-PSSession -ComputerName 'node.example' -Port 5986 -Authentication Kerberos -UseSSL", script)
                self.assertIn("if ($_.FullyQualifiedErrorId -notlike 'ExplicitCredentialsRequired,*') { throw }", script)
                self.assertIn('Remove-PSSession -Session $session', script)
                self.assertNotIn('Invoke-Command', script)
                self.assertNotIn('private', str(result))
                self.assertEqual(run.call_args.kwargs, dict(timeout=12, max_bytes=4096))

    @unittest.skipUnless(os.name == 'nt', 'Windows PowerShell CIM probe')
    def test_winrm_cim_uses_sample_deltas_for_disk_queue_and_latency(self):
        fixture = r"""
$script:diskSample = 0
function Get-CimInstance {
    param($ClassName, $Property, $OperationTimeoutSec, $Filter)
    switch ($ClassName) {
        'Win32_PerfFormattedData_PerfOS_Processor' { @{Name='_Total'; PercentProcessorTime=25} }
        'Win32_PerfFormattedData_PerfOS_Memory' { @{AvailableBytes=1048576} }
        'Win32_PerfRawData_PerfDisk_PhysicalDisk' {
            $script:diskSample++
            $n = $script:diskSample
            @{
                Name='0 C:'; CurrentDiskQueueLength=2; AvgDiskQueueLength=$n*5000000;
                AvgDisksecPerRead=$n*25; AvgDisksecPerRead_Base=$n*5;
                AvgDisksecPerWrite=0; AvgDisksecPerWrite_Base=0;
                Timestamp_PerfTime=$n*100; Frequency_PerfTime=100; Timestamp_Sys100NS=$n*10000000;
                DiskReadsPersec=$n*5; DiskWritesPersec=0;
                DiskReadBytesPersec=$n*20480; DiskWriteBytesPersec=0
            }
        }
        'Win32_PerfFormattedData_Tcpip_NetworkInterface' {
            @{Name='Test'; BytesReceivedPersec=100; BytesSentPersec=50}
        }
        default { throw 'Unexpected counter class' }
    }
}
"""
        source = fixture + "\n& {\n" + self.api.WINRM_CIM_PROBE + "\n} 2 1 'sql' 16384\n"
        code, output, error = self.api._run_winrm(source, timeout=12, max_bytes=16384)
        self.assertEqual(code, 0, error.decode('utf-8', errors='replace'))
        self.assertLessEqual(len(output), 16384)
        document = json.loads(output)
        self.assertEqual(document['counter_provider'], 'windows-cim-v1')
        self.assertEqual(document['plan'], dict(duration_seconds=2, interval_seconds=1, max_bytes=16384))
        report = self.api.summarize(document)
        self.assertEqual(report['coverage_status'], 'complete')
        self.assertEqual(report['observed_samples'], 3)
        metrics = {row['metric']: row for row in report['metrics']}
        self.assertEqual(metrics['disk.avg_queue']['sample_mean'], 0.5)
        self.assertEqual(metrics['disk.avg_queue']['unknown'], 1)
        self.assertAlmostEqual(metrics['disk.read_latency']['sample_mean'], 0.05)
        self.assertEqual(metrics['disk.write_latency']['known'], 0)
        self.assertEqual(metrics['disk.read_iops']['sample_mean'], 5.0)

    def test_managed_os_artifact_uses_the_admitted_knowledge_digest(self):
        from src.techexpert.capabilities import execute

        digest = 'a' * 64
        plan = dict(duration_seconds=1, interval_seconds=1, max_bytes=8388608)
        capture = dict(schema_version=1, profile='os-metrics-v1', role='onec', plan=plan,
                       status='completed', samples=[dict(elapsed_seconds=0, metrics=[]),
                                                    dict(elapsed_seconds=1, metrics=[])])
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            with patch.object(self.api, 'collect', return_value=capture), patch(
                    'src.techexpert.artifacts.knowledge_revision',
                    side_effect=AssertionError('reloaded a different library after collection')):
                data, targets = execute('os.collect', plan, state, state, knowledge_digest=digest)
            self.assertEqual(data['knowledge_revision'], digest)
            self.assertEqual(data['result']['observed_samples'], 2)
            self.assertEqual(targets, [dict(kind='artifacts', id=data['artifact_id'])])

    def test_current_windows_import_is_private_and_integrity_checked(self):
        document=dict(schema_version=1,profile='os-metrics-v1',node='test',role='onec',scope='host',
                      plan=dict(duration_seconds=1,interval_seconds=1,max_bytes=8388608),status='cancelled',
                      samples=[dict(elapsed_seconds=0,metrics=[])])
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);source=root/'capture.json';source.write_text(json.dumps(document),encoding='utf-8')
            report=self.api.import_os(root/'state',source)
            self.assertEqual(report['result']['collection_status'],'cancelled')
            self.assertEqual(report['result']['coverage_status'],'incomplete')
            source.unlink()
            from src.techexpert.artifacts import load_artifact
            self.assertEqual(load_artifact(root/'state',report['artifact_id']),report)


if __name__=='__main__':unittest.main()
