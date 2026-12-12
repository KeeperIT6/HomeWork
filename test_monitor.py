import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import monitor


class MonitorTests(unittest.TestCase):
    def test_demo_findings(self):
        events, errors = monitor.load_logs('data/eve.json')
        self.assertEqual(errors, [])
        self.assertEqual(len(events), 9)
        findings = monitor.analyze_logs(events, 5, True)
        self.assertEqual(len(findings), 2)
        dns = [f for f in findings if f['kind'] == 'frequent_dns']
        self.assertEqual(dns[0]['count'], 7)

    def test_dns_threshold(self):
        events, _ = monitor.load_logs('data/eve.json')
        findings = monitor.analyze_logs(events, 8)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['kind'], 'high_priority_alert')

    def test_bad_json_line(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'bad.json'
            path.write_text('not-json\n', encoding='utf-8')
            events, errors = monitor.load_logs(path)
            self.assertEqual(events, [])
            self.assertEqual(len(errors), 1)

    def test_vt_demo_and_benign(self):
        payload = json.loads(Path('data/virustotal_demo.json').read_text())['responses'][0]
        self.assertEqual(monitor.parse_vt(payload, True)[0]['count'], 4)
        payload['data']['attributes']['last_analysis_stats'].update(malicious=0, suspicious=0)
        self.assertEqual(monitor.parse_vt(payload), [])

    def test_vt_rejects_bad_stats(self):
        payload = json.loads(Path('data/virustotal_demo.json').read_text())['responses'][0]
        payload['data']['attributes']['last_analysis_stats']['malicious'] = -1
        with self.assertRaises(ValueError):
            monitor.parse_vt(payload)

    def test_demo_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(monitor.main(['--mode', 'demo', '--output', directory]), 0)
            report = json.loads((Path(directory) / 'report.json').read_text())
            self.assertEqual(report['summary'], {'findings': 3, 'unique_ips': 2, 'notifications': 3})
            self.assertTrue(all(f['synthetic'] for f in report['findings']))
            self.assertEqual((Path(directory) / 'threats.png').read_bytes()[:8], b'\x89PNG\r\n\x1a\n')
            self.assertTrue((Path(directory) / 'report.csv').is_file())

    def test_live_without_key_is_partial(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict('os.environ', {}, clear=True):
            self.assertEqual(monitor.main(['--mode', 'live', '--output', directory]), 2)
            report = json.loads((Path(directory) / 'report.json').read_text())
            self.assertEqual(report['status'], 'partial')
            self.assertEqual(report['sources']['virustotal']['status'], 'error')

    def test_empty_chart(self):
        with tempfile.TemporaryDirectory() as directory:
            monitor.save_outputs(directory, {'findings': [], 'actions': [], 'mode': 'demo'})
            self.assertTrue((Path(directory) / 'threats.png').is_file())

    def test_http_error_is_not_clean_result(self):
        with patch('monitor.requests.Session') as session:
            session.return_value.get.return_value.status_code = 429
            findings, errors, checks = monitor.query_vt(['1.1.1.1'], 'fake-test-key')
            self.assertEqual(findings, [])
            self.assertTrue(errors)
            self.assertEqual(checks[0]['status'], 'error')


if __name__ == '__main__':
    unittest.main()
