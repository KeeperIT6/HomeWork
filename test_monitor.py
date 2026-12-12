import copy
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests
import advanced_monitor as am
import monitor


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.cfg = am.read_config('config.example.json')
        self.events, self.errors = am.load_events(self.cfg['logs'])
        self.ips = sorted({e['src_ip'] for e in self.events})

    def demo(self):
        return am.collect_vt(self.ips, self.cfg, True)

    def api(self, session, ips=None):
        return am.collect_vt(ips or ['1.1.1.1'], self.cfg, False, 'test-only-not-real', session, lambda _: None)

    def test_log_fixture(self):
        self.assertEqual(self.errors, [])
        self.assertEqual(len(self.events), 14)

    def test_correlation_same_ip(self):
        evidence, checks, errors = self.demo()
        rows = am.correlate(self.events, evidence, checks, self.cfg)
        row = next(r for r in rows if r['ip'] == '192.0.2.40')
        self.assertEqual(row['malicious'], 9)
        self.assertEqual(row['event_count'], 6)
        self.assertEqual(row['sources'], ['suricata', 'virustotal'])
        self.assertEqual(errors, [])

    def test_all_four_levels_and_no_benign_flow(self):
        evidence, checks, _ = self.demo()
        rows = am.correlate(self.events, evidence, checks, self.cfg)
        self.assertEqual({r['risk_level'] for r in rows}, set(am.LEVELS))
        self.assertEqual(len(rows), 4)
        self.assertNotIn('1.1.1.1', {r['ip'] for r in rows})

    def test_formula_exact(self):
        score, level, _ = am.risk_score(9, 0, 6, 1, self.cfg)
        self.assertEqual(score, 94.5)
        self.assertEqual(level, 'критический')

    def test_two_independent_risk_factors(self):
        base = am.risk_score(0, 0, 0, None, self.cfg)[0]
        self.assertGreater(am.risk_score(3, 0, 0, None, self.cfg)[0], base)
        self.assertGreater(am.risk_score(0, 0, 5, None, self.cfg)[0], base)

    def test_threshold_boundaries(self):
        for value, level in [(24.99, am.LEVELS[0]), (25, am.LEVELS[1]), (50, am.LEVELS[2]), (75, am.LEVELS[3])]:
            cfg = copy.deepcopy(self.cfg)
            cfg['risk'].update(vt_weight=0, frequency_weight=1, severity_weight=0)
            self.assertEqual(am.risk_score(0, 0, value * cfg['dns_threshold'] / 100, None, cfg)[1], level)

    def test_risk_capped(self):
        self.assertEqual(am.risk_score(1000, 1000, 1000, 1, self.cfg)[0], 100)

    def test_differentiated_response(self):
        findings = [{'ip': '192.0.2.1', 'risk_score': 80, 'risk_level': level} for level in am.LEVELS]
        actions = am.respond(findings)
        by_level = {level: [a['action'] for a in actions if a['risk_level'] == level] for level in am.LEVELS}
        self.assertEqual(by_level[am.LEVELS[0]], ['log_only'])
        self.assertEqual(by_level[am.LEVELS[1]], ['review_log'])
        self.assertEqual(by_level[am.LEVELS[2]], ['notification'])
        self.assertEqual(by_level[am.LEVELS[3]], ['simulated_block', 'notification'])

    def test_missing_logs(self):
        events, errors = am.load_events('does-not-exist.json')
        self.assertEqual(events, [])
        self.assertTrue(errors)

    def test_corrupt_log_preserves_valid_lines(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'eve.json'
            path.write_text('broken\n' + json.dumps(self.events[0]) + '\n[]\n', encoding='utf-8')
            events, errors = am.load_events(path)
            self.assertEqual(len(events), 1)
            self.assertEqual(len(errors), 2)

    def test_http429_stops_further_requests(self):
        session = Mock()
        session.get.return_value.status_code = 429
        evidence, checks, errors = self.api(session, ['1.1.1.1', '8.8.8.8'])
        self.assertEqual(evidence, {})
        self.assertEqual(session.get.call_count, 1)
        self.assertEqual(checks[1]['status'], 'deferred_quota')
        self.assertTrue(errors)

    def test_timeout(self):
        session = Mock()
        session.get.side_effect = requests.Timeout()
        evidence, checks, errors = self.api(session)
        self.assertFalse(evidence)
        self.assertEqual(checks[0]['error_type'], 'Timeout')
        self.assertTrue(errors)

    def test_unavailable_api(self):
        session = Mock()
        session.get.side_effect = requests.ConnectionError()
        self.assertTrue(self.api(session)[2])

    def test_server_error(self):
        session = Mock()
        session.get.return_value.status_code = 503
        self.assertIn('HTTP 503', self.api(session)[2][0])

    def test_invalid_api_json(self):
        session = Mock()
        session.get.return_value.status_code = 200
        session.get.return_value.json.side_effect = ValueError()
        self.assertTrue(self.api(session)[2])

    def test_invalid_stats(self):
        payload = {'data': {'id': '1.1.1.1', 'type': 'ip_address', 'attributes': {'last_analysis_stats': {'malicious': -1, 'suspicious': 0}}}}
        with self.assertRaises(ValueError):
            am.vt_stats(payload, '1.1.1.1')

    def test_response_ip_must_match(self):
        payload = json.loads(Path(self.cfg['vt_demo']).read_text())['responses'][0]
        with self.assertRaises(ValueError):
            am.vt_stats(payload, '1.1.1.1')

    def test_non_global_not_sent(self):
        session = Mock()
        _, checks, errors = self.api(session, ['192.0.2.1'])
        session.get.assert_not_called()
        self.assertEqual(checks[0]['status'], 'skipped_non_global')
        self.assertFalse(errors)

    def test_demo_outputs_and_logging(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(monitor.main(['--mode', 'demo', '--output', d]), 0)
            report = json.loads((Path(d) / 'report.json').read_text())
            self.assertEqual(report['status'], 'complete')
            self.assertEqual(report['summary']['findings'], 4)
            self.assertEqual(report['summary']['simulated_blocks'], 1)
            for name in ['report.csv', 'monitor.log', 'notifications.json']:
                self.assertTrue((Path(d) / name).is_file())
            for name in ['threats.png', 'risk_levels.png']:
                self.assertEqual((Path(d) / name).read_bytes()[:8], b'\x89PNG\r\n\x1a\n')

    def test_live_missing_key_continues_logs(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {}, clear=True):
            rc = monitor.main(['--mode', 'live', '--env-file', str(Path(d) / 'absent'), '--output', d])
            report = json.loads((Path(d) / 'report.json').read_text())
            self.assertEqual(rc, 2)
            self.assertEqual(report['status'], 'partial')
            self.assertGreater(report['summary']['findings'], 0)
            self.assertTrue(all(f['risk_is_lower_bound'] for f in report['findings']))

    def test_no_logs_still_checks_api_source(self):
        with tempfile.TemporaryDirectory() as d:
            rc = monitor.main(['--mode', 'demo', '--logs', str(Path(d) / 'missing'), '--ips', '192.0.2.30', '--output', d])
            report = json.loads((Path(d) / 'report.json').read_text())
            self.assertEqual(rc, 2)
            self.assertEqual(report['sources']['virustotal']['status'], 'ok')

    def test_csv_cli_format(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(monitor.main(['--output', d, '--report-format', 'csv']), 0)
            self.assertTrue((Path(d) / 'report.csv').is_file())
            self.assertFalse((Path(d) / 'report.json').exists())

    def test_env_never_overrides_existing_secret(self):
        with tempfile.TemporaryDirectory() as d, patch.dict(os.environ, {'VIRUSTOTAL_API_KEY': 'existing'}):
            path = Path(d) / '.env'
            path.write_text('VIRUSTOTAL_API_KEY=example\n')
            am.load_env(path)
            self.assertEqual(os.environ['VIRUSTOTAL_API_KEY'], 'existing')

    def test_invalid_config(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = copy.deepcopy(self.cfg)
            cfg['risk']['vt_weight'] = 2
            path = Path(d) / 'config.json'
            path.write_text(json.dumps(cfg))
            with self.assertRaises(ValueError):
                am.read_config(path)

    def test_empty_graphs(self):
        with tempfile.TemporaryDirectory() as d:
            am.save_outputs(d, {'mode': 'demo', 'findings': [], 'actions': []})
            self.assertTrue((Path(d) / 'risk_levels.png').is_file())


if __name__ == '__main__':
    unittest.main()
