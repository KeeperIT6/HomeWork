"""Correlated Suricata + VirusTotal monitor. Python 3.8+, safe simulated response."""
import argparse
import ipaddress
import json
import logging
import math
import os
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator
import pandas as pd
import requests

from monitor import load_logs

LOGGER = logging.getLogger('threat_monitor')
LEVELS = ['низкий', 'средний', 'высокий', 'критический']
COLUMNS = ['ip', 'kind', 'risk_score', 'risk_level', 'event_count', 'peak_events_per_minute',
           'malicious', 'suspicious', 'vt_status', 'log_synthetic', 'vt_synthetic', 'synthetic',
           'vt_component', 'frequency_component', 'severity_component', 'sources']


def load_env(path):
    """Environment wins over .env; no shell expansion or execution."""
    path = Path(path)
    if not path.exists():
        return
    for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        if not sep or not key.strip().replace('_', 'a').isalnum():
            raise ValueError('Invalid .env line {}'.format(number))
        os.environ.setdefault(key.strip(), value.strip().strip('\"\''))


def read_config(path):
    cfg = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(cfg, dict):
        raise ValueError('Config must be an object')
    for key in ('logs', 'vt_demo', 'output', 'dns_threshold', 'report_format',
                'timeout_connect', 'timeout_read', 'request_interval_seconds', 'max_api_ips', 'risk'):
        if key not in cfg:
            raise ValueError('Missing config field: ' + key)
    for key in ('dns_threshold', 'max_api_ips'):
        if isinstance(cfg[key], bool) or not isinstance(cfg[key], int) or cfg[key] < 1:
            raise ValueError('Invalid config field: ' + key)
    for key in ('timeout_connect', 'timeout_read', 'request_interval_seconds'):
        if isinstance(cfg[key], bool) or not isinstance(cfg[key], (int, float)) or not math.isfinite(cfg[key]) or cfg[key] < 0:
            raise ValueError('Invalid config field: ' + key)
    if min(cfg['timeout_connect'], cfg['timeout_read']) <= 0:
        raise ValueError('Timeouts must be positive')
    if cfg['report_format'] not in ('json', 'csv', 'both'):
        raise ValueError('Invalid report format')
    r = cfg['risk']
    for key in ('vt_weight', 'frequency_weight', 'severity_weight', 'malicious_points',
                'suspicious_points', 'medium_min', 'high_min', 'critical_min'):
        value = r[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
            raise ValueError('Invalid risk setting: ' + key)
    if not math.isclose(sum(r[k] for k in ('vt_weight', 'frequency_weight', 'severity_weight')), 1):
        raise ValueError('Risk weights must sum to 1')
    if not 0 < r['medium_min'] < r['high_min'] < r['critical_min'] <= 100:
        raise ValueError('Invalid risk level thresholds')
    return cfg


def load_events(path):
    try:
        events, errors = load_logs(path)
        if not events:
            errors.append('Suricata: no valid events')
        return events, errors
    except (OSError, UnicodeError, ValueError, TypeError) as exc:
        return [], ['Suricata: {}'.format(type(exc).__name__)]


def vt_stats(payload, requested_ip):
    data = payload['data']
    if data['type'] != 'ip_address' or str(ipaddress.ip_address(data['id'])) != requested_ip:
        raise ValueError('VirusTotal response does not match requested IP')
    stats = data['attributes']['last_analysis_stats']
    result = {}
    for key in ('malicious', 'suspicious'):
        value = stats[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError('Invalid VirusTotal statistics')
        result[key] = value
    return result


def collect_vt(ips, cfg, demo, key='', session=None, sleep=time.sleep):
    """No retries on 429. Continue other sources; never log secrets or raw responses."""
    evidence, checks, errors = {}, [], []
    if demo:
        try:
            payloads = json.loads(Path(cfg['vt_demo']).read_text(encoding='utf-8'))['responses']
            if not isinstance(payloads, list):
                raise ValueError('responses must be a list')
            by_ip = {str(ipaddress.ip_address(p['data']['id'])): p for p in payloads}
            for ip in ips:
                if ip not in by_ip:
                    errors.append('VirusTotal demo: no fixture for ' + ip)
                    checks.append({'ip': ip, 'status': 'missing_fixture'})
                    continue
                evidence[ip] = dict(vt_stats(by_ip[ip], ip), synthetic=True)
                checks.append({'ip': ip, 'status': 'ok'})
        except (OSError, UnicodeError, ValueError, KeyError, TypeError) as exc:
            errors.append('VirusTotal demo: ' + type(exc).__name__)
        return evidence, checks, errors
    if not key:
        errors.append('VIRUSTOTAL_API_KEY environment variable is missing')
        return evidence, [{'ip': ip, 'status': 'missing_key'} for ip in ips], errors
    own_session = session is None
    session = session or requests.Session()
    session.headers.update({'x-apikey': key, 'Accept': 'application/json'})
    attempted = 0
    quota_exhausted = False
    try:
        for ip in ips:
            if not ipaddress.ip_address(ip).is_global:
                checks.append({'ip': ip, 'status': 'skipped_non_global'})
                continue
            if quota_exhausted or attempted >= cfg['max_api_ips']:
                checks.append({'ip': ip, 'status': 'deferred_quota'})
                errors.append('VirusTotal {}: deferred due to request quota'.format(ip))
                continue
            if attempted:
                sleep(cfg['request_interval_seconds'])
            attempted += 1
            try:
                response = session.get('https://www.virustotal.com/api/v3/ip_addresses/' + ip,
                                       timeout=(cfg['timeout_connect'], cfg['timeout_read']))
                if response.status_code != 200:
                    code = response.status_code
                    errors.append('VirusTotal {}: HTTP {}'.format(ip, code))
                    checks.append({'ip': ip, 'status': 'http_error', 'http_status': code})
                    quota_exhausted = code == 429
                    continue
                evidence[ip] = dict(vt_stats(response.json(), ip), synthetic=False)
                checks.append({'ip': ip, 'status': 'ok'})
            except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
                errors.append('VirusTotal {}: {}'.format(ip, type(exc).__name__))
                checks.append({'ip': ip, 'status': 'error', 'error_type': type(exc).__name__})
    finally:
        if own_session:
            session.close()
    return evidence, checks, errors


def risk_score(malicious, suspicious, peak_events, severity, cfg):
    r = cfg['risk']
    v = min(100, r['malicious_points'] * (malicious or 0) + r['suspicious_points'] * (suspicious or 0))
    f = min(100, 100 * peak_events / cfg['dns_threshold'])
    s = {1: 100, 2: 200 / 3, 3: 100 / 3}.get(severity, 0)
    score = round(r['vt_weight'] * v + r['frequency_weight'] * f + r['severity_weight'] * s, 2)
    level = (LEVELS[3] if score >= r['critical_min'] else LEVELS[2] if score >= r['high_min']
             else LEVELS[1] if score >= r['medium_min'] else LEVELS[0])
    return score, level, {'vt_component': round(v, 2), 'frequency_component': round(f, 2),
                          'severity_component': round(s, 2)}


def correlate(events, evidence, checks, cfg, synthetic=True):
    """Exactly one finding per suspicious source IP. Benign flows do not become threats."""
    if not events:
        return []
    frame = pd.json_normalize(events)
    frame['minute'] = pd.to_datetime(frame['timestamp'], utc=True).dt.floor('min')
    statuses = {c['ip']: c['status'] for c in checks}
    findings = []
    for ip, group in frame.groupby('src_ip'):
        original = [e for e in events if e['src_ip'] == ip]
        priorities = []
        for e in original:
            alert = e.get('alert', {})
            value = alert.get('severity') if isinstance(alert, dict) else None
            if e['event_type'] == 'alert' and isinstance(value, int) and not isinstance(value, bool) and value in (1, 2, 3):
                priorities.append(value)
        dns = group[group['event_type'].eq('dns')]
        dns_peak = int(dns.groupby('minute').size().max()) if not dns.empty else 0
        stats = evidence.get(ip, {})
        malicious, suspicious = stats.get('malicious'), stats.get('suspicious')
        kinds = []
        if priorities:
            kinds.append('suricata_alert')
        if dns_peak >= cfg['dns_threshold']:
            kinds.append('frequent_dns')
        if (malicious or 0) + (suspicious or 0):
            kinds.append('ip_reputation')
        if not kinds:
            continue
        peak = int(group.groupby('minute').size().max())
        score, level, components = risk_score(malicious, suspicious, peak,
                                              min(priorities) if priorities else None, cfg)
        item = {'ip': ip, 'kind': '+'.join(kinds), 'risk_score': score, 'risk_level': level,
                'event_count': len(group), 'peak_events_per_minute': peak,
                'malicious': malicious, 'suspicious': suspicious,
                'vt_status': statuses.get(ip, 'unavailable'), 'log_synthetic': synthetic,
                'vt_synthetic': stats.get('synthetic'),
                'synthetic': synthetic or bool(stats.get('synthetic')),
                'sources': ['suricata'] + (['virustotal'] if stats else []),
                'risk_is_lower_bound': not bool(stats)}
        item.update(components)
        findings.append(item)
    return findings


def respond(findings):
    actions = []
    for item in findings:
        level = item['risk_level']
        types = (['simulated_block', 'notification'] if level == LEVELS[3] else
                 ['notification'] if level == LEVELS[2] else
                 ['review_log'] if level == LEVELS[1] else ['log_only'])
        for action in types:
            message = '[SIMULATED] {} ip={} risk={} level={}'.format(action, item['ip'], item['risk_score'], level)
            LOGGER.info(message)
            actions.append({'ip': item['ip'], 'risk_level': level, 'action': action,
                            'simulated': True, 'message': message})
    return actions


def save_outputs(output, report, report_format='both'):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    if report_format in ('json', 'both'):
        (output / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    if report_format in ('csv', 'both'):
        frame = pd.DataFrame(report['findings'], columns=COLUMNS)
        frame.to_csv(output / 'report.csv', index=False, encoding='utf-8')
    (output / 'notifications.json').write_text(json.dumps(report['actions'], ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    for name, title, labels, values in (
        ('threats.png', 'Top 5 source IPs by risk score',
         [f['ip'] for f in sorted(report['findings'], key=lambda x: -x['risk_score'])[:5]],
         [f['risk_score'] for f in sorted(report['findings'], key=lambda x: -x['risk_score'])[:5]]),
        ('risk_levels.png', 'Threats by risk level', LEVELS,
         [sum(f['risk_level'] == level for f in report['findings']) for level in LEVELS])):
        fig, ax = plt.subplots(figsize=(9, 5))
        if labels:
            ax.bar(labels, values)
        else:
            ax.text(.5, .5, 'No threats detected', ha='center', transform=ax.transAxes)
        ax.set_title(title + ' ({})'.format(report['mode']))
        ax.set_xlabel('IP address' if name == 'threats.png' else 'Risk level')
        ax.set_ylabel('Risk score (0-100)' if name == 'threats.png' else 'Number of findings')
        if name == 'risk_levels.png':
            ax.yaxis.set_major_locator(MaxNLocator(integer=True))
        fig.tight_layout()
        fig.savefig(output / name, dpi=150)
        plt.close(fig)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', default='config.json' if Path('config.json').exists() else 'config.example.json')
    parser.add_argument('--env-file', default='.env')
    parser.add_argument('--mode', choices=['demo', 'live'], default='demo')
    parser.add_argument('--logs')
    parser.add_argument('--vt-demo')
    parser.add_argument('--output')
    parser.add_argument('--dns-threshold', type=int)
    parser.add_argument('--report-format', choices=['json', 'csv', 'both'])
    parser.add_argument('--ips', nargs='+', help='Additional IPs; log source IPs are always included')
    parser.add_argument('--real-logs', action='store_true', default=None)
    args = parser.parse_args(argv)
    try:
        cfg = read_config(args.config)
        load_env(args.env_file)
        for field in ('logs', 'vt_demo', 'output', 'dns_threshold', 'report_format', 'real_logs'):
            value = getattr(args, field)
            if value is not None:
                cfg[field] = value
        if cfg['dns_threshold'] < 1:
            raise ValueError('DNS threshold must be positive')
        extra_ips = [str(ipaddress.ip_address(ip)) for ip in (args.ips or [])]
    except (OSError, UnicodeError, ValueError, KeyError, TypeError) as exc:
        parser.error('Invalid configuration: ' + str(exc))
    try:
        output = Path(cfg['output'])
        output.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(output / 'monitor.log', encoding='utf-8')
    except OSError as exc:
        print('Cannot create output: ' + type(exc).__name__, file=sys.stderr)
        return 2
    handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
    LOGGER.setLevel(logging.INFO)
    LOGGER.addHandler(handler)
    console = logging.StreamHandler()
    LOGGER.addHandler(console)
    try:
        LOGGER.info('Starting monitor mode=%s', args.mode)
        events, errors = load_events(cfg['logs'])
        ips = sorted({e['src_ip'] for e in events} | set(extra_ips))
        evidence, checks, vt_errors = collect_vt(ips, cfg, args.mode == 'demo', os.environ.get('VIRUSTOTAL_API_KEY', '').strip())
        errors.extend(vt_errors)
        findings = correlate(events, evidence, checks, cfg, not cfg.get('real_logs', False))
        actions = respond(findings)
        for error in errors:
            LOGGER.warning('%s', error)
        report = {'generated_at': datetime.now(timezone.utc).isoformat(), 'mode': args.mode,
                  'status': 'partial' if errors else 'complete',
                  'sources': {'suricata': {'status': 'ok' if events and not any(e.startswith('Suricata') for e in errors) else 'error',
                                            'events': len(events), 'synthetic': not cfg.get('real_logs', False), 'path': cfg['logs']},
                              'virustotal': {'status': 'error' if vt_errors else 'ok', 'synthetic': args.mode == 'demo',
                                             'checks': checks}},
                  'risk_formula': cfg['risk'], 'dns_threshold_per_fixed_minute': cfg['dns_threshold'],
                  'summary': {'findings': len(findings), 'unique_ips': len({f['ip'] for f in findings}),
                              'notifications': sum(a['action'] == 'notification' for a in actions),
                              'simulated_blocks': sum(a['action'] == 'simulated_block' for a in actions),
                              'risk_levels': dict(Counter(f['risk_level'] for f in findings))},
                  'findings': findings, 'actions': actions, 'errors': errors,
                  'limitations': ['Heuristics are not proof of compromise.', 'Bundled logs and demo API responses are synthetic.',
                                  'Non-global IPs are not sent to real VirusTotal; their VT evidence is unknown, not clean.',
                                  'Missing VT evidence contributes zero: risk_is_lower_bound=true; score may underestimate risk.',
                                  'Fixed UTC minute windows can split bursts. No real firewall or external notification is used.']}
        save_outputs(output, report, cfg['report_format'])
        LOGGER.info('Report status=%s findings=%s output=%s', report['status'], len(findings), output)
        return 2 if errors else 0
    except OSError as exc:
        LOGGER.error('Output I/O failure: %s', type(exc).__name__)
        return 2
    finally:
        LOGGER.removeHandler(handler)
        LOGGER.removeHandler(console)
        handler.close()


if __name__ == '__main__':
    sys.exit(main())
