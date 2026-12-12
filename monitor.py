"""Educational threat monitor: Suricata + VirusTotal, console-only response."""
import argparse
import ipaddress
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator
import pandas as pd
import requests

COLUMNS = ['source', 'kind', 'ip', 'severity', 'count', 'details', 'synthetic']


def finding(source, kind, ip, severity, count, details, synthetic):
    return dict(zip(COLUMNS, [source, kind, ip, severity, count, details, synthetic]))


def load_logs(path):
    events, errors = [], []
    with Path(path).open(encoding='utf-8') as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError('event must be an object')
                ipaddress.ip_address(event['src_ip'])
                stamp = pd.to_datetime(event['timestamp'], utc=True, errors='coerce')
                if pd.isna(stamp) or not isinstance(event.get('event_type'), str):
                    raise ValueError('invalid timestamp or event_type')
                events.append(event)
            except (ValueError, KeyError, TypeError) as exc:
                errors.append('Suricata line {}: {}'.format(number, exc))
    return events, errors


def analyze_logs(events, dns_threshold=5, synthetic=False):
    results = []
    frame = pd.json_normalize(events)
    if frame.empty:
        return results
    for event in events:
        alert = event.get('alert', {})
        if event.get('event_type') != 'alert' or not isinstance(alert, dict):
            continue
        try:
            priority = int(alert.get('severity', 99))
        except (ValueError, TypeError):
            continue
        if priority in (1, 2):
            results.append(finding('suricata', 'high_priority_alert', event['src_ip'],
                                   'high', 1, str(alert.get('signature', 'alert')), synthetic))
    dns = frame.loc[frame['event_type'].eq('dns')].copy()
    if not dns.empty:
        dns['minute'] = pd.to_datetime(dns['timestamp'], utc=True).dt.floor('min')
        counts = dns.groupby(['src_ip', 'minute']).size()
        for (ip, minute), count in counts.items():
            if count >= dns_threshold:
                results.append(finding('suricata', 'frequent_dns', ip, 'medium', int(count),
                                       '{} DNS events in fixed UTC minute {} (threshold {})'.format(
                                           count, minute.isoformat(), dns_threshold), synthetic))
    return results


def parse_vt(payload, synthetic=False):
    data = payload['data']
    ip = str(ipaddress.ip_address(data['id']))
    if data.get('type') != 'ip_address':
        raise ValueError('unexpected VirusTotal object type')
    stats = data['attributes']['last_analysis_stats']
    counts = {}
    for key in ('malicious', 'suspicious'):
        value = stats[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError('invalid VirusTotal statistics')
        counts[key] = value
    if counts['malicious'] or counts['suspicious']:
        return [finding('virustotal', 'ip_reputation', ip,
                        'high' if counts['malicious'] else 'medium',
                        counts['malicious'] + counts['suspicious'],
                        'Vendor verdicts: malicious={}, suspicious={}; not confirmed compromise'.format(
                            counts['malicious'], counts['suspicious']), synthetic)]
    return []


def query_vt(ips, api_key):
    results, errors, checks = [], [], []
    session = requests.Session()
    session.headers.update({'x-apikey': api_key, 'Accept': 'application/json'})
    try:
        for index, value in enumerate(ips):
            if index:
                time.sleep(16)
            ip = str(ipaddress.ip_address(value))
            try:
                response = session.get('https://www.virustotal.com/api/v3/ip_addresses/' + ip,
                                       timeout=(10, 30))
                if response.status_code != 200:
                    errors.append('VirusTotal {}: HTTP {} (check key, quota, permissions)'.format(
                        ip, response.status_code))
                    checks.append({'ip': ip, 'status': 'error'})
                    continue
                payload = response.json()
                if str(payload['data']['id']) != ip:
                    raise ValueError('response IP does not match request')
                results.extend(parse_vt(payload))
                checks.append({'ip': ip, 'status': 'ok'})
            except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
                # Never log headers, the secret, or full API responses.
                errors.append('VirusTotal {}: {}'.format(ip, type(exc).__name__))
                checks.append({'ip': ip, 'status': 'error'})
    finally:
        session.close()
    return results, errors, checks


def react(findings):
    actions = []
    for item in findings:
        message = '[SIMULATED NOTIFICATION] {}: {} at {}'.format(
            item['severity'].upper(), item['kind'], item['ip'])
        print(message)
        actions.append({'ip': item['ip'], 'kind': item['kind'],
                        'action': 'console_notification', 'simulated': True, 'message': message})
    return actions


def save_outputs(output, report):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n',
                                        encoding='utf-8')
    frame = pd.DataFrame(report['findings'], columns=COLUMNS)
    frame.to_csv(output / 'report.csv', index=False, encoding='utf-8')
    (output / 'notifications.json').write_text(
        json.dumps(report['actions'], ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    fig, axis = plt.subplots(figsize=(9, 5))
    if frame.empty:
        axis.text(0.5, 0.5, 'No threats detected', ha='center', va='center', transform=axis.transAxes)
        axis.set_xticks([])
    else:
        counts = frame.groupby('ip').size().sort_values(ascending=False).head(5)
        counts.plot.bar(ax=axis, rot=0)
        axis.set_ylim(0, max(1, int(counts.max())) + 1)
        axis.yaxis.set_major_locator(MaxNLocator(integer=True))
    axis.set_title('Top 5 IPs by number of findings ({})'.format(report['mode']))
    axis.set_xlabel('IP address')
    axis.set_ylabel('Number of findings')
    fig.tight_layout()
    fig.savefig(output / 'threats.png', dpi=150)
    plt.close(fig)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mode', choices=['demo', 'live'], default='demo')
    parser.add_argument('--logs', default='data/eve.json')
    parser.add_argument('--vt-demo', default='data/virustotal_demo.json')
    parser.add_argument('--ips', nargs='+', default=['1.1.1.1'])
    parser.add_argument('--dns-threshold', type=int, default=5)
    parser.add_argument('--output', default='results')
    parser.add_argument('--real-logs', action='store_true', help='Mark supplied logs as non-synthetic')
    args = parser.parse_args(argv)
    if args.dns_threshold < 1:
        parser.error('--dns-threshold must be positive')
    try:
        ips = list(dict.fromkeys(str(ipaddress.ip_address(ip)) for ip in args.ips))
    except ValueError:
        parser.error('--ips must contain IP addresses')
    errors, findings, sources = [], [], {}
    try:
        events, log_errors = load_logs(args.logs)
        errors.extend(log_errors)
        findings.extend(analyze_logs(events, args.dns_threshold, not args.real_logs))
        sources['suricata'] = {'status': 'ok' if events and not log_errors else 'error',
                               'events': len(events), 'synthetic': not args.real_logs, 'path': args.logs}
        if not events:
            errors.append('Suricata: no valid events')
    except (OSError, ValueError, TypeError) as exc:
        errors.append('Suricata: {}'.format(type(exc).__name__))
        sources['suricata'] = {'status': 'error'}
    if args.mode == 'demo':
        try:
            payloads = json.loads(Path(args.vt_demo).read_text(encoding='utf-8'))['responses']
            if not isinstance(payloads, list) or not payloads:
                raise ValueError('empty demo responses')
            for payload in payloads:
                findings.extend(parse_vt(payload, synthetic=True))
            sources['virustotal'] = {'status': 'ok', 'synthetic': True,
                                     'checks': len(payloads), 'path': args.vt_demo}
        except (OSError, ValueError, KeyError, TypeError) as exc:
            errors.append('VirusTotal fixture: {}'.format(type(exc).__name__))
            sources['virustotal'] = {'status': 'error', 'synthetic': True}
    else:
        key = os.environ.get('VIRUSTOTAL_API_KEY', '').strip()
        if not key:
            errors.append('VIRUSTOTAL_API_KEY environment variable is missing')
            sources['virustotal'] = {'status': 'error', 'synthetic': False, 'checks': []}
        else:
            vt_findings, vt_errors, checks = query_vt(ips, key)
            findings.extend(vt_findings)
            errors.extend(vt_errors)
            sources['virustotal'] = {'status': 'ok' if not vt_errors else 'error',
                                     'synthetic': False, 'checks': checks}
    actions = react(findings)
    report = {'generated_at': datetime.now(timezone.utc).isoformat(), 'mode': args.mode,
              'status': 'complete' if not errors else 'partial', 'sources': sources,
              'dns_threshold_per_fixed_minute': args.dns_threshold,
              'summary': {'findings': len(findings), 'unique_ips': len({f['ip'] for f in findings}),
                          'notifications': len(actions)},
              'findings': findings, 'actions': actions, 'errors': errors,
              'limitations': ['Heuristics are not proof of compromise.',
                              'Bundled Suricata events are synthetic.',
                              'Demo mode does not contact VirusTotal.',
                              'Fixed minute windows can split bursts at minute boundaries.']}
    save_outputs(args.output, report)
    print('Report status: {}. Results: {}'.format(report['status'], args.output))
    for error in errors:
        print(error, file=sys.stderr)
    return 0 if not errors else 2


if __name__ == '__main__':
    sys.exit(main())
