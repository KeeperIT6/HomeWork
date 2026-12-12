"""Entry point for the educational Suricata + VirusTotal threat monitor."""
import ipaddress
import json
import sys
from pathlib import Path

import pandas as pd


def load_logs(path):
    """Read EVE JSONL, preserving valid lines if neighbouring lines are corrupt."""
    events, errors = [], []
    with Path(path).open(encoding='utf-8') as handle:
        for number, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict):
                    raise ValueError('event must be an object')
                event['src_ip'] = str(ipaddress.ip_address(event['src_ip']))
                stamp = pd.to_datetime(event['timestamp'], utc=True, errors='coerce')
                if not isinstance(event.get('timestamp'), str) or pd.isna(stamp) or not isinstance(event.get('event_type'), str):
                    raise ValueError('invalid timestamp or event_type')
                events.append(event)
            except (ValueError, KeyError, TypeError, OverflowError) as exc:
                errors.append('Suricata line {}: {}'.format(number, type(exc).__name__))
    return events, errors


def main(argv=None):
    from advanced_monitor import main as advanced_main
    return advanced_main(argv)


if __name__ == '__main__':
    sys.exit(main())
