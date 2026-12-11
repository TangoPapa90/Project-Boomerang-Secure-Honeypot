# -*- encoding: utf-8 -*-
# Turn captured logs into per-IP abuse reports.
#
# The lawful, genuinely effective way to make an attacker "deal with their own
# problem" is to report them to the network hosting them. Their provider can
# suspend the account — far more painful than any packet you could send back.
#
# This reads events.jsonl and writes one plain-text report per source IP,
# ready to email to the provider's abuse contact (find it via `whois <ip>`).

import json
from collections import defaultdict
from pathlib import Path
from typing import Dict, List


def _load_events(events_path):
    # Read events.jsonl into a list of dicts. Blank or half-written lines are
    # skipped rather than crashing (the log may be appended to live).
    events = []  # type: List[dict]
    if not events_path.exists():
        return events
    with events_path.open('r', encoding='utf-8') as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return events


def build_reports(events_path):
    # Return {source_ip: report_text} summarising each IP's activity.
    path = Path(events_path).expanduser().resolve()
    events = _load_events(path)

    by_ip = defaultdict(list)  # type: Dict[str, List[dict]]
    for ev in events:
        ip = ev.get('src_ip')
        if ip:
            by_ip[ip].append(ev)

    reports = {}  # type: Dict[str, str]
    for ip, ip_events in by_ip.items():
        ports = sorted({str(e.get('dst_port')) for e in ip_events if e.get('dst_port')})
        times = [e.get('ts') for e in ip_events if e.get('ts')]
        first_seen = min(times) if times else 'unknown'
        last_seen = max(times) if times else 'unknown'
        connections = sum(1 for e in ip_events if e.get('event') == 'connection')
        payloads = [e for e in ip_events if e.get('event') == 'payload']

        # Keep the wording factual and neutral — abuse desks act on evidence.
        lines = [
            'To whom it may concern,',
            '',
            'An IP address on your network interacted with a security honeypot '
            '(a system with no legitimate service) under my control. I am '
            'reporting it so you can investigate possible abuse or compromise.',
            '',
            'Offending IP address : {}'.format(ip),
            'First seen (UTC)     : {}'.format(first_seen),
            'Last seen (UTC)      : {}'.format(last_seen),
            'Connections observed : {}'.format(connections),
            'Ports probed         : {}'.format(', '.join(ports) if ports else 'n/a'),
            '',
            'Sample of data received (non-executable, shown as a safe preview):',
        ]
        for e in payloads[:5]:   # a handful of samples is enough evidence
            lines.append('  [{}] {}'.format(e.get('ts'), e.get('data_preview', '')))
        if not payloads:
            lines.append('  (connection(s) only; no payload bytes were sent)')

        lines += [
            '',
            'All times are UTC. Full packet-level logs are available on request.',
            'Please take whatever action your acceptable-use policy requires.',
            '',
            'Regards,',
            'A honeypot operator',
        ]
        reports[ip] = '\n'.join(lines)

    return reports


def write_reports(events_path, out_dir):
    # Write one report file per IP into out_dir; return the paths written.
    out = Path(out_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for ip, text in build_reports(events_path).items():
        safe_name = ip.replace(':', '_').replace('/', '_')  # legal filename
        target = out / 'abuse_{}.txt'.format(safe_name)
        target.write_text(text, encoding='utf-8')
        written.append(str(target))
    return written
