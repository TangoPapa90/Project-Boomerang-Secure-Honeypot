# -*- encoding: utf-8 -*-
# Command-line entry point. Run as a module so the imports resolve:
#
#     python -m honeypot --help
#
# Two sub-commands:
#   run    - start the honeypot listeners
#   report - turn captured logs into per-IP abuse reports

import argparse
import asyncio
import signal
import sys

from honeypot import __version__
from honeypot.abuse_report import write_reports
from honeypot.server import Honeypot, HoneypotConfig


# Printed once on startup so the operator is always reminded of the rules.
LEGAL_NOTICE = (
    'Secure Honeypot — for LAWFUL, DEFENSIVE use only. Deploy it only on systems '
    'and networks you own or are explicitly authorised to test. It captures '
    'traffic sent TO it and can return an attacker\'s own bytes over the same '
    'connection; it never attacks, scans, or initiates contact with anyone. '
    'See DISCLAIMER.md.'
)


def _parse_ports(value):
    # argparse 'type': turn "2222,8080" into [2222, 8080], rejecting bad input.
    ports = []
    for part in value.split(','):
        part = part.strip()
        if not part:
            continue
        port = int(part)
        if not (1 <= port <= 65535):
            raise argparse.ArgumentTypeError('port out of range: {}'.format(port))
        ports.append(port)
    if not ports:
        raise argparse.ArgumentTypeError('no valid ports provided')
    return ports


def build_parser():
    parser = argparse.ArgumentParser(
        prog='honeypot',
        description='A secure, non-executing TCP honeypot with an optional '
                    'same-connection "boomerang" return-to-sender feature. '
                    'For lawful, defensive use only (see DISCLAIMER.md).',
    )
    parser.add_argument('--version', action='version', version='%(prog)s {}'.format(__version__))

    sub = parser.add_subparsers(dest='command', required=True)

    # ---- run ----
    run = sub.add_parser('run', help='start the honeypot listeners')
    run.add_argument('--host', default='127.0.0.1',
                     help='interface to bind (default 127.0.0.1, loopback only; '
                          '0.0.0.0 accepts from the network — riskier).')
    run.add_argument('--ports', type=_parse_ports, default=[2222, 8080],
                     help='comma-separated TCP ports to listen on (default 2222,8080).')
    run.add_argument('--log-dir', default='./honeypot-logs',
                     help='directory for logs/events (default ./honeypot-logs).')
    run.add_argument('--max-bytes', type=int, default=64 * 1024,
                     help='max bytes read per connection (default 65536).')
    run.add_argument('--read-timeout', type=float, default=30.0,
                     help='seconds of inactivity before dropping a connection (default 30).')
    run.add_argument('--max-total-connections', type=int, default=500,
                     help='hard cap on concurrent connections overall (default 500).')
    run.add_argument('--max-connections-per-ip', type=int, default=20,
                     help='hard cap on concurrent connections per source IP (default 20).')
    run.add_argument('--boomerang', action='store_true',
                     help='return the attacker\'s own bytes over the SAME TCP '
                          'connection they opened (never UDP, never a new connection).')
    run.add_argument('--banner', default='',
                     help='optional fake banner sent on connect (e.g. "SSH-2.0-OpenSSH_8.9").')
    run.add_argument('--tarpit', action='store_true',
                     help='hold connections open and trickle bytes to waste attacker time.')
    run.add_argument('--tarpit-delay', type=float, default=2.0,
                     help='seconds between tarpit bytes (default 2.0).')
    run.add_argument('--tarpit-max-seconds', type=float, default=120.0,
                     help='max seconds to keep a tarpit connection alive (default 120).')

    # ---- report ----
    report = sub.add_parser('report', help='generate per-IP abuse reports from captured logs')
    report.add_argument('--log-dir', default='./honeypot-logs',
                        help='directory containing events.jsonl (default ./honeypot-logs).')
    report.add_argument('--out-dir', default='./abuse-reports',
                        help='directory to write report files into (default ./abuse-reports).')

    return parser


async def _run(config):
    # Start the honeypot and wait for either it to exit or a stop signal.
    honeypot = Honeypot(config)
    stop_event = asyncio.Event()

    loop = asyncio.get_running_loop()
    for sig in (getattr(signal, 'SIGINT', None), getattr(signal, 'SIGTERM', None)):
        if sig is None:
            continue
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except (NotImplementedError, RuntimeError):
            pass  # Windows: fall back to KeyboardInterrupt below

    server_task = asyncio.ensure_future(honeypot.start())
    stop_task = asyncio.ensure_future(stop_event.wait())
    _, pending = await asyncio.wait({server_task, stop_task}, return_when=asyncio.FIRST_COMPLETED)

    await honeypot.stop()
    for task in pending:
        task.cancel()


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == 'run':
        print(LEGAL_NOTICE, file=sys.stderr)   # always remind the operator
        config = HoneypotConfig(
            host=args.host,
            ports=args.ports,
            log_dir=args.log_dir,
            max_bytes=args.max_bytes,
            read_timeout=args.read_timeout,
            max_total_connections=args.max_total_connections,
            max_connections_per_ip=args.max_connections_per_ip,
            boomerang=args.boomerang,
            banner=args.banner.encode('latin-1', errors='replace'),
            tarpit=args.tarpit,
            tarpit_delay=args.tarpit_delay,
            tarpit_max_seconds=args.tarpit_max_seconds,
        )
        try:
            asyncio.run(_run(config))
        except KeyboardInterrupt:
            print('\nInterrupted; shutting down.', file=sys.stderr)
        return 0

    if args.command == 'report':
        events_path = '{}/events.jsonl'.format(args.log_dir.rstrip('/'))
        written = write_reports(events_path, args.out_dir)
        if written:
            print('Wrote {} report(s):'.format(len(written)))
            for path in written:
                print('  {}'.format(path))
        else:
            print('No source IPs found in the log yet — nothing to report.')
        return 0

    parser.print_help()
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
