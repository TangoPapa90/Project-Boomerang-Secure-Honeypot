# -*- encoding: utf-8 -*-
# The asynchronous TCP honeypot.
#
# Priorities, in order:
#   1. SAFE   - never executes attacker data; strict limits so it can never be
#               turned into a weapon (no amplification, bounded memory/connections).
#   2. USEFUL - captures everything attackers send, for analysis and reporting.
#   3. ANNOYING - optional boomerang (return their bytes on the same connection)
#                 and tarpit (hold the connection open), both strictly bounded.
#
# Built entirely on the standard-library asyncio, so there are no third-party
# dependencies to audit or patch.

import asyncio
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List

from .logging_utils import EventLogger, safe_preview


@dataclass
class HoneypotConfig:
    # All tunable settings in one place. Constructed from the CLI or in tests.

    host: str = '127.0.0.1'                 # loopback by default; '0.0.0.0' = network
    ports: List[int] = field(default_factory=lambda: [2222, 8080])
    log_dir: str = './honeypot-logs'

    max_bytes: int = 64 * 1024              # cap per-connection read -> bounded memory
    read_timeout: float = 30.0             # drop idle connections after this long
    max_total_connections: int = 500       # global concurrency cap (anti self-DoS)
    max_connections_per_ip: int = 20       # per-source concurrency cap

    # Boomerang: write the attacker's own bytes back over the SAME TCP socket.
    # Never opens a new connection, never uses UDP, never sends more than it
    # received -> cannot hack-back, cannot be spoofed at a victim, cannot amplify.
    boomerang: bool = False

    banner: bytes = b''                     # optional fake greeting sent on connect

    # Tarpit: trickle bytes to keep the attacker's connection tied up.
    tarpit: bool = False
    tarpit_delay: float = 2.0              # seconds between tarpit bytes
    tarpit_max_seconds: float = 120.0      # hard lifetime cap so we free resources


class Honeypot:
    # Runs one listener per configured port and handles each connection safely.

    def __init__(self, config):
        self.config = config
        self.log = EventLogger(config.log_dir)
        self._total_conns = 0
        self._conns_per_ip = defaultdict(int)   # type: Dict[str, int]
        self._servers = []

    async def _handle(self, reader, writer, dst_port):
        # Handle one connection start-to-finish. Wrapped so a single bad client
        # can never crash the server or leak a socket.
        peer = writer.get_extra_info('peername')
        src_ip = peer[0] if peer else 'unknown'
        src_port = peer[1] if peer and len(peer) > 1 else 0

        # Enforce connection limits BEFORE doing any work, so the honeypot can
        # never be overwhelmed into a self-inflicted denial of service.
        if self._total_conns >= self.config.max_total_connections:
            self.log.warning('Global connection cap reached; dropping {}:{}'.format(src_ip, src_port))
            writer.close()
            return
        if self._conns_per_ip[src_ip] >= self.config.max_connections_per_ip:
            self.log.warning('Per-IP cap reached; dropping {}:{}'.format(src_ip, src_port))
            writer.close()
            return

        self._total_conns += 1
        self._conns_per_ip[src_ip] += 1

        self.log.event('connection', src_ip=src_ip, src_port=src_port, dst_port=dst_port)
        self.log.info('Connection from {}:{} on port {}'.format(src_ip, src_port, dst_port))

        try:
            # Optionally look like a real service by greeting the client first.
            if self.config.banner:
                writer.write(self.config.banner)
                await writer.drain()

            # Read what the attacker sends, bounded by size AND an idle timeout.
            try:
                data = await asyncio.wait_for(
                    reader.read(self.config.max_bytes),
                    timeout=self.config.read_timeout,
                )
            except asyncio.TimeoutError:
                data = b''   # connected but sent nothing in time (still worth noting)

            if data:
                # Store the exact bytes as hex (reversible, terminal-safe) plus a
                # sanitised preview. We NEVER interpret or execute the content.
                self.log.event(
                    'payload',
                    src_ip=src_ip, src_port=src_port, dst_port=dst_port,
                    nbytes=len(data),
                    data_hex=data.hex(),
                    data_preview=safe_preview(data),
                )
                self.log.info('Captured {} bytes from {}:{} -> {}'.format(
                    len(data), src_ip, src_port, safe_preview(data, 80)))

                # Boomerang: hand their payload straight back on the socket THEY
                # opened. Same connection, TCP only, size unchanged (see config).
                if self.config.boomerang:
                    writer.write(data)
                    await writer.drain()
                    self.log.event('boomerang', src_ip=src_ip, dst_port=dst_port, nbytes=len(data))
                    self.log.info('Boomeranged {} bytes back to {}:{}'.format(len(data), src_ip, src_port))

            # Tarpit: hold the line and waste their time, up to the time limit.
            if self.config.tarpit:
                await self._tarpit(writer, src_ip, src_port)

        except (ConnectionResetError, BrokenPipeError):
            pass  # remote hung up — normal
        except Exception as exc:
            self.log.warning('Error handling {}:{}: {!r}'.format(src_ip, src_port, exc))
        finally:
            # Always release the slot and close the socket, whatever happened.
            self._total_conns -= 1
            self._conns_per_ip[src_ip] -= 1
            if self._conns_per_ip[src_ip] <= 0:
                self._conns_per_ip.pop(src_ip, None)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _tarpit(self, writer, src_ip, src_port):
        # Dribble out one byte at a time until the deadline, keeping the
        # attacker's client blocked. Costs us almost nothing.
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.config.tarpit_max_seconds
        self.log.event('tarpit_start', src_ip=src_ip, dst_port=src_port)
        try:
            while loop.time() < deadline:
                await asyncio.sleep(self.config.tarpit_delay)
                writer.write(b'\x00')
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
            pass  # they gave up, or we are shutting down
        finally:
            self.log.event('tarpit_end', src_ip=src_ip, dst_port=src_port)

    async def start(self):
        # Warn loudly when exposed to the whole network, so it is a conscious choice.
        if self.config.host in ('0.0.0.0', '::'):
            self.log.warning(
                'Binding to ALL interfaces — reachable from the network. Run this '
                'in an isolated/disposable environment, not on a machine you value.')

        # One asyncio server per port. p=port binds the current value per handler.
        for port in self.config.ports:
            server = await asyncio.start_server(
                lambda r, w, p=port: self._handle(r, w, p),
                host=self.config.host, port=port,
            )
            self._servers.append(server)
            self.log.info('Listening on {}:{}'.format(self.config.host, port))

        await asyncio.gather(*(s.serve_forever() for s in self._servers))

    async def stop(self):
        for server in self._servers:
            server.close()
            await server.wait_closed()
        self.log.info('Honeypot stopped.')
