# -*- encoding: utf-8 -*-
# Tests for the honeypot. Standard-library unittest + asyncio only, so CI needs
# no dependencies. Each async test runs its own event loop via asyncio.run.

import asyncio
import json
import socket
import tempfile
import unittest
from pathlib import Path

from honeypot.logging_utils import safe_preview
from honeypot.server import Honeypot, HoneypotConfig


def free_port():
    # Ask the OS for an unused TCP port so tests never collide with real services.
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def _drive(config, payload, expect_echo):
    # Start the honeypot, connect once as a fake client, send a payload, and
    # return (echoed_bytes, events). Always stops the server afterwards.
    hp = Honeypot(config)
    server_task = asyncio.ensure_future(hp.start())
    await asyncio.sleep(0.3)  # give the listener time to bind

    try:
        reader, writer = await asyncio.open_connection('127.0.0.1', config.ports[0])
        writer.write(payload)
        await writer.drain()
        try:
            # If we expect an echo, read it; otherwise confirm nothing comes back.
            echoed = await asyncio.wait_for(reader.read(len(payload) or 1),
                                            timeout=1.0 if expect_echo else 0.5)
        except asyncio.TimeoutError:
            echoed = b''
        writer.close()
        await asyncio.sleep(0.2)  # let the handler finish logging
    finally:
        await hp.stop()
        server_task.cancel()

    events = []
    events_file = Path(config.log_dir) / 'events.jsonl'
    if events_file.exists():
        for line in events_file.read_text(encoding='utf-8').splitlines():
            if line.strip():
                events.append(json.loads(line))
    return echoed, events


class SafePreviewTests(unittest.TestCase):

    def test_escapes_control_characters(self):
        # An ESC byte must come out escaped, never as a raw control character.
        out = safe_preview(b'\x1b[31mred')
        self.assertIn('\\x1b', out)
        self.assertNotIn('\x1b', out)

    def test_truncates_long_input(self):
        out = safe_preview(b'A' * 500, limit=100)
        self.assertIn('more bytes', out)


class BoomerangTests(unittest.TestCase):

    def test_captures_and_boomerangs(self):
        # With boomerang on, the exact payload must come back and be logged.
        payload = b'ATTACK\x00\x1b[31m rm -rf /'
        with tempfile.TemporaryDirectory() as tmp:
            config = HoneypotConfig(host='127.0.0.1', ports=[free_port()],
                                    log_dir=tmp, boomerang=True)
            echoed, events = asyncio.run(_drive(config, payload, expect_echo=True))

        self.assertEqual(echoed, payload)                       # returned verbatim
        kinds = [e['event'] for e in events]
        self.assertIn('connection', kinds)
        self.assertIn('payload', kinds)
        self.assertIn('boomerang', kinds)
        # The raw bytes are stored as reversible hex.
        payload_ev = next(e for e in events if e['event'] == 'payload')
        self.assertEqual(bytes.fromhex(payload_ev['data_hex']), payload)

    def test_no_echo_when_disabled(self):
        # With boomerang off, we capture the payload but send nothing back.
        payload = b'hello'
        with tempfile.TemporaryDirectory() as tmp:
            config = HoneypotConfig(host='127.0.0.1', ports=[free_port()],
                                    log_dir=tmp, boomerang=False)
            echoed, events = asyncio.run(_drive(config, payload, expect_echo=False))

        self.assertEqual(echoed, b'')                           # nothing returned
        self.assertNotIn('boomerang', [e['event'] for e in events])
        self.assertIn('payload', [e['event'] for e in events])


if __name__ == '__main__':
    unittest.main()
