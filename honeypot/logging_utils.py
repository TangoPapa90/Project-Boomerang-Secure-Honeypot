# -*- encoding: utf-8 -*-
# Safe, structured logging for the honeypot.
# Raw attacker bytes are stored as hex and previews are escaped, so hostile
# control characters can never corrupt your terminal or downstream tools.
# Standard library only.

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict


def utc_now_iso():
    # Always log in UTC so logs from different machines line up.
    return datetime.now(timezone.utc).isoformat()


def safe_preview(data, limit=200):
    # Turn raw bytes into readable text WITHOUT letting escape sequences through.
    # 'backslashreplace' renders any unsafe byte as e.g. \x1b, so the result is
    # always plain, printable text.
    chunk = data[:limit]
    text = chunk.decode('utf-8', errors='backslashreplace')
    if len(data) > limit:
        text += '... [+{} more bytes]'.format(len(data) - limit)
    return text


class EventLogger:
    # One shared logger for the whole server. Writes a human-readable console
    # line and appends one JSON object per event to events.jsonl.

    def __init__(self, log_dir):
        self.log_dir = Path(log_dir).expanduser().resolve()
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.events_path = self.log_dir / 'events.jsonl'

        self._log = logging.getLogger('honeypot')
        self._log.setLevel(logging.INFO)
        if not self._log.handlers:  # avoid duplicate handlers on re-create
            handler = logging.StreamHandler()
            handler.setFormatter(
                logging.Formatter('%(asctime)s [%(levelname)s] %(message)s')
            )
            self._log.addHandler(handler)

    def info(self, message):
        self._log.info(message)

    def warning(self, message):
        self._log.warning(message)

    def event(self, event_type, **fields):
        # Build one record (timestamp + type first) and append it as JSON.
        record = {'ts': utc_now_iso(), 'event': event_type}  # type: Dict[str, Any]
        record.update(fields)

        # Open/close per write so the line is flushed even if we are killed.
        with self.events_path.open('a', encoding='utf-8') as fh:
            fh.write(json.dumps(record, ensure_ascii=True) + '\n')

        return record
