"""Secure Honeypot package.

A low-interaction TCP honeypot that captures and logs what attackers send,
NEVER executes any received data, and can optionally "boomerang" a payload
straight back over the same connection the attacker opened.

See README.md for the full design rationale and important safety notes.
"""

# A single source of truth for the package version. Bump this on releases.
__version__ = "1.0.0"
