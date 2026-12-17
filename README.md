# Project Boomerang (Secure Honeypot Reflection) 🍯 v0.5 (Beta)

![CI](https://github.com/TangoPapa90/Project-Boomerang-Secure-Honeypot/actions/workflows/ci.yml/badge.svg)

A small, dependency-free **low-interaction TCP honeypot** written in pure
Python (standard library only). It pretends to be a service, captures whatever
attackers throw at it, and **never executes any of it**. Its headline feature
is the **boomerang**: an attacker's own payload is handed straight back to them
over the connection they opened.

> **Honeypot** = a deliberately exposed system with no legitimate purpose.
> Anyone who talks to it is, by definition, up to no good — so everything it
> records is high-signal.

> ⚖️ **For lawful, defensive, and educational use only.** Run it only on
> systems and networks you own or are explicitly authorised to test. It is a
> passive trap — it never scans, attacks, or initiates contact with anyone, and
> is built to stay compliant with the U.S. **Computer Fraud and Abuse Act
> (CFAA)** and equivalent laws. It is **not** a "hack-back" tool. Please read
> **[DISCLAIMER.md](DISCLAIMER.md)** before deploying.

---

## Why "secure"?

A honeypot invites hostile traffic on purpose, so it must never become a
liability to its operator. This one is built to that standard:

- **Zero dependencies.** Standard library only — nothing extra to audit or patch.
- **Never executes input.** Captured bytes are only ever logged or echoed. There
  is no `eval`, no `exec`, no shell, no deserialization of attacker data.
- **Bounded memory.** Reads are capped (`--max-bytes`, default 64 KiB), so no one
  can feed it gigabytes.
- **Bounded connections.** Global and per-IP connection caps stop it from being
  overwhelmed into a self-inflicted denial of service.
- **Timeouts everywhere.** Idle connections are dropped; the tarpit has a hard
  time limit. Sockets are always released in a `finally` block.
- **Safe logging.** Raw bytes are stored as hex, and previews are escaped, so
  attacker-controlled control characters can never corrupt your terminal or
  downstream tools.
- **Loopback by default.** It binds to `127.0.0.1` unless you explicitly choose
  otherwise, and warns loudly when you bind to all interfaces.

---

## The boomerang (return-to-sender) — and its guardrails

With `--boomerang`, every byte an attacker sends is written **back to them over
the same TCP connection they opened**. You are not executing anything; you are
simply returning their traffic to its source. Whatever their payload does, it
does on *their* end, on the wire *they* initiated.

Three hard limits make this safe and lawful to run, and they are not optional:

1. **Same connection only.** The bytes go back down the socket the attacker
   opened. The honeypot never dials *out* to anyone. (Opening a new connection
   to an attacker's machine would be a "hack-back" — illegal in most places.)
2. **TCP only, never UDP.** A completed TCP handshake proves the source IP is
   real. UDP source IPs are trivially spoofed, so reflecting UDP would let an
   attacker aim *your* box at an innocent victim. The boomerang refuses to do
   that.
3. **Never larger than the request.** The response is exactly what was received,
   so the honeypot can never act as a traffic *amplifier*.

**What it is not:** this is not a tool for attacking anyone. It cannot launch
traffic at a third party, and it will not initiate contact with an attacker. If
you want an attacker to actually face consequences, use the **abuse report**
feature below — reporting them to their hosting provider is the lawful move that
actually bites.

---

## Install

No installation needed beyond Python 3.9+.

```bash
git clone <your-private-repo-url>
cd secure-honeypot
python -m honeypot --help
```

---

## Usage

### Run the honeypot

```bash
# Safe local test: loopback only, capture + boomerang, with a fake SSH banner.
python -m honeypot run --boomerang --banner "SSH-2.0-OpenSSH_8.9"

# Listen on specific ports.
python -m honeypot run --ports 2222,8080,9000

# Expose to the network (ONLY in an isolated/disposable environment).
python -m honeypot run --host 0.0.0.0 --ports 2222 --boomerang --tarpit
```

Test it from another terminal:

```bash
printf 'hello from an attacker' | nc 127.0.0.1 2222
```

Watch `honeypot-logs/events.jsonl` fill up with structured events.

### Generate abuse reports

```bash
python -m honeypot report
# -> writes abuse-reports/abuse_<ip>.txt, one per source IP
```

Find the provider's abuse contact with `whois <ip>` (look for `OrgAbuseEmail`
or `abuse-c`) and send them the report.

---

## Key options

| Option | Default | What it does |
|---|---|---|
| `--host` | `127.0.0.1` | Interface to bind. `0.0.0.0` = reachable from the network. |
| `--ports` | `2222,8080` | Comma-separated TCP ports with no real service. |
| `--log-dir` | `./honeypot-logs` | Where events and logs are written. |
| `--boomerang` | off | Return the attacker's bytes over the same TCP connection. |
| `--banner` | none | Fake greeting sent on connect (makes the trap convincing). |
| `--tarpit` | off | Hold connections open, trickling bytes to waste attacker time. |
| `--max-bytes` | `65536` | Max bytes read per connection. |
| `--max-total-connections` | `500` | Global concurrent-connection cap. |
| `--max-connections-per-ip` | `20` | Per-source concurrent-connection cap. |

Run `python -m honeypot run --help` for the full list.

---

## Running it safely (deployment)

A honeypot invites hostile traffic, so **isolate it**. In order of preference:

1. **A disposable cloud VPS** you can delete afterwards — never your own PC or a
   box on your home/work LAN. If you port-forward from your home router to a
   machine on your LAN and that machine is ever compromised, the attacker is
   now *inside your home network*. Don't do that.
2. **Docker** (config included), which confines any flaw to a throwaway
   container:
   ```bash
   docker compose up -d          # builds and runs the hardened container
   # logs appear in ./logs/events.jsonl
   ```
   The container runs as a non-root user, read-only filesystem, all Linux
   capabilities dropped, `no-new-privileges`, and memory/PID caps.
3. **systemd** on a Linux host (`deploy/honeypot.service`), with a sandboxed,
   non-root service (`ProtectSystem=strict`, `PrivateTmp`, `MemoryDenyWriteExecute`,
   syscall filtering, resource caps). See the comments at the top of that file.

General rules: use high ports with no real service (never shadow real SSH on
22), run as an unprivileged user, and treat the logs as hostile data.

## Project layout

```
secure-honeypot/
├── honeypot/
│   ├── __init__.py        # package version
│   ├── __main__.py        # command-line interface (run / report)
│   ├── server.py          # the async TCP server, boomerang, tarpit, limits
│   ├── logging_utils.py   # safe, structured JSONL + console logging
│   └── abuse_report.py    # turn captured logs into per-IP abuse reports
├── tests/
│   └── test_honeypot.py   # unittest suite (run by CI on every PR)
├── deploy/
│   └── honeypot.service   # hardened systemd unit for Linux hosts
├── .github/               # CI workflow, issue/PR templates
├── Dockerfile             # hardened container image
├── docker-compose.yml     # isolated deployment with resource/privilege limits
├── CONTRIBUTING.md        # how to contribute
├── SECURITY.md            # how to report vulnerabilities privately
├── CODE_OF_CONDUCT.md
├── DISCLAIMER.md          # defensive-use-only + CFAA notice
├── LICENSE                # MIT
├── README.md
└── .gitignore
```

Every file is heavily commented, line by line, so you can read it top to bottom
and understand exactly what each piece does.

---

## ⚠️ Operating responsibly

- Run it on a **disposable, isolated** machine or VM, never on something you
  care about, and never on a network you do not own or have permission to test.
- Do not use real ports for real services (don't shadow your actual SSH on 22).
- The logs contain attacker payloads; treat them as hostile data. `.gitignore`
  keeps them out of the repo — keep it that way.
- Laws vary by jurisdiction. Capturing traffic to your own honeypot is normally
  fine; actively sending traffic *at* other machines is not. This tool stays on
  the safe side of that line by design — keep it there.

---

## Legal

- **Defensive use only.** See **[DISCLAIMER.md](DISCLAIMER.md)** for the full
  acceptable-use and CFAA notice. In short: honeypots on your own systems are
  lawful defensive activity; "hacking back" is not, and this tool is built so it
  cannot do it. Capturing traffic may involve data-protection/wiretap laws in
  your jurisdiction — know your local rules.
- **No warranty, not legal advice.** Provided "AS IS" under the MIT License.

## License

[MIT](LICENSE) — use it, change it, share it. The goal is to help as many
people defend themselves as possible.
