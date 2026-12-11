# Contributing to Secure Honeypot

Thanks for your interest in improving this project! Contributions of all kinds
are welcome — bug reports, documentation, tests, and code.

Before anything else: this is a **defensive** security tool. Please read
[DISCLAIMER.md](DISCLAIMER.md). Contributions that turn it into an offensive /
"hack-back" tool (outbound scanning, UDP reflection, opening new connections to
attackers, traffic amplification, payload execution) will not be accepted —
those safeguards are the point of the project.

## Getting set up

No dependencies beyond Python 3.9+ (standard library only).

```bash
git clone https://github.com/<you>/secure-honeypot
cd secure-honeypot
python -m honeypot --help          # confirm it runs
python -m unittest discover -s tests -v   # run the test suite
```

## Making a change

1. **Open an issue first** for anything non-trivial, so we can agree on the
   approach before you spend time on it. Look for issues labeled
   `good first issue` if you're new.
2. Fork the repo and create a branch: `git checkout -b my-change`.
3. Make your change. Keep the existing style: clean, readable code with
   **purposeful** comments — explain non-obvious lines, don't annotate every
   line.
4. Add or update a test in `tests/` so the behavior is covered.
5. Run the suite and make sure it passes: `python -m unittest discover -s tests`.
6. Push and open a pull request using the template. Describe **what** changed
   and **why**, and confirm the safety guardrails are intact.

## Code style

- Standard library only — please don't add third-party dependencies without
  discussing it first (every dependency is extra attack surface for a security
  tool).
- Match the surrounding comment density and formatting.
- Keep functions small and single-purpose.

## Reviews

Every pull request is reviewed by a maintainer before merging. CI (GitHub
Actions) must pass. Be patient and kind — reviews are a conversation, not a gate.

## Reporting security issues

Do **not** open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).
