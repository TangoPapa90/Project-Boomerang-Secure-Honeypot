# Security Policy

## Reporting a vulnerability

If you find a security issue in Secure Honeypot, please report it **privately**
so it can be fixed before it is disclosed publicly.

- Preferred: open a **private vulnerability report** via GitHub
  (repo → **Security** tab → **Report a vulnerability**). This keeps the details
  confidential until a fix is ready.
- Please do **not** open a public issue or pull request for a vulnerability.

When reporting, include:

- a description of the issue and its impact,
- steps to reproduce (a minimal example is ideal), and
- the version / commit you tested.

You can expect an acknowledgement within a few days. Once a fix is available,
we'll coordinate a disclosure timeline with you and credit you if you'd like.

## Scope

This project is a **defensive** honeypot. Reports are especially welcome for
anything that:

- lets the honeypot execute attacker-supplied data,
- lets it be used to attack or reflect traffic at a third party,
- allows it to be crashed or exhausted (memory, file descriptors, connections)
  more easily than its configured limits should allow, or
- leaks sensitive data through the logs.

## Supported versions

This is an early-stage project; security fixes are applied to the latest commit
on the `main` branch.
