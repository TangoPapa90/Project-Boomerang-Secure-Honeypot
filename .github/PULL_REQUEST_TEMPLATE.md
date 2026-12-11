## What this changes

Briefly describe the change and the motivation.

Fixes #(issue number, if any)

## How it was tested

- [ ] `python -m unittest discover -s tests` passes
- [ ] Manually exercised the change (describe how)

## Safety checklist (required)

This is a defensive tool. Confirm the change keeps every guardrail intact:

- [ ] It does **not** execute, interpret, or deserialize attacker data.
- [ ] It does **not** open outbound connections to attackers or scan anything.
- [ ] It does **not** use UDP reflection or send more data than was received.
- [ ] Connection, size, and timeout limits are still enforced.
- [ ] No third-party runtime dependencies were added (or it's discussed in the issue).

## Notes for reviewers

Anything you want a reviewer to look at closely.
