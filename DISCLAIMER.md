# Legal Notice & Acceptable Use

**Secure Honeypot is free, open-source software released under the [MIT License](LICENSE),
provided for lawful, defensive, and educational use only.**

Please read this before deploying it.

---

## Defensive use only

This tool is designed to be run on infrastructure you **own or are explicitly
authorised to test**. It is a *passive trap*: it listens, records what is sent
to it, and — if you enable the boomerang — returns an attacker's own bytes over
the connection **they** opened. It does **not**, and is deliberately built so it
**cannot**:

- scan, probe, or connect out to any other machine;
- initiate contact with an attacker or anyone else;
- reflect or amplify traffic toward a third party;
- execute, interpret, or run any data it receives.

It is **not** an offensive or "hack-back" tool, and must not be modified into one.

## Staying on the right side of the law (CFAA and friends)

In the United States, the **Computer Fraud and Abuse Act (18 U.S.C. § 1030)**
and equivalent laws elsewhere (e.g. the UK Computer Misuse Act 1990, and
national implementations of the EU Directive 2013/40/EU) make it an offence to
access or damage computers **without authorisation**.

Running a honeypot on your own systems and logging the traffic that comes to you
is normally lawful defensive activity. **"Hacking back" is not.** Sending traffic
*at* someone else's computer to disrupt, damage, or gain access to it — even an
attacker's — can itself be a crime and can create civil liability, and it risks
harming innocent third parties whose addresses attackers routinely spoof.

This project keeps you on the safe side of that line *by design*:

- The boomerang only ever writes bytes back over the **same, already-established
  TCP connection** the remote party opened — returning their traffic to its
  verified source, not reaching out to a new target.
- It is **TCP-only** (a completed handshake proves the source address is real),
  so a spoofed packet can never redirect your response at a victim.
- Responses are **never larger than the request**, so it cannot amplify traffic.

Do not remove or weaken these safeguards. If you do, you are on your own and
may be breaking the law.

## Your responsibilities

By using this software you agree that **you** are solely responsible for:

- having authorisation to deploy it on the systems and networks where you run it;
- complying with all applicable local, national, and international laws,
  including computer-misuse, wiretap/interception, and data-protection laws
  (logging traffic may capture personal data in some jurisdictions); and
- how you use any data you collect, including abuse reports you send.

## No warranty

As stated in the MIT License, this software is provided **"AS IS", without
warranty of any kind**. The authors and copyright holders are not liable for any
claim, damages, or other liability arising from its use. **This is not legal
advice** — if you are unsure whether a deployment is lawful where you are,
consult a qualified lawyer first.

---

*The intent of this project is simple: help people defend their own systems and
learn how attacks look, and do so safely and legally. Please keep it that way.*
