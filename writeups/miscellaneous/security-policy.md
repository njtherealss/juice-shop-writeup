# Security Policy

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Miscellaneous (Good Practice) | ⭐⭐ | n/a — good practice, not a vulnerability | n/a | n/a |

> **TL;DR:** Not an exploit. Before attacking a target, a white-hat looks for the organization's **security policy** — the standard place being `/.well-known/security.txt` ([RFC 9116](https://www.rfc-editor.org/rfc/rfc9116)). Viewing Juice Shop's file at `/.well-known/security.txt` solves it.

## Why this is in the repo

Most entries here are bugs. This one is **process** — the etiquette a legitimate researcher follows *before* touching anything — and it's worth documenting precisely because interviewers for junior appsec roles ask about it: *"You're starting an authorized engagement — what's the first thing you do?"*

The answer is **scope and rules of engagement first**, then find out **how the organization wants issues reported**. `security.txt` is the web-native, machine-findable version of that last part.

## My approach

The hint — *"behave like any white-hat should before getting into the action"* — points at researcher etiquette rather than a flaw. A white-hat checks for a published security/disclosure policy before probing. The conventional location is `/.well-known/security.txt`, so I opened:

```
http://localhost:3000/.well-known/security.txt
```

The file loads, and viewing it solves the challenge.

## What `security.txt` is (RFC 9116)

A plain-text file an organization publishes at a well-known path so researchers can find reporting instructions without guessing. Canonical location:

```
/.well-known/security.txt      (preferred)
/security.txt                  (legacy fallback)
```

Typical fields:

| Field | Purpose |
|---|---|
| `Contact:` | where to send reports (email, form, or `tel:`) — **required** |
| `Expires:` | when the policy data should be considered stale — **required** |
| `Encryption:` | a PGP key so reports can be sent confidentially |
| `Acknowledgements:` | a hall-of-fame page crediting reporters |
| `Policy:` | link to the full disclosure policy / scope |
| `Hiring:` | careers link (orgs often recruit researchers this way) |

It is the researcher-facing twin of a **responsible / coordinated disclosure policy**: `security.txt` tells you *where and how* to report; the policy page tells you *what's in scope* and *what protections* you have (e.g. safe-harbor language).

## Root cause (confirmed in source)

There's no vulnerability to root-cause — this challenge rewards reading a file the app *intends* to serve. Juice Shop mounts it with the `express-security.txt` middleware and registers the solve on a GET to either path:

[`server.ts#L214-L215`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L214)

```ts
app.get(['/.well-known/security.txt', '/security.txt'], verify.accessControlChallenges())
app.use(['/.well-known/security.txt', '/security.txt'], securityTxt({
  contact: config.get('application.securityTxt.contact'),
  encryption: config.get('application.securityTxt.encryption'),
  acknowledgements: config.get('application.securityTxt.acknowledgements'),
  ...
}))
```

The fields are populated from config, which is exactly how a real deployment should do it — one source of truth for the contact and policy details.

## Good practice (the actual takeaway)

**If you run a service, publish one.** It costs nothing and it:
- gives researchers a clear, confidential channel instead of a public tweet or a dropped 0-day;
- signals that you welcome reports (fewer adversarial interactions);
- should pair with a written **disclosure policy** containing **safe-harbor** language, so good-faith researchers aren't threatened with legal action.

**If you're the researcher,** checking `security.txt` first is both courteous and self-protecting — it tells you the sanctioned reporting route and often the scope, keeping you on the right side of "authorized."

Always keep `Expires:` current; a stale `security.txt` is a minor trust/footprint signal in itself.

## Detection

Not applicable — reading a published policy file is normal, intended traffic. The "defensive" action here is proactive: **ship** a correct, current `security.txt` and a disclosure policy with safe-harbor terms.
