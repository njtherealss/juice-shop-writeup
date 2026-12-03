# Login MC SafeSearch

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Sensitive Data Exposure (OSINT) | ⭐⭐ | A07 Identification and Authentication Failures | [CWE-521](https://cwe.mitre.org/data/definitions/521.html), [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | 6.5 Medium · `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` |

> **TL;DR:** The user MC SafeSearch is a (fictional) rapper. His password is revealed in the lyrics/video of his own song about password safety. Find the song online (OSINT), take the password from it, and log in — no SQL injection, no cracking.

## My approach

The challenge tag is **OSINT** (open-source intelligence — gathering information from public sources). I searched Google for MC SafeSearch, found his song *"Protect Ya' Passwordz"*, and worked the password out from the lyrics. I got his email address (`mc.safesearch@juice-sh.op`) from the **Administration** panel's user list, then logged in with the two together.

## Exploit

- **Email:** `mc.safesearch@juice-sh.op` (visible in the admin user list)
- **Password:** `Mr. N00dles` (his cat's name, revealed in the song — "o"s written as zeros)

Log in normally at `/#/login` with those credentials.

The server confirms this exact pair:
[`routes/login.ts#L61`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/login.ts#L61)

```ts
challengeUtils.solveIf(challenges.loginRapperChallenge, () =>
  req.body.email === 'mc.safesearch@' + config.get('application.domain') &&
  req.body.password === 'Mr. N00dles')
```

## Why this is a real vulnerability class

There's no code bug to fix here. The weakness is the **password itself** and where its clues live:

- **It's based on personal information** (a pet's name). Pet names, birthdays, kids' and partners' names, favourite teams, hobbies — people post all of these publicly, so they're exactly what an attacker collects first.
- **The clue is public.** The password appears in a song anyone can find. "Hidden in plain sight" is **not** security: if the information exists in a public source, assume an attacker will find it. This is the same principle as security-through-obscurity in [Score Board](../miscellaneous/score-board.md) and [Web3 Sandbox](../broken-access-control/web3-sandbox.md), applied to a credential.
- **Awareness isn't the same as good behaviour.** The joke is that a man who *raps about protecting your passwords* uses a trivially discoverable one. Real people do this too: knowing the rules doesn't mean following them.

## What OSINT looks like in a real attack

Before touching a target's systems, attackers build a profile from public data:
- social media (pets, family, locations, employer, interests),
- data breaches (old passwords and reuse patterns, e.g. Have I Been Pwned),
- public documents, GitHub, conference talks, company "about us" pages.

They then feed that profile into **targeted password guessing** (names + years, pet + birthday) and **spear-phishing**. A password tied to anything in that profile is weak no matter how it's spelled (`Mr. N00dles` with zeros doesn't help).

## Fix / defence

- **Don't base passwords on personal facts.** Use long, **random** passwords from a password manager — unrelated to anything about you.
- **Multi-factor authentication**, so a guessed or leaked password alone isn't enough.
- **Minimise public exposure** of information that feeds guessing, and run **breach monitoring** so reused/leaked passwords are caught.
- Organisationally: **block breached passwords** at creation (Have I Been Pwned API) and run security-awareness training that's measured by behaviour, not just attendance.

## Detection

OSINT-based login is hard to distinguish from a normal login because the attacker uses the *correct* password on the first try — there's no brute-force burst to spot (contrast [Password Strength](../broken-authentication/password-strength.md)). That's why MFA and anomaly signals (new device, new location, impossible travel) matter: when the password stops being a reliable gate, the login *context* has to be.
