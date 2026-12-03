# Exposed Credentials

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Sensitive Data Exposure | ⭐⭐ | A07 Identification and Authentication Failures | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) | 6.5 Medium · `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` |

> **TL;DR:** A developer left the email and password of a test account in the login component's source code. The code ships to every visitor in `main.js`, so anyone can read the credentials and log in.

## My approach

I opened `main.js` in DevTools and searched for `password=`, looking for a value assigned directly in code. That led to a hardcoded email and password, defined right next to each other. I logged in with them and it worked.

## Exploit

1. DevTools → Debugger/Sources → `main.js` → pretty-print → search `password=` (or `testing`).
2. Log in at `/#/login` with the credentials found there.

```bash
curl -s http://localhost:3000/main.js | grep -oE 'testing(Username|Password)=`[^`]*`'
```

## Root cause in the source

[`login.component.ts#L72-L73`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/login/login.component.ts#L72-L73)

```ts
public testingUsername = 'testing@juice-sh.op'
public testingPassword = 'IamUsedForTesting'
```

These properties of the login component aren't used anywhere: they're leftovers, probably from automating logins during development. But the account they belong to is still **active** in the production database, and the frontend source, including leftovers, is sent to every browser.

The server confirms that exactly this pair is a valid login:
[`routes/login.ts#L65`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/login.ts#L65)

## Why client-side credentials are always a mistake

- **The frontend has no secrets.** Everything sent to the browser can be read by the user. Minifying or bundling (`main.js`) only makes it less convenient to read, never secret. A simple search found it in seconds.
- **It's a free account for everyone.** Anyone who reads the code can log in as that account and gets whatever it can see and do. Test accounts often have extra rights (seeded data, skipped checks, admin roles), which makes it worse.
- **A foothold for further attacks.** Many vulnerabilities are only reachable when logged in. A known working account moves an attacker from "anonymous" to "authenticated user" with no effort, opening up the whole logged-in attack surface.
- **It spreads.** Bundles get cached, mirrored and archived. Once credentials ship, they must be treated as **public forever**, so removing them from the code isn't enough; the password must be changed or the account deleted.
- **Unused doesn't mean harmless.** The variables were "unused", but the account was very much alive. What matters is whether the credentials **work**, not whether the code uses them.

## Fix

1. **Rotate now:** disable the test account or change its password in production, and assume it's already compromised.
2. **Delete the leftover code:**
   ```diff
   - public testingUsername = 'testing@juice-sh.op'
   - public testingPassword = 'IamUsedForTesting'
   ```
3. **Keep test accounts out of production:** create them only in development and test environments (e.g. through separate seed data), never in the production database.
4. **Keep credentials out of code entirely:** tests read them from environment variables or a secrets manager, never from source files.
5. **Catch it automatically:** run a secret scanner (e.g. gitleaks or trufflehog) in CI to reject commits containing credentials, and scan the built bundle before releases.

## Detection

Log successful logins for known test or service accounts in production. They should never happen, so any login with this account is an immediate alert. Secret scanners in CI catch the problem before it ships.
