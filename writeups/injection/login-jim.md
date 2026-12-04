# Login Jim

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Injection (SQLi) | ⭐⭐⭐ | A03 Injection | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) | 9.8 Critical · `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |

> **TL;DR:** The same SQL injection as [Login Admin](login-admin.md), but **targeting a specific user**. Putting `jim@juice-sh.op'--` in the email field closes the string and comments out the password check, logging you in as Jim without his password.

> Part of the **SQLi login set**: [Login Admin](login-admin.md) · **Login Jim** · [Login Bender](login-bender.md). Same vulnerability, three targets.

## My approach

Once Login Admin made it click that the login query is built by string concatenation, I realised I could log in as **any specific user** — not just land on the first row. I targeted Jim by his email and let the comment swallow the password check:

```
jim@juice-sh.op'--
```

(email field; password left blank). It logged me straight in as Jim.

## Exploit

Email field:

```
jim@juice-sh.op'--
```

The query becomes:

```sql
SELECT * FROM Users WHERE email = 'jim@juice-sh.op'--' AND password = '...' AND deletedAt IS NULL
```

- `'` closes the email string cleanly after Jim's address.
- `--` comments out the rest of the line → the `password` and `deletedAt` conditions vanish.
- The query returns exactly Jim's row, so the app authenticates as **Jim**.

Unlike `' OR 1=1 --` (which returns *all* users and logs you in as the first row — admin), naming the email pins the result to one specific account.

## Root cause (confirmed in source)

Identical to Login Admin: the login handler concatenates the email straight into the SQL string instead of using a parameterised query.

[`routes/login.ts#L34`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/login.ts#L34) — the source even tags this one line `vuln-line loginAdminChallenge loginBenderChallenge loginJimChallenge`, confirming all three share it.

```ts
models.sequelize.query(
  `SELECT * FROM Users WHERE email = '${req.body.email || ''}' AND password = '${security.hash(req.body.password || '')}' AND deletedAt IS NULL`,
  { model: UserModel, plain: true }
)
```

Because `req.body.email` is interpolated unescaped, the `'--` payload changes the query's structure.

## Fix

Use a **parameterised query** so input can never break out of the string:

```ts
models.sequelize.query(
  'SELECT * FROM Users WHERE email = ? AND password = ? AND deletedAt IS NULL',
  { replacements: [email, hashedPassword], model: UserModel, plain: true }
)
```

Then `jim@juice-sh.op'--` is treated as a literal (non-existent) email, and login fails safely.

## Detection

Login emails containing `'`, `--`, `OR`, or comment sequences are injection attempts — log and alert. The structural fix (parameterisation) is what actually removes the bug; see [Login Admin](login-admin.md) for the full breakdown.
