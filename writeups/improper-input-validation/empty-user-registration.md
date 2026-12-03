# Empty User Registration

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Improper Input Validation | ⭐⭐ | A04 Insecure Design | [CWE-20](https://cwe.mitre.org/data/definitions/20.html) | 4.3 Medium · `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` |

> **TL;DR:** The registration form requires an email and password, and the server has an "empty fields" check — but that check only runs when `passwordRepeat` is also present. Send the request with empty `email` and `password` and **omit `passwordRepeat`**, and the check is skipped, creating a user with no credentials.

## My approach

Same idea as [Repetitive Registration](repetitive-registration.md) and [Zero Stars](zero-stars.md): the browser form blocks it, so I sent the `POST /api/Users` request directly.

My first attempts were in the Console, hand-editing the `\"`-escaped `body` string, and every one failed with `Uncaught SyntaxError` — I kept breaking a `\"` pair while editing, so the request was malformed before it was even sent. Switching to a clean request (letting `JSON.stringify`/`curl` do the escaping) fixed that:

```bash
curl -s -X POST http://localhost:3000/api/Users/ \
  -H "Content-Type: application/json" \
  -d '{"email":"","password":""}' -w "\n%{http_code}\n"
```

Response: `201 Created`, with `"email":""` — the empty user was created and the challenge solved.

**Lesson learned:** when replaying requests, build a real object with `JSON.stringify(...)` or use `curl` with single quotes. Don't hand-edit the escaped `\"` body string.

## Root cause in the source

The server *does* check for empty email/password, but the check is **guarded by the wrong condition**:
[`server.ts#L438-L449`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L438)

```ts
app.post('/api/Users', (req, res, next) => {
  if (req.body.email !== undefined && req.body.password !== undefined && req.body.passwordRepeat !== undefined) {
    if (req.body.email.length !== 0 && req.body.password.length !== 0) {
      // trim and continue
    } else {
      res.status(400).send('Invalid email/password cannot be empty')
    }
  }
  next()
})
```

The empty-field check lives **inside** an outer `if` that requires **all three** fields — including `passwordRepeat` — to be present. The user model itself doesn't require email/password to be non-empty either, so if the middleware doesn't block it, the empty user is created.

## Why the check is broken

The developer assumed every registration arrives with `email`, `password`, **and** `passwordRepeat`, because the form always sends all three. But an attacker doesn't use the form. **Omit `passwordRepeat`** and the outer `if` is `false`, so the empty-field check never runs and the request falls straight through to user creation.

This is a **validation that is trivial to skip by changing the shape of the input** — a textbook improper-input-validation flaw. It's the same theme as [Repetitive Registration](repetitive-registration.md) and [Zero Stars](zero-stars.md): the real rule must not depend on the client sending a well-formed, complete request.

## Fix

Validate on the **model**, where every code path that creates a user is covered and the check can't be dodged by leaving a field out:

```diff
  email: {
    type: DataTypes.STRING,
+   allowNull: false,
+   validate: { notEmpty: true, isEmail: true }
  },
  password: {
    type: DataTypes.STRING,
+   allowNull: false,
+   validate: { notEmpty: true }
  },
```

- Make required fields non-nullable and non-empty **at the data layer**, so the database/ORM rejects an empty user regardless of what the request looked like.
- Never make a validation depend on an *optional* field being present. Check each field on its own merits.
- The frontend form checks are UX only, as in every other writeup here.

## Why an empty account matters

An account with an empty email and password is more than a cosmetic oddity. It can break assumptions elsewhere: an empty email may collide with other empty-email rows, interfere with password-reset or login-by-email logic, or create an account nobody can be held accountable for. The general risk of missing input validation is that **corrupt data gets into the system**, and other features that trust "a user always has an email" can then misbehave.

## Detection

A created account with an empty or malformed email can only come from a request that bypassed the form. Enforce the constraint at the database level (a `NOT NULL` / non-empty constraint) so these are rejected outright, and alert on any that already exist.
