# Repetitive Registration

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Improper Input Validation | ⭐ | A04 Insecure Design | [CWE-602](https://cwe.mitre.org/data/definitions/602.html) | Low (no direct impact) |

> **TL;DR:** The "passwords must match" rule on the registration form exists only in the browser. Sending the registration request directly, with a `passwordRepeat` that differs from `password`, creates the account anyway.

## My approach

With the DevTools **Network** tab open, I registered a normal account and found the `POST` request the form sends to the server. I copied that request, edited the `passwordRepeat` value so it no longer matched `password`, and sent it again from the **Console**. The server accepted it and created the account. That showed the match check is done only by the frontend, which is exactly why rules like this have to be enforced on the server.

## Exploit

In DevTools → Network: right-click the `POST /api/Users` request → **Copy → Copy as fetch**, paste it into the Console, and change the body:

```js
fetch('http://localhost:3000/api/Users/', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    email: 'dry@test.com',
    password: 'Password123',
    passwordRepeat: 'SomethingElse',   // doesn't match, and the server doesn't care
    securityQuestion: { id: 1 },
    securityAnswer: 'test'
  })
}).then(r => r.status)                   // 201 Created
```

## Root cause in the source

**The rule exists only in the frontend.**
[`register.component.ts#L66-L72`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/register/register.component.ts#L66-L72)

```ts
required(s.repeatPassword)
validate(s.repeatPassword, ({ value, valueOf }) => {
  if (value() && value() !== valueOf(s.password)) {
    return { kind: 'notSame' }
  }
```

**The server receives `passwordRepeat` but never compares it.**
[`server.ts#L438-L449`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L438-L449)

```ts
app.post('/api/Users', (req, res, next) => {
  if (req.body.email !== undefined && req.body.password !== undefined && req.body.passwordRepeat !== undefined) {
    if (req.body.email.length !== 0 && req.body.password.length !== 0) {
      req.body.email = req.body.email.trim()
      req.body.password = req.body.password.trim()
      req.body.passwordRepeat = req.body.passwordRepeat.trim()   // trimmed… and then ignored
```

The field is even cleaned up on the server, but no line checks `password === passwordRepeat`. The two copies of the validation logic, frontend and backend, drifted apart. The DRY pun in the challenge name points at exactly this: when the same rule should exist in two places, one copy tends to go missing.

## Why the browser check doesn't count

The browser is **under the user's control**. Anything it does can be skipped:

- editing or replaying the request in DevTools (what I did)
- sending it with `curl`, Burp Suite or a script, never loading the form at all
- changing the page's JavaScript in DevTools

So **frontend validation is a usability feature** (fast feedback, fewer typos), and **backend validation is the security control**. The server must treat every request as if it came from an attacker's script, because it might have.

## Impact

Here the impact is low: the repeat field only protects users from typos, and the real password is the one that gets saved. But the **pattern** is what matters. The same mistake on a rule like "price must be positive", "quantity ≤ stock" or "role must be customer" lets an attacker change prices, order impossible amounts or register as an admin, all just by editing the request.

## Fix

Enforce the rule on the server, before anything is stored:

```diff
  if (req.body.email.length !== 0 && req.body.password.length !== 0) {
    req.body.email = req.body.email.trim()
    req.body.password = req.body.password.trim()
    req.body.passwordRepeat = req.body.passwordRepeat.trim()
+   if (req.body.password !== req.body.passwordRepeat) {
+     return res.status(400).send('Passwords do not match')
+   }
  }
```

Better still, follow DRY properly: define validation rules once in a shared schema (e.g. JSON Schema or zod) that both the frontend and the backend use, so the two can't drift apart.

## Detection

Legitimate registrations come from the form, so they always have matching passwords. A registration where `password !== passwordRepeat` **can only come from a tampered request**, which makes it a reliable signal that someone is testing the API directly.
