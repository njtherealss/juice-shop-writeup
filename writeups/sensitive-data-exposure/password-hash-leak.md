# Password Hash Leak

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Sensitive Data Exposure | ⭐⭐ | A07 Identification and Authentication Failures | [CWE-200](https://cwe.mitre.org/data/definitions/200.html), [CWE-916](https://cwe.mitre.org/data/definitions/916.html) | 7.5 High · `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |

> **TL;DR:** The `/rest/user/whoami` endpoint accepts a `fields` query parameter that lets you name which columns of your user record to return. It has no allowlist, so asking for `fields=password` hands back your own **unsalted MD5 password hash** — a field the endpoint is never meant to expose.

## My approach

I was already looking at the `/rest/user/whoami` request in the browser and I noticed from the request that the URL took a `fields` parameter — I'd seen it built as `?fields=email,id`. Once I understood the structure of the URL, I tried swapping in a field that shouldn't be there and typed `password` instead of `email`. The response came back with the password field included — a 32-character hex string, which I believe is an **MD5 hash**.

## Exploit

Authenticate first (any account works — this leaks *your own* hash), then request the `password` field:

```bash
# cookie from your logged-in session (DevTools → Application → Cookies → "token")
curl -s 'http://localhost:3000/rest/user/whoami?fields=password' \
  -H 'Cookie: token=<your-jwt>'
```

Response:

```json
{ "user": { "password": "0192023a7bbd73250516f069df18b500" } }
```

That 32-character hex value is an MD5 digest (here, the hash of `admin123`). The default `whoami` response returns only `id`, `email`, `lastLoginIp` and `profileImage` — the `fields` parameter is what pulls `password` out of the stored user row.

> **Terminology note:** this is **Sensitive Data Exposure**, not "broken access control" in the IDOR sense. You can only read *your own* record — the endpoint returns the authenticated user's row. The bug is that a field that should never leave the server (the password hash) is reachable through an unfiltered field selector. The access-control angle is *object-property level* (BOPLA / mass-assignment's read-side twin), not horizontal access to other users.

## Root cause (confirmed in source)

[`routes/currentUser.ts#L29-L33`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/currentUser.ts#L29)

```ts
if (requestedFields.length > 0) {
  // When fields are specified, return only those fields
  for (const field of requestedFields) {
    if (user?.data[field as keyof typeof user.data] !== undefined) {
      baseUser[field] = user?.data[field as keyof typeof user.data]
    }
  }
} else {
  // If no fields parameter, return standard fields (not password field)
  baseUser = { id: ..., email: ..., lastLoginIp: ..., profileImage: ... }
}
```

Two design flaws line up:

1. **Denylist-by-omission instead of an allowlist (CWE-200).** The "safe" branch hand-picks four fields — but the `fields` branch loops over *whatever the caller asks for* and copies any attribute that exists on the user object, with **no list of permitted fields**. The developer protected the default path and forgot the parameterised one. The correct design is an explicit allowlist (`id`, `email`, `lastLoginIp`, `profileImage`) that *every* path is filtered through, so an unknown or sensitive field name simply can't pass.
2. **Weak password storage (CWE-916).** The leaked value is an **unsalted MD5** hash (Juice Shop hashes passwords with plain `MD5`). Even if it leaks, a password hash should be expensive to crack — this one isn't. See [Password Strength](../broken-authentication/password-strength.md) for the same theme on the policy side.

Why unsalted MD5 makes the leak far worse (your Q4 answer, expanded):
- **Fast.** MD5 is built for speed; a commodity GPU tries **billions of guesses per second**, so short or common passwords fall almost instantly.
- **No salt → precomputation.** Identical passwords produce identical hashes, so attackers skip cracking entirely and look the hash up in **rainbow tables / leaked-hash databases**. `0192023a7bbd73250516f069df18b500` resolves to `admin123` in any such lookup.
- **No salt → cross-account reuse.** One cracked hash immediately compromises every user who chose the same password.

So the leak isn't "an attacker got a hash they still have to crack" — for MD5 without a salt, exposing the hash is close to exposing the plaintext.

## Fix

```ts
// Single allowlist applied to EVERY path — the only fields that may ever leave the server
const ALLOWED_FIELDS = ['id', 'email', 'lastLoginIp', 'profileImage'] as const

const requestedFields = fieldsParam
  ? fieldsParam.split(',').map(f => f.trim()).filter(f => ALLOWED_FIELDS.includes(f as any))
  : ALLOWED_FIELDS

for (const field of requestedFields) {
  baseUser[field] = user?.data[field]
}
```

And independently, store passwords with a **slow, salted KDF** — bcrypt, scrypt or Argon2id — not MD5. With Argon2id a leaked hash is expensive to attack and useless in rainbow tables.

## Detection

- **At the API layer:** log and alert on `whoami` (or any field-selector endpoint) requests whose `fields` value names anything outside the allowlist — `password`, `totpSecret`, etc. are never legitimate client requests.
- **Better, structural:** serialise responses from an explicit DTO / `SELECT` of permitted columns so the password column is never loaded into the object that gets serialised — then there's nothing to leak regardless of the query string.
- The same object-property-level check belongs on **write** paths too (mass assignment), so clients can't *set* `role` or `isAdmin` the way they could here *read* `password`.
