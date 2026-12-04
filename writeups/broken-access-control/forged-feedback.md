# Forged Feedback

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Broken Access Control | ⭐⭐⭐ | A01 Broken Access Control | [CWE-639](https://cwe.mitre.org/data/definitions/639.html), [CWE-915](https://cwe.mitre.org/data/definitions/915.html) | 5.3 Medium · `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` |

> **TL;DR:** The feedback form carries a `UserId` field that identifies the author. The UI hides it, but the API trusts whatever `UserId` the client sends — so changing it before the request goes out posts feedback **in another user's name**.

> **Mirror image of [Password Hash Leak](../sensitive-data-exposure/password-hash-leak.md):** that bug let the client *read* a field it shouldn't (`password`); this one lets the client *write* a field it shouldn't (`UserId`). Same class — **object-property-level authorization failure** (mass assignment / BOPLA).

## My approach

The challenge is "post feedback in another user's name", so the question I asked was: **who decides the author — the browser or the server?** I submitted a normal comment and watched the **POST `/api/Feedbacks`** request in DevTools. The body contained the comment, rating, captcha — and a **`UserId`** field the form never let me edit (it's hidden/disabled in the UI). That field is the author.

Since it was coming from the client, I **changed `UserId` to a different user's id** and re-sent the request. The feedback was stored under that user — challenge solved. The author identity was never re-derived server-side.

## Exploit

1. Log in (optional — feedback POST is allowed unauthenticated too) and open **DevTools → Network**.
2. Submit any feedback via `/#/contact`. Inspect the outgoing **`POST /api/Feedbacks`** body:
   ```json
   { "UserId": 21, "captchaId": 0, "captcha": "...", "comment": "nice", "rating": 3 }
   ```
3. Replay that request with a **different** `UserId` (e.g. another customer's or the admin's id). Easiest with the browser's **"Edit and Resend"** (Firefox) / **"Copy as fetch"** (Chrome), or a proxy like Burp:
   ```bash
   curl -s http://localhost:3000/api/Feedbacks -H 'Content-Type: application/json' \
     --data '{"UserId":2,"captchaId":0,"captcha":"<solved>","comment":"not mine","rating":1}'
   ```
4. The feedback is saved under the `UserId` you supplied — it now appears as that user's.

> The author field is **not shown in the form** precisely because the developer assumed "hidden in the UI = can't be set." The API is the real trust boundary, and it never enforced that assumption.

## Root cause (confirmed in source)

The solve condition is simply *"the submitted `UserId` differs from the authenticated user's id"* — which is only possible because the endpoint accepts the author from the request body at all:

[`routes/verify.ts#L30-L37`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/verify.ts#L30)

```ts
export const forgedFeedbackChallenge = () => (req, res, next) => {
  challengeUtils.solveIf(challenges.forgedFeedbackChallenge, () => {
    const user = security.authenticatedUsers.from(req)
    const userId = user?.data ? user.data.id : undefined
    return req.body?.UserId && req.body.UserId != userId   // client-supplied author ≠ real user
  })
  next()
}
```

The `POST /api/Feedbacks` route is the auto-generated REST endpoint ([`server.ts#L432`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L432)); it **persists the `UserId` from the request body** instead of overwriting it with the id from the session. That's textbook **mass assignment** — the server binds a client-controlled property straight onto the model.

## Fix

```ts
// Derive the author from the authenticated session — never from the request body.
const user = security.authenticatedUsers.from(req)
const feedback = await FeedbackModel.create({
  comment: sanitize(req.body.comment),
  rating: req.body.rating,
  UserId: user?.data?.id ?? null   // ignore any client-supplied UserId entirely
})
```

Principles:
- **Server-authoritative identity.** The actor is always taken from the session/JWT, never from a request field.
- **Allowlist writable fields** (mass-assignment protection). Only `comment` and `rating` should be bindable here; `UserId`, `id`, timestamps must not be settable by the client.
- **"Hidden in the UI" is not a control.** Any field the client can reach, the client can forge — enforce on the server.

## Detection

- **Server-side check:** reject or ignore a `UserId` in the body that doesn't match the session, and log mismatches — a body `UserId` ≠ session user is never legitimate and is a clean alert.
- **Audit integrity:** feedback whose author doesn't match the authenticated submitter (or anonymous feedback carrying a concrete `UserId`) is forged.
- The same mass-assignment review applies across every write endpoint — see the read-side twin in [Password Hash Leak](../sensitive-data-exposure/password-hash-leak.md).
