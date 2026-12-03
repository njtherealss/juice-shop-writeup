# Five-Star Feedback

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Broken Access Control | ⭐⭐ | A01 Broken Access Control | [CWE-285](https://cwe.mitre.org/data/definitions/285.html) | 6.5 Medium · `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N` |

> **TL;DR:** Deleting feedback goes through `DELETE /api/Feedbacks/:id`, which is protected only by `isAuthorized()` (are you logged in?) — **not** by an admin-role check. Removing the one 5-star review (via the admin panel, or directly) solves it. The flaw is that the endpoint never verifies you're actually an admin.

## My approach

I logged in to the admin account (obtained earlier via [Login Admin](../injection/login-admin.md) / [Password Strength](../broken-authentication/password-strength.md)), opened the **Administration** panel, and deleted the 5-star review from the feedback list. There was only one, so the count of 5-star feedbacks dropped to zero and the challenge solved.

## How the solve is checked

The challenge polls for zero 5-star rows:
[`routes/verify.ts#L235-L239`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/verify.ts#L235)

```ts
function feedbackChallenge () {
  FeedbackModel.findAndCountAll({ where: { rating: 5 } }).then(({ count }) => {
    if (count === 0) {
      challengeUtils.solve(challenges.feedbackChallenge)
    }
  })
}
```

## Root cause: missing function-level authorization

The feedback endpoints are guarded like this:
[`server.ts#L390-L391`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L390) and [`#L462-L463`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L462)

```ts
app.use('/api/Feedbacks/:id', security.isAuthorized())   // only: "are you logged in?"
...
app.put('/api/Feedbacks/:id', security.denyAll())         // edits are blocked
```

`isAuthorized()` checks that you have a valid token, **not** that you're an admin. The admin panel is just the intended UI; the `DELETE /api/Feedbacks/:id` endpoint behind it enforces nothing beyond "be logged in". So **any authenticated user** — an ordinary customer — can delete **any** feedback:

```bash
curl -s -X DELETE http://localhost:3000/api/Feedbacks/1 -H "Authorization: Bearer <any-user-token>"
```

Notice the inconsistency: **editing** feedback is explicitly `denyAll()`, but **deleting** it only needs a login. Destructive actions should be the most protected, not the least.

## On your instinct: "admins should be able to, but log it"

That's half right, and the better half (logging) is a real control. But the deeper problem is that **this isn't restricted to admins at all**. The fix has two parts:

1. **Authorization (the missing control here):** destructive feedback endpoints must require the **admin role** on the server, not just a login.
   ```diff
   - app.use('/api/Feedbacks/:id', security.isAuthorized())
   + app.delete('/api/Feedbacks/:id', security.isAuthorized(), security.hasRole('admin'))
   ```
2. **Accountability (your point):** every destructive admin action should be written to an **audit log** (who, what, when), so even legitimate deletions are reviewable and tampering is detectable.

So: admins *may* delete feedback, but (a) the server must actually confirm you're an admin, and (b) it should record it. Right now it does neither.

## Why it's the same family as Admin Section

This is **vertical** access control, like [Admin Section](admin-section.md): a function meant for a higher role (admin) is reachable without that role. The difference is that Admin Section exposed a *page*, while here a destructive *API action* (delete) is missing its role check. Compare with [View Basket](view-basket.md), which was **horizontal** (another user's data at the same level). Together the three cover the main shapes of Broken Access Control.

## Impact

Deleting reviews is an **integrity** attack on public content. In a real shop, an attacker who can delete feedback could erase negative reviews to inflate a product's reputation, or wipe positive ones to harm a competitor's listing. Because any logged-in user can do it here, it's not even limited to staff.

## Detection

Log all feedback deletions with the acting user and role. A `DELETE /api/Feedbacks/:id` from a non-admin account should never happen and is an immediate alert. Enforcing the role server-side both prevents the action and makes the audit log meaningful.
