# View Basket

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Broken Access Control | ⭐⭐ | A01 Broken Access Control (IDOR / BOLA) | [CWE-639](https://cwe.mitre.org/data/definitions/639.html) | 6.5 Medium · `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |

> **TL;DR:** `GET /rest/basket/:id` returns a basket by ID and only checks that you're **logged in**, not that the basket is **yours**. Changing the ID in the request from your own (6) to another (1) returns another user's basket.

## My approach

I logged in, added an item, opened the basket, and watched the **Network** tab. The basket loads via `GET /rest/basket/6` (6 was my basket ID). I changed the ID in the request to `1` and the server returned **someone else's** basket contents instead of refusing.

## Exploit

```
http://localhost:3000/rest/basket/1
```

while logged in with any account (your own basket being a different ID). The basket ID is also stored client-side in **Session Storage** as `bid`; changing that and reopening the basket in the UI works too.

## Root cause in the source

The route only requires authentication:
[`server.ts#L429` / `#L640`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L640)

```ts
app.use('/rest/basket/:id', security.isAuthorized())   // "are you logged in?"
app.get('/rest/basket/:id', utils.asyncHandler(retrieveBasket()))
```

And the handler fetches the basket **purely by the ID from the URL**, with no ownership check:
[`routes/basket.ts#L15-L32`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/basket.ts#L15-L32)

```ts
const id = req.params.id
const basket = await BasketModel.findOne({ where: { id }, include: [...] })
// ...
res.json(utils.queryResultToJson(basket))
```

The server **knows** which basket is yours (your `bid` is in your session), but it never compares it to the requested `id`. `isAuthorized()` answers "are you a user?"; it never answers "is this *your* basket?". That missing second check is the IDOR.

## Why it's different from Admin Section

Both are Broken Access Control, but they are two distinct sub-types, and interviewers like this distinction:

| | Admin Section | View Basket |
|---|---|---|
| Type | **Vertical** privilege escalation | **Horizontal** privilege escalation |
| Also called | missing function-level access control | **IDOR** / **BOLA** (Broken Object-Level Authorization) |
| What you gain | a **higher role** (normal → admin) | another user's data **at the same level** (user → user) |
| What's missing | a **role** check on the function/page | an **ownership** check on the object |
| Role needed | admin | none, any logged-in user |

Admin Section is about reaching a feature meant for a **more privileged role**. View Basket needs **no extra privilege at all**, just a different ID. BOLA is the #1 item on the **OWASP API Security Top 10**, because it's so common and easy to miss.

## Fix

Enforce **object-level authorization**: before returning the object, check that it belongs to the caller.

```diff
  const id = req.params.id
- const basket = await BasketModel.findOne({ where: { id }, include: [...] })
+ const user = security.authenticatedUsers.from(req)
+ const basket = await BasketModel.findOne({ where: { id }, include: [...] })
+ if (!basket || basket.UserId !== user.data.id) {
+   return res.status(403).json({ error: 'Forbidden' })
+ }
```

Principles:
- Every endpoint that takes an object ID must verify ownership (or an explicit sharing rule) on the **server**, for **every** object type: baskets, orders, addresses, invoices.
- Don't rely on IDs being "hard to guess". Sequential integers are trivial; even UUIDs are not an access control (they leak, get logged, get shared).
- This check belongs on the **server, per request**. The frontend can't enforce it, exactly as in [Admin Section](admin-section.md) and [Repetitive Registration](../improper-input-validation/repetitive-registration.md).

## Detection

A user requesting basket/order IDs that aren't theirs, especially **sequential scanning** (1, 2, 3, …), is the classic IDOR signature. Log the authenticated user against the object ID they request and alert when a user accesses objects they don't own.
