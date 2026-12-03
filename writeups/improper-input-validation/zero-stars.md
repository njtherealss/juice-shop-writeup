# Zero Stars

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Improper Input Validation | ⭐ | A04 Insecure Design | [CWE-20](https://cwe.mitre.org/data/definitions/20.html), [CWE-602](https://cwe.mitre.org/data/definitions/602.html) | 4.3 Medium · `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` |

> **TL;DR:** The feedback form only lets you pick 1–5 stars, but that limit exists only in the browser. Replaying the feedback request with `"rating": 0` stores a zero-star review.

## My approach

First I tried to give 0 stars in the **Customer Feedback** form itself, which isn't possible: the slider starts at 1, and the Submit button stays disabled until a rating is chosen.

Next I captured the `POST` request in the DevTools **Network** tab, copied its **JSON body**, changed `rating` to `0` and pasted it into the **Console**. That failed with:

```
Uncaught SyntaxError: Unexpected token ':'
```

The Console runs **JavaScript**, and a line starting with `{` is parsed as a code block, not an object, so `"captchaId":` is a syntax error. The body is just the request's *data*; it still has to be **sent** as a request. Using **Copy as fetch** on the whole request, then editing only the rating inside the `body` string, worked, and the zero-star feedback was accepted.

## Exploit

DevTools → Network → right-click `POST /api/Feedbacks/` → **Copy → Copy as fetch**, then edit the body in the Console:

```js
fetch('http://localhost:3000/api/Feedbacks/', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    captchaId: 4,            // taken from a real form submission
    captcha: '5',
    comment: 'sogood (anonymous)',
    rating: 0                // the UI only allows 1–5
  })
})
```

## Root cause in the source

**The limit exists only in the frontend.**
[`contact.component.html#L39`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/contact/contact.component.html#L39) and [`#L66`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/contact/contact.component.html#L66)

```html
<mat-slider id="rating" min="1" max="5" step="1" ...>
...
[disabled]="... || !rating"     <!-- Submit disabled while rating is 0 -->
```

**The server stores any integer.**
[`models/feedback.ts#L54-L63`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/models/feedback.ts#L54-L63)

```ts
rating: {
  type: DataTypes.INTEGER,
  allowNull: false,
  set (rating: number) {
    this.setDataValue('rating', rating)   // no min / max check
    ...
```

The database model only requires the rating to be an integer and not null. There's no range check, so `0`, `-5` and `1000` would all be accepted by the same rule.

## Same bug as Repetitive Registration

This is the same pattern as [Repetitive Registration](repetitive-registration.md): **a business rule is enforced only in the browser, and the server trusts whatever arrives.**

| | Rule | Enforced in browser | Enforced on server |
|---|---|---|---|
| Repetitive Registration | passwords must match | ✅ | ❌ |
| Zero Stars | rating must be 1–5 | ✅ | ❌ |

## Why it matters

A zero-star review is harmless by itself; it only distorts the average rating. But the same missing server-side check on a **numeric field that controls money or stock** is a classic, high-impact bug. If the server doesn't check the range of a quantity, price, discount or wallet amount, editing the request the same way can produce:

- a **negative quantity or price**, so the order total goes down or becomes a refund
- a **discount over 100 %**
- a **negative wallet top-up or transfer amount**, creating or moving money that doesn't exist

The technique is identical: capture the request, change the number, replay it.

## Fix

Validate the range on the server, in the model, so every code path that writes feedback is covered:

```diff
  rating: {
    type: DataTypes.INTEGER,
    allowNull: false,
+   validate: { isInt: true, min: 1, max: 5 },
    set (rating: number) {
```

The frontend slider can stay as it is. It's good UX, but it's never the security control.

## Detection

Any stored rating outside 1–5 **can only come from a tampered request**, because the form can't produce it. A simple database check or alert on out-of-range values reveals that someone is replaying API requests.
