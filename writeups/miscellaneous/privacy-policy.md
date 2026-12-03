# Privacy Policy

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Miscellaneous | ⭐ | n/a (orientation challenge) | n/a | n/a |

> **TL;DR:** Log in, open Account → Privacy & Security → Privacy Policy. Not a vulnerability: the challenge teaches you to read the target's documentation during recon.

## My approach

I logged in and navigated to the policy through the account menu: **Account → Privacy & Security → Privacy Policy**.

## Exploit

```
http://localhost:3000/#/privacy-security/privacy-policy
```

## How the solve is detected

There's no bug here, but *how* Juice Shop notices you read the page is worth a look. Near the bottom of the policy there's an image you can't see:

[`privacy-policy.component.html#L172`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/privacy-policy/privacy-policy.component.html#L172)

```html
<img src="assets/public/images/padding/81px.png"/>
```

The server marks the challenge solved as soon as that file is requested:

[`routes/verify.ts#L71`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/verify.ts#L71)

```ts
challengeUtils.solveIf(challenges.privacyPolicyChallenge, () => { return url.endsWith('/81px.png') }, ...)
```

That's the same idea as a **tracking pixel** in marketing emails and web analytics: an invisible image whose only job is to tell a server that someone viewed the content. It's a nice irony to find one inside a privacy policy.

## Takeaway

Reading a target's privacy policy, terms, `robots.txt` and `security.txt` is part of recon. They often reveal data flows, third parties and reporting contacts, and in Juice Shop the policy also holds hints for a later challenge.
