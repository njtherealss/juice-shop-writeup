# Score Board

| Category | Difficulty |
|---|---|
| Miscellaneous | ⭐ |

## Challenge

Find the carefully hidden Score Board page.

## Recon

The Score Board isn't linked anywhere in the shop's navigation. Juice Shop is an Angular single-page application, so every client-side route is defined in the JavaScript bundle the browser downloads. Any route the server ships is visible to the user, even if no link points to it.

1. Open DevTools (F12) → **Debugger / Sources** and open `main.js`.
2. Pretty-print it (`{}`) and search for `path:` or `score`.
3. The routing table contains an entry for `score-board`.

## Exploitation

Navigate directly to the hidden route:

```
http://localhost:3000/#/score-board
```

The page loads and the challenge is marked as solved.

## Why it works

Hiding a page by leaving out a link is **security through obscurity**. Everything in a client-side bundle, including the route list, belongs to the user. Anyone can read it.

## Remediation

- Don't rely on hidden URLs to protect anything. Pages that need protection must enforce authorisation **on the server**.
- If a feature must not be visible to normal users, leave it out of the production bundle entirely (for example with lazy-loaded modules behind a server-side auth check).

## References

- [CWE-656: Reliance on Security Through Obscurity](https://cwe.mitre.org/data/definitions/656.html)
