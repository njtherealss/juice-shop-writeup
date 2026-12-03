# Score Board

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Miscellaneous | ⭐ | A05 Security Misconfiguration | [CWE-656](https://cwe.mitre.org/data/definitions/656.html) | Informational |

> **TL;DR:** The "hidden" page is listed in the routing table inside the JavaScript bundle every visitor downloads. Going to `/#/score-board` opens it.

## My approach

The Score Board isn't linked anywhere in the UI. Since Juice Shop is an Angular single-page app, I figured all its client-side routes must be defined in the JavaScript the browser downloads. I opened `main.js` in DevTools, searched it for the routing table and found a `score-board` route that nothing links to.

## Exploit

```
http://localhost:3000/#/score-board
```

To find the route without guessing, search the bundle:

```bash
curl -s http://localhost:3000/main.js | grep -oE 'path:`[^`]*`' | sort -u
```

## Root cause in the source

[`app.routing.ts#L186-L189`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/app.routing.ts#L186-L189)

```ts
{
  path: 'score-board',
  component: ScoreBoardComponent
},
```

There's no `canActivate` guard and no link in the UI. The page is "protected" only by nobody knowing the URL. Any route compiled into a single-page app is public information.

## Fix

Here the Score Board is meant to be found, so this is a training challenge, not a real bug. The lesson carries over to real apps, though: admin or debug pages hidden only by an unlinked URL. The fix there is:

```diff
  {
    path: 'admin-panel',
    component: AdminPanelComponent,
+   canActivate: [AdminGuard]
  },
```

The guard only improves the user experience. The real protection is that **every API the page calls checks authorisation on the server**, because a client-side guard can be bypassed just like a hidden link.

## Detection

Requests for unlinked routes are a classic reconnaissance signal. In real apps, the matching API calls (`/rest/admin/...`) from non-admin sessions are worth alerting on.
