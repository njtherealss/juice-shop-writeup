# Admin Section

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Broken Access Control | ⭐⭐ | A01 Broken Access Control | [CWE-284](https://cwe.mitre.org/data/definitions/284.html), [CWE-668](https://cwe.mitre.org/data/definitions/668.html) | 6.5 Medium · `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |

> **TL;DR:** The admin panel lives at the unlinked route `/#/administration`. It's guarded only in the frontend by a check that the logged-in user's role is `admin`. After becoming admin via [Login Admin](../injection/login-admin.md), the route opens and shows all registered users and all product reviews.

## My approach

I searched `main.js` for the route (the same technique as [Score Board](../miscellaneous/score-board.md) and [Web3 Sandbox](web3-sandbox.md)) and found `administration`. Opening `/#/administration` as a **normal** user gives a **403** and redirects away. After logging in as the admin (from the [Login Admin](../injection/login-admin.md) SQL injection), the same route loaded the admin panel, showing the list of registered users and all customer reviews.

## Exploit

```
http://localhost:3000/#/administration
```

as a user whose account has the **admin** role.

## Root cause in the source

The route is protected by a **frontend guard**:
[`app.routing.ts#L79-L83`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/app.routing.ts#L79-L83)

```ts
{
  path: 'administration',
  component: AdministrationComponent,
  canActivate: [AdminGuard]
},
```

[`app.guard.ts#L52-L58`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/app.guard.ts#L52-L58)

```ts
canActivate () {
  const payload = this.loginGuard.tokenDecode()
  if (payload?.data && payload.data.role === roles.admin) {
    return true          // show the page
  } else {
    this.loginGuard.forbidRoute()
    return false         // 403 + redirect
  }
}
```

This is **better** than Web3 Sandbox (which had no guard at all), but it's still only a frontend control. It decides whether Angular *renders* the page; it does nothing to protect the data.

## Admin Section vs. Web3 Sandbox

Both are Broken Access Control found by reading the bundle, but the "protection" differs:

| | Web3 Sandbox | Admin Section |
|---|---|---|
| Access control | **none** (just unlinked) | a frontend `AdminGuard` checking the JWT role |
| Hidden by | obscurity only | obscurity + a client-side role check |
| Bypass | open the route | become admin, or call the data APIs directly |

So Web3 Sandbox is pure security-through-obscurity, while Admin Section *looks* protected but relies on a check that runs in the attacker's own browser.

## Why a frontend guard is not real security

The guard runs **in the browser, which the user fully controls**. Two consequences:

1. **The guard only hides the UI, not the data.** The admin page is just HTML. The actual sensitive data (the user list) comes from an **API call**, `GET /api/Users`. If that endpoint isn't restricted to admins on the **server**, an attacker can skip the page entirely and call the API directly:
   ```bash
   curl -s http://localhost:3000/api/Users -H "Authorization: Bearer <any-valid-token>"
   ```
   The `canActivate` guard never runs for a direct request, so it can't stop this. (In Juice Shop, `/api/Users` is behind `isAuthorized()` but not an admin-only check, which is the root of related user-data challenges.)

2. **The browser can be told to skip the guard.** The check reads the role from the JWT the client holds. An attacker can edit the frontend code, or forge/alter the token (the subject of later JWT challenges), to make `canActivate` return `true`.

**The rule:** client-side guards are for **user experience** (don't show a page the user can't use). **Authorisation must be enforced on the server, on every endpoint**, by checking the caller's role before returning data or performing an action. This is the same lesson as [Repetitive Registration](../improper-input-validation/repetitive-registration.md) and [Zero Stars](../improper-input-validation/zero-stars.md): the frontend is never the security boundary.

## Fix

1. **Authorise every admin API on the server.** Protect `/api/Users` and the other admin endpoints with an admin-role middleware, so a direct API call from a non-admin is rejected regardless of the UI.
   ```diff
   - app.get('/api/Users', security.isAuthorized())
   + app.get('/api/Users', security.isAuthorized(), security.hasRole('admin'))
   ```
2. **Keep the frontend guard** as well, for UX, but treat it as cosmetic.
3. Ideally don't ship the admin UI in the public bundle at all (as with Web3 Sandbox).

## Detection

A non-admin requesting `/#/administration` (403s), or calling admin APIs like `/api/Users`, is reconnaissance or privilege-escalation testing. Log authorisation failures per account and alert when one account produces many.
