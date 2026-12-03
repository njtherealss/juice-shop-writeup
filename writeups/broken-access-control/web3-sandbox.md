# Web3 Sandbox

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Broken Access Control | ⭐ | A01 Broken Access Control (+ A05 Security Misconfiguration) | [CWE-489](https://cwe.mitre.org/data/definitions/489.html), [CWE-425](https://cwe.mitre.org/data/definitions/425.html) | 5.3 Medium · `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N` |

> **TL;DR:** A developer tool for writing, compiling and deploying smart contracts was shipped to production. It has no link and no access control, and its route is visible in the frontend bundle: `/#/web3-sandbox`.

## My approach

I used the same technique as for the [Score Board](../miscellaneous/score-board.md): searching the frontend bundle. Searching `main.js` for `sandbox` led me to a lazy-loaded file called `web3-sandbox.module-<hash>.js`. My first attempt was opening that file name as a route (`/#/web3-sandbox.module-….js`), which did nothing, because it's a JavaScript **chunk**, not a page. The route name is the first part of the file name, and `/#/web3-sandbox` opened the sandbox, where I could write and compile a smart contract.

## Exploit

```
http://localhost:3000/#/web3-sandbox
```

The page provides a Solidity code editor, a compiler with selectable versions, a **Connect MetaMask** button and controls to **deploy** the compiled contract and call its functions.

## Recon technique: lazy-loaded chunks

Large Angular apps split rarely used pages into separate files that are downloaded only when the page is opened (**lazy loading**). The main bundle still has to know about them, so it contains both the route and the chunk's file name:

[`app.routing.ts#L57-L60`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/app.routing.ts#L57-L60) and [`#L244-L247`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/app.routing.ts#L244-L247)

```ts
const loadWeb3SandboxModule = async () => {
  const module = await import('./web3-sandbox/web3-sandbox.module')
  return module.Web3SandboxModule
}
...
{
  path: 'web3-sandbox',
  loadChildren: async () => await loadWeb3SandboxModule()
},
```

Chunk names in the bundle are therefore a list of every lazy-loaded page, linked or not. Following the chunk name led me to the route.

## Root cause

Two mistakes combine:

1. **Debug/development code in production (CWE-489).** A tool meant for developers testing smart contracts was included in the production build instead of being limited to a development build.
2. **No access control on the route (CWE-425, "forced browsing").** The route has no `canActivate` guard. Hiding it by not linking it is the only protection, and that's security through obscurity again.

## Why a reachable developer tool is a problem

Even though this sandbox only runs in the user's browser, a production-exposed developer tool causes real risk:

- **Attack surface:** every extra page is code that can contain bugs (XSS, injection, logic flaws). A tool nobody maintains for production is unlikely to get security reviews, so it's a likely place for bugs.
- **Abuse of the company's brand and trust:** the sandbox runs on the shop's own domain. An attacker can send victims a link to `shop.example.com/#/web3-sandbox` with instructions to "connect your wallet and deploy this contract", and the trusted domain makes a crypto scam look official.
- **Information disclosure:** developer tools reveal internals: which libraries and compiler versions are used, which blockchain network the company works with, sometimes test keys or contract addresses.
- **Server-side cost:** in other apps, developer tools often call backend APIs (deploy, test, admin functions) that were never meant for the public. Then the exposure becomes a direct path to privileged functionality.

## Comparison with the Score Board

| | Score Board | Web3 Sandbox |
|---|---|---|
| How it's hidden | not linked anywhere | not linked anywhere |
| How I found it | route in `main.js` | lazy-loaded chunk name in `main.js` → route |
| Access control | none | none |
| What it gives you | **information**: a read-only list of challenges | **functionality**: a working tool to compile and deploy code |
| Intended in production? | yes, it's part of the training app | no, "accidentally deployed" |

Both use the same weakness (security through obscurity on a frontend route). The difference is impact: the Score Board only **shows** something, while the sandbox lets you **do** something the company never meant to offer. Exposed functionality is generally more serious than exposed information.

## Fix

1. **Leave developer tools out of production builds.** In Angular, register the route only in development builds (via `environment.production` or a separate dev-only routing module), so the code and the chunk aren't shipped at all.
   ```diff
   - { path: 'web3-sandbox', loadChildren: ... },
   + ...(environment.production ? [] : [{ path: 'web3-sandbox', loadChildren: ... }]),
   ```
2. If the tool must exist in production, protect it with a **route guard** for UX and, more importantly, **server-side authorisation** on every API it uses.
3. Review the build output before releases: list the generated chunks and check that every one of them is meant to be public.

## Detection

The Juice Shop marks this challenge solved when the sandbox page loads a specific image ([`web3-sandbox.component.html#L127`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/web3-sandbox/web3-sandbox.component.html#L127): `11px.png`). That's the same "invisible image" technique as the [Privacy Policy](../miscellaneous/privacy-policy.md) tracking pixel. Production monitoring can use the same idea: requests for assets that only an internal tool loads are a clear sign that someone found it.
