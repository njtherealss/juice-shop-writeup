# Outdated Allowlist

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Unvalidated Redirects | ⭐ | A01 Broken Access Control | [CWE-601](https://cwe.mitre.org/data/definitions/601.html) | 4.3 Medium · `AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N` |

> **TL;DR:** Juice Shop's `/redirect?to=` endpoint only allows destinations on an allowlist, but that list still contains crypto-currency donation addresses the shop stopped promoting long ago. Their links survive in the frontend bundle, so `/redirect?to=https://etherscan.io/address/0x0f93…` still works.

## My approach

The GitHub button in the shop's menu doesn't link to GitHub directly. It goes through Juice Shop first, using a URL of the form `/redirect?to=<destination>`. I searched `main.js` in the DevTools Debugger for `redirect?to` and found several redirect links, including some for crypto-currency addresses that aren't shown anywhere in the current UI. I opened the Ether one and was redirected to Etherscan.

## Exploit

```
http://localhost:3000/redirect?to=https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6
```

The Bitcoin (`blockchain.info`) and Dash (`explorer.dash.org`) entries work the same way.

## Root cause in the source

**1. The allowlist still contains retired destinations.**
[`lib/insecurity.ts#L122-L131`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/lib/insecurity.ts#L122-L131)

```ts
export const redirectAllowlist = new Set([
  'https://github.com/juice-shop/juice-shop',
  'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm',     // no longer promoted
  'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW',   // no longer promoted
  'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6', // no longer promoted
  ...
])
```

**2. The old links are still shipped to every browser.** The payment component still contains the code that built these links, even though the UI no longer shows them:
[`payment.component.ts#L280-L284`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/payment/payment.component.ts#L280-L284)

```ts
url: './redirect?to=https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6',
```

**3. The endpoint redirects to anything that passes the check.**
[`routes/redirect.ts#L12-L18`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/redirect.ts#L12-L18)

```ts
const toUrl: string = query.to as string
if (security.isRedirectAllowed(toUrl)) {
  ...
  res.redirect(toUrl)
```

## Why outdated entries are a risk

Every allowlist entry is a destination the company vouches for: a link starting with `localhost:3000/redirect?to=…` looks like it comes from the shop itself. When an entry is no longer maintained, nobody is checking what's at that address anymore:

- **Crypto addresses are especially risky.** If the private key of an old wallet is lost or leaked, or the wallet is handed over, users following an "official" link could send money that the company no longer controls.
- **Old domains can expire.** If an allowlisted domain lapses, an attacker can register it, and the shop's own redirect endpoint then forwards users to attacker-controlled content.
- **Dead code is attack surface.** Links removed from the UI but left in the bundle (and on the server's allowlist) are exactly what attackers look for when they read `main.js`.

## How attackers abuse redirect endpoints

The value of a redirect endpoint to an attacker is **borrowed trust**. A phishing email containing

```
https://shop.example.com/redirect?to=https://attacker.example/login
```

shows the real shop's domain at the start, so it passes a quick look by the victim, and often by email link scanners too. The victim clicks, the trusted site redirects them, and they land on a fake login page. That's why allowlists exist, and why they must be **exact and current**: any entry an attacker can control, or any check that's too loose, turns the shop into a phishing relay.

## Fix

1. **Remove retired entries** whenever a link is removed from the UI. Treat the allowlist like any other config that needs regular review.
2. **Remove dead code** from the frontend so retired links aren't shipped to browsers.
3. **Compare destinations exactly.** Parse the URL and compare the full value, or at least scheme and host, against the list, instead of loose string checks.
4. Even better, **avoid raw URLs in the parameter**: use IDs (`/redirect?to=github`) that the server maps to destinations, so users can't supply a URL at all.

## Detection

Log every `/redirect` request with its `to` value. Destinations that the current UI never generates (like these retired addresses), or that fail the allowlist and return `406`, are signs of someone probing the redirect.
