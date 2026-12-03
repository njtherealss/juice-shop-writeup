# Exposed Metrics

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Observability Failures | ⭐ | A09 Security Logging and Monitoring Failures | [CWE-200](https://cwe.mitre.org/data/definitions/200.html) | 5.3 Medium · `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |

> **TL;DR:** Juice Shop exposes its Prometheus metrics at `/metrics` with no authentication. Anyone can read business data (registered users, total wallet balance, orders) and internal details (app version, runtime stats).

## My approach

The challenge text links to **Prometheus**. I looked up which endpoint Prometheus usually collects data from, which is `/metrics`, and opened it on Juice Shop. It loaded without logging in. Among the metrics I found the combined virtual money of all users, the number of registered users, and a "cheat score" estimating how many challenges were solved by cheating. Information like the money totals should only be available to the people running the shop.

## Background: how Prometheus collects data

Prometheus uses a **pull** model. The application doesn't send its data anywhere. Instead it publishes its current numbers on an HTTP endpoint, and the Prometheus server visits that endpoint every few seconds and saves what it finds. That periodic fetching is called **scraping**.

By convention the endpoint is `/metrics`, and it returns plain text like this (example output):

```
# HELP juiceshop_users_registered Number of registered users grouped by customer type.
juiceshop_users_registered{type="standard",app="juiceshop"} 18
```

The risk comes from the pull model: the endpoint has to be reachable by Prometheus, so if nobody restricts *who* can reach it, everyone can.

## Exploit

```bash
curl -s http://localhost:3000/metrics | grep -E '^juiceshop_' | head
```

## What's exposed

Custom business metrics defined in [`routes/metrics.ts#L102-L158`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/metrics.ts#L102-L158), including:

| Metric | Why it matters |
|---|---|
| `juiceshop_users_registered`, `_total` | user base size: business-sensitive, and useful for estimating how much an account-enumeration attack could yield |
| `juiceshop_wallet_balance_total` | total customer money held in the shop: financially sensitive |
| `juiceshop_orders_placed_total` | sales volume: competitors would love this |
| `juiceshop_version_info` | exact version, so an attacker can look up known vulnerabilities |
| `juiceshop_cheat_score` | internal anti-cheat logic |

On top of those are the default Node.js `process_*` and `nodejs_*` metrics (memory, CPU, event loop, Node version).

## Root cause in the source

[`server.ts#L769`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L769)

```ts
app.get('/metrics', utils.asyncHandler(metrics.serveMetrics()))
```

The route is registered on the public app with no authentication middleware and no network restriction.

A nice detail in [`routes/metrics.ts#L86-L90`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/metrics.ts#L86-L90): the challenge only counts as solved if the request **doesn't** come from a known monitoring tool's User-Agent. Juice Shop distinguishes "Prometheus scraping, as intended" from "a human snooping".

## Fix

The data is meant for a **machine**, the Prometheus server, not for people. So the fix isn't "admins only" in the app's user-role sense, but "only the monitoring server". Pick one or combine them:

1. **Network restriction (most common):** serve metrics on a separate internal port, or block `/metrics` at the reverse proxy so only the Prometheus server's IP can reach it.
2. **Authentication:** Prometheus supports basic auth and bearer tokens for scraping.
   ```diff
   - app.get('/metrics', metrics.serveMetrics())
   + app.get('/metrics', requireMetricsToken, metrics.serveMetrics())
   ```
3. **Data minimisation:** ask whether the business metrics (money, users) need to be in an operational monitoring endpoint at all.

## Detection

Prometheus scrapes on a fixed schedule from a known IP with a known User-Agent. Any `/metrics` request that doesn't match that pattern (different IP, browser User-Agent, irregular timing) is someone doing recon.
