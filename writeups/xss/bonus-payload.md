# Bonus Payload

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| XSS | ⭐ | A03 Injection | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | 6.1 Medium · `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` |

> **TL;DR:** The same DOM XSS sink as in [DOM XSS](dom-xss.md), but this time the payload embeds an attacker-chosen third-party page (a SoundCloud player that auto-plays) instead of showing an `alert()`.

## My approach

I'd already solved [DOM XSS](dom-xss.md), so I knew the search bar renders its input as HTML. I pasted the bonus payload into the search bar and the page started playing a song from SoundCloud. Because it was the same entry point and the same behaviour, I recognised it as the same bug.

## Exploit

Entered in the search bar:

```html
<iframe width="100%" height="166" scrolling="no" frameborder="no" allow="autoplay" src="https://w.soundcloud.com/player/?url=https%3A//api.soundcloud.com/tracks/771984076&color=%23ff5500&auto_play=true&hide_related=false&show_comments=true&show_user=true&show_reposts=false&show_teaser=true"></iframe>
```

## Why one bug solves two challenges

There's only one vulnerability: user input from the URL goes through `bypassSecurityTrustHtml()` into `[innerHTML]` (full analysis in [DOM XSS](dom-xss.md#root-cause-in-the-source)). The source code even tags that single line with both challenge names:

[`search-result.component.ts#L146`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/search-result/search-result.component.ts#L146)

```ts
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // vuln-line localXssChallenge xssBonusChallenge
```

Juice Shop then tells the two challenges apart purely **by the payload**. The search term is sent to the server over a WebSocket and compared against two expected strings:

[`registerWebsocketEvents.ts#L39-L42`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/lib/startup/registerWebsocketEvents.ts#L39-L42)

```ts
socket.on('verifyLocalXssChallenge', (data: any) => {
  challengeUtils.solveIf(challenges.localXssChallenge, () => data?.includes('<iframe src="javascript:alert(`xss`)">'))
  challengeUtils.solveIf(challenges.xssBonusChallenge, () => data?.includes(config.get('challenges.xssBonusPayload')))
})
```

So there's one injection point and two different payloads, and the challenge only cares which payload you used. In a real pentest report this would be **one finding**, not two. A single fix (below) closes both.

## Why this is worse than `alert()`

`alert()` only *proves* that code runs. This payload shows the attacker can make the page **load any external content they choose**. With script execution on the site's origin, a real attacker could:

- **Steal the session.** Juice Shop keeps the user's JWT in a cookie and `localStorage`, both readable by JavaScript, so a payload can send it to the attacker and they can take over the account.
- **Harvest credentials.** Inject a fake "your session expired, log in again" form on the real domain, then send the typed password to the attacker.
- **Act as the user.** Change their email, address or password, or place orders, all through the site's own API.
- **Redirect or deface.** Send victims to a phishing site, or embed attacker content as this payload does.

## Fix

The same patch as [DOM XSS](dom-xss.md#fix): render the search term as text (`{{ searchValue }}`) instead of trusted HTML. A Content Security Policy with a `frame-src` allowlist would also have blocked the external SoundCloud iframe.

## Detection

Unlike the `javascript:` payload, this one makes the victim's browser request a **third-party domain** (`w.soundcloud.com`). Server logs still won't see the fragment, but a CSP `report-to` endpoint would report the blocked frame, and network monitoring or a proxy would show an unexpected outbound request.
