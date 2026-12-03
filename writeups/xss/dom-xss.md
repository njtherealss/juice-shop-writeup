# DOM XSS

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| XSS | ⭐ | A03 Injection | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | 6.1 Medium · `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` |

> **TL;DR:** The search term goes from the URL straight into the page as trusted HTML, so a link like
> `/#/search?q=<iframe src="javascript:alert(`xss`)">` runs JavaScript in the victim's browser. The server never sees the payload.

## My approach

The search term from the URL is repeated on the results page, so I wanted to know whether it was inserted as text or as HTML. Before trying any script, I searched for a harmless tag:

```html
<h1>test</h1>
```

It rendered as a real heading, which confirmed **HTML injection**: my input was being parsed as markup. From there I moved to a payload that runs JavaScript, an `<iframe>` with a `javascript:` URL.

## Exploit

Payload, entered in the search bar:

```html
<iframe src="javascript:alert(`xss`)">
```

The same payload as a shareable link (this is what an attacker would send to a victim):

```
http://localhost:3000/#/search?q=%3Ciframe%20src%3D%22javascript:alert(%60xss%60)%22%3E
```

## Root cause in the source

Juice Shop is open source, so I traced the bug to the exact lines in v20.5.0.

[`search-result.component.ts#L139-L146`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/search-result/search-result.component.ts#L139-L146)

```ts
let queryParam: string = this.route.snapshot.queryParams.q          // source: the URL
...
this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam) // sanitiser switched off
```

[`search-result.component.html#L11`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/search-result/search-result.component.html#L11)

```html
<span id="searchValue" [innerHTML]="searchValue"></span>              <!-- sink: the DOM -->
```

Angular normally strips dangerous HTML from `[innerHTML]` bindings by itself. `bypassSecurityTrustHtml()` tells it to trust the string anyway, so attacker-controlled input from the URL is rendered as raw HTML.

## Fix

```diff
- this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)
+ this.searchValue = queryParam
```

```diff
- <span id="searchValue" [innerHTML]="searchValue"></span>
+ <span id="searchValue">{{ searchValue }}</span>
```

The search term only needs to be shown as text, so interpolation (`{{ }}`) is enough, and it always escapes HTML. Defence in depth: a Content Security Policy without `'unsafe-inline'` would block the `javascript:` URL even if a similar bug came back.

## Detection

This is where DOM XSS differs from reflected XSS. The payload is in the URL **fragment** (after `#`), and **browsers never send the fragment to the server**. So:

- Web server or proxy logs only show `GET /`. Log-based detection and WAF rules can't see this attack at all.
- What does work is client-side telemetry: a CSP with `report-to` would send a violation report every time the injected `javascript:` URL is blocked.
