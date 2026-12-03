# Missing Encoding

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Improper Input Validation | ⭐ | A03 Injection (output encoding) | [CWE-116](https://cwe.mitre.org/data/definitions/116.html) | n/a (functional bug) |

> **TL;DR:** A Photo Wall image's file name contains `#`. The app puts the name into the URL unencoded, so the browser treats everything after `#` as a fragment and requests only half the file name. Replacing `#` with `%23` loads the image.

## My approach

On the **Photo Wall** page, the first post showed only its caption, with no picture. I inspected the element in DevTools and found the image path in its CSS:

```
background-image: url("assets/public/images/uploads/ᓚᘏᗢ-#zatschi-#whoneedsfourlegs-1572600969477.jpg");
```

The file name contains two `#` characters. I replaced each with its percent-encoded form, `%23`, and opened the corrected URL directly.

## Exploit

```
http://localhost:3000/assets/public/images/uploads/ᓚᘏᗢ-%23zatschi-%23whoneedsfourlegs-1572600969477.jpg
```

The browser encodes the Unicode cat characters `ᓚᘏᗢ` automatically (to `%E1%93%9A%E1%98%8F%E1%97%A2`). Only `#` must be encoded by hand, because the browser reads it as URL syntax, not as part of the name.

## Why the original URL fails

A URL is split into parts, and some characters act as separators:

```
http://localhost:3000/assets/public/images/uploads/ᓚᘏᗢ-#zatschi-#whoneedsfourlegs-...jpg
└──────────────────────── path (sent to server) ──────────┘└──── fragment (stays in browser) ────┘
```

`#` starts the **fragment**, and browsers never send the fragment to the server. So the server received a request for a file called just `ᓚᘏᗢ-`, which doesn't exist, and the image never loaded.

`%23` means "a literal `#` character, not a separator", so the whole name reaches the server.

## Root cause in the source

[`photo-wall.component.ts#L68`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/photo-wall/photo-wall.component.ts#L68)

```ts
this.slideshowDataSource.push({ url: memory.imagePath, caption: memory.caption })
```

[`photo-wall.component.html#L15-L16`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/frontend/src/app/photo-wall/photo-wall.component.html#L15-L16)

```html
[style.background-image]="'url(\'' + image.url + '\')'"
<img src="{{ image.url }}" ...>
```

The stored path goes straight into a URL with no encoding. The **user** did nothing wrong: `#` is a perfectly valid character in a file name. The **developers** made the mistake by inserting data into a URL context without encoding it for that context.

## Fix

Two complementary options:

1. **Encode on output (the direct fix).** Encode the file-name part when building the URL:
   ```diff
   - this.slideshowDataSource.push({ url: memory.imagePath, caption: memory.caption })
   + const dir = memory.imagePath.substring(0, memory.imagePath.lastIndexOf('/') + 1)
   + const name = memory.imagePath.substring(memory.imagePath.lastIndexOf('/') + 1)
   + this.slideshowDataSource.push({ url: dir + encodeURIComponent(name), caption: memory.caption })
   ```
   Only the file name gets encoded, not the whole path, otherwise the `/` separators would become `%2F` too.

2. **Don't trust user-chosen file names at all (more robust).** On upload, the server stores files under a generated name (e.g. a UUID plus a checked extension) and keeps the original name only as metadata. This also prevents path-traversal and file-overwrite problems with uploaded names.

## Why this matters beyond a broken picture

This is the same class of mistake as [DOM XSS](../xss/dom-xss.md): **data was placed into a context without encoding it for that context.**

| Writeup | Data | Context | Missing encoding | Result |
|---|---|---|---|---|
| Missing Encoding | file name | URL | percent-encoding (`#` → `%23`) | broken link |
| DOM XSS | search term | HTML | HTML encoding (`<` → `&lt;`) | script execution |

Each context has its own rules: HTML entities (`&quot;`), URL percent-encoding (`%23`), JavaScript string escaping, SQL parameters. Here the consequence was harmless, but the same oversight in an HTML context becomes XSS, and in a SQL context becomes SQL injection.
