# Confidential Document

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Sensitive Data Exposure | ⭐ | A01 Broken Access Control | [CWE-548](https://cwe.mitre.org/data/definitions/548.html), [CWE-552](https://cwe.mitre.org/data/definitions/552.html) | 5.3 Medium · `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |

> **TL;DR:** The About Us page links to a file in `/ftp/`. Opening `/ftp/` itself shows a **directory listing** of every file in that folder, including an internal document about planned company acquisitions.

## My approach

On the **About Us** page I noticed the Terms of Use link points to a file under `/ftp/`. I removed the file name from the URL to see what else was in that folder, and the server listed several files and folders that clearly weren't meant for the public. I went through them, and `acquisitions.md` stood out. Unannounced acquisitions are typical insider information. Opening it confirmed that the document itself says it is confidential.

## Exploit

```
http://localhost:3000/ftp/legal.md          ← linked from About Us
http://localhost:3000/ftp/                  ← directory listing
http://localhost:3000/ftp/acquisitions.md   ← confidential document
```

Or with `curl`:

```bash
curl -s http://localhost:3000/ftp/acquisitions.md
```

## Root cause in the source

**1. Directory listing is switched on for the folder.**
[`server.ts#L291-L293`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L291-L293)

```ts
/* /ftp directory browsing and file download */
app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
app.use('/ftp(?!/quarantine)/:file', servePublicFiles())
```

`serve-index` generates an HTML page listing every file in the folder. Anyone can see that `acquisitions.md` exists, even though nothing links to it.

**2. Access is decided by file type, not by who's asking.**
[`routes/fileServer.ts#L25-L32`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/fileServer.ts#L25-L32)

```ts
if (file && (endsWithAllowlistedFileType(file) || ...)) {
  ...
  res.sendFile(path.resolve('ftp/', file))
```

The only check is "does it end in `.md` or `.pdf`". There's no login and no role check, so every Markdown file in the folder is public.

**3. Bonus: the folder is advertised.**
[`server.ts#L229`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L229)

```ts
app.use(robots({ UserAgent: '*', Disallow: '/ftp' }))
```

`robots.txt` asks search engines not to index `/ftp`. That also tells every attacker who reads `robots.txt` that the folder exists. `robots.txt` is not an access control.

## Fix

```diff
- app.use('/ftp', serveIndexMiddleware, serveIndex('ftp', { icons: true }))
- app.use('/ftp(?!/quarantine)/:file', servePublicFiles())
+ app.use('/legal', express.static('public/legal'))   // only files that are meant to be public
```

1. **Turn off directory listing** in production.
2. **Separate public and internal files.** Internal documents don't belong in any folder the web server serves. If they must be downloadable, put them behind authentication and an authorisation check.
3. Don't rely on `robots.txt` to hide anything.

## Detection

Requests to `/ftp/` itself (the listing), followed by downloads of files no page links to, are a clear recon pattern. Alert on access to known sensitive file names, and review the web server's access log for directory-listing hits.

## A note on the name "ftp"

The folder is only *named* `ftp`. Everything here is served over **HTTP** by the web server; the FTP protocol isn't involved. The vulnerability is the public directory listing plus internal files in a web-served folder, not FTP. (FTP does have its own real weakness: it sends files and passwords unencrypted. That's a separate issue.)
