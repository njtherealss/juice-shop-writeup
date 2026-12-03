# Error Handling

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Security Misconfiguration | ⭐ | A05 Security Misconfiguration | [CWE-209](https://cwe.mitre.org/data/definitions/209.html) | 5.3 Medium · `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |

> **TL;DR:** Requesting a non-Markdown file from `/ftp/` returns `403 Forbidden` with the raw internal error, including the file-type rule the server enforces. The app shows developers' error output to end users.

## My approach

While exploring the `/ftp/` folder (see [Confidential Document](../sensitive-data-exposure/confidential-document.md)), I tried to open a file that wasn't a `.md` file. The server refused with **403** and the error page said only `.md` and `.pdf` files are allowed. That message tells an attacker exactly what the filter checks, which suggests a new attack vector: find a way around the extension check.

## Exploit

Request any file in `/ftp/` that doesn't end in `.md` or `.pdf`:

```bash
curl -i http://localhost:3000/ftp/<any-non-md-file>
```

```
HTTP/1.1 403 Forbidden
...
Error: Only .md and .pdf files are allowed!
```

## Root cause in the source

The file server's rule throws an error with a detailed message:
[`routes/fileServer.ts#L33-L36`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/fileServer.ts#L33-L36)

```ts
} else {
  res.status(403)
  next(new Error('Only .md and .pdf files are allowed!'))
}
```

And the last middleware in the app is the `errorhandler` package, which renders the full error to whoever caused it:
[`server.ts#L718-L720`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L718-L720)

```ts
/* Error Handling */
app.use(verify.errorHandlingChallenge())
app.use(errorhandler())
```

`errorhandler` is meant **for development only**. Its own documentation says not to use it in production, because it sends the error message and stack trace to the client.

## What an attacker learns

- **The validation rule.** "Only .md and .pdf files are allowed" tells them the check is based on the file **extension**, which is a common target for bypass tricks. Juice Shop has later challenges built on exactly that.
- **Internal details.** Stack traces reveal server file paths, the framework (Node.js/Express), and code structure. All of that helps plan further attacks.

## Fix

```diff
- app.use(errorhandler())
+ app.use((err, req, res, next) => {
+   const id = crypto.randomUUID()
+   logger.error({ id, err })                          // full details go to server logs only
+   res.status(res.statusCode >= 400 ? res.statusCode : 500)
+      .json({ error: 'Something went wrong', id })    // generic message for the user
+ })
```

Errors themselves can be visible. Users need to know a request failed, and a status code like 403 is fine. What must not be visible is the **detail**. The user gets a generic message and a reference ID; developers find the full error in the logs using that ID.

## Detection

Repeated 4xx/5xx responses from one client, especially across many file names or parameters, mean someone is probing the app's validation rules. Generic error pages don't stop the probing, but they stop it from being informative.
