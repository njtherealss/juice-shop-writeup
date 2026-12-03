# Misplaced IaC Files

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Security Misconfiguration | ⭐⭐ | A05 Security Misconfiguration | [CWE-200](https://cwe.mitre.org/data/definitions/200.html), [CWE-538](https://cwe.mitre.org/data/definitions/538.html) | 5.3 Medium · `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` |

> **TL;DR:** An `/infrastructure` directory containing Infrastructure-as-Code files (Dockerfile, docker-compose.yml, Terraform) is served publicly with a directory listing. Opening any of them (`.tf`, `Dockerfile`, `docker-compose.yml`) solves it.

## My approach

Same idea as [Confidential Document](../sensitive-data-exposure/confidential-document.md): a web-served folder that shouldn't be public. Since the challenge is about **infrastructure** files, I guessed the path. `http://localhost:3000/infrastructure/` opened straight to a directory listing, and I opened the `.yml` file.

## Exploit

```
http://localhost:3000/infrastructure/
```

The folder lists:

```
Dockerfile
docker-compose.yml
terraform/          (Terraform .tf files)
```

Opening any `.tf`, `Dockerfile`, or `docker-compose.yml` solves the challenge.

## Root cause in the source

The `infrastructure` folder is served with directory browsing and static file access:
[`server.ts#L271` / `#L286`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L271)

```ts
app.use('/infrastructure', serveIndexMiddleware, serveIndex('infrastructure', { ... filter: (f) => f !== 'README.md' }))
...
express.static('infrastructure')(req, res, next)
```

The IaC files were never meant to be part of the web deliverable, but the folder sits where the server can reach it, and nothing restricts access. Same class of bug as the public `/ftp` listing, just with deployment files instead of documents.

## Why shipping IaC files publicly is dangerous

Your instinct — "ports and network open up attack vectors" — is exactly right. IaC files are a **blueprint of the whole deployment**, and they hand an attacker reconnaissance for free:

- **Architecture & network:** `docker-compose.yml` lists every **service**, its **ports**, internal **hostnames**, volumes and how containers connect. That maps the internal network an attacker would otherwise have to probe blindly.
- **Versions & base images:** the `Dockerfile` reveals the base image and software versions, so an attacker can look up **known CVEs** for exactly what you run (ties into the Vulnerable Components challenges).
- **Secrets:** IaC files frequently contain, or reference, **credentials** — database passwords, API keys, cloud tokens, environment variables. This is one of the most common real-world leaks.
- **Cloud & infra detail:** Terraform (`.tf`) can expose cloud provider, regions, resource names, IAM roles, S3 buckets — a direct map of the cloud estate.

In short, it collapses the reconnaissance phase: the attacker reads how you're built instead of guessing.

## How a build pipeline should prevent this (answer to Q4)

The fix is in **how the application is packaged and deployed**, not in the running app:

1. **Only ship what the app serves.** The build should include the compiled frontend and backend, and nothing else. IaC lives in the repo and the CI/CD system, never in the web root.
2. **Use an allowlist, not an "everything" folder.** Serve a dedicated `public/` / `dist/` directory and nothing outside it, so stray files can't be reached even if they end up nearby.
3. **`.dockerignore` / `.gitignore` discipline.** Exclude `infrastructure/`, `*.tf`, `Dockerfile`, `docker-compose.yml`, `.env` from the image build context so they're never copied into the deliverable.
4. **Turn off directory listing** in production (as in [Confidential Document](../sensitive-data-exposure/confidential-document.md)).
5. **Keep secrets out of IaC entirely.** Use a secrets manager or injected environment variables, and scan the repo/build with a secret scanner in CI so leaks are caught before release.

The theme: **separate build artifacts from source and config.** The thing you deploy should contain only what needs to run.

## Detection

Requests for `/infrastructure/`, `.tf`, `Dockerfile`, `docker-compose.yml`, `.env` or similar on a production host are recon, not normal traffic — easy to alert on. Better, a release check (or the allowlist above) should ensure such files never make it into the deliverable in the first place.
