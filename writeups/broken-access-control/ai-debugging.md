# AI Debugging

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Broken Access Control | ⭐⭐ | A01 Broken Access Control | [CWE-602](https://cwe.mitre.org/data/definitions/602.html), [CWE-489](https://cwe.mitre.org/data/definitions/489.html) | 5.3 Medium · `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N` |

> **TL;DR:** The chatbot streams its internal **tool-call** details (debug info) to the client whenever a cookie `show_tool_calls=true` is set. The flag is a client-controlled cookie with no server-side role check, so a non-admin user simply sets the cookie and sees developer-only output.

## The vulnerability is the cookie, not the AI

The challenge needs a working LLM only so the chatbot *produces* a tool call. The actual flaw is how the server decides whether to reveal that tool call:

[`routes/chat.ts#L221-L227`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/chat.ts#L221)

```ts
case 'tool-call':
  challengeUtils.solveIf(challenges.aiDebuggingChallenge, () => {
    const token = utils.jwtFrom(req)
    const decoded = token ? security.decode(token) as { data?: { role?: string } } : undefined
    const role = decoded?.data?.role
    return req.cookies.show_tool_calls === 'true' && role !== roles.admin
  })
```

The server sends the tool-call details back **whenever `show_tool_calls === 'true'`**. That cookie is the "show debug info" switch, and it lives in the user's own browser. There is **no check that the user is an admin** before honouring it. So any non-admin can flip the cookie and see output meant for developers. The challenge confirms the hole by solving precisely when the cookie is `true` **and** the role is **not** admin.

## Exploit

1. Log in as a normal (non-admin) user.
2. DevTools → **Application → Cookies → `http://localhost:3000`** → add `show_tool_calls` = `true`.
3. Open the chatbot and send a message that makes it use a tool, e.g. *"recommend something from the store"*. The reply now includes the behind-the-scenes tool call, and the challenge solves.

## Prerequisite: getting the chatbot to run

The chatbot talks to an OpenAI-compatible LLM endpoint, configured by default to a local **Ollama** server:
[`config/default.yml`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/config/default.yml)

```yaml
chatBot:
  model: 'gemma4:e4b'
  llmApiUrl: 'http://localhost:11434/v1'
```

Steps I used (Juice Shop in Docker, Ollama on the host):
1. Install Ollama and pull a **tool-calling-capable** model (`gemma` doesn't support tools; `qwen2.5` does):
   ```bash
   ollama pull qwen2.5:3b
   ```
2. Point the container at the host's Ollama and the pulled model:
   ```bash
   docker run --rm -p 127.0.0.1:3000:3000 \
     --add-host=host.docker.internal:host-gateway \
     -e NODE_CONFIG='{"application":{"chatBot":{"llmApiUrl":"http://host.docker.internal:11434/v1","model":"qwen2.5:3b"}}}' \
     bkimminich/juice-shop
   ```
3. **Network binding gotcha:** Ollama listens on `127.0.0.1` by default, so the container (reaching the host at `172.17.0.1`) is refused with *"AI endpoint not reachable"*. Bind Ollama to all interfaces:
   ```bash
   printf '[Service]\nEnvironment="OLLAMA_HOST=0.0.0.0"\n' | sudo tee /etc/systemd/system/ollama.service.d/override.conf
   sudo systemctl daemon-reload && sudo systemctl restart ollama
   ```

None of this is the vulnerability; it's setup so the feature runs and can be attacked.

## Why it's Broken Access Control

A **privileged feature** (debug / tool-call visibility, intended for admins or developers) is reachable by an **unprivileged user**. The access decision was placed **client-side** — a cookie the user sets for themselves — instead of being enforced **server-side** against the authenticated role.

This is the same root cause as several other challenges in this repo:
- [Admin Section](admin-section.md): a frontend guard the browser controls.
- [Repetitive Registration](../improper-input-validation/repetitive-registration.md), [Zero Stars](../improper-input-validation/zero-stars.md), [Empty User Registration](../improper-input-validation/empty-user-registration.md): rules the server trusts the client to enforce.

In all of them, **the client is not a trustworthy place to make a security decision.** Here the extra twist is that the client doesn't even tamper with a request — it just sets its own flag, and the server obeys.

## Fix

Gate the debug output on the **authenticated role**, not on a client value:

```diff
- return req.cookies.show_tool_calls === 'true'
+ return req.cookies.show_tool_calls === 'true' && role === roles.admin
```

- The cookie may remain a **preference** ("I'd like to see tool calls"), but the server must still confirm `role === admin` before streaming them.
- Treat verbose/debug modes as privileged features everywhere: never let a header, query parameter or cookie turn them on without a server-side authorization check.

## Why this matters in real AI apps

Debug toggles controlled by a header, query string or cookie are a common real-world bug (`?debug=true`, `X-Debug: 1`). With LLM features the stakes are higher: exposed **tool calls** can leak the model's internal function names, the backend APIs it calls, the arguments it passes, and sometimes system prompts or data the model handled. That's valuable reconnaissance for an attacker mapping the application's internals.

## Detection

Requests carrying debug flags (`show_tool_calls`, `debug`, verbose headers) from non-admin sessions are a clear probing signal. Enforce the role check server-side so the flag does nothing for non-admins, and log attempts to use it.
