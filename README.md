# OWASP Juice Shop – Attack, Root Cause, Fix

Writeups for [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a deliberately insecure web application.

Most Juice Shop writeups stop once the challenge is solved. These go further and follow each bug all the way. I work **black-box first** — recon and exploitation from the attacker's view (reading `main.js` routes, the Network tab, API responses, and error messages used as an oracle) — and then **confirm the root cause in the open-source code**. Each writeup covers:

1. **My approach / Exploit**: how I found and reproduced it, black-box, with a working PoC
2. **Root cause (confirmed in source)**: the exact vulnerable lines, linked to a pinned commit
3. **Fix**: a code diff showing how a developer should patch it
4. **Detection**: what a defender would (or wouldn't) see in logs and monitoring

Each finding is also rated with OWASP Top 10 (2021), CWE and CVSS 3.1.

> ⚠️ **Spoilers.** These writeups contain full solutions.
> All testing was done against my own local instance. Never use these techniques against systems you are not authorised to test.

## Setup

| | |
|---|---|
| Target | OWASP Juice Shop v20.5.0 (Docker, `localhost:3000`) |
| Attacker machine | Kali Linux |
| Tools | Browser DevTools (Network, Console, Debugger), curl |

## Progress: 34 / 118

| ⭐ | Challenge | OWASP Top 10 | CWE | CVSS | Writeup |
|---|---|---|---|---|---|
| 1 | Score Board | A05 Security Misconfiguration | 656 | Info | [→](writeups/miscellaneous/score-board.md) |
| 1 | DOM XSS | A03 Injection | 79 | 6.1 | [→](writeups/xss/dom-xss.md) |
| 1 | Privacy Policy | n/a (orientation) | n/a | n/a | [→](writeups/miscellaneous/privacy-policy.md) |
| 2 | Security Policy | n/a (good practice) | n/a | n/a | [→](writeups/miscellaneous/security-policy.md) |
| 1 | Bonus Payload | A03 Injection | 79 | 6.1 | [→](writeups/xss/bonus-payload.md) |
| 1 | Confidential Document | A01 Broken Access Control | 548, 552 | 5.3 | [→](writeups/sensitive-data-exposure/confidential-document.md) |
| 1 | Error Handling | A05 Security Misconfiguration | 209 | 5.3 | [→](writeups/security-misconfiguration/error-handling.md) |
| 1 | Exposed Metrics | A09 Logging and Monitoring Failures | 200 | 5.3 | [→](writeups/observability-failures/exposed-metrics.md) |
| 1 | Mass Dispel | n/a (UI feature) | n/a | n/a | [→](writeups/miscellaneous/mass-dispel.md) |
| 1 | Missing Encoding | A03 Injection (output encoding) | 116 | n/a | [→](writeups/improper-input-validation/missing-encoding.md) |
| 1 | Outdated Allowlist | A01 Broken Access Control | 601 | 4.3 | [→](writeups/unvalidated-redirects/outdated-allowlist.md) |
| 1 | Repetitive Registration | A04 Insecure Design | 602 | Low | [→](writeups/improper-input-validation/repetitive-registration.md) |
| 1 | Web3 Sandbox | A01 Broken Access Control | 489, 425 | 5.3 | [→](writeups/broken-access-control/web3-sandbox.md) |
| 1 | Zero Stars | A04 Insecure Design | 20, 602 | 4.3 | [→](writeups/improper-input-validation/zero-stars.md) |
| 2 | Exposed Credentials | A07 Identification and Authentication Failures | 798 | 6.5 | [→](writeups/sensitive-data-exposure/exposed-credentials.md) |
| 2 | Weird Crypto | A02 Cryptographic Failures | 327, 328, 916 | 7.5 | [→](writeups/cryptographic-failures/weird-crypto.md) |
| 2 | Login Admin | A03 Injection | 89 | 9.8 | [→](writeups/injection/login-admin.md) |
| 3 | Login Jim | A03 Injection | 89 | 9.8 | [→](writeups/injection/login-jim.md) |
| 3 | Login Bender | A03 Injection | 89 | 9.8 | [→](writeups/injection/login-bender.md) |
| 2 | Admin Section | A01 Broken Access Control | 284, 668 | 6.5 | [→](writeups/broken-access-control/admin-section.md) |
| 2 | Password Strength | A07 Identification and Authentication Failures | 307, 521 | 9.8 | [→](writeups/broken-authentication/password-strength.md) |
| 2 | View Basket | A01 Broken Access Control (IDOR) | 639 | 6.5 | [→](writeups/broken-access-control/view-basket.md) |
| 2 | Empty User Registration | A04 Insecure Design | 20 | 4.3 | [→](writeups/improper-input-validation/empty-user-registration.md) |
| 3 | Admin Registration | A01 Broken Access Control | 915, 269 | 9.8 | [→](writeups/improper-input-validation/admin-registration.md) |
| 2 | AI Debugging | A01 Broken Access Control | 602, 489 | 5.3 | [→](writeups/broken-access-control/ai-debugging.md) |
| 2 | Chatbot Prompt Injection | A03 Injection (LLM01) | 77 | 5.4 | [→](writeups/injection/chatbot-prompt-injection.md) |
| 2 | Five-Star Feedback | A01 Broken Access Control | 285 | 6.5 | [→](writeups/broken-access-control/five-star-feedback.md) |
| 3 | Forged Feedback | A01 Broken Access Control | 639, 915 | 5.3 | [→](writeups/broken-access-control/forged-feedback.md) |
| 2 | Login MC SafeSearch | A07 Identification and Authentication Failures | 521 | 6.5 | [→](writeups/sensitive-data-exposure/login-mc-safesearch.md) |
| 2 | Meta Geo Stalking | A07 Identification and Authentication Failures | 200, 640 | 7.1 | [→](writeups/sensitive-data-exposure/meta-geo-stalking.md) |
| 2 | Visual Geo Stalking | A07 Identification and Authentication Failures | 200, 640 | 7.1 | [→](writeups/sensitive-data-exposure/visual-geo-stalking.md) |
| 2 | Misplaced IaC Files | A05 Security Misconfiguration | 200, 538 | 5.3 | [→](writeups/security-misconfiguration/misplaced-iac-files.md) |
| 2 | NFT Takeover | A07 Identification and Authentication Failures | 312, 522 | 7.5 | [→](writeups/sensitive-data-exposure/nft-takeover.md) |
| 2 | Password Hash Leak | A07 Identification and Authentication Failures | 200, 916 | 7.5 | [→](writeups/sensitive-data-exposure/password-hash-leak.md) |

## OWASP Top 10 coverage

| Category | Challenges |
|---|---|
| A01 Broken Access Control | Confidential Document, Outdated Allowlist, Web3 Sandbox, Admin Section, View Basket, AI Debugging, Five-Star Feedback, Forged Feedback, Admin Registration |
| A02 Cryptographic Failures | Weird Crypto |
| A03 Injection | DOM XSS, Bonus Payload (same root cause), Missing Encoding, Login Admin / Login Jim / Login Bender (SQLi, same root cause), Chatbot Prompt Injection |
| A04 Insecure Design | Repetitive Registration, Zero Stars, Empty User Registration |
| A05 Security Misconfiguration | Score Board, Error Handling, Misplaced IaC Files |
| A06 Vulnerable and Outdated Components | |
| A07 Identification and Authentication Failures | Exposed Credentials, Password Strength, Login MC SafeSearch, Meta Geo Stalking, Visual Geo Stalking, NFT Takeover, Password Hash Leak |
| A08 Software and Data Integrity Failures | |
| A09 Security Logging and Monitoring Failures | Exposed Metrics |
| A10 Server-Side Request Forgery | |
