# OWASP Juice Shop – Writeups

My notes and solutions for [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/), a deliberately insecure web application used for web security training.
For each challenge I record what the vulnerability is, how I exploited it, why it works and how it should be fixed.

> ⚠️ **Spoilers.** These writeups contain full solutions. If you want to solve Juice Shop yourself, stop here.
> All testing was done against my own local instance. Never use these techniques against systems you are not authorised to test.

## Setup

| | |
|---|---|
| Target | OWASP Juice Shop v20.5.0, running locally on `http://localhost:3000` |
| Attacker machine | Kali Linux |
| Tools | Browser DevTools (more added as I use them) |

## Progress

**2 / 118 challenges solved**

| ⭐ | Challenge | Category | Writeup |
|---|---|---|---|
| 1 | Score Board | Miscellaneous | [score-board.md](writeups/miscellaneous/score-board.md) |
| 1 | DOM XSS | XSS | [dom-xss.md](writeups/xss/dom-xss.md) |

## Writeup format

Each writeup follows the same structure:

1. **Challenge**: the goal, as given by the Score Board
2. **Recon**: how I found the vulnerable spot
3. **Exploitation**: the exact steps and payloads
4. **Why it works**: the root cause
5. **Remediation**: how a developer should fix it
6. **References**: OWASP or CWE links

## Skills practised

- Client-side source review (JavaScript bundles, Angular routes)
- Cross-site scripting (XSS)
