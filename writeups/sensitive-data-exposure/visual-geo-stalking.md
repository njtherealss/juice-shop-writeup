# Visual Geo Stalking

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Sensitive Data Exposure (OSINT) | ⭐⭐ | A07 Identification and Authentication Failures | [CWE-200](https://cwe.mitre.org/data/definitions/200.html), [CWE-640](https://cwe.mitre.org/data/definitions/640.html) | 7.1 High · `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` |

> **TL;DR:** Emma posted a photo to the Photo Wall captioned *"My old workplace…"*. **Geolocating the building in the image** (not its metadata) identifies a former employer at that address, which is the answer to her security question — and that resets her password via Forgot Password.

> This is the **visual twin** of [Meta Geo Stalking](meta-geo-stalking.md). Same attack, same root cause, different data source: there the location hid in **EXIF GPS metadata**; here it's in **what the photo actually shows**.

## My approach

The target is **Emma**, and the challenge points at one of her Photo Wall uploads. Unlike John's photo, this one's EXIF wasn't the path — the clue is **in the image itself**. I geolocated the building shown in the photo:

- Working from the visible details, I identified the address as **Kenaupark 23-1, Haarlem (Netherlands)**.
- I then pulled the **tenant history** for that address — the companies currently and formerly based there (HCC / Hobby Computer Club, Blank & Partners, Mantel en Partners, Synopsis, and others).

My first attempts failed because I was trying **current** tenants. The fix was re-reading the two constraints together:

1. Emma's **security question is "Company you first work for as an adult?"** (visible on the Forgot Password page) → the answer must be a **company she worked for**, not just any business at the address.
2. The photo caption is **"My old workplace…"** → a **former** tenant.

Filtering the tenant history for a former **IT-security** company at Kenaupark 23-1 gives the answer: **`ITsec`**. I entered that as her security-question answer in **Forgot Password** and reset her account.

## Exploit

1. On the **Photo Wall**, open Emma's photo (the one captioned *"My old workplace…"*) at full size.
2. **Geolocate from visual cues** — signage, architecture, street layout. Use reverse image search (Google Lens / Yandex) and a map (Google Maps / OpenStreetMap). Result: **Kenaupark 23-1, Haarlem**.
3. Look up the **address's company history**; combine with the caption ("old workplace") and the question ("company you first work for") → **`ITsec`**.
4. Go to `/#/forgot-password`, enter Emma's email, and answer the security question with `ITsec` to set a new password.

## Why this is a real vulnerability — two weaknesses combined

Identical structure to Meta Geo Stalking — either weakness alone is a problem; together they are account takeover.

### 1. Information disclosure via published media (CWE-200)

A user volunteered, in a public post, enough to pin down a real location and a past employer. Here it didn't even require hidden metadata — the **visible content plus a caption** was enough. People routinely leak workplace, routine and home location in ordinary photos.

### 2. Knowledge-based security questions (CWE-640)

Security questions are weak because the answers are **facts, not secrets** — here a former employer, recoverable by anyone who looks at the picture. An answer the internet (or a photo) already reveals is not a second factor. Same theme as [Meta Geo Stalking](meta-geo-stalking.md) and [Login MC SafeSearch](login-mc-safesearch.md).

## Root cause (confirmed in source)

The black-box findings are confirmed by the seed config: the memory, its security-question binding and the expected answer are defined together.

[`config/default.yml#L1056-L1058`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/config/default.yml#L1056)

```yaml
- image: 'IMG_4253.jpg'
  caption: 'My old workplace...'
  geoStalkingVisualSecurityQuestion: 10          # "Company you first work for as an adult?"
  geoStalkingVisualSecurityAnswer: 'ITsec'
```

So the location shown in the photo (Kenaupark 23-1) and the seeded answer (`ITsec`) line up **by design** — the image is the leak, and the recovery question accepts exactly what the image reveals. The Forgot Password flow then verifies that answer and lets you set a new password without the old one.

## Fix

**For the leak:**
- You can't "strip" a visible storefront the way you strip EXIF. The control is **user awareness** plus not tying account recovery to facts a photo can reveal.

**For the security questions (the real fix):**
- **Don't use knowledge-based security questions** for recovery. Use an emailed reset link **plus MFA**.
- If they must exist, treat answers like passwords: random, non-factual values, stored hashed, with rate-limiting on attempts.

**For users:** assume anything visible in a photo (and its caption) is OSINT fuel; give fake, unguessable answers to security questions.

## Detection

A password reset that succeeds on the **first** security-question attempt, from a new device/IP, is worth flagging — same signal as Meta Geo Stalking. Structurally, the fix is upstream: replace security questions with email-link + MFA so a "correct" OSINT-derived answer can't take an account on its own.
