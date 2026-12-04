# Meta Geo Stalking

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Sensitive Data Exposure (OSINT) | ⭐⭐ | A07 Identification and Authentication Failures | [CWE-200](https://cwe.mitre.org/data/definitions/200.html), [CWE-640](https://cwe.mitre.org/data/definitions/640.html) | 7.1 High · `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` |

> **TL;DR:** A photo John posted to the Photo Wall still contains its **EXIF GPS metadata**. Reading those coordinates reveals the location that answers his security question, which then lets you reset his password via Forgot Password — without ever knowing it.

> This is the **metadata twin** of [Visual Geo Stalking](visual-geo-stalking.md). Same attack and root cause; there the location is visible *in the photo*, here it hides in the *EXIF*.

## My approach

The challenge target is **John**, "who enjoys hiking in the park". I found his photo on the **Photo Wall**, downloaded it, and inspected its **metadata**. The image carried **GPS coordinates** in its EXIF data. I looked those coordinates up on a map to identify the place, used that as the answer to his **security question**, and reset his password through the **Forgot Password** flow.

## Exploit

1. On the Photo Wall, find John's photo and save it (right-click → Save image, or grab the URL under `/assets/public/images/uploads/`).
2. Read its EXIF metadata, e.g.:
   ```bash
   exiftool john-photo.jpg | grep -i gps
   ```
   (Or `identify -verbose`, or an online EXIF viewer.)
3. Put the **GPS latitude/longitude** into a map (Google Maps / OpenStreetMap) to get the place name.
4. Go to `/#/forgot-password`, enter John's email, and answer the security question with that location to set a new password.

## Why this is a real vulnerability — two weaknesses combined

This challenge chains two separate failures. Either alone is a problem; together they're account takeover.

### 1. Metadata leakage (CWE-200)

Photos from phones and cameras embed hidden **EXIF** data: **GPS coordinates**, timestamp, device model, sometimes more. Most people have no idea it's there. When a site accepts uploads and serves the files **unmodified**, it republishes that hidden data to the world. A single holiday or "hiking in the park" photo can pin down someone's home, routine or current location.

### 2. Knowledge-based security questions (CWE-640)

Security questions ("your hometown", "the park you hike in", "your pet's name") are a **weak form of authentication**, because the answers are **facts, not secrets**. They can be:
- found by OSINT (social media, photos, public records),
- guessed (common answers), or
- here, **read straight out of a photo's metadata**.

An answer that the internet already knows is not a second factor at all. This is the same theme as [Login MC SafeSearch](login-mc-safesearch.md): authentication that relies on discoverable personal information.

## Root cause (confirmed in source)

The black-box findings are confirmed by the server code:

- **Uploads are stored unmodified.** Photo-wall images are written straight to disk with `multer`, with no re-encoding or metadata stripping, so the original EXIF (including GPS) is kept and served ([`server.ts#L342`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/server.ts#L342) → `uploadToDisk`).
- **The security answer is a location the photo's GPS points to.** John's answer is seeded as a place name (a national forest), so the coordinates in the EXIF resolve directly to the expected answer — the metadata leak and the recovery question line up by design.

## Fix

**For the metadata leak:**
- **Strip EXIF on upload.** Re-encode uploaded images server-side (e.g. with sharp/ImageMagick) so GPS and other metadata are removed before the file is stored or served.

**For the security questions:**
- **Don't use knowledge-based security questions** for account recovery. Prefer a reset link sent to a verified email, plus **MFA**.
- If they must exist, treat the answers like passwords: encourage random, non-factual answers, store them hashed, and rate-limit attempts.

**For users:** be aware that photos carry location data; strip metadata before posting, and give fake, unguessable answers to security questions.

## Detection

A password reset that succeeds on the first security-question attempt, from a new device/IP, is worth flagging. More fundamentally, the leak is preventable at the source: if uploads are sanitised, there's no GPS data to steal. Pair email-link resets with MFA so a correct "answer" alone can't take an account.
