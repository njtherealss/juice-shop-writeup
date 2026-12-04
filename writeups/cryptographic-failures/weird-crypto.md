# Weird Crypto

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Cryptographic Issues | ⭐⭐ | A02 Cryptographic Failures | [CWE-327](https://cwe.mitre.org/data/definitions/327.html), [CWE-328](https://cwe.mitre.org/data/definitions/328.html), [CWE-916](https://cwe.mitre.org/data/definitions/916.html) | 7.5 High · `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |

> **TL;DR:** Not an exploit — a **report**. The shop uses several "crypto" primitives it shouldn't rely on the way it does. Submitting customer feedback that names one of them solves it. The sharpest example is passwords stored as **unsalted MD5**.

## My approach

The challenge asks you to *inform the shop* about an algorithm/library it misuses, via the **Customer Feedback** form. I didn't need to hunt — I'd already found the worst offender writing up [Password Hash Leak](../sensitive-data-exposure/password-hash-leak.md): the shop hashes passwords with **MD5**, unsalted. So I submitted feedback with the comment **`md5`**, and it solved.

The interesting part of this challenge isn't the solve — it's *why* each flagged primitive is wrong, which comes down to one distinction people constantly blur: **encoding ≠ hashing ≠ encryption.**

## The misuses (what the shop accepts as an answer)

The shop pattern-matches your feedback for any of: `md5`, `base64`, `z85`, `base85`, `hashids`. Each is a different flavour of "weird crypto":

| Term | What it actually is | Provides confidentiality? | Why it's a misuse here |
|---|---|---|---|
| **MD5** | cryptographic **hash** (one-way) | — (not its job) | **broken** (collisions) and used **unsalted** for passwords → rainbow-table-crackable |
| **Base64** | binary-to-text **encoding** | **No** | reversible by anyone; sometimes leaned on as if it "hides" data |
| **z85 / Base85** | binary-to-text **encoding** (Ascii85 family) | **No** | same — encoding, not secrecy |
| **hashids** | reversible integer **obfuscation** | **No** | *looks* random but is reversible; used for the continue-code token, not a security boundary |

The three categories, stated the way an interviewer wants to hear:

- **Encoding** (Base64, z85/Base85): reversible, **no key**, **no security** — just a different representation of the same bytes. Anyone can decode it.
- **Hashing** (MD5): **one-way**, no key. Good hashing is fine — but MD5 is cryptographically broken, and for passwords you need a **slow, salted** KDF, not a fast general-purpose hash.
- **Encryption**: reversible **with a key**, and the only one of the three that actually provides confidentiality. None of the flagged primitives is encryption.

The "weird crypto" bug is treating items from the first two rows as if they were the third.

## Root cause (confirmed in source)

**Passwords are MD5-hashed, unsalted** — the single worst instance:

[`lib/insecurity.ts#L41`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/lib/insecurity.ts#L41)

```ts
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
```

No salt, no work factor, a broken hash — exactly what let [Password Hash Leak](../sensitive-data-exposure/password-hash-leak.md) turn a leaked hash into a near-plaintext password. The line right below it also hardcodes the HMAC key:

```ts
export const hmac = (data: string) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj')...
```

**The feedback check itself** simply looks for the weak terms in any feedback/complaint:

[`routes/verify.ts#L276-L284`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/verify.ts#L276)

```ts
function weirdCryptos () {
  return [
    { [Op.like]: '%z85%' }, { [Op.like]: '%base85%' },
    { [Op.like]: '%hashids%' }, { [Op.like]: '%md5%' }, { [Op.like]: '%base64%' }
  ]
}
```

## Fix

- **Passwords:** replace `MD5` with a **slow, salted KDF** — Argon2id (preferred), scrypt, or bcrypt — with a per-user salt and a sensible work factor.
- **Secrets/HMAC keys:** never hardcode; load from a secrets manager or environment, and rotate.
- **Don't confuse encoding with security:** Base64/z85 are fine for *transport/representation*, never for *confidentiality*. If data must be secret in transit or at rest, **encrypt** it (e.g. AES-GCM) with a managed key.
- **Obfuscation ≠ authorization:** hashids-style tokens must not be the only thing protecting a resource; enforce real access control behind them.

## Detection

This one's a design/code-review finding, not a runtime alert. Catch it with:
- **Static analysis / linters** that flag `createHash('md5')`, `createHash('sha1')`, hardcoded keys, and `Base64`/encoding used where encryption is expected.
- **Secret scanning** in CI for hardcoded keys like the HMAC secret above.
- **Code review** anchored on the taxonomy above: for every "crypto" call, ask *encode, hash, or encrypt — and is that the right one here?*
