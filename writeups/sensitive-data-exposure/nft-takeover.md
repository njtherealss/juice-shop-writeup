# NFT Takeover

| Category | Difficulty | OWASP Top 10 (2021) | CWE | CVSS 3.1 |
|---|---|---|---|---|
| Sensitive Data Exposure (Web3) | ⭐⭐ | A07 Identification and Authentication Failures | [CWE-312](https://cwe.mitre.org/data/definitions/312.html), [CWE-522](https://cwe.mitre.org/data/definitions/522.html) | 7.5 High · `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` |

> **TL;DR:** A customer pasted their **wallet seed phrase** into a public product-feedback comment. Reading the feedback reveals the 12 words; deriving the wallet's private key from them and submitting it to the NFT unlock page takes over the wallet that holds the Soul Bound Token.

> **Method note:** The recon and exploitation below are black-box — found by interacting with the app (pages, API responses, error messages). The root cause is then confirmed against the open-source code.

## Recon

1. **The challenge text is the first clue.** "Take over the wallet containing our Soul Bound Token" + the hint "find the seed phrase posted accidentally" points at **leaked credentials in public content**, not a code exploit.
2. **Map the feature.** Searching the app bundle (`main.js`) for routes — the same trick that finds the Score Board — surfaces a `juicy-nft` page at `/#/juicy-nft`. Opening it shows an input asking for a wallet key, and the **Network tab** shows it POSTs a `privateKey` field to a backend endpoint. So the app wants a **private key**.
3. **Hunt for the leaked secret.** "Accidentally posted" means a secret is sitting in user-generated content. Dumping all customer feedback from the public API and scanning for anything out of place:

   ```bash
   curl -s http://localhost:3000/api/Feedbacks/ | python3 -c "import json,sys;[print(c['comment']) for c in json.load(sys.stdin)['data']]"
   ```

   Among normal comments is one that references a wallet and contains **12 random lowercase words in quotes** — a **BIP39 seed phrase** (recognising that pattern is the domain-knowledge step).

## Exploitation

The unlock page wants the **private key**, not the seed phrase or the address. Derive the private key from the 12 words with a wallet library, **offline**:

```bash
cd /var/lib/juice-shop && node -e 'const {HDNodeWallet}=require("ethers"); const w=HDNodeWallet.fromPhrase("purpose betray marriage blame crunch monitor spin slide donate sport lift clutch"); console.log(w.privateKey)'
```

Output (the demo wallet's key):

```
0x5bcc3e9d38baa06e7bfaab80ae5957bbe8ef059e640311d7d6d465e6bc948e3e
```

Paste that private key into `/#/juicy-nft` and submit → wallet taken over, challenge solved.

## The error messages are an oracle

Even without source, the endpoint tells you what it expects. Submitting the wrong artifact returns distinct messages:

| What you submit | Response |
|---|---|
| the wallet **address** | *"Looks like you entered the public address of my ethereum wallet!"* |
| the **public key** | *"Looks like you entered the public key of my ethereum wallet!"* |
| random / non-ETH key | *"Looks like you entered a non-Ethereum private key to access me."* |
| the correct **private key** | *"Challenge successfully solved"* |

Those messages confirm the exact format required and that the server derives the same key from the stored phrase — black-box confirmation of the whole mechanism. (Verbose, helpful errors like these are themselves a weakness; see [Error Handling](../security-misconfiguration/error-handling.md).)

## Root cause (confirmed in source)

The black-box findings are confirmed by the server code: a hardcoded mnemonic is stored, and the endpoint compares your input against the **private key derived from it**.

[`routes/checkKeys.ts#L10-L17`](https://github.com/juice-shop/juice-shop/blob/3869057efb96c296a5ede7999c6f522b4c2075fa/routes/checkKeys.ts#L10)

```ts
const mnemonic = 'purpose betray marriage blame crunch monitor spin slide donate sport lift clutch'
const mnemonicWallet = HDNodeWallet.fromPhrase(mnemonic)
const privateKey = mnemonicWallet.privateKey
...
challengeUtils.solveIf(challenges.nftUnlockChallenge, () => req.body.privateKey === privateKey)
```

This matches the error-message oracle exactly: the server also computes the `address` and `publicKey` to produce the "you entered the public address/key" hints. It confirms the derivation command above reproduces the server's own logic.

## Root cause (inferred from behaviour)

- **A secret was committed to public content.** A seed phrase — the master key to a crypto wallet — was typed into a feedback comment that the app serves to everyone via `/api/Feedbacks`. Once public, the wallet is irrecoverably compromised: anyone can regenerate every key it holds.
- **Seed phrase → full control.** BIP39 seed phrases deterministically regenerate the wallet's private keys. There is no "partial" exposure; the 12 words *are* the wallet. A Soul Bound Token is meant to be non-transferable, but whoever controls the wallet controls the token.

## Why this is catastrophic (and the real-world lesson)

A seed phrase (or private key) must **never** appear in any text field, message, ticket, screenshot, log or repo — ever. Unlike a password you can reset, **a wallet can't be "rotated"**: once the phrase is exposed, the only remedy is to move the assets to a brand-new wallet and abandon the old one. Attackers run bots that scrape GitHub, pastebins, Discord and forums for leaked seed phrases and drain matching wallets within seconds.

This is the crypto version of [Exposed Credentials](exposed-credentials.md) and [MC SafeSearch](login-mc-safesearch.md): a secret that should live only in a secure store ended up in public text.

## Fix / remediation

- **User education + input hygiene:** warn users never to enter recovery phrases anywhere, and detect/redact seed-phrase-shaped input (12/24 dictionary words) in free-text fields before storing or displaying it.
- **Never store secrets in free text.** Feedback, comments and tickets are public or widely readable; treat them as such.
- **For wallets specifically:** use hardware wallets or a secrets manager; never transmit a seed phrase. If one leaks, migrate assets immediately.

## Detection

Scan user-generated content (feedback, reviews, profiles, support tickets) for high-entropy strings and seed-phrase patterns, and alert/redact on matches. On the wallet side, monitor for access from new locations and move funds the moment a phrase is suspected exposed.
