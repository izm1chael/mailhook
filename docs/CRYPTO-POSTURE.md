# Cryptographic posture (including post-quantum)

This document inventories every cryptographic primitive MailHook uses, states its
post-quantum (PQ) status, and records what would have to change. It is a living
document: update it when a primitive or dependency changes.

Last reviewed: 2026-12-20 (Go 1.27 toolchain).

## Summary

- **All encryption and hashing MailHook performs itself is already PQ-adequate.**
  It is symmetric (AES-256-GCM) or keyed hashing (HMAC-SHA256), both of which are only
  weakened by Grover's algorithm - halving the effective security level - and at 256-bit
  keys that leaves a comfortable 128-bit margin.
- **Transport key exchange is post-quantum by default.** Go's `crypto/tls` has offered
  the X25519MLKEM768 hybrid since Go 1.24 and the SecP256r1MLKEM768/SecP384r1MLKEM1024
  hybrids since Go 1.26; these are the defaults for TLS 1.3. The IMAP dialer pins
  `X25519MLKEM768` first in `CurvePreferences` so a future default change or
  `GODEBUG=tlsmlkem=0` cannot silently downgrade it (`app/imap/dial.go`).
- **The remaining quantum-vulnerable primitives are asymmetric signatures owned by
  third parties** (OIDC identity providers, DKIM/ARC senders, WebAuthn authenticators,
  TLS certificate authorities). MailHook verifies them; it cannot change the algorithm
  unilaterally. Where a provider or IdP offers ML-DSA, MailHook should accept it (tracked
  with the `go-oidc` adoption).

## Inventory

### Symmetric encryption at rest - PQ-adequate

| Use | Primitive | Where | Quantum note |
|---|---|---|---|
| Credentials, API keys, OAuth tokens, webhook URLs, settings | AES-256-GCM, random 96-bit nonce per value, key ID bound as AAD | `app/db/encrypted.go` | Grover halves the key to 128-bit effective. Adequate. Never downgrade to AES-128. |
| Keyring rotation | AES-256-GCM with previous keys | `app/db/encrypted.go`, `app/main.go` | Operations, not a primitive change. |
| Raw EML on disk | Not encrypted (filesystem, mode 0600, directory 0750) | `app/storage/eml.go` | Confidentiality relies on host permissions and disk encryption. If full-disk encryption is required, it is an operator concern (LUKS/BitLocker are themselves symmetric at rest). |

### Hashing and MACs - PQ-adequate

| Use | Primitive | Where | Quantum note |
|---|---|---|---|
| Audit hash chains | HMAC-SHA256 over canonical rows | `app/db/audit.go` | 256-bit key -> 128-bit quantum security. Adequate. |
| CSRF tokens | HMAC-SHA256 nonce | `app/auth/middleware.go` | Adequate. |
| Webhook signatures | HMAC-SHA256 (timestamped v2 + legacy) | `app/notify/ntfy.go` | Adequate. |
| API tokens, session tokens | SHA-256 of 256-bit random values | `app/auth/token.go`, `app/auth/session.go` | Preimage resistance 128-bit quantum. Adequate. |
| EML dedup, attachment hashes | SHA-256 | `app/storage/eml.go`, `app/pipeline/email.go` | Collision resistance 128-bit quantum is still out of reach (BHT algorithm). Adequate. |
| Password hashing | bcrypt (verified) + Argon2id (new hashes) | `app/auth/`, `app/web/handlers/auth.go` | Not a quantum-relevant primitive; memory-hardness is the defence. |

### Transport - PQ hybrid key exchange

| Use | Configuration | Quantum note |
|---|---|---|
| IMAP (implicit TLS / STARTTLS) | `MinVersion: TLS1.2`, `CurvePreferences: {X25519MLKEM768, X25519, P256}` | Hybrid PQ key exchange pinned explicitly (`app/imap/dial.go`). |
| HTTPS clients (feeds, webhooks, notifications, OIDC, Safe Browsing, VirusTotal, ...) | Default `http.Transport` | Go 1.27 defaults include the ML-KEM hybrids. Do not set `CurvePreferences` on these transports unless adding the PQ hybrids. |
| Inbound web UI | Plain HTTP behind an operator reverse proxy | PQ depends on the proxy's TLS stack. Documented in README. |
| Test servers | Self-signed ECDSA certs | Tests only. |

### Asymmetric signatures - third-party, quantum-vulnerable

| Use | Algorithm | Owner | Mitigation |
|---|---|---|---|
| OIDC ID-token verification | RSA (RS/PS) or ECDSA (ES), per IdP JWKS | Identity provider | Prefer ML-DSA when the IdP and `go-oidc` support it (FIPS 204). Track upstream. |
| DKIM / ARC verification | RSA-SHA256 or Ed25519 per sender | Sending domain | Protocol-defined (RFC 8301/8617). MailHook only verifies. |
| Google service-account JWT signing | RSA-2048 | Google | Not ours to change. |
| WebAuthn / passkeys | ECDSA P-256 / Ed25519 / RSA per authenticator | Authenticator vendor | PQ passkeys are not yet broadly deployed. |
| TLS server certificates | RSA/ECDSA per CA | Certificate authority / operator | Certificate signatures are not confidential; the session key exchange is already PQ hybrid. |

## What "post-quantum" does and does not mean here

- **Harvest-now, decrypt-later** targets long-lived confidential traffic. MailHook's
  stored secrets are protected by symmetric encryption (PQ-adequate), and TLS sessions
  now use hybrid PQ key exchange, so captured traffic cannot be decrypted later by a
  quantum computer even if the classical half is broken.
- **Signature forgery** after the fact is a different threat: a future quantum attacker
  could forge RSA/ECDSA signatures, which is why identity providers and DKIM senders must
  migrate. MailHook can only prefer and accept PQ algorithms when they are offered.
- **Do not hand-roll PQ crypto.** Use the standard library (`crypto/mlkem`,
  `crypto/mldsa` in Go 1.27) or audited libraries only.

## Action items

1. Done: pin the PQ hybrid in the IMAP TLS config.
2. Track: accept ML-DSA JWTs in OIDC verification after the `go-oidc` adoption (upstream support).
3. Operator: use full-disk encryption for the data directory if at-rest confidentiality beyond 0600 permissions is required.
4. Review annually, or whenever Go, an IdC connector or a crypto dependency is upgraded.
