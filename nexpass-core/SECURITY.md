# nexpass-core (not yet used by the app)

- Random 256-bit vault key; entries use AES-256-GCM bound to the record id.
- Vault key wrapped by master password (Argon2id, 64 MiB, t=3) and by a random recovery key.
- Lose both and the data is unrecoverable, by design.
- Limits: no rollback protection yet; a weak password can still be guessed offline from a leaked header.

## Problems in app 6.1.3
1. A 4+ digit PIN derives the vault key, and salt + verification hash are in Firestore: offline brute force is practical.
2. biometric.json stores the PIN in plaintext.
3. Wrong-PIN throttling is local only, so it does not stop offline guessing.

## Migration (to build)
Decrypt with `LegacyKey`, re-seal, verify every record, and only then remove old data.
Old cloud headers must be deleted; copies already leaked stay crackable, so users should rotate important passwords.
