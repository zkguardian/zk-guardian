# Test vectors (draft v2 core)

`v2.json` holds fixed inputs and outputs for every step of the draft v2 recovery, so another implementation (or an auditor) can check it computes exactly the same bytes:

| Section | What it covers |
|---|---|
| `harden` | Argon2id passphrase hardening (light settings so it checks quickly) |
| `H1` | hash of the hardened passphrase onto ristretto255 |
| `setup` | the guardians' key pieces, public keys `K`, key-set hash and the sealed envelope |
| `recovery` | blinding, each guardian's own evaluation context, three evaluations with Chaum-Pedersen (DLEQ) proofs, Lagrange coefficients, and the recovered wallet entropy |
| `wrongPassphrase` | the same flow with a wrong passphrase: the envelope stays shut |
| `fakeKey` | the stable fake key a guardian uses for an account it doesn't know (fix 2.3) |
| `limiter` | 14 timed requests and the guardian's answer or refusal for each |
| `rotation` | roster hashes, epoch links and Ed25519 signatures for acceptances, the owner's commit and a deletion receipt |
| `messages` | the canonical byte encoding of every message type, and padded sizes |

All byte values are lowercase hex. The values come from a **seeded test-only random source** (see `app/test/vectors.mjs`); the app itself always uses libsodium's random generator and never this seed.

Check them: `cd app && npm ci && node test/vectors.mjs`. The test recomputes every value, compares it with this file, verifies one DLEQ proof straight from the hex, and confirms this copy is identical to `app/test/vectors/v2.json`.

Prototype, test networks only, not audited.
