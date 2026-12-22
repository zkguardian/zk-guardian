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

All byte values are lowercase hex. The values come from a **seeded test-only random source**; the app itself always uses libsodium's random generator and never this seed.

**Reproducing the random draws.** Values like the proof responses `c`, `s` and the Ed25519 signatures depend on random draws that aren't published as separate fields. To reproduce them byte for byte, implement the test source exactly as `seededRng` in `app/test/vectors.mjs`:
- Draw number `n` (starting at 0) of length `len` is BLAKE2b with output length `len`, no key, over the concatenation of the UTF-8 strings `zk-guardian:test-rng:v1` and `zk-guardian v2 vectors 2026-12-22`, followed by `n` as a 4-byte big-endian integer.
- A scalar is `crypto_core_ristretto255_scalar_reduce` of a 64-byte draw; byte strings are draws of their own length (at most 64).
- Draws happen in the order the code makes them, top to bottom in `build()`: salt, entropy, the setup key and polynomial coefficients, the envelope nonce, the blinding scalar, session key, nonce, each proof nonce, and so on. Ed25519 keys come from `crypto_sign_seed_keypair` on 32-byte draws.

If you'd rather not reproduce the draws, check the parts that don't depend on them (points, contexts, encodings) byte for byte, and verify proofs and signatures instead of comparing them.

Check them: `cd app && npm ci && node test/vectors.mjs`. The test recomputes every value, compares the whole file byte for byte (only the libsodium version line may differ), verifies one DLEQ proof straight from the hex, and confirms this copy exists and is identical to `app/test/vectors/v2.json`.

Prototype, test networks only, not audited.
