# ZK-Guardian: reviewer guide (v0.12)

Thank you for looking. This page gives a cryptographer or security engineer everything needed to review ZK-Guardian in one sitting: what it claims, where each piece lives in the code, how to run the tests, and the specific questions we most want answered.

**Status, plainly:** prototype, test networks only (every chain adapter refuses mainnet), not audited, no real funds. Much of the code was written with AI assistance and is checked by tests and cross-implementation vectors, which is exactly why independent human review matters. The maintainer is pseudonymous (P. Rotter). Contact: rotterpenny@gmail.com, or GitHub's private vulnerability reporting (see [SECURITY.md](SECURITY.md)).

## 1. What it is, in one paragraph

A wallet's 32-byte BIP-39 entropy is split 3-of-5 with Shamir over GF(2^8) and each share is sealed (XChaCha20-Poly1305) to one guardian, typically a friend's phone. No server exists. To recover, the owner, on a new phone, proves knowledge of an identity secret `x` (derived with Argon2id from a generated 6-word passphrase) with a Chaum-Pedersen DLEQ proof on ristretto255 that also yields a per-account nullifier. An honest guardian releases its share only after a valid, fresh, context-bound proof, and only after a 72-hour delay that the owner's other devices can cancel with an Ed25519 veto key. Optional family mode lets a named heir recover after a long owner silence plus a 7-day delay.

## 2. What we claim, and what we don't

| Property | Claim | Basis |
|---|---|---|
| 2 guardians learn nothing about the entropy | Yes | Shamir, information-theoretic |
| Only the holder of `x` gets an honest guardian to release | Yes | DLEQ soundness (DL, ROM) |
| Proofs can't be replayed, delayed or redirected | Yes | single-use nonce, ±120 s timestamp, recovery-device key bound into the challenge |
| Guardian replies are authentic | Yes (v1.1) | Ed25519 identity key, pinned at enrollment, signature bound to the request hash |
| A thief who learns the passphrase can be stopped | Only with the time-lock | 72 h delay + veto, if an owner device sees the alert |
| **3 colluding guardians** | **No** | they can combine shares without any proof (true of every plain 3-of-5 scheme) |
| **One guardian can guess the passphrase offline** | **Weakly resisted** | 66-bit generated passphrase + Argon2id (64 MiB) per guess; fixed in the v2 design below |
| Secret never whole on one device | No | whole on the dealer at setup and on the recovery phone during recovery |
| Post-quantum | No | DLEQ and X25519 rest on discrete log |

Full table: [docs/SPEC.md](docs/SPEC.md) section 8. Adversaries and assumptions: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## 3. Questions we most want answered

1. **Transcript completeness (SPEC 6.1).** Is `T("zk-guardian:dleq:challenge:v1", d, Hd, C, N, A, B, ν, τ, κ)` complete? Should `account_id`, `guardian_id` or the protocol version be absorbed separately from `d`?
2. **Hash-to-group.** Is `Hd = from_hash(H512(...))` (the RFC 9496 one-way map on 64 bytes) acceptable here, or should it follow RFC 9380 hash-to-curve for ristretto255?
3. **Nullifier rule.** Is a nullifier fixed per (owner, account, epoch) and spent only on release the right rule, or should guardians keep only rate limits?
4. **Pilot codes (SPEC 6.5).** Codes are signed by a per-guardian roster key and the account id is `"acct-" || fp(tag || C || roster)`. Does binding the roster into the account id close substitution attacks between guardians, or is something missing?
5. **Family mode timing.** The heir path opens after owner silence measured by each guardian's own clock, plus `HEIR_DELAY` = 7 days, with owner activity re-checked at release. What attacks on guardian clocks or on "silence" should we model?
6. **The v2 design** ([docs/DESIGN_TOPRF.md](docs/DESIGN_TOPRF.md)): a 2HashDH threshold OPRF with a Shamir-split key and DLEQ-verified evaluations, so fewer than 3 guardians cannot test guesses and 3 colluders still need the passphrase. Its section 5 lists six open questions; [docs/DESIGN_HARDENING.md](docs/DESIGN_HARDENING.md) adds a worst-case review of rotation, v2 edge cases, the relay, passkeys and the audit boundary (rate limiting on phones that are rarely online, failure counting, envelope placement, rotation, post-quantum, Argon2id before the OPRF).
7. **Bitcoin-specific direction.** Long term, should this move from rebuilding one BIP-39 secret toward miniscript time-locked recovery paths or FROST threshold signing?

Even a one-line answer to any of these helps.

## 4. Where everything lives

There are two independent implementations of the same protocol: a C++ reference and the JavaScript app that runs on real phones. They are cross-checked byte for byte.

| Piece | C++ reference | JavaScript app | Tests |
|---|---|---|---|
| Shamir 3-of-5 over GF(2^8) | `src/shamir.cpp` | `app/src/core.js` | `tests/test_part1.cpp` |
| Share sealing (XChaCha20-Poly1305) | `src/shard_vault.cpp` | `app/src/core.js` | `tests/test_part1.cpp` |
| Identity commitment, nullifier | `src/zk_identity.cpp` | `app/src/core.js` | `tests/test_part2.cpp` |
| DLEQ proof and verifier | `src/zk_dleq.cpp` | `app/src/core.js` | `tests/test_part4.cpp` |
| Passphrase generation, Argon2id | `src/passphrase.cpp` | `app/src/core.js` | `tests/test_part8.cpp` |
| Wire protocol, signed replies | `src/protocol.cpp` | n/a | `tests/test_part3.cpp`, `test_part7.cpp`, `fuzz/fuzz_protocol.cpp` |
| Guardian rules (nonce, rate limits, 72 h delay, veto, nullifiers) | `src/guardian_node.cpp` | `app/src/pilot.js`, `app/src/engine.js` | `tests/test_part7.cpp`, `app/test/pilot.mjs` |
| Real-phone pilot (signed codes, invites, check-ins, practice, backups, family mode) | n/a | `app/src/pilot.js` | `app/test/pilot.mjs`, browser tests in `app/test/*.py` |
| Guardian storage at rest (AES-256-GCM, non-extractable WebCrypto key) | n/a | `app/src/store.js` | `app/test/pilot_ui.py` |
| BIP-39/32/86, taproot, other chains | `src/bip39.cpp`, `src/hd.cpp`, `src/chain_*.cpp` | `app/src/chains.js` | `tests/test_part5.cpp`, `test_part6.cpp` (official BIP-341 vectors) |
| Cross-implementation check | `tools/zkg_xcheck.cpp` | `app/test/xcheck.mjs` | 20 checks |

The group operations, AEADs, hashes, Argon2id and signatures come from libsodium (C++) or libsodium-wrappers-sumo and @noble (JavaScript); secp256k1 signing uses libsecp256k1. Hand-written code is limited to Shamir over GF(2^8), the DLEQ construction on top of libsodium's ristretto255 calls, and address encodings (BIP-39, Bech32m, Base58, and Keccak-256 in `src/crypto_util.cpp` for Ethereum addresses), all checked against official vectors or independent libraries.

Planning an audit? See [docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md) for the scope we intend to freeze.

## 5. Build and run the tests

```bash
# C++ reference (Ubuntu/Debian; macOS: brew install cmake pkg-config libsodium secp256k1)
sudo apt install -y build-essential cmake pkg-config libsodium-dev libsecp256k1-dev
cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
cd build && ctest            # 8 suites, 264 checks, plus CLI and theft demos

# JavaScript app
cd app && npm install && npm run build && npm test   # 245 checks (xcheck needs the C++ build)
```

Live demo with no install: https://zkguardian.github.io/zk-guardian/ (the "Real phones" tab is the pilot; the attack lab runs 9 attacks).

## 6. Known gaps we already track

- No independent audit; no formal proofs; response timing is not padded.
- 3-guardian collusion and offline guessing by one guardian (both motivate v2).
- Open challenges and pending releases in the C++ guardian are memory-only.
- The browser pilot moves codes by copy, link or QR; there is no transport security beyond the codes' own encryption and signatures.
- A guardian phone that loses its browser storage loses its share unless it kept the encrypted backup file.

If you find something serious, please use private reporting (SECURITY.md). Credit is given unless you ask otherwise.
