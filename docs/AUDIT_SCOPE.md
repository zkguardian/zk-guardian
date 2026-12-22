# First audit: scope for a fixed quote (draft)

Status: draft, December 21, 2026. We will fill in the frozen commit hash when the core is frozen (see [DESIGN_HARDENING.md](DESIGN_HARDENING.md), section 7). Until then, this document says what we will ask you to review, so you can tell us early if the scope is wrong.

Contact: rotterpenny@gmail.com, or GitHub private vulnerability reporting.

Everything we hand over, with what is ready and what is not yet: [AUDITOR_AND_FUNDER_KIT.md](AUDITOR_AND_FUNDER_KIT.md).

## 1. What we want reviewed
The v2 recovery core: a 2HashDH threshold OPRF over ristretto255 that gates an encrypted wallet envelope, plus the state machine that rotates guardians. About 1,500 lines of JavaScript when complete. The C++ reference build is a test-vector oracle only.

| Module | File (current) | Status |
|---|---|---|
| Transcript and domain separation | `app/src/core.js` (transcript), `app/src/toprf.js` (tags) | exists |
| Scalar Shamir split and Lagrange at zero | `app/src/toprf.js` | exists |
| OPRF blind, evaluate, DLEQ prove/verify, combine, unblind | `app/src/toprf.js` | exists (draft) |
| Envelope (XChaCha20-Poly1305, AD = account, epoch, H(K)) | `app/src/toprf.js` | exists (draft) |
| Per-guardian limiter (pure function), fake keys for unknown accounts, restore cooldown | `app/src/toprf.js` | exists (draft) |
| Epoch rotation state machine (pure function): epoch links, min_epoch, commit after 4 of 5 + owner finalization after 72h, signed deletion receipts, sweep advice | `app/src/rotation.js` | exists (draft) |
| Canonical message encodings for v2 and guardian replacement, padding (4/16 KiB), abstract transport interface | `app/src/messages.js` | exists (draft), 65 checks |
| Deterministic test vectors for every step above | [test-vectors/v2.json](test-vectors/v2.json) | exists, replayed by `app/test/vectors.mjs` |
| Several owner factors with one shared per-account guess budget; fake answers for unenrolled factors | `app/src/toprf.js` (`setupFactors`, `evaluateFactor`) | exists (draft); passkey PRF derivation itself waits for a permanent domain |

Out of scope: user interface, relay and its hosting, chain and address code (Ethereum and Solana adapters are being removed from the core), the v1 DLEQ identity path (to be retired), browser storage.

## 2. Threat model and non-goals (summary)
Adversaries: up to 2 malicious guardians; a malicious relay or network; a thief holding the owner's unlocked phone; legal pressure on one hosted guardian; an attacker probing for enrolled accounts. Full model: [THREAT_MODEL.md](THREAT_MODEL.md) and [DESIGN_HARDENING.md](DESIGN_HARDENING.md).

Non-goals: protection against 3 colluding guardians who also hold an owner factor; post-quantum security (a migration plan exists); hiding IP addresses from relays; recovering coins that were never enrolled.

## 3. Invariants we claim (please try to break these)
1. Fewer than 3 guardians learn nothing about the wallet entropy or the owner's factors, and cannot test guesses.
2. 3 colluding guardians without an owner factor cannot open the envelope; with only the 6-word factor available to guess, each guess costs one Argon2id evaluation of a 66-bit space.
3. A recovering phone accepts an evaluation only if its DLEQ proof verifies against the pinned `K_i` and the guardian-derived context.
4. An envelope opens only with the account, epoch and key set it was made for.
5. Answers for unknown accounts are indistinguishable from answers for enrolled accounts in format, error shape, timing class and limiter behavior, per guardian and across guardians.
6. One shared limiter budget per account covers every owner factor; the limiter never moves backwards in time; a restored guardian starts in cooldown.
7. Epochs only move forward: no message for an epoch below `min_epoch` is accepted; a COMMIT is valid only after the 72-hour window and with the owner's signature; the new epoch activates only after 4 of 5 acceptances.
8. Every message type has exactly one byte encoding (strict decoding, canonical UTF-8, canonical scalars in proofs), and every signature covers a domain-separated transcript of the fields it vouches for. Open item: acceptances and deletion receipts do not yet bind a hash of the exact invite or commit they answer, and evaluation answers are protected by their proof and the sealed channel rather than a signature.

## 4. How to build and test (under 10 minutes)
```bash
git clone https://github.com/zkguardian/zk-guardian && cd zk-guardian
git checkout <frozen commit>
cd app && npm ci && npm run build && node test/toprf.mjs && node test/rotation.mjs && node test/messages.mjs && node test/vectors.mjs   # v2 core tests and vectors
cd .. && cmake -B build && cmake --build build -j && (cd build && ctest)   # C++ oracle
tools/verify_build.sh   # the published app is byte-identical to this source
```

## 5. What we can offer
A fixed budget agreed up front, public credit (or none, as you prefer), and a public report. Findings are logged in [SECURITY-LOG.md](../SECURITY-LOG.md). Everything we ask you to review is Apache-2.0 open source.
