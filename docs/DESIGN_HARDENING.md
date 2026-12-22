# Design: hardening ZK-Guardian (2027 plan)

Status: draft for review, December 21, 2026. Prototype, test networks only, not audited.

This document assumes the worst: stolen and unlocked phones, phished or colluding guardians, forgotten passphrases, a malicious relay, and legal pressure on any hosted guardian. For every decision it names the failure it prevents, a severity (Critical / High / Medium), and the simplest fix to ship next. Where a feature adds attack surface without solving a real human failure, it says so.

Notation follows [SPEC.md](SPEC.md) and [DESIGN_TOPRF.md](DESIGN_TOPRF.md). `T(...)` is the length-prefixed BLAKE2b transcript. "v2" means the threshold-OPRF design.

---

## 1. Guardian replacement: epoch rotation and its state machine

A guardian moves away, loses interest, or can no longer be trusted. Today their old piece stays valid forever.

### 1.1 Rotation is a recovery with a different ending
To re-split, someone must know the secret, and only a completed recovery produces it. So rotation reuses the recovery path in full (owner proof, 3 guardians, 72-hour window), then ends with a new split instead of a restored wallet. No new privileged path exists for an attacker to abuse.

| Failure prevented | Severity | Fix |
|---|---|---|
| A thief with the owner's unlocked phone (and its veto key) silently swaps in guardians they control | **Critical** | A rotation needs the owner factor *and* 3 guardians *and* the 72-hour window, exactly like recovery. A veto key alone can never start one. Every guardian and every owner device is alerted. |

### 1.2 Messages and states
Per guardian, per account:

```
ACTIVE(e) --INVITE(e+1) accepted--> HOLDING(e, e+1) --COMMIT(e+1)--> ACTIVE(e+1) + RETIRED(e)
ACTIVE(e) --COMMIT(e+1) seen, not in new set--> RETIRED(e)   (removed guardian, if honest)
```

- **INVITE(e+1)** as today, plus `prev = H(T("zk-guardian:epoch-link:v1", account, e, roster_e))`, so every epoch points to the one before it.
- **COMMIT(e+1)**: `account || e+1 || H(roster_{e+1}) || ts`, signed by the owner's veto key, sent only after at least **4 of 5** new guardians have accepted. Until COMMIT, guardians keep epoch `e` (frozen: it can only complete a recovery, not start a new rotation). Then they delete it.
- **DELETED(e)**: `account || e || H(sealed_share_e) || ts`, signed by the guardian's identity key. The owner's app shows "4 of 4 old pieces deleted".
- **Monotonic epochs**: each guardian stores `max_epoch[account]` and refuses any challenge, invite or proof for a lower epoch, and any INVITE other than `max_epoch + 1`.

| Failure prevented | Severity | Fix |
|---|---|---|
| Rollback: an attacker replays an old INVITE or old-epoch challenge to revive retired pieces | **Critical** | Monotonic `max_epoch` per account, epoch bound into every domain string (already true for proofs), hash link `prev` in each INVITE. |
| The owner deletes old pieces before the new set is complete, then a new guardian vanishes and the wallet is unrecoverable | **High** | Commit only after 4 of 5 acceptances (one spare above the threshold). Old epoch stays usable until then. |
| Replayed COMMIT or DELETED messages confuse state | **Medium** | Both carry account, epoch and timestamp, are signed, and are accepted once. |

### 1.3 Offline or unresponsive guardians
- A **staying** guardian who is offline during rotation keeps epoch `e`. When they reconnect they receive INVITE and COMMIT together, accept, delete, and send their receipt. One stale piece alone is harmless.
- A **removed** guardian is never trusted to delete. Their piece stays dangerous only together with 2 other old pieces.
- After 14 days the app counts **possibly alive old pieces** = removed guardians + old guardians without a DELETED receipt.

### 1.4 When to sweep on-chain
Deletion cannot be proven, so the only strong revocation is to move the coins to a new seed, which makes every old piece open an empty wallet.

| Trigger | Severity | Action |
|---|---|---|
| A guardian is removed for distrust, theft or coercion | **Critical** | Sweep immediately (new seed, new split, on-chain move). |
| 3 or more old pieces may still be alive after 14 days | **High** | Sweep strongly recommended; the readiness score drops to 0 until done. |
| 2 or more guardians replaced within 12 months, or the owner's passphrase may have been seen | **High** | Sweep recommended. |
| A friendly replacement with all receipts back | **Medium** | No sweep needed. |

Ship next: the epoch link, `max_epoch` refusal, COMMIT and DELETED messages, and the sweep advice, in the pilot first, with tests for rollback, offline guardians and a refused early commit.

---

## 2. Hardening draft v2 (2HashDH threshold OPRF)

| # | Edge case | Severity | Fix |
|---|---|---|---|
| 2.1 | **Unauthenticated public values.** The recovering phone fetches `K_1..K_5` and the envelope from guardians. A malicious set could serve fake ones. They can't learn the passphrase (requests are blinded), but they can make a real owner believe their words are wrong. | **High** (denial of service and confusion) | Bind `H(K_1..K_5)` into the account id and into the envelope's associated data, and accept public values only when 3 guardians return the same hash signed by their identity keys. **Envelope binding shipped in the draft code (Dec 21).** |
| 2.2 | **Evaluation context.** A proof bound to a random value chosen by the client doesn't tie an answer to an account, epoch, guardian or session. | **Medium** | Guardians derive the context themselves: `ctx = T("zk-guardian:toprf:ctx:v1", account, epoch, i, session_pk, nonce)`. **Shipped in the draft code.** |
| 2.3 | **Account-existence oracle.** A guardian that refuses unknown accounts, or rate-limits them differently, tells an attacker which accounts exist. | **High** (privacy) | For unknown accounts, evaluate with a deterministic fake key `k_fake = reduce(T("zk-guardian:toprf:fake-key:v1", guardian_secret, account))` and the same limiter, so answers look identical. **Shipped in the draft code.** |
| 2.4 | **Clock tricks.** Setting a guardian phone's clock back or forward resets or skips waits. | **Medium** | The limiter never lets time go backwards (it keeps the latest time it has seen) and counts attempts, not only elapsed time. **Shipped in the draft code.** |
| 2.5 | **Restoring a guardian from backup resets its limits.** | **Medium** | A restored guardian starts in a 7-day cooldown for evaluations unless the owner's veto key signs a fresh allowance. **Shipped in the draft code** (cooldown helper). |
| 2.6 | **Colluding guardians "resetting waits".** Their own limits are theirs to ignore. Fewer than 3 still learn nothing. 3 colluders can run unlimited evaluations and then guess the 6 words offline at Argon2id cost per guess (66 bits). | **High**, bounded | Keep generated 66-bit words and Argon2id before the OPRF. Make the high-entropy passkey factor (section 4) the main input, so 3 colluders face a 256-bit secret. |
| 2.7 | **Invalid points.** A blinded element or answer that is the identity or not canonical. | **Medium** | Reject non-canonical points and the identity on both sides. `is_valid_point` rejects non-canonical encodings but accepts the all-zero identity, so the code checks for the identity explicitly (`goodPoint`), and proofs must use canonical scalars. Tests cover each. |
| 2.8 | **Envelope mix-and-match** across epochs or key sets. | **Medium** | Associated data = account, epoch and `H(K)`. Shipped. |

**Merge decision.** Do **not** merge v2 into the real-phone pilot now. v1.1 has a known, documented limit (3 colluding guardians), and its behavior is well tested. Finish the v2 spec with sections 2.1 to 2.8, get expert feedback, and make **v2 the subject of the first audit**. Auditing v1 first would spend the budget on the design we plan to retire. v1 stays as the test-network demo until v2 is audited.

---

## 3. Relay and transport: no more copy-paste

Goal: phones exchange codes automatically, while the relay learns nothing about wallets, the guardian graph, or recovery timing.

### 3.1 Minimal design
- **Pairwise mailboxes.** Every relationship (owner and guardian *i*, per epoch) gets its own mailbox. A mailbox id is `H(mailbox_secret)`, created by the recipient and shared inside the invite link's fragment (never sent to the relay as part of a page request).
- **API (three calls):** `PUT /m/{id}` (ciphertext), `GET /m/{id}?proof=mailbox_secret` (only the owner of the mailbox can read), `DELETE` after reading. Nothing else.
- **Payloads:** signed by the sender's identity key where the message type carries a signature, **padded first** to the bucket size minus 48 bytes, then sealed with `crypto_box_seal` to the recipient, so every sealed message is exactly 4 KiB or 16 KiB and the relay can't tell types apart (the length lives inside the sealed box; order fixed after review, Dec 22). See `sealForTransport` in `app/src/messages.js`.
- **Retention:** 14 days, then deleted. No accounts, no cookies, no IP logs beyond aggregate counters; the policy is published and the relay is open source and self-hostable.
- **Two relays by default** (ours and one independent), every message sent to both.

| Failure prevented | Severity | Fix |
|---|---|---|
| **A relay drops or delays a cancel or an alert**, so a thief's 72-hour window passes silently | **Critical** | Send alerts and cancels through 2 relays; owner devices show "last heard from relay" and warn if silent for 24 hours; the guardian app still says "call the owner on a number you already know" before releasing; the manual QR/link path always remains. |
| The relay links one guardian to several owners | **High** | Pairwise mailboxes, new ids every epoch, no stable user id. |
| The relay learns when a recovery happens from traffic bursts | **Medium** | Apps poll all their mailboxes plus random decoy ids on a fixed schedule; non-urgent sends wait a random 0 to 10 minutes (a cancel can go immediately if the user chooses). |
| Replayed or reordered messages | **Medium** | Per-relationship sequence numbers inside the encrypted payload; receivers keep the last seen number. |
| Network-level identity (IP addresses) | **Medium** | Document it honestly; later support Oblivious HTTP or Tor. |

What the relay must never have: plaintext, wallet ids, names, phone numbers, push tokens tied to identities. Push notifications, if added, carry no content and use a per-mailbox token.

---

## 4. Passkeys (WebAuthn PRF) with fallbacks

### 4.1 Key hierarchy
Every **owner factor** is an independent input to the same threshold system. None of them alone opens the wallet; each still needs 3 guardians.

```
wallet entropy E (random, 32 bytes)
  └─ for each registered owner factor f:
       envelope_f = AEAD( key = H2(f, k·H1(f)),  E,  ad = account || epoch || H(K) )
       (k is the guardians' shared OPRF key; any 3 of 5 evaluate it)

owner factors:
  f_passkey = PRF(passkey, salt = T("zk-guardian:owner-factor:passkey:v1", account, epoch))   256-bit, synced by Apple/Google
  f_words   = Argon2id(6 generated words)                                                       66-bit, printed, offline
  f_key     = PRF(hardware security key, same salt with "hwkey")                                256-bit, optional
veto signing key = KDF(f_passkey, "veto")  plus the device-held veto key
```

| Failure prevented | Severity | Fix |
|---|---|---|
| Apple or Google account compromise opens the wallet | **Critical** | The passkey is only an owner factor; 3 guardians are still required, with the 72-hour window. |
| Apple or Google lock-in, or a lost platform account | **High** | At least 2 factors must be registered (passkey and printed words); drills check both; an optional hardware key is a third. |
| A browser without PRF support | **High** | The app detects PRF support; without it, words are the owner factor (today's behavior), and a passkey can be added later. |
| **Domain lock-in.** Passkeys are bound to a website domain; moving the app to a new domain would strand every PRF passkey | **Critical** | Choose a permanent domain before shipping passkeys; never ship PRF on a temporary domain; words stay as the fallback. |
| Offline guessing of the words by a guardian | **High** | Words feed the OPRF, so there is no stored wrap to guess against (unlike encrypting a master key under the words). |
| A lost phone also loses the ability to cancel a thief's recovery | **High** | Derive a veto key from the synced passkey, so a new phone can still cancel. |
| An attacker with the passkey cancels every real recovery forever | **High** | Cancels can delay but never block: after 2 cancels in 30 days, a recovery needs a phone call to each guardian and an extra 7 days, then proceeds. |

---

## 5. Audit-ready freeze and SDK boundary

### 5.1 The smallest core to audit first (about 1,500 lines of JavaScript, with the C++ build as a test-vector oracle)
1. Transcript and domain separation.
2. Scalar Shamir and Lagrange combination over the ristretto255 group order.
3. v2 OPRF: blind, evaluate, DLEQ proof and verification, unblind.
4. Envelope AEAD and its associated data.
5. Per-guardian limiter (a pure function).
6. Epoch state machine (a pure function): rotation, commit, deletion receipts, rollback refusal.
7. Signed message encoding (Ed25519) and its byte formats.
8. Owner-factor derivations (section 4).

Out of scope for the first audit: user interface, relay, chain and address code (use well-reviewed libraries), and the v1 DLEQ identity path (to be retired).

**Cut to reduce attack surface:** Ethereum and Solana adapters leave the core (Bitcoin only). Copy-paste formats stay only as an offline fallback once the relay lands. No signing or co-signing APIs anywhere: a hosted guardian is a guardian, not a co-signer.

### 5.2 Open core and commercial boundary
- **Open source (Apache-2.0):** the frozen core, a reference guardian node anyone can self-host, the reference relay, the consumer app, the spec, test vectors, and the recovery standard.
- **Commercial:** operating a hosted guardian (uptime, keys in hardware security modules, legal-process handling, service levels), an integration SDK with support, a white-label interface kit, and a compliance pack.
- **API of a hosted guardian = exactly the open guardian protocol** (enroll, evaluate with limiter, check-in, rotate, delete receipt, cancel). No extra endpoints, no signing, no access to plaintext.
- **Enforced client-side:** the app refuses any roster where one provider would hold more than 1 of 5 pieces, using a public list of provider keys.

| Failure prevented | Severity | Fix |
|---|---|---|
| Legal pressure forces a hosted guardian to help an attacker | **High** | It holds 1 piece of the OPRF key, learns nothing from blinded requests, and still needs 2 more guardians plus the owner factor. It keeps no personal data. A forced refusal only removes 1 of 5. |
| One company quietly ends up with 3 pieces | **Critical** | Client-side roster rule plus the published provider key list. |
| Feature creep in the audited core | **Medium** | The core is frozen by version; anything new ships outside it until the next audit. |

---

## 6. Review round 2 (outside reviewer, Dec 21): what changed

| Topic | Reviewer's position | Our decision |
|---|---|---|
| Commit rule | Keep a fixed 4 of 5; don't raise it to 5 of 5 when old pieces are unaccounted for (offline guardians would brick rotation). Block early-commit races with an explicit owner finalization after the 72-hour window. | **Adopted.** COMMIT is valid only after the window clears and is signed by the owner's veto key; staying guardians enforce a monotonic `min_epoch`. |
| Revocation | Receipts show a claim at a point in time, not that nothing was copied. Don't use server-fetched wrapping keys. | **Adopted.** Re-split plus receipts for routine changes; an on-chain sweep is the only real guarantee after distrust or compromise. |
| Rate limits across owner factors | One shared per-account budget for passkey, words and hardware key, with identical responses and alerts. | **Adopted.** Per-factor budgets would multiply an attacker's guesses and reveal which factors exist. |
| Fake keys for unknown accounts | Per-guardian fake keys are right; error shapes, timing and limiter transitions must also be uniform. | **Adopted.** Uniformity becomes an audit invariant (section 5.1 and [AUDIT_SCOPE.md](AUDIT_SCOPE.md)). |
| iOS background limits | Polling and decoys alone can miss a 72-hour window. | **Adopted.** Add an opaque wake-up push (no content, a per-mailbox token) and optional out-of-band alerts (email) for cancels. |
| Domain and passkeys | Choose a distinct, non-"Guardian" name and a permanent domain before fixing the WebAuthn rpId. Don't buy zkguardian.com first. | **Partly adopted.** The owner prefers to keep the ZK-Guardian name. Before passkeys ship we will (1) get a trademark search, and (2) move to a permanent domain we control (zkguardian.org or zkguardian.app; zkguardian.com is held by a reseller). The rpId is fixed only after both. |
| First audit | Independent applied cryptographers or a boutique firm; a fixed-quote scope with commit hash, file list, threat model, invariants and a 10-minute build. | **Adopted.** See [AUDIT_SCOPE.md](AUDIT_SCOPE.md). |
| Build order | Freeze the rotation state machine and the core behind an abstract transport interface first; the relay comes after. | **Adopted.** Section 7 reordered. |

## 7. Order of work
1. Draft v2 fixes 2.1 to 2.5 (**done Dec 21, in the draft code with tests**).
2. (**Done Dec 21:** `app/src/rotation.js`, 48 checks.) Epoch rotation state machine as a pure, transport-independent module, with owner finalization after the 72-hour window, `min_epoch`, receipts and sweep advice; tests for rollback, offline guardians and early-commit races.
3. (**Done Dec 21:** `setupFactors` / `evaluateFactor` in `app/src/toprf.js`.) Shared per-account limiter across owner factors; uniformity tests (known vs unknown accounts, across guardians).
4. (**Transport interface, message layer and test vectors done Dec 22:** `app/src/messages.js`, `docs/test-vectors/`.) Freeze the core behind an abstract transport interface; publish test vectors; send [AUDIT_SCOPE.md](AUDIT_SCOPE.md) for fixed quotes.
5. New name and permanent domain, then the passkey factor behind a flag.
6. Minimal relay with two operators, opaque wake-up pushes and optional email alerts for cancels.
