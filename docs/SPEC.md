# ZK-Guardian protocol specification

Version 0.11 · December 2026 · status: prototype, not audited, test networks only

ZK-Guardian lets the owner of a BIP-39 wallet split the 32-byte entropy 3-of-5 across guardians, and later get it back from any 3 of them by proving, in zero knowledge, that they are the enrolled owner. This document specifies exactly what is computed, sent and checked, so the design can be reviewed without reading the code. Where this text and the code disagree, the code in `src/` is what runs, and the disagreement is a bug in this document.

Sections 2 to 7 describe the protocol. Section 8 lists what it does not protect against. Section 10 lists the questions we would most like reviewers to answer.

## 1. Notation

| Symbol | Meaning |
|---|---|
| `G` | ristretto255 base point (RFC 9496) |
| `x·P` | scalar multiplication on ristretto255 |
| `reduce(b)` | `crypto_core_ristretto255_scalar_reduce` of 64 bytes, giving a scalar mod ℓ |
| `from_hash(b)` | `crypto_core_ristretto255_from_hash` of 64 bytes (RFC 9496 one-way map) |
| `H512(...)` | BLAKE2b with 64-byte output, no key |
| `H256(...)` | BLAKE2b with 32-byte output, no key |
| `T(f1, f2, ...)` | transcript: for each field, its length as an 8-byte big-endian integer, then its bytes; the whole stream is hashed |
| `u8`, `u16`, `u32`, `u64`, `i64` | big-endian integers |
| `str` | `u8` length (0 to 255) followed by UTF-8 bytes |
| `blob16` | `u16` length followed by bytes |

All randomness comes from libsodium (`randombytes_buf` and `crypto_core_ristretto255_scalar_random`). All comparisons of secret or authenticated values are constant time.

## 2. Roles and trust assumptions

| Role | Holds | Trusted for |
|---|---|---|
| Owner device (dealer) | The 32-byte entropy, during setup only | Generating and splitting the secret, then wiping it |
| Guardian *i* | One sealed share, its storage key, the owner's identity commitment `C`, the owner's veto public key | Following the protocol. Any 2 guardians together learn nothing. Any 3 together can rebuild the secret without a proof (section 8) |
| Recovery passphrase | In the owner's memory only | Being remembered. It is 6 random BIP-39 words (66 bits), turned into the 32-byte identity secret `a` with Argon2id (section 3.1) |
| Recovery device | An ephemeral X25519 key pair | Rebuilding the secret, signing, then wiping |

There is no server. Guardians are independent processes that answer requests over TCP. In the browser demo they are objects in one page.

## 3. Enrollment

1. **Secret.** The owner device draws 32 random bytes `E`. This is the BIP-39 entropy for a 24-word phrase, and every chain key is derived from it (section 7).
2. **Secret commitment.** `Csec = H256(T("zk-guardian:master-secret:v1", E))`. It is published to the recovery client and lets the client check that it rebuilt the right secret.
3. **Split.** `E` is split into `n = 5` shares with threshold `t = 3` (section 4).
4. **Seal.** For each guardian, the owner device draws a 32-byte storage key and seals that guardian's share under it (section 5). The guardian stores the sealed share and the key.
5. **Identity.** From the identity secret `a` (section 3.1) and the 32-byte user salt `σ`:
   - `x = reduce(H512(T("zk-guardian:dleq:identity-scalar:v1", a, σ)))`, rejected if `x = 0`
   - `C = x·G`

   Every guardian stores `C`. The salt keeps commitments for different accounts unlinkable.
6. **Veto key.** The owner's other devices hold an Ed25519 key pair. Its public key is given to each guardian that runs a time-lock.
7. **Wipe.** The owner device wipes `E`, the shares, the storage keys and `x`. Secrets live in locked memory (`sodium_mlock`) and are zeroed on release.

### 3.1 Recovery passphrase

- **Passphrase:** 6 words drawn uniformly from the BIP-39 English list (66 bits) and shown to the owner once. Only generated passphrases are accepted (v0.8): at least 6 words, every one on the BIP-39 list. Person-chosen phrases are refused, because a guardian's stored commitment would let an attacker test guesses offline. Implementations reject a typed passphrase with an unknown word before any key derivation.
- **Normalization:** trim, lowercase ASCII letters, and collapse runs of whitespace to one space. Anything outside printable ASCII is rejected, which avoids Unicode-normalization ambiguity.
- **Parameters:** `kdf_salt` (16 random bytes), `ops_limit` (3), `mem_limit` (64 MiB) and `σ` (32 random bytes). They are public and stored by every guardian.
- **Derivation:** `a = Argon2id(password = "zk-guardian:passphrase:v1" || 0x00 || normalize(P), salt = kdf_salt, ops_limit, mem_limit, 32 bytes)`.
- **Bounds:** a device refuses `ops_limit` outside 3–10 and `mem_limit` outside 64 MiB–1 GiB, so a guardian cannot talk it into a cheap or an absurd derivation.
- **New device:** it needs only the account id and the passphrase. It asks guardians for the parameters (ParamsReq, 6.2), derives `a`, and proves as in 6.1.
- **Offline guessing:** anyone holding `C` and the parameters, for example a guardian or someone who stole a guardian's data, can test guesses offline. Each guess costs one 64 MiB Argon2id run, and 66 bits means about 7×10^19 candidates. That is why the passphrase is generated rather than chosen.

## 4. Secret sharing

- **Field:** GF(2^8) with the AES reduction polynomial `x^8 + x^4 + x^3 + x + 1` (0x11B). Multiplication is constant time.
- **Share format:** 33 bytes, `index (1..n) || y[32]`, where `y[j]` is byte-polynomial `j` evaluated at `index`.
- **Split:** each secret byte gets its own degree `t−1` polynomial. The constant term is the secret byte and the other coefficients are random.
- **Combine:** Lagrange interpolation at 0 over `t` shares. Duplicate and zero indices are rejected.
- **Recovery around bad shares:** the client tries every `t`-subset of the shares it received, and accepts the first result whose `Csec` matches. A wrong share can delay recovery but cannot produce a wrong secret, as long as `t` correct shares are present. It does not identify which guardian was wrong (section 8).

**Relation to existing standards.** SLIP-39 also shares over GF(256), but adds an RS1024 checksum per share, a digest share that detects a wrong result, groups, and a passphrase-encrypted master secret. codex32 (BIP-93) shares over GF(32), adds a BCH checksum that can be verified by hand, and encodes shares as bech32 strings. ZK-Guardian shares never leave a guardian unsealed and are never written down, so we chose the simplest format. Its result check is `Csec`, not a per-share checksum. Adopting SLIP-39 or codex32 share encoding is an open question (section 10).

## 5. Sealing shares

- **Cipher:** XChaCha20-Poly1305-IETF, with a 32-byte key and a 24-byte random nonce.
- **Associated data:** `str32("zk-guardian:shard:v1") || str32(account_id) || str32(guardian_id) || u8 share_index || u64 epoch`. Here `str32` is a `u32` length followed by the bytes.
- **Effect:** a sealed share cannot be read without its key. It cannot be moved to another account, guardian, index or epoch, because the associated data would no longer match.
- **At rest:** the guardian holds both the sealed share and its key, so sealing at rest only helps if the key lives somewhere harder to reach, such as a hardware module. That is a roadmap item.
- **In transit:** on release, the guardian unseals the share and seals it again under a fresh X25519 session key shared with the recovery device. It uses `crypto_kx`, with the guardian as server and the recovery device as client, and the same associated data. Only the device that made the request can open it.

## 6. Recovery protocol

### 6.1 Zero-knowledge proof (Chaum-Pedersen DLEQ)

**Domain:** `d = "zk-guardian:recovery:v1:" || account_id || ":" || decimal(epoch)`.

**Domain generator:** `Hd = from_hash(H512(T("zk-guardian:dleq:domain-generator:v1", d)))`.

**Nullifier:** `N = x·Hd`. It is fixed for a given (owner, account, epoch), and unlinkable across domains under the DDH assumption.

**Prover**, given `x`, a challenge nonce `ν` (32 bytes), a timestamp `τ` (`i64` Unix seconds) and a context binding `κ` (the recovery device's 32-byte X25519 public key):

1. Draw a random scalar `k`, then compute `A = k·G` and `B = k·Hd`.
2. Compute `c = reduce(H512(T("zk-guardian:dleq:challenge:v1", d, Hd, C, N, A, B, ν, i64(τ), κ)))`.
3. Compute `s = k + c·x mod ℓ`.
4. The proof is 65 bytes: `0x02 || c || s`.

**Verifier**, given `d`, `C`, `N`, `ν`, `τ`, `κ` and the proof:

1. Reject unless the proof is exactly 65 bytes and starts with `0x02`.
2. Reject unless `C` and `N` are canonical encodings and not the identity element.
3. Compute `A' = s·G − c·C` and `B' = s·Hd − c·N`. Reject if either step fails.
4. Accept if and only if `c` equals the challenge recomputed with `A'` and `B'`.

**What this proves:** the prover knows `x` with `log_G(C) = log_Hd(N)`. That is, `N` is the correct nullifier for the enrolled owner in this domain, and nothing about `x` is revealed. This rests on the discrete-log assumption in the random-oracle model, using Fiat-Shamir. Because `ν`, `τ` and `κ` are inside the challenge hash, a proof cannot be reused for another challenge, another time or another device.

### 6.2 Wire format

Each message is a frame: `u32 length || u8 type || payload`. The length covers the type byte and the payload, and must be at most 64 KiB. Connections time out after 3 s of inactivity. Any malformed frame closes the connection.

| Type | Message | Payload |
|---|---|---|
| 0x01 | ChallengeReq | `str account_id` |
| 0x02 | ChallengeResp | `nonce[32] \|\| i64 timestamp` |
| 0x03 | ShardRecoveryReq | `str account_id \|\| str guardian_id \|\| requester_kx_pk[32] \|\| C[32] \|\| N[32] \|\| nonce[32] \|\| i64 τ \|\| blob16 proof` |
| 0x04 | ShardRecoveryResp | `u8 error`, then: if Ok, `guardian_kx_pk[32] \|\| str account_id \|\| str guardian_id \|\| u8 index \|\| u64 epoch \|\| nonce[24] \|\| blob16 ciphertext`; if Pending or TimeLocked, `pending_id[16] \|\| i64 release_at` |
| 0x05 | ClaimReq | `pending_id[16]` (answered with ShardRecoveryResp) |
| 0x06 | CancelReq | `pending_id[16] \|\| ed25519_sig[64]` |
| 0x07 | CancelResp | `u8 cancelled` (0 or 1) |
| 0x08 | ParamsReq | `str account_id` |
| 0x09 | ParamsResp | `u8 version (1) \|\| kdf_salt[16] \|\| u32 ops_limit \|\| u32 mem_limit_kib \|\| user_salt[32]` |

Error codes: 0 Ok · 1 BadRequest · 2 WrongGuardian · 3 UnknownAccount · 4 CommitmentMismatch · 5 UnknownChallenge · 6 MalformedProof · 7 InvalidProof · 8 NonceMismatch · 9 StaleTimestamp · 10 NullifierReplayed · 11 InternalError · 12 Pending · 13 TimeLocked · 14 Cancelled · 15 TooManyPending · 16 Denied · 17 RateLimited. Codes 2–4 are only sent when uniform errors are switched off for debugging. By default all three become 16, Denied.

**Signed replies (v1.1).** Every reply payload is followed by a 64-byte Ed25519 signature from the guardian's identity key over `"zk-guardian:reply:v1" || reply type (1 byte) || BLAKE2b-256(request payload) || reply payload`. The owner pins each guardian's identity public key at enrollment; the client then refuses a reply that is unsigned, altered, signed by another key, or recorded from a different request (the request hash binds it). Integrity of a released share was already guaranteed by the commitment check; signing adds authentication of every status (Denied, TimeLocked, Pending) so a man-in-the-middle cannot fake one to stall a recovery.

Challenge rate limits: 120 per 60 s in total and 20 per 60 s per source address; open challenges for the enrolled account are evicted last (see THREAT_MODEL).

### 6.3 Guardian rules, in order

On **ParamsReq**: if the challenge rate limit allows it, reply with the enrolled account's parameters. For any other account, reply with stable fake parameters, `BLAKE2b-384(key = per-guardian random key, account_id)`, split into `kdf_salt` and `σ` with the default costs, so the answer does not reveal whether an account is enrolled.

On **ChallengeReq**:

- If more than 120 challenges were issued in the last 60 s, drop the connection without replying.
- Otherwise issue a fresh 32-byte random nonce. It is valid for 120 s and can be used once. At most 1024 nonces are open at a time, and the oldest are evicted first.

On **ShardRecoveryReq**:

1. `guardian_id`, `account_id` and `C` must match what this guardian enrolled. If not, reply **Denied**.
2. The nonce must be an open challenge that has not expired. It is consumed now, whatever happens next. If not, reply UnknownChallenge.
3. The requester's X25519 key must produce a session key. If not, reply BadRequest. Nothing has been spent yet.
4. Set `κ` to the requester key **from this request** and verify the proof for this guardian's `(account, epoch)` domain (6.1). A man in the middle who swaps the key breaks the proof.
5. `τ` must be within ±120 s of the guardian's clock.
6. `N` must not be in the spent set. If it is, reply NullifierReplayed.
7. With a time-lock configured:
   - If this `N` already has 3 open requests, reply TooManyPending.
   - Otherwise store `{N, requester key, release_at = now + delay}` under a random 16-byte id and reply **Pending** with the id and `release_at`.
8. Without a time-lock: add `N` to the spent set, then release the share (5).

On **ClaimReq**:

- Unknown id: reply Cancelled.
- Before `release_at`: reply TimeLocked.
- Otherwise remove the pending entry. If `N` was spent in the meantime, reply NullifierReplayed. If not, spend `N` and release the share to the requester key that was stored with the request.

On **CancelReq**: if the signature verifies under the enrolled veto key over the message `"zk-guardian:veto:v1:" || pending_id`, remove the pending entry.

**Spending the nullifier.** `N` is spent only when a share actually leaves the guardian. A request that is cancelled or never collected does not use up the epoch, so cancelling a thief's request never locks the owner out. When `spent_store_path` is set, the 32-byte `N` is appended to that file and `fsync`ed before the share is released, and the file is reloaded on start.

### 6.4 Recovery client

1. For each guardian: request a challenge, prove, then send ShardRecoveryReq with a fresh X25519 key pair. With a time-lock, wait, then send ClaimReq.
2. Open each response with the `crypto_kx` client session key. Discard any whose associated data names another account or guardian.
3. Combine using the subset search in section 4, and check the result against `Csec`.
4. Derive keys (section 7), sign, broadcast, and wipe `E` and every share.

## 6.5 Real-phone pilot (browser app, no server)

The browser app can run each role on a separate phone. The phones pass text codes (`ZKG1-<TYPE>-<base64url>`) through any messenger. The guardian logic is the same as in 6.3. Only transport and storage differ:

| Code | From → to | Contents |
|---|---|---|
| JOIN | guardian → owner | Guardian's name and a Curve25519 box public key created on the guardian's phone |
| INVITE | owner → guardian | The guardian's enrollment (sealed share, storage key, `C`, passphrase parameters, veto public key, delay, `Csec`), encrypted with `crypto_box_seal` to that guardian's key |
| CHAL | guardian → new phone | Account, epoch, guardian id, single-use nonce, timestamp, passphrase parameters, `Csec` |
| PROOF | new phone → guardian | Requester X25519 key, `C`, `N`, nonce, `τ`, DLEQ proof |
| SHARE | guardian → new phone | Share sealed to the new phone's session key (5) |
| CANCEL | owner → guardian | Pending id, signed with the owner's veto key |

Differences from 6.3:

- The challenge lifetime and the timestamp window are 15 minutes instead of 120 s, to allow for copy and paste.
- The new phone does not need to know the account id, because the guardian's CHAL code carries it. It needs only the passphrase.
- **Signed codes (v0.9).** Each guardian phone has an Ed25519 key, sent in its JOIN code. The owner pins the five keys in order (the roster), puts the roster in every enrollment, and binds it into the account id: `account = "acct-" || fp("zk-guardian:pilot-roster:v1" || C || roster[0..4])`. CHAL and SHARE codes carry `sig = Ed25519(sk, "zk-guardian:pilot-code:v1:" || TYPE || ":" || pack(fields))`. The recovering phone checks the signature against the roster key for that guardian, recomputes C from the typed passphrase and the served parameters, and refuses the CHAL unless the account id matches; later CHALs must carry the same roster, and each SHARE must be signed by its guardian's roster key. Someone who is not a guardian cannot produce a CHAL the phone accepts, and a wrong passphrase is caught on the phone before anything is sent. Enrollments made before v0.9 have no roster and must be set up again. Each guardian's key fingerprint is shown in the app so it can be compared by voice.
- **Human-factor features (v0.10).**
  - *Typed-back passphrase.* After setup the owner must type the 6 words back before invites are shown.
  - *Practice.* The owner's phone checks typed words against its record (`account == fp(tag || C || roster)` recomputed from the stored public KDF parameters); a new phone can check against any guardian's signed CHAL with the same binding. Nothing is sent, released or spent.
  - *Check-ins.* `ALIVE` code: `{account, guardianId, guardianName, ts}` signed with the guardian's roster key; the owner verifies it against the pinned roster and records the newest timestamp per guardian.
  - *Guardian backup file.* JSON `{zkg:"guardian-backup", v:1, kdf:{argon2id, ops 3, 64 MiB, salt}, nonce, ct}`; `ct = XChaCha20-Poly1305(pack(guardian state), AAD "zk-guardian:guardian-backup:v1")` under a key from Argon2id over a generated 6-word backup code (66 bits). Import refuses KDF settings below ops 3 / 64 MiB or above ops 10 / 1 GiB.
- **Family mode: heir path (v0.11).** Optional. The heir creates their own identity on their own device and sends a `HEIR` code `{label, C_h, params_h}` (public values only; the owner never sees the heir's words). Each enrollment stores `heir = {label, C_h, params_h, waitSec, account_h}` with `account_h = "heir-" || fp("zk-guardian:pilot-heir:v1" || C_h || roster || owner account)`, and `lastOwnerSeen` (setup time).
  - A guardian issues a heir challenge (`CHAL` with `role:"heir"`, `ownerAccount`, signed) only when `now - lastOwnerSeen >= waitSec` (minimum 30 days; UI offers 3, 6, 12 or 24 months). The heir's phone verifies the signature and recomputes `account_h` from the typed words.
  - The heir path is a second guardian instance with its own challenges, nullifiers and pending list; every heir release waits at least 7 days (`HEIR_DELAY`), and is refused again at release time if the owner became active meanwhile (`OwnerActive`). The owner's cancel code stops a pending heir request.
  - `lastOwnerSeen` moves forward on a valid owner proof, on an owner cancel of a heir request, and on a `PULSE` code `{account, ts, sig}` signed by the owner's cancel key over `"zk-guardian:pulse:v1:" || account || ":" || ts`. Missing pulses never limit the owner's own recovery.
- **QR transport.** Any code can also be shown as a QR code (byte mode, error correction M, or L above 1,200 characters) and scanned with the camera. The QR carries exactly the same string as copy-paste, so it changes no security property; it only removes the messaging app from the path when both phones are in the same room.
- **Disclosure.** Anyone holding a CHAL code (account id and KDF parameters) can test passphrase guesses offline; the v0.8 account id (a fingerprint of C) already allowed this. It is acceptable only because passphrases are generated (66 bits) and hardened with Argon2id: about 2^65 Argon2id runs at 64 MiB on average.
- Each guardian's state (enrollment, open challenges, spent nullifiers, pending releases) lives in that phone's browser storage, **encrypted at rest** (v0.8): AES-256-GCM with a fresh 12-byte IV per write and the storage name as associated data, under a WebCrypto key created non-extractable and kept in IndexedDB. A copied storage file, backup or browser-data sync holds only ciphertext. It does not stop code running inside the page or someone using the unlocked phone, and one share is useless alone anyway. Data saved by v0.7 is encrypted automatically on first load. Browsers without WebCrypto or IndexedDB fall back to plain storage. Clearing browser data deletes it.
- Codes carry only public data or data encrypted to the receiving device. A messenger that sees every code learns nothing that helps it get a share.
- There is no automatic alert channel. The guardian sees the requesting device's key and calls the owner. The owner's phone makes the CANCEL code.

## 7. Key derivation and chains

The 32-byte `E` is BIP-39 entropy. The seed is the standard BIP-39 PBKDF2 with an empty passphrase.

| Chain | Path | Signature | Networks allowed |
|---|---|---|---|
| Bitcoin | BIP-86 `m/86'/1'/0'/0/i` (coin type 1) | BIP-340 Schnorr, taproot key path | regtest, signet |
| Ethereum (full build only) | BIP-44 `m/44'/60'/0'/0/i` | secp256k1 ECDSA, EIP-1559 | Sepolia, Holesky, Hoodi, local dev |
| Solana (full build only) | SLIP-10 `m/44'/501'/i'/0'` | Ed25519 | devnet, testnet, localnet |

Every adapter refuses mainnet. Build with `-DZKG_BITCOIN_ONLY=ON` to compile Bitcoin support only: the Ethereum and Solana sources are not compiled, and the library contains no code for them.

## 8. Security properties and non-goals

| Property | Holds? | Notes |
|---|---|---|
| 2 guardians learn nothing about `E` | Yes | Information-theoretic (Shamir) |
| Only the holder of `x` gets an honest guardian to release | Yes | DLEQ soundness (discrete log, random oracle) |
| Proofs cannot be replayed, delayed or redirected | Yes | Single-use nonce, ±120 s timestamp, `κ` bound in the challenge |
| Guardians cannot link the same owner across accounts | Yes | Separate salts; nullifiers differ per domain (DDH) |
| A probe cannot learn whether an account is enrolled | Mostly | Uniform Denied; response timing is not padded |
| A thief holding `x` can be stopped | Only with a time-lock | 72 h delay and veto, and only if a free owner device sees the alert |
| **3 colluding guardians** | **No** | They can unseal and combine without a proof. This holds for every 3-of-5 scheme. Mitigations: independent guardians, a higher threshold, hardware-bound storage keys |
| **The dealer and recovery device never see the secret** | **No** | `E` exists whole on the owner device at setup and on the recovery device during recovery. Threshold signing (FROST, MuSig2) avoids this, but then the wallet is no longer a standard BIP-39 phrase usable in any wallet. That trade-off is deliberate and open for discussion |
| **Post-quantum security** | **No** | DLEQ soundness and the X25519 session keys rely on discrete log, which Shor's algorithm breaks. Shamir sharing is information-theoretic, and XChaCha20-Poly1305 with 256-bit keys keeps a comfortable margin. Replacing the identity proof and key exchange (for example, with hash-based or lattice primitives) is future work |
| Real separate devices | Pilot | Browser pilot (6.5): guardians on their own phones, codes by copy and paste, no server. Guardian storage encrypted at rest (non-extractable WebCrypto key) |
| Guardian authentication | Yes (v1.1) | Every reply is signed with the guardian's Ed25519 identity key and bound to the request (6.2). With the key pinned at enrollment, a fake guardian is rejected; without pinning, a fake guardian can still only deny service or return a bad share, which the subset search routes around |
| Persistence of open challenges and time-locks | No | Spent nullifiers persist; challenges and pending releases are in memory only |
| Recovery after every device is lost | Yes | Needs only the account id and the recovery passphrase (3.1). The passphrase is the weak point: forgetting it loses this path, and a guardian can guess it offline (66 bits, 64 MiB Argon2id per guess) |
| Inheritance without the owner's passphrase | Pilot (v0.11) | Family mode: a separate heir path opens only after a long owner silence (30 days minimum) plus a 7-day delay, and any owner check-in, recovery or cancel closes it (6.5) |
| Uniqueness (one recovery identity per real person) | No | A passphrase proves knowledge, not personhood. An attested-human identity source remains possible in place of 3.1 |

## 9. Test vectors and cross-checks

- `tests/data/key_vectors.inc`: BIP-39 entropy, with Bitcoin, Ethereum and Solana addresses that match the independent `bip_utils` library.
- `tests/data/bip341_vectors.inc`: the official BIP-341 vectors.
- `tools/zkg_xcheck`: a separate JavaScript port (`app/`) runs it to cross-check the identity commitment, nullifier, proof, Shamir combination, sealing and addresses against this C++ code, including the passphrase derivation (20 checks).
- `fuzz/fuzz_protocol.cpp`: libFuzzer over every decoder in 6.2. 3.5 million inputs produced no crashes, and every decoded message re-encodes to the same bytes.
- Test suites: 264 checks across 8 suites, plus 7 live Bitcoin Core regtest checks. They pass with zero warnings and under AddressSanitizer, UBSan and ThreadSanitizer. In the Bitcoin-only build, all 10 test targets pass.

## 10. Questions for reviewers

1. Is the DLEQ transcript in 6.1 complete? In particular, should `account_id`, `guardian_id` or the protocol version be absorbed separately from `d`?
2. Is `Hd = from_hash(H512(...))` an acceptable hash-to-group for this use, or should it follow RFC 9380 hash-to-curve for ristretto255?
3. Should shares adopt the SLIP-39 or codex32 encoding, for checksums and interoperability with hardware wallets, even though they are never shown to a person?
4. Is a nullifier that is fixed per (owner, account, epoch), and spent only on release, the right rule? Or should each guardian keep only rate limits?
5. What is the most practical step toward post-quantum recovery: replacing the identity proof, the session key exchange, or both?
6. For Bitcoin specifically, should recovery move away from rebuilding a single BIP-39 secret toward miniscript time-locked recovery paths (as in Liana), or toward FROST threshold signing?

Please send feedback as GitHub issues or discussions at https://github.com/zkguardian/zk-guardian. For security reports, see [SECURITY.md](../SECURITY.md).
