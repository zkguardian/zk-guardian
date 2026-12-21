# Design draft: threshold-OPRF recovery ("Proof-of-Owner Recovery v2")

Status: **draft for expert review, not implemented.** December 2026.
This is the change we are asking cryptographers about. It follows the password-protected secret sharing (PPSS) line of work: Bagherzandi, Jarecki, Saxena and Lu (2011); Jarecki, Kiayias and Krawczyk (2014); Jarecki, Kiayias, Krawczyk and Xu (2016, 2017 "TOPPSS"); and the deployed Juicebox protocol (Trapp and Ongaro, 2025). Nothing here is novel cryptography; the goal is to apply a studied construction to guardian phones and Bitcoin.

## 1. Why change

Today (v0.11) each guardian stores the owner's identity commitment `C` and a Shamir share of the wallet entropy. Two weaknesses follow:

1. **Offline guessing by one guardian.** A compromised guardian (or anyone holding a CHAL code) can test passphrase guesses offline against `C`. Generated 66-bit passphrases plus Argon2id make this impractical, but not impossible in principle.
2. **Collusion.** Any 3 guardians who conspire can rebuild the wallet directly from their shares, without the passphrase. This is true of every plain 3-of-5 scheme (SLIP-39, codex32, ZK-Guardian v0.x).

## 2. Idea in one paragraph

Instead of splitting the wallet secret, split an **OPRF key**. The owner's passphrase goes through a threshold OPRF evaluated by the guardians, blinded, so no guardian sees the passphrase or the result. The result unlocks a small encrypted envelope holding the wallet entropy. Fewer than 3 guardians learn nothing about the passphrase or the wallet, and cannot test guesses offline. **Even 3 colluding guardians still need the passphrase**; with the OPRF key reconstructed they can test guesses offline, but against a generated 66-bit passphrase hardened with Argon2id that is about 2^65 expensive evaluations on average. Collusion changes from "takes the wallet" to "must also break the passphrase."

## 3. Construction (2HashDH threshold OPRF over ristretto255)

Notation: `G` ristretto255 base point; `H1` hash-to-group; `H2`, `KDF` hash functions; `t = 3`, `n = 5`.

**Setup (owner's device, once):**
1. Generate passphrase `pw` (6 BIP-39 words) as today.
2. Pick OPRF key `k` (random scalar). Shamir-split `k` into `k_1..k_5` over the scalar field, threshold 3. Public verification keys `K_i = k_i·G`.
3. Compute `y = k·H1(pw')` where `pw' = Argon2id(pw, salt, params)`; `rwd = H2(pw', y)`.
4. Envelope `E = AEAD(key = KDF(rwd, "envelope"), plaintext = wallet entropy, ad = account || epoch)`.
5. Each guardian `i` receives `{k_i, K_1..K_5, E, salt, params, account, epoch, veto key, delay, roster}` sealed to its phone, as invites are today. `k` and `rwd` are wiped.

**Recovery (new phone, nothing but `pw`):**
1. Phone gets `salt, params` and `E` from any guardian (public values), computes `pw'`, picks random blind `r`, sends `B = r·H1(pw')` to each guardian.
2. Guardian `i` (after its rate limit, delay and cancel checks) returns `Z_i = k_i·B` plus a **DLEQ proof** that `log_G(K_i) = log_B(Z_i)`, signed with its identity key and bound to the request.
3. Phone verifies each proof, combines any 3 valid answers with Lagrange coefficients in the exponent: `k·B = Σ λ_i·Z_i`, unblinds `y = r⁻¹·(k·B)`, computes `rwd`, decrypts `E`. A wrong passphrase gives a wrong `rwd` and the AEAD check fails; the phone learns nothing else.

**What a guardian learns:** a blinded point, uniformly random to it. It cannot tell a right guess from a wrong one. Each answer costs an online request that the guardian rate-limits.

## 4. How existing features carry over

| Feature | v0.x (today) | v2 (this draft) |
|---|---|---|
| Owner proof | DLEQ against stored `C` | Knowing `pw` is the only way to open `E`; guardians just evaluate |
| Offline guessing by 1 guardian | Possible (mitigated by 66-bit + Argon2id) | Not possible with fewer than 3 guardians |
| 3 colluding guardians | Rebuild the wallet | Still need the passphrase |
| 72-hour delay, owner cancel | Per release | Per evaluation request; same veto key |
| Rate limiting | Per address, per account | Per account; every guess needs 3 guardians, so online guessing is bounded by the slowest 3 |
| Signed replies | Yes | Yes, plus the DLEQ evaluation proof (detects a lying guardian) |
| Family mode | Heir identity per enrollment | Separate OPRF key share set and envelope for the heir's own words |
| Any BIP-39 wallet | Yes | Yes (the envelope holds the same entropy) |

## 5. Open questions for reviewers

1. **Rate limiting without coordination.** Guardians are phones that are rarely online and cannot share state. Is per-guardian, per-account limiting (for example 10 evaluations per day, then exponential back-off) enough, given that an attacker must get 3 guardians to answer every guess? Should the delay apply to every evaluation, or only after N failures, which guardians cannot observe?
2. **Failure counting.** A guardian cannot tell a wrong guess from a right one. Juicebox handles this with per-realm attempt counters and a final commit step. What is the right analogue with phone guardians and no server?
3. **Envelope placement.** Is it acceptable for every guardian to hold a copy of `E`, given that `E` is only useful with the OPRF output?
4. **Key rotation.** Re-sharing `k` when a guardian is replaced (proactive secret sharing) versus generating a new `k` and envelope; the second is simpler and matches our epoch model.
5. **Post-quantum.** The 2HashDH OPRF is discrete-log based. Recent work (for example BeaverDam, 2026) gives post-quantum threshold key recovery; is a hybrid worth it at this stage?
6. **Argon2id before the OPRF.** Is client-side hardening before `H1` still useful, given the OPRF already prevents offline guessing below the threshold? We keep it because it is what slows down 3 colluding guardians.

## 6. Prototype (draft branch)

A first implementation of section 3 lives on the `v2-toprf-draft` branch: `app/src/toprf.js` (setup, blinding, guardian evaluation with a DLEQ proof bound to the request, verification, Lagrange combination in the exponent, unblinding and the envelope) and `app/test/toprf.mjs` (18 checks: every 3-of-5 subset recovers, a wrong passphrase opens nothing, 2 guardians are refused, a lying guardian is caught and routed around, proofs are bound to context, key and blinded element, envelopes are bound to account and epoch). It is not wired into the app and has no rate limiting yet (question 5.1).

## 7. Plan

1. Expert feedback on sections 3 and 5 (emails sent December 2026; Delving thread).
2. Implement in the JavaScript pilot behind a version flag, with test vectors, then mirror in the C++ reference and cross-check byte for byte, as with v0.x.
3. Ship as protocol v2 (a new account format; v0.x wallets keep working and can migrate by re-enrolling).

We will credit every reviewer who shapes this design.
