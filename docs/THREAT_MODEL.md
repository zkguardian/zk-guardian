# ZK-Guardian threat model

Dec 12, 2026 · updated Dec 16, 2026

ZK-Guardian protects one 32-byte master secret by splitting it 3-of-5 across independent guardians. A guardian releases its share only after a fresh zero-knowledge proof from the enrolled owner. This model was written for prototype v0.5 and is extended by the dated sections below, through v0.11: what each adversary can and cannot do, and which assumptions those limits rest on.

## Scope

The system has four parts:

- **Owner device.** It generates the master secret, splits it with Shamir's Secret Sharing over GF(2^8) (threshold t = 3, n = 5), and enrolls an identity commitment with each guardian.
- **Guardians.** Five independent peers, each holding one share sealed with XChaCha20-Poly1305 under its own storage key and bound to (account, guardian, share index, epoch). Each runs its own challenge store and nullifier registry.
- **Recovery device.** A new device with an ephemeral X25519 session key. It requests challenges, sends a Chaum-Pedersen (DLEQ) proof on ristretto255, and receives each share re-sealed to its session key.
- **Chain adapter.** It derives signing keys from the recovered secret and signs and broadcasts on a test network. The secret itself is chain-agnostic.

In scope: the cryptographic protocol, the guardian service, and the recovery client. Out of scope: the design of the uniqueness attester, wallet software outside the adapter, and the operating-system security of each machine. Their failure modes are still listed where they matter.

## Assets and security goals

| Asset | Where it lives | Goal |
| --- | --- | --- |
| Master secret (32 bytes) | Owner device; briefly on the recovery device | Never reconstructible by fewer than t parties; zeroized right after use |
| Shares (33 bytes each) | One per guardian, sealed at rest | Confidential and tamper-evident; useless outside their (account, guardian, index, epoch) binding |
| Guardian storage keys | Each guardian | Confidential; compromise exposes only that guardian's share |
| Recovery passphrase (and the identity secret derived from it) | The owner's memory; re-derived with Argon2id on any device using the public parameters the guardians serve | Never sent; only C = x·G and per-domain nullifiers leave the device. Offline guessing by a guardian is bounded by 66 bits and a 64 MiB Argon2id run per guess |
| Nullifier registries | Each guardian | Integrity: a spent nullifier stays spent, including across restarts |
| Session keys | Recovery device and guardian, per request | Released shares readable only by the device that proved |

The system aims for four properties:

1. **Confidentiality.** Fewer than t guardians, with any amount of network access, learn nothing about the secret.
2. **Owner-only release.** A guardian releases its share only to the enrolled owner, in a fresh session, to that session's key.
3. **One release per epoch.** Each guardian releases its share at most once per (owner, account, epoch). In the browser demo, a time-locked request that is cancelled or never collected does not count, so vetoing a thief never locks the owner out. After a recovery, the owner rotates to a new epoch.
4. **Privacy.** Guardians learn nothing about the owner beyond the enrolled commitment. Commitments for different accounts are unlinkable because each uses a fresh salt.

## Trust assumptions

Every guarantee in this document holds only while these assumptions hold.

- **A1. Fewer than t guardians collude or are compromised.** This is the base assumption of threshold sharing. No proof system can replace it (see the next section).
- **A2. Guardians are independent.** They have no shared operator, cloud account, software supply chain, or legal jurisdiction that would let one party reach t of them. Independence is a social and operational property. The code cannot enforce it.
- **A3. The identity secret stays secret.** Since v0.7 it comes from a generated 6-word recovery passphrase (Argon2id, 64 MiB), not from an attester. Anyone who learns the passphrase can prove as the owner; the 72-hour time-lock and veto are the defence. An attested-human identity source (one secret per real person) remains a possible alternative. Guardians trust whichever commitment C was enrolled for the account, so enrollment is the root of trust.
- **A4. Enrollment was authentic.** Each guardian received the real owner's C over an authenticated channel. An attacker who swaps C at enrollment owns the account from day one.
- **A5. The recovery device is not compromised at the moment of recovery.** It holds the reconstructed secret in memory for milliseconds. Malware present at that moment can copy the secret.
- **A6. Standard cryptographic hardness.** This covers discrete log on ristretto255, XChaCha20-Poly1305 and BLAKE2b security, and the random-oracle model for the Fiat-Shamir transform.
- **A7. Guardian clocks are within about 60 seconds of true time.** Freshness uses a ±120-second window.

## Adversary controlling k guardians (t = 3, n = 5)

Secrecy holds while k ≤ 2, and recovery stays possible while k ≤ 2. At k ≥ 3 the secret is lost to the adversary, with no owner involvement and no proof required.

| k | Learns about the secret | Can steal funds | Can block recovery | Other powers |
| --- | --- | --- | --- | --- |
| 0 | Nothing | No | No (only through denial-of-service floods) | Can flood challenge requests and evict pending challenges |
| 1 | Nothing: one Shamir share is statistically independent of the secret | No | No: 4 honest guardians remain | Sees enrolled C and the nullifier at recovery time; can log when a recovery happens; can return a bad share |
| 2 | Nothing: any t − 1 shares reveal zero information | No | No: exactly 3 honest guardians remain | Can return 2 bad shares. The seed commitment detects this but cannot say who sent them (see gaps) |
| 3 | **The whole secret.** They decrypt their own stored shares and interpolate offline | **Yes** | Yes: only 2 honest guardians remain | No zero-knowledge proof, challenge, or nullifier is involved. The protocol never runs |
| 4–5 | The whole secret | Yes | Yes | Full control |

**Why the zero-knowledge layer cannot help at k ≥ 3.** The proof gates what an honest guardian releases. A colluding guardian simply ignores the gate and decrypts its own share with its own storage key. The real mitigations:

- **Social:** guardians that are truly independent (A2). Never several devices or accounts belonging to one person or one company.
- **Threshold:** a higher t (for example 4-of-7) raises the collusion bar but lowers tolerance for lost guardians.
- **Proactive secret sharing:** periodically re-randomize shares under a new epoch, so an attacker must compromise t guardians within one epoch, not over the account's lifetime.
- **Hardware:** bind each storage key to an HSM, TPM, or secure enclave that releases the share only after verifying the proof itself. Collusion then means breaking hardware, not just deciding to collude.

**Forced-recovery window.** An adversary holding fewer than t guardians gains nothing by triggering a recovery: honest guardians still demand a valid proof from the owner. With t guardians, triggering a recovery is pointless, because they already have the secret.

## Other adversaries

| Adversary | Blocked by | Residual risk |
| --- | --- | --- |
| Passive network observer | Shares re-sealed per session to an ephemeral X25519 key | Traffic analysis shows that a recovery is happening and with which guardians |
| Active man-in-the-middle swapping the session key | Session key bound into the proof transcript; a swap fails verification | Without guardian authentication (v0.5 has none), an attacker can impersonate a guardian and deny service |
| Replay of a captured request | One-time challenge nonces, a ±120 s freshness window, and per-guardian nullifiers | None found in tests |
| Impostor (different human) | Enrolled commitment check, plus DLEQ soundness: proving for someone else's C requires their x | Breaks if the attester issues the impostor the victim's attestation secret (A3) |
| Forger who knows the public C and N | Discrete log on ristretto255 | None under A6 |
| Coercion (owner forced to prove) | 72-hour time-lock with a veto signed by the owner's device key (C++ guardians and browser demo) | A coerced owner can also be forced to skip the veto. The delay only helps if someone free can cancel |
| Malware on the recovery device | Secret held for milliseconds in locked, zeroized memory | Malware present during those milliseconds can copy the secret (A5) |
| Malicious chain node or RPC endpoint | Test-network-only guard; seed zeroized before broadcast | Can censor or lie about balances. Cannot steal: it never sees keys |
| Denial-of-service flooder | 64 KiB frame cap, I/O timeouts, bounded challenge store | Evicting old challenges can starve legitimate users; needs rate limits or proof-of-work |

## What the zero-knowledge layer provides

The proof lets an honest guardian distinguish the enrolled owner from everyone else, privately. It does not create uniqueness, and it does nothing against colluding guardians.

**Provides (v0.5, Chaum-Pedersen DLEQ on ristretto255):**

- Proof of knowledge of x such that C = x·G (the enrolled commitment) and N = x·H\_domain (the nullifier), without revealing x.
- Binding to the challenge nonce, timestamp, nullifier domain (account + epoch), and the requester's session key.
- One-time use per guardian and epoch, through the nullifier registry.
- Unlinkability across accounts, when each account is enrolled with a fresh salt.

**Does not provide:**

- **Uniqueness of humans.** That comes entirely from the attester (A3). A planned set-membership circuit ("I hold one of the attester's registered secrets, without revealing which") adds anonymity toward the attester. It still relies on the attester being honest.
- **Anonymity toward guardians.** Each guardian already knows the account and its enrolled C. The proof hides the attestation secret, not the account being recovered.
- **Protection against k ≥ 3 guardians,** as covered in the k-guardian section above.
- **Protection against coercion.** A coerced owner produces a valid proof.

## Known gaps and mitigations

The wire protocol is fuzzed with libFuzzer (3.5 million inputs, no crashes). Gaps fixed on Dec 16 are marked below.

The three gaps that most change the threat picture are guardian authentication, persistent nullifiers, and attributable shares. Each one weakens a guarantee stated above.

| Gap | Weakens | Mitigation | Status |
| --- | --- | --- | --- |
| No guardian authentication on the transport | Availability against a man-in-the-middle | Noise IK or TLS 1.3 with guardian keys pinned at enrollment | Open |
| Nullifier registry kept in memory only | One release per epoch (a restart reset replay protection) | Spent nullifiers appended and fsynced before a shard leaves, reloaded on start | Fixed (Dec 16); open challenges and pending time-locks are still memory-only |
| Bad shares detected but not attributed | Attribution when 1–2 guardians are malicious | Feldman/Pedersen verifiable secret sharing | Partly fixed: recovery now tries every t-subset, so a bad share no longer blocks it; attribution still open |
| No proactive re-sharing | Long-term collusion resistance | Epoch-based share refresh; rotate after every recovery | Open |
| Storage keys held in process memory | k-guardian collusion and theft | HSM, TPM, or enclave that verifies the proof before unsealing | Open |
| No rate limiting | Denial of service | Per-source limits and proof-of-work on challenge requests | Partly fixed: global challenge rate limit; per-source limits and proof-of-work open |
| Distinct error codes | Privacy: they reveal whether an account is enrolled | One uniform error to unauthenticated callers | Fixed: one `Denied` before any proof is checked |
| No time-lock or veto | Coercion and stolen attestations | Delayed release with owner notification and veto | Fixed: C++ guardians and browser demo (72 h, Ed25519 device-key veto, nullifier spent only on release); notification delivery is up to the app |
| Released shard lost in transit (C++) | Recovery: that guardian has spent its nullifier for the epoch | Re-deliver to the same session key, or recover from the other guardians and rotate | Open |
| Replacing a guardian does not revoke its old share | Collusion resistance: an ex-guardian's old share still combines with other old-epoch shares of the same secret | When removing a guardian, move funds to a new secret | Open |
| No inheritance path | Recovery after the owner's death | Designated heirs with a long time-lock and veto by the owner's devices | Open |
| Cancelled time-lock spent the nullifier, locking the owner out (found Dec 16) | Recovery after vetoing a thief | Nullifier now spent only when a shard is released; open requests per owner capped at 3; invalid session keys checked before the nullifier is spent (C++) | Fixed |
| Identity is a passphrase, not an attested human | Uniqueness; a forgotten passphrase loses the all-devices-lost path | Attested-human identity source with a set-membership proof, as an alternative to the passphrase | Open (passphrase identity done Dec 16, 2026) |
| Test-only Ed25519 wallet keys | Real-world usability | Done in v0.5: BIP-39 secret, secp256k1 (BIP-32/86/44) and SLIP-10 ed25519 keys, Bitcoin, Ethereum and Solana adapters; verified against live Bitcoin Core regtest | Done |
| Session key bound into the proof | (Closed) man-in-the-middle shard theft | Done in v0.4 via context\_binding | Done |

## Changes in v0.8 (December 2026)

- **Generated passphrases only.** The C++ library and the app now accept a recovery passphrase only if it has at least 6 words, all from the BIP-39 list. The earlier path that allowed a person-chosen phrase (24+ characters, 4+ words) is removed: human-made phrases are guessable offline by anyone who obtains a guardian's stored commitment. A typo is caught before any key derivation.
- **Pilot guardian storage encrypted at rest.** See SPEC section 6.5. Residual risk: malicious code in the page, or an attacker using the unlocked phone, can still use the key. A share alone reveals nothing about the wallet.

## Changes in v0.9 (December 2026)

- **Signed guardian codes in the pilot.** CHAL and SHARE codes are signed by a per-guardian Ed25519 key that the owner pins and binds into the account id (SPEC 6.5). A phishing CHAL from someone who is not a guardian is refused, and a forged or tampered SHARE is refused and attributed. A compromised guardian can still sign its own codes; that is covered by the 3-of-5 threshold and the commitment check.
- **Offline guessing from codes, disclosed.** A CHAL code lets its holder test passphrase guesses offline. This was already true of the v0.8 account id. Generated 66-bit passphrases plus Argon2id make it impractical; this is why person-chosen passphrases were removed.

## Flood resistance (December 2026)

- Each network address has its own challenge budget (default 20 per 60 s) inside the global one (120 per 60 s), so one flooder cannot use up everyone's budget.
- Open challenges for the enrolled account are evicted last (up to 16 kept), so a flood of requests for other account ids cannot push out the real owner's challenge before the proof arrives. Responses are identical for every account id, and a missing nonce and a bad proof both return the same uniform Denied, so this reveals nothing about enrollment.
- Not solved yet: an attacker with many addresses, or one who knows the account id and floods it directly. The planned fix is proof-of-work on challenge requests above a load threshold; it needs a wire-format change (protocol v2).

## Signed guardian replies (December 2026)

Every guardian reply is signed with the guardian's Ed25519 identity key and bound to the request it answers (SPEC 6.2). With the identity key pinned at enrollment, a network attacker can no longer fake a Denied, TimeLocked or Pending status or replay an old reply. Residual: a client that does not pin the key (first contact, tests) only strips the signature; a compromised guardian can still sign false statuses about itself, which the 3-of-5 threshold tolerates.

## Browser storage eviction (found Dec 20, 2026)

Safari deletes a website's script-writable storage (localStorage, IndexedDB) after 7 days of Safari use without the site being opened, unless it is installed as a Home Screen web app. A guardian using the pilot in plain Safari could silently lose their piece. Mitigations now: the app requests persistent storage, and the guardian screen shows a prominent warning on iPhone until the app is installed. Planned: an encrypted guardian backup file, and a periodic "still there?" check-in so the owner can re-share while 3 guardians remain.

## Human-factor protections (v0.10, December 2026)

The likeliest losses are human, not cryptographic. Now addressed in the pilot:
- **Forgotten passphrase:** typed-back confirmation at setup; a practice check on the owner's phone or against any guardian's signed challenge, which releases nothing.
- **Guardians fading away or losing data:** signed check-ins so the owner sees who is still reachable (and is told to re-share while 3 remain); an encrypted guardian backup file locked by a generated 6-word code; install prompt and persistent-storage request against browser eviction.
- **Social engineering:** the app tells the owner nobody from ZK-Guardian will ever ask for the words; guardians confirm key fingerprints by voice; the 72-hour delay is on by default.

Residual: a guardian backup file plus its code is equivalent to that guardian's piece, so the file and code must be kept apart (same as any backup). Practice checks, like any check of the passphrase, are offline-guessable by whoever holds the record or a CHAL; this is why passphrases are generated.

## Family mode (v0.11, December 2026)

Purpose: a wallet should not die with its owner. The heir path adds a second way to recover, so it adds risk; the design limits it:
- **Thief pretends the owner is gone.** The path opens only after the owner's chosen silence (30 days minimum, 3 to 24 months in the app), any owner activity resets it, every heir release waits 7 days, guardians are told to call the owner first, and the owner's cancel code stops it.
- **Heir and 3 guardians collude.** Same as any 3-of-5 collusion: they could already rebuild the secret without the heir path. The heir path adds no new collusion power beyond the timing gate.
- **Heir's words stolen.** The thief still needs 3 guardians to cooperate after the silence period, then a 7-day wait. Heir words are offline-guessable from a heir challenge only as owner words are (66-bit generated, Argon2id).
- **Set-and-forget owners.** Missing check-ins never locks the owner out; it only lets the heir path open. Long-term holders should pick 12 or 24 months and send an "I'm still here" code once a year.
- **Residual:** an owner who is alive but out of contact for the whole period and also misses the 7-day window could see the heir recover. That is the trade-off the owner chooses with the period length.

## Guardians of several wallets (December 2026)

One person often protects more than one wallet: a parent, a sibling, a friend. That is good for adoption and creates three risks:

- **Correlated loss.** One phone holds several pieces. Losing or wiping it hurts every wallet at once. Mitigation: the app tracks what the guardian's encrypted backup covers and warns when a newer piece is missing from it.
- **Concentration.** A popular guardian is a higher-value target, and inside a close family any 3 members could combine pieces of any family wallet. Mitigation (guidance, not enforced): mix in one or two guardians from outside the household; heirs should not also guard the same wallet.
- **Cross-wallet linkability.** A guardian uses one signing key per phone, so owners of different wallets who compare guardian-key fingerprints can tell they share a guardian. Acceptable for the pilot; per-wallet guardian keys are on the roadmap.

Enforced: one guardian key can't appear twice in one wallet, and an owner's phone can't use its own guardian code in its own wallet (losing that phone would lose that piece too).

## Related work and the main open design question (December 2026)

ZK-Guardian is in the family of **password-protected secret sharing (PPSS)**: Bagherzandi, Jarecki, Saxena and Lu (2011); Jarecki, Kiayias and Krawczyk (2014); Jarecki, Kiayias, Krawczyk and Xu (2016, "How to Protect Your Bitcoin Wallet Online"; 2017, TOPPSS); deployed systems such as Juicebox (Trapp and Ongaro, 2025) and Signal's Secure Value Recovery; and contact-based recovery such as Kintsugi (2025).

Key difference: PPSS schemes built on a threshold OPRF guarantee that up to t compromised servers learn nothing about the secret **or the password**, so there is no offline guessing. In ZK-Guardian today each guardian stores the identity commitment C, so one compromised guardian (or anyone holding a CHAL code, see v0.9) can test passphrase guesses offline; this is tolerable only because passphrases are generated (66 bits) and hardened with Argon2id. The leading candidate fix is to replace the commitment-plus-DLEQ owner proof with a threshold OPRF (for example 2HashDH with DLEQ-verified evaluations, as in TOPPSS and Juicebox), keeping ZK-Guardian's guardian-phone model, cancel window and family mode. This is the first question for outside cryptographic review.

