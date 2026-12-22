# Security log

Every security-relevant change, in the open. Mistakes included: that's the point.
Report problems privately via [SECURITY.md](SECURITY.md). A small bug bounty, paid in bitcoin, is planned once the project is funded.

| Date | Version | Change | Why |
|---|---|---|---|
| 2026-12-22 | v2 draft | **Bug fix:** the recovering phone's final step checked every guardian's answer against one shared context, but since fix 2.2 each guardian's context includes its own number, so correct answers from different guardians would have been rejected. It now takes a context per guardian; the in-app preview uses real per-guardian contexts too. Found by the new end-to-end message test. | A real recovery would have failed (or tempted a weaker shared context). No security weakness, but exactly the kind of mismatch an audit looks for. |
| 2026-12-22 | v2 draft | One canonical byte format for every v2 and guardian-replacement message (`app/src/messages.js`): strict decoding, one encoding per message, padding to 4 or 16 KiB, an abstract transport. Deterministic test vectors for every step (`docs/test-vectors/v2.json`). | Reviewers and other implementations can check exact bytes; message sizes no longer reveal the message type. |
| 2026-12-21 | v2 draft | Guardian replacement as a pure state machine (`app/src/rotation.js`): each epoch links to the last, guardians refuse older epochs, the switch needs 4 of 5 new guardians plus the owner's signature after the 72-hour window, old guardians return signed deletion receipts, and the app advises moving coins when old pieces may survive. Several owner factors (words, passkey, hardware key) now share one guess budget per account. | Replacing a guardian must not leave a working old set behind, and adding ways to log in must not add guesses. Not yet in the real-phone pilot. |
| 2026-12-21 | v2 draft | Hardening from a worst-case review: envelope bound to the guardians' key set, guardian-derived evaluation context, fake keys for unknown accounts, limiter immune to clock changes, 7-day cooldown after restoring a guardian from backup | See docs/DESIGN_HARDENING.md, section 2. Not yet in the real-phone pilot. |
| 2026-12-21 | v0.11+ | Guardians of several wallets: stale-backup warning; an owner's own phone can't guard their own wallet; readiness score | One phone can hold pieces of several wallets, and a backup made before the newest piece would silently miss it. |
| 2026-12-21 | v0.11+ | Draft v2 recovery (threshold OPRF) with per-guardian request limits and owner alerts, browser preview only | Removes offline guessing by a single guardian and makes 3 colluding guardians still need the passphrase. Not yet in the real-phone pilot. |
| 2026-12-21 | v0.11 | Reviewer guide, reproducible-build check (`tools/verify_build.sh`), tests no longer depend on one machine's paths | Lets outside reviewers verify exactly what runs. |
| 2026-12-20 | v0.11 | Family mode: heir path only after long owner silence plus a 7-day cancellable wait; owner activity re-checked at release | Inheritance without weakening the owner's path. |
| 2026-12-20 | v0.10 | Owner must type the 6 words back; practice checks; signed guardian check-ins; encrypted guardian backup files | Most real losses are human: forgotten words, lost guardian phones. |
| 2026-12-20 | v0.10 | Ask the browser for persistent storage; warn iPhone users to install the app | Browsers can evict website data; Safari can after 7 days without use. |
| 2026-12-18 | v1.1 protocol | Every guardian reply signed with its identity key and bound to the request | A fake guardian could previously return junk undetected (only denial of service). |
| 2026-12-18 | v0.9 | Per-source challenge limits; the owner's open challenges evicted last | A flood of requests could crowd out the real owner. |
| 2026-12-18 | v0.9 | Pilot codes signed by a per-guardian roster key bound into the account id | Stops swapping or forging guardian codes in the real-phone pilot. |
| 2026-12-18 | v0.8 | Generated-only recovery passphrases (66 bits); guardian storage encrypted at rest with a non-extractable key | Human-chosen passphrases are guessable; plain local storage is readable. |
| 2026-12-16 | v0.7 | Recovery identity from a generated passphrase via Argon2id; fake parameters for unknown accounts | Replaced a simulated identity; avoids revealing which accounts exist. |
| 2026-12-16 | v0.6 | 72-hour time-lock and veto, durable replay records, uniform errors, fuzzing | Gives the owner time to stop a thief; hardens the wire protocol. |

Known open issues are listed in [REVIEW.md](REVIEW.md), section 6.
