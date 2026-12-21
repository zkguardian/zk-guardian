# Roadmap (2027)

Mission: stop bitcoin from being lost forever, by helping as many people as possible keep their savings recoverable, without handing them to a company.

We stay below 1.0 until an independent audit. Dates are goals, not promises.

## Now to end of January: get it reviewed, get it used
- [x] Reviewer guide, review brief and exact-source release (v0.11.0)
- [x] Draft v2 recovery (threshold OPRF) with per-guardian request limits and owner alerts, plus a browser preview
- [x] Printable guardian cards and an heir letter (no secrets on either); yearly recovery-drill reminder; larger-text mode
- [x] Recovery readiness score: a checklist on the owner's screen (recent practice, guardians checked in) with the next step to take
- [x] Reproducible-build check and a public security log
- [ ] Expert feedback on the v2 design and its open questions
- [ ] First real family tests on test networks; measure setup time (goal: under 10 minutes)
- [ ] v0.12: v2 in the real-phone pilot behind an opt-in switch, after review

## Hardening plan (see docs/DESIGN_HARDENING.md)
- [x] v2 fixes: key-set binding, guardian-derived context, fake keys for unknown accounts, clock-proof limiter, restore cooldown
- [x] Guardian replacement as a pure state machine: commit after 4 of 5 and owner finalization after the 72-hour window, min_epoch, signed deletion receipts, sweep advice
- [x] One shared limiter budget per account across owner factors; uniformity tests for unknown accounts and unenrolled factors
- [ ] Freeze the v2 core (about 1,500 lines) behind an abstract transport interface, publish test vectors, send docs/AUDIT_SCOPE.md for fixed quotes
- [ ] Trademark search for the ZK-Guardian name, then a permanent domain (zkguardian.org or .app), then a passkey (WebAuthn PRF) owner factor behind a flag
- [ ] Minimal blind relay (pairwise mailboxes, padded sealed messages, two relays, opaque wake-up pushes, optional email alerts for cancels)

## February to April: make it Bitcoin-native and easy
- **Miniscript mode:** coins carry their own time-locked recovery path (the approach Liana uses); guardians help only if the normal path fails.
- **Starter mode:** 2-of-3 for people with fewer trusted contacts, with the trade-off explained plainly.
- **Spanish** and other languages; accessibility review aimed at older parents.
- **Hardware support:** guardians can keep their piece on a hardware signing device.
- **Wallet conversations:** open-source wallets focused on self-custody.

## May to August: earn trust at scale
- Independent security audit, then a small bug bounty paid in bitcoin.
- A written, implementable standard (BIP-style) so any wallet can adopt guardian recovery.
- Talks and demos at Bitcoin meetups and conferences.

## Guardian families
The long-term picture: families where everyone protects someone, and children grow up knowing how recovery works.
- [x] One person can guard several wallets, with a stale-backup warning; nobody can guard their own wallet or hold two pieces of one
- [ ] Family circle view: who protects whom, at a glance, without revealing anything secret
- [ ] Guardian succession: replace a guardian (new epoch) when someone moves away, ages, or passes, guided by the readiness score
- [ ] Per-wallet guardian keys, so owners of different wallets can't tell they share a guardian
- [ ] Family drill mode: a yearly practice run with pretend test money that kids can join

## Later
- FROST threshold signing, so the wallet key never exists whole on any device.
- Post-quantum upgrade path for the owner proof.
- A guided family-setup service. Non-custodial by design: we never hold anyone's keys.

## What we measure
Families set up · guardians still active after 6 and 12 months · successful practice drills · expert reviews · bugs found and fixed.

## Riskiest assumptions we're testing first
1. Will people actually pick 5 guardians, or stall at 2 or 3?
2. Do guardians keep their phones and data for years? (Backups, check-ins and drills are the answer; the family tests measure it.)
3. Will Bitcoiners trust a pseudonymous project? Open code, reproducible builds, a public security log and an audit are our answer.
