# Roadmap (2027)

Mission: stop bitcoin from being lost forever, by helping as many people as possible keep their savings recoverable, without handing them to a company.

We stay below 1.0 until an independent audit. Dates are goals, not promises.

## The 2027 plan in five phases
Each phase has one main goal. Within a phase we keep to about one build task, one outreach task and one hands-on test per week, so nothing important gets rushed.

### Phase 1, wind-up (Dec 22, 2026 to Jan 3, 2027): finish the core, test with a real family
- [x] Reviewer guide, review brief and exact-source release (v0.11.0, v0.12.0)
- [x] Draft v2 recovery (threshold OPRF) with per-guardian request limits, owner alerts and hardening fixes 2.1 to 2.5
- [x] Guardian replacement as a pure state machine: commit after 4 of 5 and owner finalization after the 72-hour window, min_epoch, signed deletion receipts, sweep advice
- [x] One shared guess budget per account across owner factors; uniformity tests for unknown accounts and unenrolled factors
- [x] Printable guardian cards, heir letter, readiness score, yearly drill reminder, larger-text mode, guardians of several wallets
- [x] One message layer behind an abstract transport interface, plus published test vectors (docs/test-vectors/)
- [ ] First real family test on test networks; measure setup time (goal: under 10 minutes)
- [ ] Trademark check for the name, then a permanent domain (zkguardian.org or .app)

### Phase 2, review and freeze (January to March): outside eyes, then lock the core
- [ ] January: expert follow-ups, one forum post, grant applications and follow-ups (OpenSats, OTF, Spiral, HRF)
- [ ] January: app moves to the permanent domain; v0.13 release with the core-freeze candidate and test vectors
- [ ] January: follow up with the OTF Security Lab (audit requested Dec 16) and send [docs/AUDIT_SCOPE.md](docs/AUDIT_SCOPE.md) to three audit firms for fixed quotes
- [ ] February: passkey (Face ID / fingerprint) owner factor behind a switch, printed words as the fallback
- [ ] February: guardian succession in the pilot (uses the replacement state machine), family circle view, per-wallet guardian keys
- [ ] February: second family test; fuzzing and timing tests on the v2 core
- [ ] March: freeze the core and tag it for the audit (v0.14-audit); hand over the auditor kit
- [ ] March: research note on Miniscript mode (coins carry their own time-locked recovery path)

### Phase 3, audit (April to June): auditors review the frozen core while we build around it
- [ ] Independent audit of the v2 core (depends on funding; the OTF Security Lab is our first choice)
- [ ] Minimal blind relay outside the audited core: pairwise mailboxes, padded sealed messages, two relays, opaque wake-up pushes, optional email alerts for cancels
- [ ] Starter mode (2-of-3) with the trade-off explained plainly; Spanish translation; accessibility review aimed at older parents
- [ ] Guardians can keep their piece on a hardware signing device (research and prototype)

### Phase 4, pilot (July to September): real families, test networks only
- [ ] Every audit finding fixed and published in [SECURITY-LOG.md](SECURITY-LOG.md); public audit report
- [ ] A small bug bounty paid in bitcoin
- [ ] 20-family pilot on signet with a written report (setup time, guardians still active, drills passed)

### Phase 5, standard and v1.0 (October to December)
- [ ] A written, implementable standard (BIP-style) with test vectors, so any wallet can adopt guardian recovery
- [ ] Conversations with open-source self-custody wallets about adopting it
- [ ] Talks and demos at meetups and conferences
- [ ] v1.0 on test networks. A small real-money trial only after a clean audit, with low limits and clear warnings

## How ZK-Guardian stays free and still pays for itself
The promise: protecting and recovering your own wallet is free, forever. No token, no custody, no charge to get your own money back.
- [x] Public promise and business model (README, FUNDING.md, overview page)
- [x] "Is your bitcoin recoverable?" 2-minute check on the website: free, no wallet needed, nothing leaves the device
- [ ] Ten short interviews with people who hold bitcoin: "If you lost your phone tomorrow, what happens?" (Phase 1 and 2)
- [ ] Bitcoin (Lightning) donations, listed openly in FUNDING.md (after the permanent domain)
- [ ] Waitlist for guided family setup, to test whether people would pay for help (Phase 2)
- [ ] Backup-guardian service design: holds at most 1 of 5, no signing, clear exit (after the audit)
- [ ] First wallet-integration conversations, using the frozen core and the SDK (Phase 5)
- [ ] Company formed with legal advice; later a foundation to hold the open standard and the free promise (Phase 5)

## Guardian families
The long-term picture: families where everyone protects someone, and children grow up knowing how recovery works.
- [x] One person can guard several wallets, with a stale-backup warning; nobody can guard their own wallet or hold two pieces of one
- [ ] Family circle view: who protects whom, at a glance, without revealing anything secret
- [ ] Guardian succession: replace a guardian (new epoch) when someone moves away, ages, or passes, guided by the readiness score (the state machine underneath is done; the screens come in Phase 2)
- [ ] Per-wallet guardian keys, so owners of different wallets can't tell they share a guardian
- [ ] Family drill mode: a yearly practice run with pretend test money that kids can join

## Later
- FROST threshold signing, so the wallet key never exists whole on any device.
- Post-quantum upgrade path for the owner proof.
- Paid optional services (guided family setup, backup guardian, business tools), only after the audit and legal review. Non-custodial by design: we never hold anyone's wallet, and recovery help never depends on payment.

## What we measure
Families set up · guardians still active after 6 and 12 months · successful practice drills · expert reviews · bugs found and fixed.

## Riskiest assumptions we're testing first
1. Will people actually pick 5 guardians, or stall at 2 or 3?
2. Do guardians keep their phones and data for years? (Backups, check-ins and drills are the answer; the family tests measure it.)
3. Will Bitcoiners trust a pseudonymous project? Open code, reproducible builds, a public security log and an audit are our answer.
