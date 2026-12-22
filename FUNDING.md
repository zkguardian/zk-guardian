# Funding and spending

ZK-Guardian is free, open-source software (Apache-2.0). This page lists every grant
we apply for, every dollar we receive, and what it is spent on. It is updated at
least once a quarter.

Grants are not loans or investments: funders do not get money or ownership back.
What they get is public work. All code, the [specification](docs/SPEC.md), the
[threat model](docs/THREAT_MODEL.md) and the tests stay in this repository for
anyone to read, run and audit.

## How the project pays for itself over time

Grants fund the open core and the audits now. Over time a company will pay for the work through optional services, while the core stays free:

- **Free forever:** setting up, being a guardian, recovering your own wallet, the app, the code and every security fix. No token, and we never hold anyone's wallet.
- **Paid, optional:** integration and support for wallet companies; a backup guardian for people with fewer than 5 trusted contacts (holds at most 1 of 5 pieces, and still helps with recovery if a subscription ends); guided family and inheritance setup, and training for estate planners; tools and support for small businesses that hold bitcoin.

Paid services start only after the independent audit and legal and regulatory review. Any company revenue will be reported here once there is some, separately from grants.

## Applications

| Funder | Asked for | Status | Date |
| --- | --- | --- | --- |
| OTF Security Lab | A free independent security audit | Requested | 2026-12-16 |
| HRF Bitcoin Development Fund | $60,000 | Applied | 2026-12-16 |
| Spiral | $100,000 over 12 months | Applied (pitch video to follow) | 2026-12-16 |
| OpenSats | $60,000 | Application planned for January 2027 | |

## Received

Nothing yet. Every grant received will be listed here with its date, its amount and
any conditions attached.

| Date | From | Amount | Conditions |
| --- | --- | --- | --- |
| | | | |

## 12-month plan if fully funded ($100,000)

| Item | Planned | Notes |
| --- | --- | --- |
| Full-time work by the founder | $72,000 | 12 months |
| Security audit reserve | $20,000 | Used only if the OTF Security Lab cannot take the project; otherwise moved to the pilot and a second reviewer |
| Pilot and test devices | $5,000 | Test phones and hardware wallets for a 20-family signet pilot |
| Conferences and user research | $3,000 | Presenting results and interviewing guardians |
| **Total** | **$100,000** | |

What each quarter of 2027 delivers, so funders can check progress (details in [ROADMAP.md](ROADMAP.md)):

1. **January to March (review and freeze):** expert feedback folded into the design, a permanent domain, passkeys behind a switch, two family tests, and the v2 core frozen and tagged for the audit with published test vectors.
2. **April to June (audit):** an independent audit of the frozen core. In parallel, outside the audited core: a minimal blind relay, a 2-of-3 starter mode and a Spanish translation.
3. **July to September (pilot):** every audit finding fixed and published, a small bug bounty, and a 20-family pilot on signet with a written report.
4. **October to December (standard and v1.0):** a BIP-style standard with test vectors, conversations with open-source wallets, and v1.0 on test networks.

Already done before any funding (December 2026): draft v2 recovery with per-guardian guess limits and five hardening fixes, guardian replacement with signed deletion receipts, one shared guess budget across sign-in methods, a reproducible-build check, a public security log, and 352 JavaScript checks plus 264 C++ checks.

Everything a funder or reviewer needs is listed in one place: [docs/AUDITOR_AND_FUNDER_KIT.md](docs/AUDITOR_AND_FUNDER_KIT.md).

## Spent

Nothing yet. Spending will be reported here by category (salary, audit, devices,
travel), with the amount and what it paid for.

## Honest status

Prototype on test networks only. Not audited. Much of the code was written with an
AI assistant; it is checked by automated tests, fuzzing, sanitizers, a second
independent implementation cross-checked byte for byte, and public review.
