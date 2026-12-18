# Funding and spending

ZK-Guardian is free, open-source software (Apache-2.0). This page lists every grant
we apply for, every dollar we receive, and what it is spent on. It is updated at
least once a quarter.

Grants are not loans or investments: funders do not get money or ownership back.
What they get is public work. All code, the [specification](docs/SPEC.md), the
[threat model](docs/THREAT_MODEL.md) and the tests stay in this repository for
anyone to read, run and audit.

## Applications

| Funder | Asked for | Status | Date |
| --- | --- | --- | --- |
| OTF Security Lab | A free independent security audit | Requested | 2026-12-16 |
| HRF Bitcoin Development Fund | $60,000 | Applied | 2026-12-16 |
| Spiral | $100,000 over 12 months | Applied (pitch video to follow) | 2026-12-16 |
| OpenSats | $60,000 | Next application window (January 2027) | |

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
| Pilot and test devices | $5,000 | Test phones and hardware wallets for a 20-person signet pilot |
| Conferences and user research | $3,000 | Presenting results and interviewing guardians |
| **Total** | **$100,000** | |

What each quarter delivers, so funders can check progress:

1. **Months 1-3:** expert review from the [Delving Bitcoin thread](https://delvingbitcoin.org/t/zk-guardian-server-less-seed-recovery-with-guardians-and-a-dleq-proof-design-review-request/3750) folded into spec v1.0.
2. **Months 4-6:** guardian storage encrypted at rest (a first version already shipped in v0.8, December 2026), PSBT hand-off to hardware wallets, and a 20-person signet pilot with a written report.
3. **Months 7-9:** an independent security audit, with all findings fixed and published.
4. **Months 10-12:** v1.0 on signet and testnet, a comparison with miniscript and FROST-based recovery, and a post-quantum migration plan.

## Spent

Nothing yet. Spending will be reported here by category (salary, audit, devices,
travel), with the amount and what it paid for.

## Honest status

Prototype on test networks only. Not audited. Much of the code was written with an
AI assistant; it is checked by automated tests, fuzzing, sanitizers, a second
independent implementation cross-checked byte for byte, and public review.
