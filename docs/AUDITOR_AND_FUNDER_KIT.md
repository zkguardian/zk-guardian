# Auditor and funder kit

Everything we hand to a security auditor or a funder, in one list, with what's ready and what isn't yet.
ZK-Guardian is a prototype on test networks only. It has not been audited. Much of the code was written with an AI assistant and is checked by tests, a second independent implementation and public review.

Contact: rotterpenny@gmail.com (P. Rotter), or GitHub private vulnerability reporting ([SECURITY.md](../SECURITY.md)).

## For auditors

| Item | Where | Status |
|---|---|---|
| What we want reviewed, invariants to break, how to build | [AUDIT_SCOPE.md](AUDIT_SCOPE.md) | ready (draft) |
| Design and its worst-case review, including round 2 changes | [DESIGN_HARDENING.md](DESIGN_HARDENING.md), [DESIGN_TOPRF.md](DESIGN_TOPRF.md) | ready |
| Protocol specification | [SPEC.md](SPEC.md) | ready for v1; v2 sections in progress |
| Threat model and non-goals | [THREAT_MODEL.md](THREAT_MODEL.md) | ready |
| v2 core source: threshold OPRF, limits, owner factors | `app/src/toprf.js` | draft, 71 checks, plus a browser test of the in-app preview |
| Guardian replacement state machine (owner-signed invites) | `app/src/rotation.js` | draft, 52 checks |
| One message layer behind an abstract transport interface, pad-then-seal to exact bucket sizes | `app/src/messages.js` | draft, 65 checks |
| Deterministic test vectors | [test-vectors/](test-vectors/README.md) | ready (draft core) |
| C++ reference build used as a test-vector oracle | `src/`, `tools/zkg_xcheck.cpp` | ready, 264 checks; 20 cross-checks |
| Reproducible build: the live app is byte-identical to the source | `tools/verify_build.sh` | ready |
| Every security change so far, mistakes included | [SECURITY-LOG.md](../SECURITY-LOG.md) | ready |
| Known open issues | [REVIEW.md](../REVIEW.md), section 6 | ready |
| Frozen commit hash for the quote | filled in at the freeze (Phase 2, March) | not yet |

Size today: about 550 lines for the v2 core (`toprf.js`, `rotation.js`, `messages.js`) plus a few shared helpers in `core.js`. We expect 1,000 to 1,500 lines at the freeze, matching [AUDIT_SCOPE.md](AUDIT_SCOPE.md).

## For funders

| Item | Where | Status |
|---|---|---|
| Mission, what exists, how to try it | [README.md](../README.md), [overview page](https://zkguardian.github.io/zk-guardian/overview.html) | ready |
| Live demo (test networks only) | [zkguardian.github.io/zk-guardian](https://zkguardian.github.io/zk-guardian/) | ready |
| What we asked for, what we received, how it's spent | [FUNDING.md](../FUNDING.md) | ready, updated every quarter |
| Business model: free for people, paid optional services | [README](../README.md), [overview](https://zkguardian.github.io/zk-guardian/overview.html#business), [ROADMAP.md](../ROADMAP.md) | ready |
| "Is your bitcoin recoverable?" 2-minute check (free, nothing leaves the device) | [quiz.html](https://zkguardian.github.io/zk-guardian/quiz.html) | ready |
| Interviews with bitcoin holders (what they fear, what they'd pay for) | summarized here once done | not yet (Phase 1 and 2) |
| 2027 plan in five phases, with checkable milestones | [ROADMAP.md](../ROADMAP.md) | ready |
| 4-page review brief and exact-source archive | latest [GitHub release](https://github.com/zkguardian/zk-guardian/releases) | ready (v0.12.0); refreshed at v0.13 |
| Short demo video | latest release | ready |
| Security progress, in public | [SECURITY-LOG.md](../SECURITY-LOG.md) | ready |
| First family-test results (setup time, what confused people) | added here after the tests | not yet (Phase 1 and 2) |
| Audit quotes | summarized here once received | not yet (Phase 2) |

## What we promise
- The code stays open source (Apache-2.0).
- Protecting and recovering your own wallet stays free, forever. The company earns from optional services.
- We never hold anyone's wallet (an optional backup guardian would hold at most 1 of 5 pieces), and recovery help never depends on payment. There is no token.
- We report every grant and every dollar spent in [FUNDING.md](../FUNDING.md).
- We stay below version 1.0, and on test networks, until an independent audit is done and its findings are fixed.
