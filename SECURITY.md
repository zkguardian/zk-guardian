# Security policy

ZK-Guardian is a prototype. It runs on test networks only, has not been audited, and must not protect real funds. Every chain adapter refuses mainnet on purpose.

## Reporting a vulnerability

Please report security problems privately, through GitHub's **Report a vulnerability** button on the repository's Security tab (https://github.com/zkguardian/zk-guardian/security/advisories/new). Please don't open a public issue for anything that could hurt a future user.

Helpful details:

- which part is affected (proof, sharing, sealing, wire protocol, guardian rules, chain code or the browser app);
- steps or a test case that reproduces it;
- what an attacker gains.

We aim to acknowledge reports within 7 days and to fix or publish a clear explanation within 90 days. We will credit you unless you ask us not to. There is no paid bug bounty yet; a small one, paid in bitcoin, is planned once the project is funded. Every security-relevant change is listed in [SECURITY-LOG.md](SECURITY-LOG.md).

## In scope

- Breaking any property marked "Yes" in [docs/SPEC.md](docs/SPEC.md), section 8.
- Any way to get a share from an honest guardian without the owner's identity secret.
- Crashes, memory errors or secret leaks in the C++ code or the browser app.
- Places where the code and docs/SPEC.md disagree.

## Known limits (not vulnerabilities)

These are documented in docs/SPEC.md (section 8) and docs/THREAT_MODEL.md:

- 3 colluding guardians can rebuild the secret.
- The full secret exists on the setup device and the recovery device.
- The design is not post-quantum.
- The identity provider is simulated.
- Guardian replies are not signed.

Ideas for fixing any of these are very welcome as public issues or discussions.
