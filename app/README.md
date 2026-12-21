# ZK-Guardian web app (live demo)

A single-page browser app that runs the ZK-Guardian protocol: create a test wallet, split it 3-of-5 across guardians, lose it, recover it with a zero-knowledge proof, and run an attack lab.

- `src/core.js`: Shamir, sealed shards, DLEQ proof and guardian checks, ported 1:1 from the C++ core (same tags and byte layouts). The guardian here adds what the C++ guardian doesn't have yet: the 72-hour time-lock, a device-key veto, and nullifiers spent only when a shard is actually released.
- `src/chains.js`: BIP-39 words, Bitcoin taproot (signet), Ethereum (Sepolia), Solana (devnet).
- `src/engine.js`: flows, the 72-hour delay with a cancel key, and the attacks.
- `test/xcheck.mjs`: cross-checks against the C++ build (`build/zkg_xcheck`): 20 checks, including each side verifying the other's proofs.
- `src/pilot.js`: the real-phone pilot (invites, signed codes, check-ins, practice, backups, family mode).
- `test/pilot.mjs`: the pilot protocol end to end, including family mode, the readiness score and guardians of several wallets (87 checks).
- `test/toprf.mjs`: the draft v2 threshold-OPRF recovery, its guardian request limits and hardening fixes (39 checks).
- `test/flows.mjs`: recovery with and without the delay, all 9 attacks, and the no-lockout rules after a veto (39 checks).

```
npm install && npm run build   # -> dist/index.html (one self-contained file)
npm test                       # needs the C++ build for xcheck
```

Prototype, test networks only, not audited, not financial advice. The identity provider is simulated. The page loads nothing from outside servers.
