# ZK-Guardian (prototype v0.12)

> **Your friends can help you recover your Bitcoin, and no single friend can take it.**

**Mission:** stop bitcoin from being lost forever, by helping as many people as possible keep their savings recoverable, without handing them to a company. (Coins that are already lost cannot be brought back; this is about protecting the coins people still have.)

**Why I started this.** I'm intrigued by blockchain and Bitcoin. I think Bitcoin could be the future, or at least act like a gold standard for investing. If that's right, one of the worst things that can happen to someone's savings is losing the keys, and nobody should need a company to prevent that. I build this anonymously, as P. Rotter, so the work can speak for itself.

**Why it's different.** We haven't found another project that combines all four:
1. **Guardians release only to the real owner.** With plain split backups (SLIP-39 and similar), anyone who gathers 3 pieces gets the wallet. Here the owner must prove it's them with a zero-knowledge proof from their 6-word passphrase before any guardian releases anything; guardians learn nothing.
2. **No company in the middle.** No custodian, no ID check, no server.
3. **A 72-hour "that's not me" button.** The owner's other devices can cancel a recovery they didn't start.
4. **Works with any normal Bitcoin wallet.** It recovers a standard BIP-39 phrase, so no wallet has to adopt anything.

Related research: this belongs to the password-protected secret sharing family (Jarecki et al., 2014-2017; Juicebox, 2025). We call the approach **Proof-of-Owner Recovery**. Its next version moves the owner proof to a threshold OPRF, as those systems do, so even 3 colluding guardians would still need the owner's passphrase: see the [draft design](docs/DESIGN_TOPRF.md), currently under expert review.

Same honest limit as any 3-of-5 scheme: 3 colluding guardians can rebuild the secret. Prototype, test networks only, not audited.

**How ZK-Guardian works as a business.** ZK-Guardian is being built as a company, with one promise at its center: **protecting and recovering your own wallet is free, forever.** The app, the code (Apache-2.0) and every security fix stay free; we never hold anyone's wallet (an optional backup guardian holds at most 1 of 5 pieces, which can't do anything alone), never charge anyone to get their own money back, and will never issue a token. These are our intentions for a prototype: paid services start only after an independent audit and legal review. The company earns money from things people and businesses choose to pay for:
- **Wallet companies:** integration help, support contracts and compatibility testing for the free, open SDK, so their users get guardian recovery built in.
- **Backup guardian (optional):** for people with fewer than 5 trusted contacts, ZK-Guardian can be one of the 5. It holds at most 1 piece and can never recover anything alone, and it still helps with recovery if a subscription ends.
- **Guided family and inheritance setup:** one-time help for households, and training for estate planners and advisors who set it up for their clients.
- **Small businesses that hold bitcoin:** employees as guardians, guardian replacement when someone leaves, an activity log and support.
- **Grants and donations** fund the open core and the security audits ([FUNDING.md](FUNDING.md)).

Every person who sets it up invites up to 5 guardians, who see how it works first-hand, so the free product spreads itself while the paid services pay for the work. More in the [overview](https://zkguardian.github.io/zk-guardian/overview.html#business).

**Check your own setup in 2 minutes:** [Is your bitcoin recoverable?](https://zkguardian.github.io/zk-guardian/quiz.html) (8 questions, a score out of 100 and the first thing to fix; no wallet needed and nothing leaves your device).

**Overview for funders, partners and reviewers:** https://zkguardian.github.io/zk-guardian/overview.html

**Hardening design (worst-case review, 2027):** [docs/DESIGN_HARDENING.md](docs/DESIGN_HARDENING.md) · **Roadmap:** [ROADMAP.md](ROADMAP.md) · **Security log:** [SECURITY-LOG.md](SECURITY-LOG.md) · **Verify the live app is this code:** `tools/verify_build.sh` · **Auditors and funders:** [docs/AUDITOR_AND_FUNDER_KIT.md](docs/AUDITOR_AND_FUNDER_KIT.md)

**Cryptographers and security reviewers:** start with [REVIEW.md](REVIEW.md): claims, code map, tests and the questions we most want answered.

**Want to help test?** [Sign up as a tester](https://github.com/zkguardian/zk-guardian/issues/new?template=tester-signup.yml) (test networks only, a nickname is fine).


Private, server-less recovery for crypto wallets. One standard **24-word
BIP-39 secret** is split 3-of-5 across independent guardians. An honest
guardian releases its encrypted shard only after a **zero-knowledge proof**
from the enrolled owner. Three guardians who team up can rebuild the secret
without any proof; that limit applies to every 3-of-5 scheme (see the threat model). After recovery, the same secret signs on
**Bitcoin, Ethereum and Solana** with each chain's standard keys.

> **Test networks only.** Every chain adapter refuses mainnet. The demo is fully
> self-contained: throwaway keys, mock test-network nodes that verify real
> signatures, and guardians on 127.0.0.1. The Bitcoin path has also been run
> against a real Bitcoin Core regtest node (see "Live Bitcoin Core test").

- Threat model: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- Browser demo with an attack lab: [`app/`](app/README.md), the same protocol ported to JavaScript and cross-checked against this C++ code
- **Protocol specification: [docs/SPEC.md](docs/SPEC.md)** (byte-exact, with security properties, non-goals and open questions for reviewers)
- Security policy: [SECURITY.md](SECURITY.md)
- Funding and spending: [FUNDING.md](FUNDING.md) (every grant applied for, received and spent)
- License: [Apache-2.0](LICENSE)
- Live browser demo: https://zkguardian.github.io/zk-guardian/ (installable; works offline)
- **Real-phone pilot:** https://zkguardian.github.io/zk-guardian/#pilot. The owner, 5 guardians and a recovering phone each use their own device and swap short codes by copy and paste, with no server (spec section 6.5)
- **New in v0.8 (Dec 18, 2026):** only generated 6-word recovery passphrases are accepted (person-chosen phrases are refused), and the real-phone pilot now stores each guardian's data encrypted at rest. Both were Critical items from review; details in the threat model.
- **New in v0.12, guardian families and hardening:** a recovery readiness score with the next step to take; one guardian can protect several wallets, with a warning when their backup is missing a newer piece; your own phone can't guard your own wallet; printable guardian cards and an heir letter; yearly drill reminders; larger text. The draft v2 recovery gained per-guardian limits, owner alerts and five hardening fixes ([docs/DESIGN_HARDENING.md](docs/DESIGN_HARDENING.md)).
- **New in v0.11, family mode:** name an heir who keeps their own 6 words. If you go silent for the period you choose (3 to 24 months), your heir can recover with 3 guardians after a 7-day wait you can cancel. Any sign of life resets it, and missing a check-in never locks you out.
- **New in v0.10, built for real people:** type your 6 words back at setup, practice them any time without starting a recovery, guardian check-ins so you know who's still reachable, and an encrypted guardian backup file so a lost or wiped phone doesn't lose the piece.
- **Invite by link:** the owner sends one guardian link; each guardian sends back a join link that drops into the owner's setup screen; invites go back the same way. Codes ride in the URL #fragment, which is never sent to the web server, and the address bar is cleaned on open.
- **QR codes:** every pilot code can be shown as a QR code and scanned with the other phone's camera (works offline; copy-paste still works).
- **New in v0.9:** challenge and share codes in the real-phone pilot are signed by each guardian's own key, so a fake code from someone who isn't a guardian is refused.
- Design review thread: https://delvingbitcoin.org/t/zk-guardian-server-less-seed-recovery-with-guardians-and-a-dleq-proof-design-review-request/3750

---

## Run the demo on Windows 11

You need **Visual Studio 2022** (workload "Desktop development with C++") and **Git**.
CMake ships with Visual Studio.

Open **"x64 Native Tools Command Prompt for VS 2022"** from the Start menu:

```bat
:: 1. One-time: vcpkg + the two libraries (skip the clone if you already have vcpkg)
git clone https://github.com/microsoft/vcpkg C:\vcpkg
C:\vcpkg\bootstrap-vcpkg.bat
C:\vcpkg\vcpkg install libsodium:x64-windows "secp256k1[recovery]:x64-windows"

:: 2. Unzip zk-guardian.zip and go into the folder
cd %USERPROFILE%\Downloads\zk-guardian

:: 3. Build (delete the build folder first if you built an older version)
cmake -B build -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake
cmake --build build --config Release

:: 4. Watch the demo
build\Release\zkg_cli.exe
```

Press **Enter** to move through the 7 acts. In Act 5 you choose which 3 guardians to use.

| Command | What it does |
|---|---|
| `zkg_cli.exe` | Interactive walkthrough with pauses and colors |
| `zkg_cli.exe --guardians 2,4,5` | Pre-pick the 3 guardians |
| `zkg_cli.exe --auto` | Run straight through |
| `zkg_cli.exe --no-color` | Plain text (old consoles, or saving to a file) |

Run all tests: `ctest --test-dir build -C Release --output-on-failure`

**Troubleshooting**
- *"libsecp256k1 not found"*: run the `vcpkg install` line in step 1 again (the `[recovery]` part matters), delete `build`, and redo step 3.
- *"libsodium.dll was not found"*: copy it from `build\vcpkg_installed\x64-windows\bin\` into `build\Release\`.
- *Windows Firewall prompt*: guardians listen only on 127.0.0.1. You can click Cancel.
- *Odd characters instead of colors*: use Windows Terminal, or add `--no-color`.

## Build on Linux / macOS

```bash
# Ubuntu / Debian
sudo apt install -y build-essential cmake pkg-config libsodium-dev libsecp256k1-dev
# macOS
brew install cmake pkg-config libsodium secp256k1

cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/zkg_cli
ctest --test-dir build --output-on-failure
```

## What the demo shows

1. **One multi-chain wallet:** a 24-word secret in locked memory; its Bitcoin regtest, Ethereum Sepolia and Solana devnet addresses are funded by simulated faucets.
2. **Enroll the owner:** identity commitment `C = x·G` (ristretto255) goes to the guardians.
3. **Split 3-of-5:** 5 guardian nodes start on loopback ports, each holding one sealed shard.
4. **Lose the device:** the secret is wiped and checked to be all zeros; the funds stay on all three chains.
5. **Recover:** challenge, then zero-knowledge proof, then each guardian re-seals its shard to the new device.
6. **Rebuild and sign everywhere:** the 24 words are rebuilt and checked against their commitment. Then each chain signs with its key, and every secret is wiped **before** broadcast.
7. **Attack gauntlet:** replay, reused nullifier, impostor, man-in-the-middle, forged proof, stale proof, 2-shard collusion, and mainnet. All 8 are blocked. The one attack no threshold scheme can block, 3 guardians colluding, is shown in the browser demo's attack lab.

The CLI never prints the phrase, seed, private keys, recovery passphrase, or
plaintext shards. Values like `67e9339a-5d649a8d` are fingerprints of public data.

## Chain-agnostic design

Guardians, the wire protocol and the proof never know which chain they protect.
They protect 32 bytes of BIP-39 entropy. Each chain plugs in through
`IChainAdapter` (`include/zkg/chains.hpp`):

| Chain | Keys | Path | Signing | Networks allowed |
|---|---|---|---|---|
| Bitcoin | secp256k1 | `m/86'/1'/0'/0/i` (BIP-86 taproot) | BIP-340 Schnorr, BIP-341 sighash | regtest, signet |
| Ethereum | secp256k1 | `m/44'/60'/0'/0/i` | EIP-1559 type-2, RFC 6979 ECDSA | Sepolia, Holesky, Hoodi, local dev |
| Solana | ed25519 | `m/44'/501'/i'/0'` (SLIP-10) | System Program transfer | devnet, testnet, localnet |

Because these are the standard paths, a recovered phrase produces the same
addresses as ordinary wallets. Adding a chain = one adapter + one node interface.
`chain::recover_and_sign_multichain` checks every network **before** the secret is
reconstructed, signs on every chain, wipes the secret, seed and keys, then broadcasts.

## Live Bitcoin Core test (optional)

`test_regtest_live` runs the whole flow against a real `bitcoind`:
1. Coins are mined to the derived taproot address.
2. The owner recovers through 5 guardians.
3. The recovered wallet signs a spend.
4. bitcoind accepts it and mines it, and the test checks the recipient's balance.

Without configuration it prints `SKIPPED` and passes.

```bash
# Linux / macOS (Bitcoin Core from bitcoincore.org)
bitcoind -regtest -daemon -server
export ZKG_RPC_PORT=18443
export ZKG_RPC_COOKIE=$HOME/.bitcoin/regtest/.cookie     # macOS: ~/Library/Application Support/Bitcoin/regtest/.cookie
./build/test_regtest_live
```
```bat
:: Windows: start "bitcoind.exe -regtest -server" in another window first
set ZKG_RPC_PORT=18443
set ZKG_RPC_COOKIE=%APPDATA%\Bitcoin\regtest\.cookie
build\Release\test_regtest_live.exe
```
The client only connects to 127.0.0.0/8 and refuses any chain except regtest/signet.

## Bitcoin-only build

To build without any Ethereum or Solana code:

```
cmake -B build-btc -DZKG_BITCOIN_ONLY=ON
cmake --build build-btc
ctest --test-dir build-btc
```

The Ethereum and Solana sources are left out of the build entirely, and the demo and tests run Bitcoin-only.

## Tests (264 checks, plus 7 on a live regtest node)

| Suite | Checks | Covers |
|---|---|---|
| `test_part1` | 36 | Shamir over GF(2^8), authenticated shard sealing, tampering |
| `test_part2` | 19 | Commitment, nullifier, Part-2 mock verifier |
| `test_part3` | 50 | Wire protocol, 5 TCP guardians, replay, man-in-the-middle, oversized frames |
| `test_part4` | 31 | Real DLEQ proof: soundness, forgery, domains, races |
| `test_part5` | 38 | BIP-39, BIP-32/86/44, SLIP-10, Keccak-256, Base58, Bech32m (vs bip_utils, python-mnemonic) |
| `test_part6` | 32 | BIP-341 official vectors; Ethereum and Solana byte-exact vs eth-account and solders; multi-chain recovery |
| `test_part7` | 36 | 72-hour time-lock and veto (no owner lockout), durable replay records, per-source challenge limits and protected owner challenges, signed guardian replies, uniform errors, recovery around a bad share |
| `test_part8` | 22 | Recovery passphrase: normalization, generator, Argon2id bounds, guardian-served parameters (fake for unknown accounts), end-to-end recovery from only the account id and passphrase |
| `test_regtest_live` | 7 | Real Bitcoin Core regtest spend by a recovered wallet |

`ctest` also runs `zkg_cli --auto`, which fails if any demo step or attack misbehaves.
All suites pass with zero warnings and under ASan/UBSan and TSan (re-checked Dec 16, 2026).
The wire protocol is fuzzed with libFuzzer (`fuzz/fuzz_protocol.cpp`): 3.5 million inputs, 0 crashes, every decoder round-trips.
The browser app has its own 352 checks: 20 cross-checks against this C++ build (including the passphrase derivation), 39 protocol and attack-lab checks, 87 real-phone pilot checks where every device is saved and reloaded between steps (signed codes, check-ins, practice, backups, family mode, readiness and guardians of several wallets), 71 checks for the draft v2 recovery, its guardian request limits, hardening fixes, strict input checks and shared guess budget across owner factors, 52 checks for the draft guardian-replacement state machine, 65 checks for the message format, padding, sealing and transport (including a full recovery carried as sealed bytes, and one negative test per decoding rule), and 18 checks that replay the published test vectors byte for byte. Seven browser test files: six run the full pilot across separate browser profiles (QR scanning, invite links, family mode and one guardian protecting two wallets), and one runs the v2 preview (a correct recovery, wrong words, a lying guardian and too few guardians).

## Directory tree

```
zk-guardian/
├── CMakeLists.txt
├── README.md
├── docs/THREAT_MODEL.md
├── include/zkg/
│   ├── secure_bytes.hpp    # RAII zeroizing buffer
│   ├── shamir.hpp          # GF(2^8) Shamir, poly 0x11B
│   ├── shard_vault.hpp     # XChaCha20-Poly1305 shard sealing
│   ├── zk_identity.hpp     # IZKVerifier, nullifier registry, mock verifier
│   ├── zk_dleq.hpp         # real Chaum-Pedersen proof (default)
│   ├── protocol.hpp        # framed wire protocol (64 KiB cap)
│   ├── guardian_node.hpp   # loopback TCP guardians + client
│   ├── regtest_wallet.hpp  # secret reconstruction, bitcoind JSON-RPC client
│   ├── crypto_util.hpp     # SHA-256, HMAC, PBKDF2, Keccak, Base58, Bech32m
│   ├── bip39.hpp           # 24-word secret <-> seed
│   ├── hd.hpp              # BIP-32 + SLIP-10 derivation
│   └── chains.hpp          # chain-agnostic adapters: Bitcoin, Ethereum, Solana
├── src/                    # implementations (+ bip39_english.inc wordlist)
├── tools/
│   ├── zkg_cli.cpp         # interactive simulator
│   ├── zkg_theft_demo.cpp  # what a thief gets from 2 stolen shards
│   └── zkg_xcheck.cpp      # cross-check helper for the browser demo
├── tests/                  # 8 suites + a live regtest test + data/ (official and reference vectors)
└── app/                    # browser demo (JavaScript port + attack lab)
```

## Production hardening checklist (before any real value)

**Done:** real zero-knowledge proof, protocol fuzzing, session key bound into the proof, standard
secp256k1/ed25519 keys on three chains, mainnet guards.

**Still needed:**
- [ ] Guardians on separate machines with mutually authenticated transport (Noise IK / TLS 1.3, pinned keys)
- [x] Persist the spent-nullifier record with fsync before a shard leaves (`spent_store_path`)
- [ ] Storage keys in an HSM/TPM/secure enclave that verifies the proof itself
- [x] Challenge rate limit (`max_challenges_per_window`)
- [ ] Proof-of-work on challenges; concurrent connection handling
- [x] Recovery time-lock with veto signed by the owner's device key, in the C++ guardians and the browser demo; cancelling never locks the owner out
- [x] Recovery tries every 3-of-n subset, so one bad share can't block it
- [ ] Verifiable secret sharing + proactive re-sharing (attribute bad shares, limit collusion window)
- [ ] Anonymous uniqueness: set-membership proof against a trusted attester
- [x] One uniform `Denied` before any proof is checked
- [ ] Disable core dumps
- [ ] Ethereum amounts above 18.4 ETH need 256-bit values (uint64 today)
- [ ] Replacing a guardian does not revoke its old share: rotate to a new secret (move funds) when removing one
- [ ] Inheritance path (a recovery the owner can't approve, without opening a false-death-claim hole)
- [ ] Independent security audit
