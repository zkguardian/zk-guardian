import { wordlist } from '@scure/bip39/wordlists/english';
// engine.js - the app's flows on top of core.js + chains.js. No UI here, so the
// same code runs in the browser and in the Node test suite.
import * as Z from './core.js';
import * as K from './chains.js';

export const T = 3, N = 5;
export const DELAY_SEC = 72 * 3600;

// Simulated clock: real time plus any fast-forward, in unix seconds.
export class Clock {
  constructor() { this.base = Math.floor(Date.now() / 1000); this.start = Date.now(); this.offset = 0; }
  now() { return this.base + Math.floor((Date.now() - this.start) / 1000) + this.offset; }
  forward(sec) { this.offset += sec; }
}

// 1. A new wallet: 32 bytes of entropy -> 24 words -> addresses on every chain.
export function createWallet() {
  const entropy = Z.S.randombytes_buf(32);
  return describeWallet(entropy);
}
export function describeWallet(entropy) {
  const seed = K.seedOf(entropy);
  return {
    entropy, words: K.toWords(entropy).split(' '),
    accounts: K.CHAINS.map((c) => ({ chain: c, ...c.derive(seed) })),
    commitment: Z.secretCommitment(entropy),
  };
}

// Identity: a 6-word recovery passphrase, hardened with Argon2id (64 MiB).
// It is all a brand-new device needs, with the public parameters the guardians serve.
export function generatePassphrase(words = 6) {
  return Array.from({ length: words }, () => wordlist[Z.S.randombytes_uniform(2048)]).join(' ');
}
// Only generated passphrases are accepted: at least 6 words, every one from the
// BIP-39 English list (11 bits each, so 6 words = 66 bits). Human-made phrases are
// refused because they are guessable if a guardian is ever compromised.
export const MIN_PASSPHRASE_WORDS = 6;
const WORDSET = new Set(wordlist);
export function checkPassphrase(phrase) {
  const words = Z.normalizePassphrase(phrase).split(' ').filter(Boolean);
  const bad = words.find((w) => !WORDSET.has(w));
  if (bad) throw new Error(`"${bad}" isn't one of the recovery words. Check the spelling.`);
  if (words.length < MIN_PASSPHRASE_WORDS) throw new Error(`A recovery passphrase has ${MIN_PASSPHRASE_WORDS} words; you typed ${words.length}.`);
  return words.join(' ');
}
export function identityFromPassphrase(phrase, params) {
  checkPassphrase(phrase);
  return { att: Z.deriveAttestation(phrase, params), salt: params.userSalt };
}
export function newIdentity() {
  const phrase = generatePassphrase();
  const params = Z.newIdentityParams();
  return { phrase, params, ...identityFromPassphrase(phrase, params) };
}

// 2. Split + seal + enroll with 5 guardians.
export function enroll({ wallet, identity, guardians, account, epoch, delaySec, vetoPk }) {
  const shares = Z.shamirSplit(wallet.entropy, T, N);
  const C = Z.commitment(identity.att, identity.salt);
  const out = guardians.map((g, i) => {
    const storageKey = Z.S.randombytes_buf(32);
    const sealed = Z.seal(shares[i], storageKey, { account, guardian: g.id, index: i + 1, epoch });
    g.enroll({ account, epoch, C, sealed, storageKey, vetoPk, delaySec, params: identity.params });
    return { guardian: g, sealed };
  });
  shares.forEach((s) => Z.S.memzero(s));
  return { C, account, epoch, secretCommitment: wallet.commitment, enrolled: out };
}

// 3. One guardian round trip: challenge -> proof -> verify -> release (or time-lock).
export function askGuardian({ g, identity, account, epoch, requesterKp, clock, tamper }) {
  const now = clock.now();
  const nonce = g.online ? g.issueChallenge(now) : Z.S.randombytes_buf(32);
  let ts = now, att = identity.att, salt = identity.salt;
  if (tamper?.staleBy) ts = now - tamper.staleBy;
  const proof = Z.makeProof(att, salt, Z.recoveryDomain(account, epoch), nonce, ts, requesterKp.publicKey);
  if (tamper?.forge) proof.proof = Z.concat(Uint8Array.of(Z.PROOF_VERSION), Z.S.crypto_core_ristretto255_scalar_random(), Z.S.crypto_core_ristretto255_scalar_random());
  const req = { guardian: g.id, account, proof, requesterPk: tamper?.swapKeyTo || requesterKp.publicKey };
  if (tamper?.forgeC) req.proof = { ...proof, C: tamper.forgeC };
  const resp = g.handleRecovery(req, now);
  return { nonce, proof, resp };
}

// 4. Rebuild: combine 3 shares, check against the enrolled secret commitment.
export function rebuild(shares, expectedCommitment) {
  const secret = Z.shamirCombine(shares, T);
  const ok = Z.S.memcmp(Z.secretCommitment(secret), expectedCommitment);
  return { secret, ok };
}

// Proof of control: sign the same message with every recovered key and verify.
export function proveControl(wallet, msg) {
  return wallet.accounts.map((a) => ({ chain: a.chain.name, ...a.chain.sign(a, msg) }));
}

// ------------------------------------------------------------------ attack lab
// Every attack runs on a fresh throwaway setup so it never touches the user's wallet.
export function labSetup({ delaySec = 0 } = {}) {
  const wallet = createWallet();
  const identity = newIdentity();
  const veto = Z.S.crypto_sign_keypair();
  const guardians = Array.from({ length: N }, (_, i) => new Z.Guardian(`guardian-${i + 1}`, `G${i + 1}`));
  const clock = new Clock();
  const e = enroll({ wallet, identity, guardians, account: 'lab-' + Z.fp(wallet.commitment).slice(0, 6), epoch: 1, delaySec, vetoPk: veto.publicKey });
  return { wallet, identity, veto, guardians, clock, ...e };
}
const kx = () => Z.S.crypto_kx_keypair();
const res = (blocked, title, detail, steps) => ({ blocked, title, detail, steps });

export const ATTACKS = [
  {
    id: 'thief', name: 'Thief steals 2 shards',
    blurb: 'Someone copies the sealed shards off 2 guardian phones.',
    run() {
      const L = labSetup();
      const stolen = L.enrolled.slice(0, 2).map((e) => e.sealed);
      const opened = stolen.map((s) => Z.unseal(s, Z.S.randombytes_buf(32)));
      const steps = [`Stolen ciphertexts: ${stolen.map((s) => Z.hex(s.ct).slice(0, 16) + '…').join(', ')}`,
        `Opened without the guardians' storage keys: ${opened.filter(Boolean).length} of 2`];
      // Even with both storage keys, 2 shares are below the threshold.
      const raw = L.enrolled.slice(0, 2).map((e) => Z.unseal(e.sealed, e.guardian.storageKey));
      const guess = Z.shamirInterpolate(raw);
      const wrong = !Z.S.memcmp(Z.secretCommitment(guess), L.secretCommitment);
      steps.push(`Even with both keys, 2 shares give fingerprint ${Z.fp(guess)}, real one is ${Z.fp(L.wallet.entropy)}`);
      return res(opened.every((o) => !o) && wrong, 'Blocked: shards are encrypted, and 2 shares reveal nothing', '2 of 5 Shamir shares carry zero information about the secret.', steps);
    },
  },
  {
    id: 'impostor', name: 'Impostor asks for a shard',
    blurb: 'A stranger makes a perfectly valid proof, but for their own identity.',
    run() {
      const L = labSetup();
      const r = askGuardian({ g: L.guardians[0], identity: newIdentity(), account: L.account, epoch: L.epoch, requesterKp: kx(), clock: L.clock });
      return res(!!r.resp.error, `Blocked: ${r.resp.error}`, 'Guardians only answer proofs for the owner commitment enrolled at setup.', [`Impostor commitment ${Z.fp(r.proof.C)} ≠ enrolled ${Z.fp(L.C)}`]);
    },
  },
  {
    id: 'guess', name: 'Guess the recovery passphrase',
    blurb: 'The attacker knows the account name, gets the public settings from a guardian, and tries passphrases.',
    run() {
      const L = labSetup();
      const params = L.guardians[0].handleParams(L.account);
      const tries = Array.from({ length: 5 }, () => generatePassphrase());
      const results = tries.map((p) => askGuardian({ g: L.guardians[0], identity: identityFromPassphrase(p, params), account: L.account, epoch: L.epoch, requesterKp: kx(), clock: L.clock }).resp);
      const years = Math.pow(2, 66) / 1000 / 31557600;
      return res(results.every((r) => r.error === 'Denied'), 'Blocked: Denied (all 5 guesses)',
        'The passphrase is 6 random words (66 bits) and every guess costs a 64 MiB Argon2id run. A guardian could guess offline against the commitment, which is why the app generates the passphrase instead of letting people pick a weak one.',
        [`Public settings: Argon2id ${params.memKiB / 1024} MiB × ${params.ops} passes, salt ${Z.hex(params.kdfSalt).slice(0, 12)}…`,
          ...tries.map((p, i) => `Guess ${i + 1}: "${p}" → ${results[i].error}`),
          `At 1,000 guesses a second: about ${(years / 1e9).toFixed(1)} billion years to try them all`]);
    },
  },
  {
    id: 'forge', name: 'Forged proof',
    blurb: "The attacker claims the owner's commitment and sends made-up proof numbers.",
    run() {
      const L = labSetup();
      const fake = newIdentity();
      const r = askGuardian({ g: L.guardians[0], identity: fake, account: L.account, epoch: L.epoch, requesterKp: kx(), clock: L.clock, tamper: { forgeC: L.C, forge: true } });
      return res(!!r.resp.error, `Blocked: ${r.resp.error}`, "Faking a proof for someone else's commitment means solving discrete log on ristretto255.", [`Forged proof bytes ${Z.hex(r.proof.proof).slice(0, 24)}…`, `Guardian check: ${r.resp.detail || r.resp.error}`]);
    },
  },
  {
    id: 'replay', name: 'Replay a captured proof',
    blurb: "An eavesdropper records the owner's real request and sends it again.",
    run() {
      const L = labSetup();
      const kp = kx();
      const first = askGuardian({ g: L.guardians[0], identity: L.identity, account: L.account, epoch: L.epoch, requesterKp: kp, clock: L.clock });
      const again = L.guardians[0].handleRecovery({ guardian: L.guardians[0].id, account: L.account, proof: first.proof, requesterPk: kp.publicKey }, L.clock.now());
      return res(first.resp.ok && !!again.error, `Blocked: ${again.error}`, 'Each challenge works once, and each recovery nullifier is spent after use.', [`Original request: released ✓`, `Same bytes sent again: ${again.detail || again.error}`]);
    },
  },
  {
    id: 'mitm', name: 'Man in the middle',
    blurb: "The attacker intercepts the request and swaps in their own key to receive the shard.",
    run() {
      const L = labSetup();
      const r = askGuardian({ g: L.guardians[0], identity: L.identity, account: L.account, epoch: L.epoch, requesterKp: kx(), clock: L.clock, tamper: { swapKeyTo: kx().publicKey } });
      return res(!!r.resp.error, `Blocked: ${r.resp.error}`, "The owner's session key is inside the proof, so swapping it breaks the proof.", [`Guardian check: ${r.resp.detail || r.resp.error}`]);
    },
  },
  {
    id: 'stale', name: 'Old proof, new challenge',
    blurb: 'A proof timestamped 10 minutes ago is sent with a fresh challenge.',
    run() {
      const L = labSetup();
      const r = askGuardian({ g: L.guardians[0], identity: L.identity, account: L.account, epoch: L.epoch, requesterKp: kx(), clock: L.clock, tamper: { staleBy: 600 } });
      return res(!!r.resp.error, `Blocked: ${r.resp.error}`, `Proofs must be within ±${Z.FRESHNESS} seconds of the guardian's clock.`, []);
    },
  },
  {
    id: 'tamper', name: 'Tampered shard',
    blurb: "Malware edits a stored shard's label to swap it for another guardian's.",
    run() {
      const L = labSetup();
      const s = L.enrolled[1].sealed;
      const swapped = { ...s, meta: { ...s.meta, index: 4 } };
      const opened = Z.unseal(swapped, L.guardians[1].storageKey);
      return res(!opened, 'Blocked: authentication tag fails', 'Account, guardian, share number and epoch are all authenticated with the ciphertext.', ['Changed share number 2 → 4', `Decrypt result: ${opened ? 'opened' : 'rejected'}`]);
    },
  },
  {
    id: 'stolen-id', name: 'Stolen identity + 72h delay',
    blurb: "Worst case: the attacker has the owner's identity secret. The owner turned on the recovery delay.",
    run() {
      const L = labSetup({ delaySec: DELAY_SEC });
      const atk = kx();
      const steps = [];
      const pending = L.guardians.slice(0, 3).map((g) => ({ g, r: askGuardian({ g, identity: L.identity, account: L.account, epoch: L.epoch, requesterKp: atk, clock: L.clock }).resp }));
      steps.push(`3 guardians accept the proof but start a 72-hour time-lock (no shard released yet)`);
      steps.push(`Alert on the owner's laptop: "A recovery was started from a new device. Not you? Cancel."`);
      const cancelled = pending.filter(({ g, r }) => g.cancel(r.id, Z.S.crypto_sign_detached(Z.utf8('zk-guardian:veto:v1:' + r.id), L.veto.privateKey))).length;
      steps.push(`Owner cancels with the key on their laptop: ${cancelled} of 3 time-locks cancelled`);
      L.clock.forward(DELAY_SEC + 60);
      const claims = pending.map(({ g, r }) => g.claimPending(r.id, L.clock.now()));
      steps.push(`72 hours later the attacker tries to collect: ${claims.map((c) => c.error || 'released').join(', ')}`);
      // Cancelling the thief must not lock the real owner out of this epoch.
      const ownerKp = kx();
      const mine = L.guardians.slice(0, 3).map((g) => askGuardian({ g, identity: L.identity, account: L.account, epoch: L.epoch, requesterKp: ownerKp, clock: L.clock }).resp);
      steps.push(`Then the real owner recovers from their new phone: ${mine.map((r) => (r.pending ? 'accepted (72 h time-lock)' : r.error)).join(', ')}`);
      steps.push(`Still exposed: the owner's identity secret is known to the attacker, so the owner should move to a new identity and re-split`);
      return res(claims.every((c) => c.error) && mine.every((r) => r.pending), 'Blocked: the owner cancelled during the delay', 'Needs the delay turned on and the owner reachable within 72 hours. Without the delay, this attack succeeds. Cancelling does not lock the owner out.', steps);
    },
  },
  {
    id: 'collude3', name: '3 guardians collude',
    blurb: "3 of the owner's 5 guardians secretly team up and skip the app.",
    run() {
      const L = labSetup({ delaySec: DELAY_SEC });
      const raw = L.enrolled.slice(0, 3).map((e) => Z.unseal(e.sealed, e.guardian.storageKey));
      const got = rebuild(raw, L.secretCommitment);
      return res(false, got.ok ? 'NOT blocked: they rebuild the wallet' : 'unexpected',
        'This is the limit of any 3-of-5 scheme, multisig included. No proof or delay can stop guardians who read their own storage. Defenses: truly independent guardians, a higher threshold, and hardware-locked shard storage (planned).',
        ['Each opens its own shard with its own storage key (no proof needed)', `Combined secret matches the wallet: ${got.ok ? 'yes' : 'no'}`]);
    },
  },
];
