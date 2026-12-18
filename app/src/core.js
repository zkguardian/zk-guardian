// core.js - ZK-Guardian protocol core, ported 1:1 from the C++ reference
// (zk-guardian, ported from the C++ core: shamir.cpp, shard_vault.cpp, zk_dleq.cpp, guardian_node.cpp).
// Same tags, same byte layouts, same checks, so a proof made here verifies in
// the C++ verifier and vice versa (see tools/xcheck in the repo).
//
// Crypto comes from libsodium (the same library the C++ build links) for
// ristretto255, BLAKE2b, XChaCha20-Poly1305, X25519 key exchange and Ed25519.

import _sodium from 'libsodium-wrappers-sumo';

export let S = null;
export async function ready() { await _sodium.ready; S = _sodium; return S; }

// ---------------------------------------------------------------- helpers
const te = new TextEncoder();
export const utf8 = (s) => te.encode(s);
export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
export const unhex = (h) => Uint8Array.from(h.match(/../g).map((x) => parseInt(x, 16)));
export const fp = (b) => hex(S.crypto_generichash(32, b)).slice(0, 16); // fingerprint of PUBLIC bytes
export const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const eq = (a, b) => a.length === b.length && S.memcmp(a, b);
const isZero = (a) => a.every((x) => x === 0);

function u64be(n) { const b = new Uint8Array(8); let v = BigInt(n); for (let i = 7; i >= 0; i--) { b[i] = Number(v & 0xffn); v >>= 8n; } return b; }
function u32be(n) { return Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255); }

// Length-prefixed BLAKE2b-512 transcript (u64 big-endian length || bytes), as in zk_dleq.cpp.
class Transcript {
  constructor(outlen = 64) { this.outlen = outlen; this.st = S.crypto_generichash_init(null, outlen); }
  field(d) { if (typeof d === 'string') d = utf8(d); S.crypto_generichash_update(this.st, u64be(d.length)); if (d.length) S.crypto_generichash_update(this.st, d); return this; }
  i64(v) { return this.field(u64be(BigInt.asUintN(64, BigInt(v)))); }
  finish() { return S.crypto_generichash_final(this.st, this.outlen); }
}

// ---------------------------------------------------------------- Shamir GF(2^8), poly 0x11B
export function gfMul(a, b) { // branch-free w.r.t. data, like the C++
  let p = 0;
  for (let i = 0; i < 8; i++) {
    p ^= -(b & 1) & a;
    const hi = -((a >> 7) & 1);
    a = ((a << 1) ^ (hi & 0x1b)) & 0xff;
    b >>= 1;
  }
  return p & 0xff;
}
export function gfInv(a) { if (a === 0) throw new Error('gf_inv(0)'); let r = 1, x = a; for (let e = 254; e; e >>= 1) { if (e & 1) r = gfMul(r, x); x = gfMul(x, x); } return r; }

export function shamirSplit(secret, t, n) {
  if (secret.length !== 32) throw new Error('secret must be 32 bytes');
  if (!(2 <= t && t <= n && n <= 255)) throw new Error('bad threshold');
  const shares = Array.from({ length: n }, (_, i) => { const s = new Uint8Array(33); s[0] = i + 1; return s; });
  const coeffs = new Uint8Array(t);
  for (let byte = 0; byte < 32; byte++) {
    coeffs[0] = secret[byte];
    coeffs.set(S.randombytes_buf(t - 1), 1);
    for (let i = 0; i < n; i++) {
      const x = i + 1; let y = 0;
      for (let k = t - 1; k >= 0; k--) y = gfMul(y, x) ^ coeffs[k]; // Horner
      shares[i][1 + byte] = y;
    }
  }
  S.memzero(coeffs);
  return shares;
}
export function shamirInterpolate(shares) { // raw Lagrange at 0, no threshold check
  const out = new Uint8Array(32);
  const xs = shares.map((s) => s[0]);
  for (let j = 0; j < shares.length; j++) {
    let num = 1, den = 1;
    for (let m = 0; m < shares.length; m++) if (m !== j) { num = gfMul(num, xs[m]); den = gfMul(den, xs[j] ^ xs[m]); }
    const l = gfMul(num, gfInv(den));
    for (let b = 0; b < 32; b++) out[b] ^= gfMul(shares[j][1 + b], l);
  }
  return out;
}
export function shamirCombine(shares, t) {
  if (shares.length < t) throw new Error(`need ${t} shares, got ${shares.length}`);
  const seen = new Set();
  for (const s of shares) {
    if (s.length !== 33 || s[0] === 0) throw new Error('malformed share');
    if (seen.has(s[0])) throw new Error('duplicate share index');
    seen.add(s[0]);
  }
  return shamirInterpolate(shares.slice(0, t));
}

// ---------------------------------------------------------------- shard vault (XChaCha20-Poly1305 + AAD)
const AAD_DOMAIN = 'zk-guardian:shard:v1';
const lp = (s) => { const b = utf8(s); return concat(u32be(b.length), b); };
export const shardAad = (m) => concat(lp(AAD_DOMAIN), lp(m.account), lp(m.guardian), Uint8Array.of(m.index), u64be(m.epoch));
export function seal(share, key, meta) {
  const nonce = S.randombytes_buf(24);
  const ct = S.crypto_aead_xchacha20poly1305_ietf_encrypt(share, shardAad(meta), null, nonce, key);
  return { meta: { ...meta }, nonce, ct };
}
export function unseal(sealed, key) {
  try { return S.crypto_aead_xchacha20poly1305_ietf_decrypt(null, sealed.ct, shardAad(sealed.meta), sealed.nonce, key); }
  catch { return null; } // wrong key, tampered ciphertext, or tampered metadata
}

// ---------------------------------------------------------------- DLEQ proof (Chaum-Pedersen, ristretto255)
const TAG_SCALAR = 'zk-guardian:dleq:identity-scalar:v1';
const TAG_DOMAIN = 'zk-guardian:dleq:domain-generator:v1';
const TAG_CHAL = 'zk-guardian:dleq:challenge:v1';
export const PROOF_VERSION = 0x02;

export const recoveryDomain = (account, epoch) => `zk-guardian:recovery:v1:${account}:${epoch}`;
// ---- recovery passphrase (mirrors src/passphrase.cpp) ----
export const PASS_TAG = 'zk-guardian:passphrase:v1';
export const KDF = { ops: 3, memKiB: 64 * 1024, minOps: 3, maxOps: 10, minMemKiB: 64 * 1024, maxMemKiB: 1024 * 1024 };
export function normalizePassphrase(s) {
  let out = '', space = false;
  for (const ch of String(s)) {
    const c = ch.codePointAt(0);
    if (c === 32 || c === 9 || c === 10 || c === 13) { space = out.length > 0; continue; }
    if (c < 0x21 || c > 0x7e) throw new Error('passphrase must be printable ASCII');
    if (space) out += ' ';
    space = false;
    out += ch.toLowerCase();
  }
  if (!out) throw new Error('passphrase is empty');
  return out;
}
export function newIdentityParams() { return { kdfSalt: S.randombytes_buf(16), ops: KDF.ops, memKiB: KDF.memKiB, userSalt: S.randombytes_buf(32) }; }
export function deriveAttestation(phrase, p) {
  if (p.ops < KDF.minOps || p.ops > KDF.maxOps || p.memKiB < KDF.minMemKiB || p.memKiB > KDF.maxMemKiB) throw new Error('identity KDF parameters out of bounds');
  const pw = concat(utf8(PASS_TAG), Uint8Array.of(0), utf8(normalizePassphrase(phrase)));
  const a = S.crypto_pwhash(32, pw, p.kdfSalt, p.ops, p.memKiB * 1024, S.crypto_pwhash_ALG_ARGON2ID13);
  S.memzero(pw);
  return a;
}

export function identityScalar(att, salt) {
  const x = S.crypto_core_ristretto255_scalar_reduce(new Transcript().field(TAG_SCALAR).field(att).field(salt).finish());
  if (isZero(x)) throw new Error('identity scalar reduced to zero');
  return x;
}
export const commitment = (att, salt) => S.crypto_scalarmult_ristretto255_base(identityScalar(att, salt));
export const domainGenerator = (domain) => S.crypto_core_ristretto255_from_hash(new Transcript().field(TAG_DOMAIN).field(domain).finish());
function challengeScalar(domain, hd, C, N, A, B, nonce, ts, ctx) {
  return S.crypto_core_ristretto255_scalar_reduce(
    new Transcript().field(TAG_CHAL).field(domain).field(hd).field(C).field(N).field(A).field(B).field(nonce).i64(ts).field(ctx).finish());
}
export function makeProof(att, salt, domain, nonce, ts, ctx) {
  const x = identityScalar(att, salt), hd = domainGenerator(domain);
  const C = S.crypto_scalarmult_ristretto255_base(x), N = S.crypto_scalarmult_ristretto255(x, hd);
  const k = S.crypto_core_ristretto255_scalar_random();
  const A = S.crypto_scalarmult_ristretto255_base(k), B = S.crypto_scalarmult_ristretto255(k, hd);
  const c = challengeScalar(domain, hd, C, N, A, B, nonce, ts, ctx);
  const s = S.crypto_core_ristretto255_scalar_add(k, S.crypto_core_ristretto255_scalar_mul(c, x));
  S.memzero(x); S.memzero(k);
  return { C, N, nonce, ts, ctx, proof: concat(Uint8Array.of(PROOF_VERSION), c, s) };
}
const validPoint = (p) => p.length === 32 && !isZero(p) && S.crypto_core_ristretto255_is_valid_point(p);
export function checkProof(p, domain) { // pure crypto check: 'ok' | 'malformed' | 'invalid'
  if (!domain || p.proof.length !== 65 || p.proof[0] !== PROOF_VERSION) return 'malformed';
  if (!validPoint(p.C) || !validPoint(p.N)) return 'malformed';
  const c = p.proof.slice(1, 33), s = p.proof.slice(33);
  const hd = domainGenerator(domain);
  try {
    const A = S.crypto_core_ristretto255_sub(S.crypto_scalarmult_ristretto255_base(s), S.crypto_scalarmult_ristretto255(c, p.C));
    const B = S.crypto_core_ristretto255_sub(S.crypto_scalarmult_ristretto255(s, hd), S.crypto_scalarmult_ristretto255(c, p.N));
    return eq(challengeScalar(domain, hd, p.C, p.N, A, B, p.nonce, p.ts, p.ctx), c) ? 'ok' : 'invalid';
  } catch { return 'invalid'; }
}

// Master-secret commitment (public): BLAKE2b-256( LP(tag) || LP(secret) ), as regtest_wallet.cpp.
export const secretCommitment = (secret) => new Transcript(32).field('zk-guardian:master-secret:v1').field(secret).finish();

// ---------------------------------------------------------------- guardian node
export const FRESHNESS = 120; // seconds, kDefaultFreshnessWindowSec

const MAX_PENDING = 3; // open time-locked requests per owner per epoch

export class Guardian {
  constructor(id, name) { this.id = id; this.name = name; this.fakeKey = S.randombytes_buf(32); this.online = true; this.challenges = new Map(); this.spent = new Set(); this.pending = new Map(); this.log = []; }
  // Enrollment: guardian stores the commitment C, its sealed shard, and the owner's
  // veto key (an Ed25519 key that lives on the owner's existing devices).
  enroll({ account, epoch, C, sealed, storageKey, vetoPk, delaySec, params }) {
    Object.assign(this, { account, epoch, C, sealed, storageKey, vetoPk, delaySec: delaySec || 0, params });
    this.challenges.clear(); this.pending.clear();
  }
  // Public passphrase parameters. Unknown accounts get stable fake values, so a probe learns nothing.
  handleParams(account) {
    if (!this.online) return { error: 'Unreachable' };
    if (this.params && account === this.account) return { ...this.params };
    const h = S.crypto_generichash(48, utf8(account), this.fakeKey);
    return { kdfSalt: h.slice(0, 16), ops: KDF.ops, memKiB: KDF.memKiB, userSalt: h.slice(16, 48) };
  }
  issueChallenge(now) { const n = S.randombytes_buf(32); this.challenges.set(hex(n), now); return n; }
  // handle_recovery(): commitment -> single-use challenge -> DLEQ (with requester key bound) ->
  // freshness -> nullifier. Then either release now, or start the time-lock.
  handleRecovery(req, now) {
    if (!this.online) return { error: 'Unreachable' };
    // One uniform answer before any proof is checked, so a probe can't tell which part was wrong.
    if (req.guardian !== this.id || req.account !== this.account || !eq(req.proof.C, this.C)) return { error: 'Denied', detail: 'not the enrolled owner (uniform answer)' };
    const issued = this.challenges.get(hex(req.proof.nonce));
    this.challenges.delete(hex(req.proof.nonce)); // single use, even if the proof fails
    if (issued === undefined || now - issued > (this.freshness ?? FRESHNESS)) return { error: 'UnknownChallenge', detail: 'challenge unknown, used or expired' };
    const proof = { ...req.proof, ctx: req.requesterPk }; // bind THIS request's key
    const v = checkProof(proof, recoveryDomain(this.account, this.epoch));
    if (v === 'malformed') return { error: 'MalformedProof' };
    if (v !== 'ok') return { error: 'InvalidProof', detail: 'DLEQ proof does not verify' };
    const ts = proof.ts;
    if (Math.abs(now - ts) > (this.freshness ?? FRESHNESS)) return { error: 'StaleTimestamp' };
    // The nullifier is spent only when a shard is actually released. A request that is
    // cancelled, or never collected, does not use it up, so vetoing a thief never locks
    // the real owner out of this epoch.
    const nKey = hex(proof.N);
    if (this.spent.has(nKey)) return { error: 'NullifierReplayed', detail: 'this guardian already released its shard for this epoch' };
    if (this.delaySec > 0) {
      const open = [...this.pending.values()].filter((p) => p.nKey === nKey).length;
      if (open >= MAX_PENDING) return { error: 'TooManyPending', detail: 'too many open recovery requests; cancel or wait' };
      const id = hex(S.randombytes_buf(8));
      const deviceFp = fp(req.requesterPk);
      this.pending.set(id, { id, nKey, requesterPk: req.requesterPk, deviceFp, releaseAt: now + this.delaySec, started: now });
      return { pending: true, id, releaseAt: now + this.delaySec, deviceFp };
    }
    this.spent.add(nKey);
    return this.release(req.requesterPk);
  }
  // Re-seal the share to the requester's session key (crypto_kx server side).
  release(requesterPk) {
    const share = unseal(this.sealed, this.storageKey);
    if (!share) return { error: 'InternalError' };
    const kp = S.crypto_kx_keypair();
    const { sharedTx } = S.crypto_kx_server_session_keys(kp.publicKey, kp.privateKey, requesterPk);
    const out = seal(share, sharedTx, this.sealed.meta);
    S.memzero(share);
    return { ok: true, sealed: out, guardianPk: kp.publicKey };
  }
  claimPending(id, now) {
    const p = this.pending.get(id);
    if (!p) return { error: 'Cancelled', detail: 'the owner cancelled this recovery' };
    if (now < p.releaseAt) return { error: 'TimeLocked', detail: `releases in ${Math.ceil((p.releaseAt - now) / 3600)} h` };
    this.pending.delete(id);
    if (this.spent.has(p.nKey)) return { error: 'NullifierReplayed', detail: 'this guardian already released its shard for this epoch' };
    this.spent.add(p.nKey);
    return this.release(p.requesterPk);
  }
  // Veto: only a signature from the owner's enrolled device key cancels.
  cancel(id, sig) {
    if (!this.pending.has(id)) return false;
    if (!S.crypto_sign_verify_detached(sig, utf8('zk-guardian:veto:v1:' + id), this.vetoPk)) return false;
    this.pending.delete(id); return true;
  }
}

// Requester side: open a released shard with crypto_kx client session keys.
export function openReleased(resp, requesterKp) {
  const { sharedRx } = S.crypto_kx_client_session_keys(requesterKp.publicKey, requesterKp.privateKey, resp.guardianPk);
  return unseal(resp.sealed, sharedRx);
}
