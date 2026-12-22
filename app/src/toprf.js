// DRAFT: Proof-of-Owner Recovery v2 (threshold OPRF), see docs/DESIGN_TOPRF.md.
// Not wired into the app. For expert review only. Test networks only, not audited.
//
// 2HashDH OPRF over ristretto255 with the key k Shamir-split 3-of-5 over the scalar field:
//   y = k·H1(pw'),  rwd = H2(pw', y),  envelope = AEAD_{KDF(rwd)}(wallet entropy).
// A guardian i holds k_i and answers a blinded request B = r·H1(pw') with Z_i = k_i·B plus a
// Chaum-Pedersen proof that log_G(K_i) = log_B(Z_i). The phone checks every proof, combines any
// 3 answers in the exponent, unblinds and opens the envelope. Fewer than 3 guardians learn nothing
// and cannot test passphrase guesses; 3 colluding guardians still need the passphrase.
import { S, utf8, concat, normalizePassphrase } from './core.js';

const TAG = {
  h1: 'zk-guardian:toprf:h1:v1',
  h2: 'zk-guardian:toprf:h2:v1',
  env: 'zk-guardian:toprf:envelope-key:v1',
  ad: 'zk-guardian:toprf:envelope-ad:v1',
  dleq: 'zk-guardian:toprf:dleq:v1',
  pw: 'zk-guardian:toprf:passphrase:v1',
  ctx: 'zk-guardian:toprf:ctx:v1',
  keys: 'zk-guardian:toprf:keyset:v1',
  fake: 'zk-guardian:toprf:fake-key:v1',
};

const u64be = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; };
function T(outlen, ...fields) { // length-prefixed transcript, same construction as core.js
  const st = S.crypto_generichash_init(null, outlen);
  for (let f of fields) { if (typeof f === 'string') f = utf8(f); S.crypto_generichash_update(st, u64be(f.length)); if (f.length) S.crypto_generichash_update(st, f); }
  return S.crypto_generichash_final(st, outlen);
}

// ---------------------------------------------------------------- scalar helpers
const scalarOf = (n) => { const b = new Uint8Array(32); b[0] = n; return b; }; // small ints 1..255
const sAdd = (a, b) => S.crypto_core_ristretto255_scalar_add(a, b);
const sSub = (a, b) => S.crypto_core_ristretto255_scalar_sub(a, b);
const sMul = (a, b) => S.crypto_core_ristretto255_scalar_mul(a, b);
const sInv = (a) => S.crypto_core_ristretto255_scalar_invert(a);
const sRand = () => S.crypto_core_ristretto255_scalar_random();
// Randomness source. Production always uses libsodium's CSPRNG. Tests pass a seeded source only to
// reproduce the published test vectors (docs/test-vectors/); nothing in the app ever passes one.
export const SYSTEM_RNG = Object.freeze({ scalar: sRand, bytes: (n) => S.randombytes_buf(n) });
const mulG = (s) => S.crypto_scalarmult_ristretto255_base(s);
const mul = (s, P) => S.crypto_scalarmult_ristretto255(s, P);
const add = (P, Q) => S.crypto_core_ristretto255_add(P, Q);
const sub = (P, Q) => S.crypto_core_ristretto255_sub(P, Q);
const eq = (a, b) => a.length === b.length && S.memcmp(a, b);

// Shamir over the ristretto255 scalar field: t-of-n shares of k at x = 1..n.
export function splitScalar(k, t, n, rng = SYSTEM_RNG) {
  checkTN(t, n);
  const coeffs = [k, ...Array.from({ length: t - 1 }, () => rng.scalar())];
  return Array.from({ length: n }, (_, j) => {
    const x = scalarOf(j + 1); let y = new Uint8Array(32), xp = scalarOf(1);
    for (const c of coeffs) { y = sAdd(y, sMul(c, xp)); xp = sMul(xp, x); }
    return { i: j + 1, k: y };
  });
}
export function lagrangeAtZero(ids) { // λ_i = Π_{j≠i} x_j / (x_j − x_i)
  if (new Set(ids).size !== ids.length) throw new Error('duplicate guardian index');
  return ids.map((i) => ids.reduce((acc, j) => (j === i ? acc : sMul(acc, sMul(scalarOf(j), sInv(sSub(scalarOf(j), scalarOf(i)))))), scalarOf(1)));
}

// ---------------------------------------------------------------- OPRF pieces
// pw' : client-side hardening (Argon2id). Kept even with the OPRF: it is what slows down 3 colluders.
export function hardenPassphrase(phrase, salt, ops, memBytes) {
  const pw = concat(utf8(TAG.pw), Uint8Array.of(0), utf8(normalizePassphrase(phrase)));
  return S.crypto_pwhash(32, pw, salt, ops, memBytes, S.crypto_pwhash_ALG_ARGON2ID13);
}
export const H1 = (pwPrime) => S.crypto_core_ristretto255_from_hash(T(64, TAG.h1, pwPrime));
const H2 = (pwPrime, y) => T(32, TAG.h2, pwPrime, y);
const envKey = (rwd) => T(32, TAG.env, rwd);
// Input checks (review Dec 22): thresholds, indices, points and scalars must be exactly what the protocol expects.
function checkTN(t, n) { if (!Number.isInteger(t) || !Number.isInteger(n) || t < 2 || t > n || n > 255) throw new Error('need integers 2 <= t <= n <= 255'); }
const isBytes = (x, n) => x instanceof Uint8Array && x.length === n;
// A valid, non-identity ristretto255 point. (is_valid_point alone accepts the all-zero identity encoding.)
export const goodPoint = (P) => isBytes(P, 32) && S.crypto_core_ristretto255_is_valid_point(P) && P.some((b) => b !== 0);
// A canonical scalar (< group order L), so each proof has exactly one encoding.
export const canonicalScalar = (x) => { if (!isBytes(x, 32)) return false; const w = new Uint8Array(64); w.set(x); return eq(S.crypto_core_ristretto255_scalar_reduce(w), x); };
export const keysetHash = (K) => T(32, TAG.keys, ...K);
const envAd = (account, epoch, K) => T(32, TAG.ad, account, u64be(epoch), keysetHash(K)); // 2.1/2.8: envelope bound to the key set
// 2.2: guardians derive the evaluation context themselves from known values, never from a client-chosen blob.
export function evalContext({ account, epoch, i, sessionPk, nonce }) {
  if (typeof account !== 'string' || !account) throw new Error('bad account');
  if (!Number.isSafeInteger(epoch) || epoch < 0) throw new Error('bad epoch');
  if (!Number.isInteger(i) || i < 1 || i > 255) throw new Error('bad guardian index');
  if (!isBytes(sessionPk, 32) || !isBytes(nonce, 32)) throw new Error('bad session key or nonce');
  return T(32, TAG.ctx, account, u64be(epoch), Uint8Array.of(i), sessionPk, nonce);
}
// 2.3: unknown accounts get a stable fake key so answers look the same and leak nothing about enrollment.
export const fakeGuardian = (guardianSecret, account, i = 1) => ({ i, k: S.crypto_core_ristretto255_scalar_reduce(T(64, TAG.fake, guardianSecret, account)) });

// Setup on the owner's phone. Returns one package per guardian plus public values; k and rwd are wiped.
export function setup({ pwPrime, entropy, account, epoch, t = 3, n = 5, rng = SYSTEM_RNG }) {
  checkTN(t, n);
  const k = rng.scalar();
  const shares = splitScalar(k, t, n, rng);
  const rwd = H2(pwPrime, mul(k, H1(pwPrime)));
  const nonce = rng.bytes(24);
  const K = shares.map((s) => mulG(s.k));
  const ct = S.crypto_aead_xchacha20poly1305_ietf_encrypt(entropy, envAd(account, epoch, K), null, nonce, envKey(rwd));
  S.memzero(k); S.memzero(rwd);
  const pub = { account, epoch, t, n, K, envelope: { nonce, ct } };
  return { pub, guardians: shares.map((s) => ({ i: s.i, k: s.k })) };
}

// Recovering phone, step 1: blind.
export function blind(pwPrime, rng = SYSTEM_RNG) { const r = rng.scalar(); return { r, B: mul(r, H1(pwPrime)) }; }

// Guardian: evaluate on a blinded element, with a DLEQ proof bound to the request context.
// (Rate limits, the 72-hour delay, veto checks and reply signing wrap this, as in v1.)
export function evaluate(g, Ki, B, ctx, rng = SYSTEM_RNG) {
  if (!goodPoint(B)) throw new Error('bad blinded element');
  const Z = mul(g.k, B);
  const w = rng.scalar(), A1 = mulG(w), A2 = mul(w, B);
  const c = S.crypto_core_ristretto255_scalar_reduce(T(64, TAG.dleq, Ki, B, Z, A1, A2, ctx));
  const s = sAdd(w, sMul(c, g.k));
  return { i: g.i, Z, c, s };
}
export function verifyEval(e, Ki, B, ctx) {
  try {
    if (!goodPoint(e.Z) || !goodPoint(B) || !goodPoint(Ki) || !canonicalScalar(e.s) || !canonicalScalar(e.c)) return false;
    const A1 = sub(mulG(e.s), mul(e.c, Ki));
    const A2 = sub(mul(e.s, B), mul(e.c, e.Z));
    return eq(e.c, S.crypto_core_ristretto255_scalar_reduce(T(64, TAG.dleq, Ki, B, e.Z, A1, A2, ctx)));
  } catch { return false; }
}

// Recovering phone, step 2: verify, combine any t valid answers, unblind, open the envelope.
// Returns the entropy, or null if the passphrase is wrong. Throws if fewer than t answers verify.
// ctx must be a function i -> context: since fix 2.2 each guardian's context names that guardian (see evalContext),
// so one shared context is refused rather than silently accepted.
export function finish({ pub, pwPrime, r, B, ctx, evals }) {
  if (typeof ctx !== 'function') throw new Error('ctx must be a function i -> context (each guardian context names the guardian)');
  checkTN(pub.t, pub.n);
  if (!goodPoint(B) || !Array.isArray(evals)) throw new Error('bad recovery input');
  const ctxOf = ctx;
  const good = evals.filter((e) => Number.isInteger(e.i) && e.i >= 1 && e.i <= pub.n && verifyEval(e, pub.K[e.i - 1], B, ctxOf(e.i)));
  const uniq = [...new Map(good.map((e) => [e.i, e])).values()].slice(0, pub.t);
  if (uniq.length < pub.t) throw new Error(`only ${uniq.length} valid guardian answers, need ${pub.t}`);
  const lam = lagrangeAtZero(uniq.map((e) => e.i));
  let kB = mul(lam[0], uniq[0].Z);
  for (let j = 1; j < uniq.length; j++) kB = add(kB, mul(lam[j], uniq[j].Z));
  const y = mul(sInv(r), kB);
  const rwd = H2(pwPrime, y);
  try {
    return S.crypto_aead_xchacha20poly1305_ietf_decrypt(null, pub.envelope.ct, envAd(pub.account, pub.epoch, pub.K), pub.envelope.nonce, envKey(rwd));
  } catch { return null; } finally { S.memzero(rwd); }
}

// ---------------------------------------------------------------- guardian request limits (draft answer to DESIGN_TOPRF 5.1)
// Guardians are phones that are rarely online and share no state, so each one limits on its own,
// per account. A guardian can't tell a right guess from a wrong one, so every evaluation counts.
//  - Up to FREE evaluations in any rolling 24 hours answer immediately (a real owner needs 1 to 3 tries).
//  - Each evaluation beyond that inside 7 days must wait twice as long as the last: 1 h, 2 h, 4 h, ...
//  - At most WEEK_CAP evaluations in any rolling 7 days, no matter what.
//  - Every evaluation creates an owner alert, so the owner's devices see each attempt and can veto.
// With 5 guardians each enforcing this, 3 colluding guardians are still the only way past the limit,
// and they still need the passphrase (they would only remove their own limits).
export const LIMITS = { FREE: 3, DAY: 86400, WEEK: 7 * 86400, BASE_WAIT: 3600, WEEK_CAP: 10 };
// Attempts are stored under 'a:' + account, so an account name can never collide with the limiter's own fields
// (__last, __cooldownUntil) or with object built-ins such as __proto__ (review Dec 22).
const akey = (account) => 'a:' + String(account);
export const attempts = (state, account) => (Object.hasOwn(state, akey(account)) ? state[akey(account)] : []);
export function limitCheck(state, account, now, L = LIMITS) {
  now = Math.max(now, state.__last || 0); // 2.4: time never goes backwards for the limiter
  if (state.__cooldownUntil && now < state.__cooldownUntil) return { ok: false, waitSec: state.__cooldownUntil - now, reason: 'restored from backup: 7-day cooldown' };
  const k = akey(account);
  const log = (Object.hasOwn(state, k) ? state[k] : []).filter((t) => now - t < L.WEEK);
  state[k] = log;
  if (log.length >= L.WEEK_CAP) return { ok: false, waitSec: L.WEEK - (now - log[0]), reason: 'weekly cap' };
  const day = log.filter((t) => now - t < L.DAY).length;
  if (day < L.FREE && log.length < L.FREE) return { ok: true, waitSec: 0 };
  const extra = Math.max(1, log.length - L.FREE + 1);
  const need = L.BASE_WAIT * 2 ** (extra - 1);
  const since = now - log[log.length - 1];
  return since >= need ? { ok: true, waitSec: 0 } : { ok: false, waitSec: need - since, reason: 'slow down' };
}
// Limited evaluation: checks the limit, records the attempt, and returns the answer plus an owner alert.
export function evaluateLimited(g, Ki, B, ctx, state, account, now, L = LIMITS) {
  const c = limitCheck(state, account, now, L);
  if (!c.ok) return { refused: true, waitSec: c.waitSec, reason: c.reason };
  now = Math.max(now, state.__last || 0); state.__last = now;
  state[akey(account)].push(now);
  const ev = evaluate(g, Ki, B, ctx);
  return { refused: false, eval: ev, alert: { account, guardian: g.i, at: now, attemptsThisWeek: state[akey(account)].length } };
}

// 2.5: a guardian restored from a backup can't answer evaluations for 7 days (unless the owner signs a fresh allowance),
// so restoring an old backup can't be used to reset its limits.
export function startRestoreCooldown(state, now, L = LIMITS) { state.__last = Math.max(now, state.__last || 0); state.__cooldownUntil = state.__last + L.WEEK; }
export function liftCooldown(state) { delete state.__cooldownUntil; }

// ---------------------------------------------------------------- several owner factors, one shared limit (DESIGN_HARDENING round 2)
// An owner may enroll more than one way to prove it's them: the 6 words, a passkey PRF output, a hardware key.
// Each factor gets its own OPRF key and its own envelope over the same wallet secret, so losing one factor
// doesn't lock the owner out. The guess budget is shared: a guardian keys its limiter by account only, so adding
// factors never adds guesses. Asking about a factor that isn't enrolled gets a stable fake answer that looks
// the same as a real one, so a guardian's answers don't reveal which factors exist.
export const FACTORS = ['words', 'passkey', 'hwkey'];
export function setupFactors({ factors, entropy, account, epoch, t = 3, n = 5, rng = SYSTEM_RNG }) {
  const names = Object.keys(factors);
  if (!names.length || names.some((f) => !FACTORS.includes(f))) throw new Error('unknown factor');
  const pub = { account, epoch, t, n, factors: {} };
  const guardians = Array.from({ length: n }, (_, j) => ({ i: j + 1, keys: {} }));
  for (const f of names) {
    const r = setup({ pwPrime: factors[f], entropy, account: factorAccount(account, f), epoch, t, n, rng });
    pub.factors[f] = r.pub;
    r.guardians.forEach((g, j) => { guardians[j].keys[f] = g.k; });
  }
  return { pub, guardians };
}
// Each factor's envelope and evaluation context are bound to account + factor name.
export const factorAccount = (account, factor) => `${account}#${factor}`;
export function evaluateFactor(gm, factor, B, ctx, state, account, now, guardianSecret, L = LIMITS) {
  if (!FACTORS.includes(factor)) return { refused: true, reason: 'unknown factor' };
  const k = gm.keys[factor] || fakeGuardian(guardianSecret, factorAccount(account, factor), gm.i).k;
  const g = { i: gm.i, k };
  const r = evaluateLimited(g, mulG(k), B, ctx, state, account, now, L); // limiter key: the account, never the factor
  if (r.alert) r.alert.factor = factor;
  return r;
}
export const finishFactor = ({ pub, factor, ...rest }) => finish({ pub: pub.factors[factor], ...rest });
