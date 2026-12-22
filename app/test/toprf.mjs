// Tests for the DRAFT threshold-OPRF recovery (src/toprf.js).
import * as Z from '../src/core.js';
import * as V2 from '../src/toprf.js';
await Z.ready();
const S = Z.S;
let pass = 0, fail = 0;
const check = (name, ok) => { ok ? pass++ : (fail++, console.log('FAIL', name)); };
const same = (a, b) => a && b && a.length === b.length && S.memcmp(a, b);

// Fast Argon2id parameters for tests only (the app uses 64 MiB).
const salt = S.randombytes_buf(16);
const pwP = V2.hardenPassphrase('abandon ability able about above absent', salt, 2, 8 * 1024 * 1024);
const pwBad = V2.hardenPassphrase('abandon ability able about above absorb', salt, 2, 8 * 1024 * 1024);
check('passphrase normalization (case, spaces)', same(pwP, V2.hardenPassphrase('  ABANDON ability  able about above absent ', salt, 2, 8 * 1024 * 1024)));

const entropy = S.randombytes_buf(32);
const { pub, guardians } = V2.setup({ pwPrime: pwP, entropy, account: 'acct-test', epoch: 1 });
const ctx = S.randombytes_buf(32); // stands in for the recovery phone's session key + nonce

const run = (pw, ids, tamper) => {
  const { r, B } = V2.blind(pw);
  const evals = ids.map((i) => V2.evaluate(guardians[i - 1], pub.K[i - 1], B, ctx));
  if (tamper) tamper(evals, B);
  return V2.finish({ pub, pwPrime: pw, r, B, ctx: () => ctx, evals });
};

// Every 3-of-5 subset recovers with the right passphrase.
const subsets = [];
for (let a = 1; a <= 5; a++) for (let b = a + 1; b <= 5; b++) for (let c = b + 1; c <= 5; c++) subsets.push([a, b, c]);
check('all 10 subsets of 3 recover', subsets.every((s) => same(run(pwP, s), entropy)));
check('4 and 5 guardians also recover', same(run(pwP, [1, 2, 3, 4]), entropy) && same(run(pwP, [1, 2, 3, 4, 5]), entropy));

// Wrong passphrase: guardians answer, but the envelope does not open.
check('wrong passphrase opens nothing', run(pwBad, [1, 2, 3]) === null);

// Fewer than 3 guardians: refused.
let threw = false; try { run(pwP, [1, 2]); } catch { threw = true; }
check('2 guardians are not enough', threw);

// A lying guardian is caught by its DLEQ proof and routed around.
check('bad answer rejected, others recover', same(run(pwP, [1, 2, 3, 4], (ev) => { ev[0].Z = S.crypto_core_ristretto255_random(); }), entropy));
threw = false; try { run(pwP, [1, 2, 3], (ev) => { ev[1].Z = S.crypto_core_ristretto255_random(); }); } catch { threw = true; }
check('bad answer with only 3 guardians -> refused, not wrong output', threw);

// Proof is bound to the request context and to the guardian's public key.
{
  const { B } = V2.blind(pwP);
  const e = V2.evaluate(guardians[0], pub.K[0], B, ctx);
  check('valid proof verifies', V2.verifyEval(e, pub.K[0], B, ctx));
  check('proof fails for another context', !V2.verifyEval(e, pub.K[0], B, S.randombytes_buf(32)));
  check('proof fails for another guardian key', !V2.verifyEval(e, pub.K[1], B, ctx));
  check('proof fails for another blinded element', !V2.verifyEval(e, pub.K[0], V2.blind(pwP).B, ctx));
  const e2 = { ...e, s: S.crypto_core_ristretto255_scalar_random() };
  check('forged response scalar rejected', !V2.verifyEval(e2, pub.K[0], B, ctx));
}

// Blinding: the guardian's view is independent of the passphrase.
{
  const b1 = V2.blind(pwP).B, b2 = V2.blind(pwP).B;
  check('two requests for the same passphrase look unrelated', !same(b1, b2) && !same(b1, V2.H1(pwP)));
}

// Fewer than 3 shares say nothing about k: any 2 shares are consistent with any secret.
{
  const k1 = S.crypto_core_ristretto255_scalar_random(), k2 = S.crypto_core_ristretto255_scalar_random();
  const sh = V2.splitScalar(k1, 3, 5);
  // Given shares 1 and 2 of k1, build a degree-2 polynomial through (0,k2),(1,s1),(2,s2): its value at 0 is k2.
  const lam = V2.lagrangeAtZero([1, 2]);
  check('lagrange with 2 points does not give k', !same(S.crypto_core_ristretto255_scalar_add(S.crypto_core_ristretto255_scalar_mul(lam[0], sh[0].k), S.crypto_core_ristretto255_scalar_mul(lam[1], sh[1].k)), k1));
  const l3 = V2.lagrangeAtZero([1, 2, 3]);
  const k = [0, 1, 2].reduce((acc, j) => S.crypto_core_ristretto255_scalar_add(acc, S.crypto_core_ristretto255_scalar_mul(l3[j], sh[j].k)), new Uint8Array(32));
  check('3 shares rebuild k exactly', same(k, k1) && !same(k, k2));
}

// Envelope is bound to account and epoch.
{
  const pub2 = { ...pub, epoch: 2 };
  const { r, B } = V2.blind(pwP);
  const evals = [1, 2, 3].map((i) => V2.evaluate(guardians[i - 1], pub.K[i - 1], B, ctx));
  check('envelope refuses another epoch', V2.finish({ pub: pub2, pwPrime: pwP, r, B, ctx: () => ctx, evals }) === null);
}

// Duplicate answers from one guardian do not count twice.
threw = false; try { run(pwP, [1, 1, 2]); } catch { threw = true; }
check('duplicate guardian answers do not count twice', threw);

// Setup wipes nothing the guardians need and never stores k or rwd in pub.
check('public values hold no secret scalars', Object.keys(pub).join(',') === 'account,epoch,t,n,K,envelope');


// Guardian request limits.
{
  const st = {}; const acct = 'acct-test'; const g = guardians[0]; const t0 = 1_800_000_000;
  const ask = (now) => V2.evaluateLimited(g, pub.K[0], V2.blind(pwP).B, ctx, st, acct, now);
  const first = [0, 60, 120].map((d) => ask(t0 + d));
  check('3 quick requests answered', first.every((r) => !r.refused));
  check('every answer comes with an owner alert', first.every((r, i) => r.alert && r.alert.guardian === 1 && r.alert.attemptsThisWeek === i + 1));
  const fourth = ask(t0 + 180);
  check('4th request right away must wait about 1 hour', fourth.refused && fourth.waitSec > 3000 && fourth.waitSec <= 3600);
  check('after 1 hour the 4th is answered', !ask(t0 + 120 + 3600).refused);
  const fifth = ask(t0 + 120 + 3600 + 60);
  check('5th must wait about 2 hours', fifth.refused && fifth.waitSec > 7000);
  // Keep asking at exactly the allowed pace until the weekly cap.
  let now = t0 + 120 + 3600, n = 4, waited = 3600;
  while (now - t0 < 7 * 86400) { waited *= 2; now += waited; if (now - t0 >= 7 * 86400) break; if (!ask(now).refused) n++; }
  check('at most 10 answers in the first week, even at the fastest allowed pace', n <= 10);
  check('a day of guessing allows only a handful of tries', (() => { const s2 = {}; let ok = 0; for (let m = 0; m < 1440; m++) if (!V2.evaluateLimited(g, pub.K[0], V2.blind(pwP).B, ctx, s2, 'x', t0 + m * 60).refused) ok++; return ok <= 7; })());
  check('limits are per account', !V2.evaluateLimited(g, pub.K[0], V2.blind(pwP).B, ctx, st, 'other-acct', now).refused);
  check('old attempts expire after 7 days', !ask(now + 8 * 86400).refused);
}


// Hardening (docs/DESIGN_HARDENING.md, section 2).
{
  // 2.1: an envelope opens only with the key set it was made for.
  const { r, B } = V2.blind(pwP);
  const evals = [1, 2, 3].map((i) => V2.evaluate(guardians[i - 1], pub.K[i - 1], B, ctx));
  const swapped = { ...pub, K: [...pub.K.slice(0, 4), S.crypto_core_ristretto255_random()] };
  let threwOrNull = false; try { threwOrNull = V2.finish({ pub: swapped, pwPrime: pwP, r, B, ctx: () => ctx, evals }) === null; } catch { threwOrNull = true; }
  check('envelope refuses a swapped key set', threwOrNull);
  check('key-set hash is stable and order-sensitive', S.memcmp(V2.keysetHash(pub.K), V2.keysetHash([...pub.K])) && !S.memcmp(V2.keysetHash(pub.K), V2.keysetHash([...pub.K].reverse())));
  // 2.2: guardian-derived context differs per guardian, epoch and session.
  const base = { account: 'acct-test', epoch: 1, i: 1, sessionPk: new Uint8Array(32).fill(7), nonce: new Uint8Array(32).fill(9) };
  const c0 = V2.evalContext(base);
  check('context changes with guardian, epoch, session and nonce', [{ i: 2 }, { epoch: 2 }, { sessionPk: new Uint8Array(32).fill(8) }, { nonce: new Uint8Array(32).fill(1) }].every((d) => !S.memcmp(c0, V2.evalContext({ ...base, ...d }))));
  const e = V2.evaluate(guardians[0], pub.K[0], B, c0);
  check('proof made for one guardian context fails for another', V2.verifyEval(e, pub.K[0], B, c0) && !V2.verifyEval(e, pub.K[0], B, V2.evalContext({ ...base, i: 2 })));
  // 2.3: unknown accounts get stable fake keys: same shape, deterministic, different per account.
  const gsec = S.randombytes_buf(32);
  const f1 = V2.fakeGuardian(gsec, 'acct-nobody'), f2 = V2.fakeGuardian(gsec, 'acct-nobody'), f3 = V2.fakeGuardian(gsec, 'acct-other');
  const fe = V2.evaluate(f1, S.crypto_scalarmult_ristretto255_base(f1.k), B, c0);
  check('fake key is stable per account and differs across accounts', S.memcmp(f1.k, f2.k) && !S.memcmp(f1.k, f3.k));
  check('a fake answer is a valid, verifiable answer (no existence oracle)', V2.verifyEval(fe, S.crypto_scalarmult_ristretto255_base(f1.k), B, c0) && fe.Z.length === 32);
  const st = {}; const t0 = 1_900_000_000;
  const asks = [0, 1, 2, 3].map((d) => V2.evaluateLimited(f1, S.crypto_scalarmult_ristretto255_base(f1.k), B, c0, st, 'acct-nobody', t0 + d).refused);
  check('unknown accounts are rate-limited exactly like real ones', asks.join() === 'false,false,false,true');
  // 2.4: moving the clock back doesn't reset waits.
  const st2 = {}; const g = guardians[0];
  [0, 1, 2].forEach((d) => V2.evaluateLimited(g, pub.K[0], B, c0, st2, 'acct-test', t0 + d));
  check('setting the clock back a day still waits', V2.evaluateLimited(g, pub.K[0], B, c0, st2, 'acct-test', t0 - 86400).refused);
  // 2.5: restored guardians wait 7 days, unless the owner lifts it.
  const st3 = {}; V2.startRestoreCooldown(st3, t0);
  const rc = V2.evaluateLimited(g, pub.K[0], B, c0, st3, 'acct-test', t0 + 3600);
  check('a restored guardian refuses during the 7-day cooldown', rc.refused && /cooldown/.test(rc.reason));
  check('after 7 days it answers again', !V2.evaluateLimited(g, pub.K[0], B, c0, st3, 'acct-test', t0 + 7 * 86400 + 1).refused);
  const st4 = {}; V2.startRestoreCooldown(st4, t0); V2.liftCooldown(st4);
  check('the owner can lift the cooldown', !V2.evaluateLimited(g, pub.K[0], B, c0, st4, 'acct-test', t0 + 60).refused);
  // 2.7: invalid blinded elements are refused.
  let bad = false; try { V2.evaluate(guardians[0], pub.K[0], new Uint8Array(32), c0); } catch { bad = true; }
  check('identity point as a blinded element is refused', bad);
}

// ---- several owner factors share one guess budget
{
  const passkeyOut = S.randombytes_buf(32); // stands in for a passkey PRF output
  const { pub: mp, guardians: mg } = V2.setupFactors({ factors: { words: pwP, passkey: passkeyOut }, entropy, account: 'acct-mf', epoch: 1 });
  const gsec = S.randombytes_buf(32);
  const states = mg.map(() => ({}));
  const t0 = 1_900_000_000;
  const tryFactor = (factor, secret, now) => {
    const { r, B } = V2.blind(secret);
    const ctxF = S.randombytes_buf(32);
    const evals = [];
    for (const j of [0, 1, 2]) {
      const res = V2.evaluateFactor(mg[j], factor, B, ctxF, states[j], 'acct-mf', now, gsec);
      if (res.refused) return { refused: true, res };
      evals.push(res.eval);
    }
    return { out: V2.finishFactor({ pub: mp, factor, pwPrime: secret, r, B, ctx: () => ctxF, evals }), evals, B, ctxF };
  };
  const w = tryFactor('words', pwP, t0);
  check('factor: words open the wallet', w.out && same(w.out, entropy));
  const pk = tryFactor('passkey', passkeyOut, t0 + 10);
  check('factor: passkey opens the same wallet', pk.out && same(pk.out, entropy));
  const cross = tryFactor('passkey', pwP, t0 + 20);
  check('factor: words used as passkey fail', cross.out === null);
  const fourth = tryFactor('words', pwP, t0 + 30);
  check('factor: budget is shared (4th try across factors must wait)', fourth.refused && fourth.res.waitSec > 0);
  check('factor: limiter keyed by account, not factor', V2.attempts(states[0], 'acct-mf').length === 3 && V2.attempts(states[0], 'acct-mf#words').length === 0);
  // hardware key not enrolled: guardian still answers with a valid-looking proof, and it still costs a guess
  const st2 = {};
  const { B } = V2.blind(S.randombytes_buf(32));
  const ctxH = S.randombytes_buf(32);
  const fake1 = V2.evaluateFactor(mg[0], 'hwkey', B, ctxH, st2, 'acct-mf', t0, gsec);
  const fake2 = V2.evaluateFactor(mg[0], 'hwkey', B, ctxH, {}, 'acct-mf', t0, gsec);
  const real = V2.evaluateFactor(mg[0], 'words', B, ctxH, {}, 'acct-mf', t0, gsec);
  check('factor: unenrolled factor gets an answer of the same shape', !fake1.refused && Object.keys(fake1.eval).join() === Object.keys(real.eval).join() && fake1.eval.Z.length === real.eval.Z.length);
  check('factor: fake answer is stable for the same input', same(fake1.eval.Z, fake2.eval.Z));
  check('factor: unenrolled factor still counts against the budget', V2.attempts(st2, 'acct-mf').length === 1);
  check('factor: alert names the factor', fake1.alert.factor === 'hwkey');
  check('factor: unknown factor name refused', V2.evaluateFactor(mg[0], 'sms', B, ctxH, {}, 'acct-mf', t0, gsec).refused);
  let bad = false; try { V2.setupFactors({ factors: { sms: pwP }, entropy, account: 'x', epoch: 1 }); } catch { bad = true; }
  check('factor: setup with unknown factor refused', bad);
  // the words envelope can't be opened as if it belonged to the passkey factor (AD binds account#factor)
  const { r: r2, B: B2 } = V2.blind(pwP); const c2 = S.randombytes_buf(32);
  const ev2 = mg.slice(0, 3).map((g) => V2.evaluate({ i: g.i, k: g.keys.words }, mp.factors.words.K[g.i - 1], B2, c2));
  check('factor: envelopes are bound to their factor', V2.finish({ pub: { ...mp.factors.words, account: 'acct-mf#passkey' }, pwPrime: pwP, r: r2, B: B2, ctx: () => c2, evals: ev2 }) === null);
}

// ---- review Dec 22: strict inputs, canonical proofs, identity points, safe limiter keys, fresh nonces
{
  const salt = S.randombytes_buf(16), pw = V2.hardenPassphrase('maya review words', salt, 2, 8 * 1024 * 1024);
  const ent = S.randombytes_buf(32);
  const { pub: p5, guardians: g5 } = V2.setup({ pwPrime: pw, entropy: ent, account: 'acct-rv', epoch: 1 });
  const spk = S.randombytes_buf(32), non = S.randombytes_buf(32);
  const cf = (i) => V2.evalContext({ account: 'acct-rv', epoch: 1, i, sessionPk: spk, nonce: non });
  const { r, B } = V2.blind(pw);
  const ev = [1, 2, 3].map((i) => V2.evaluate(g5[i - 1], p5.K[i - 1], B, cf(i)));
  const thr = (f, re) => { try { f(); return false; } catch (e) { return re ? re.test(e.message) : true; } };
  check('review: one shared context is refused by finish', thr(() => V2.finish({ pub: p5, pwPrime: pw, r, B, ctx: cf(1), evals: ev }), /function/));
  check('review: duplicate answers are ignored, not fatal', same(V2.finish({ pub: p5, pwPrime: pw, r, B, ctx: cf, evals: [ev[0], ev[0], ev[1], ev[2]] }), ent));
  // s + L: same proof, non-canonical scalar
  const Lle = 2n ** 252n + 27742317777372353535851937790883648493n;
  const toBig = (b) => b.reduceRight((a, x) => (a << 8n) + BigInt(x), 0n);
  const toBytes = (n) => Uint8Array.from({ length: 32 }, (_, j) => Number((n >> (8n * BigInt(j))) & 255n));
  const sPlusL = toBig(ev[1].s) + Lle;
  if (sPlusL < 2n ** 256n) check('review: proof with s + L (non-canonical) is rejected', !V2.verifyEval({ ...ev[1], s: toBytes(sPlusL) }, p5.K[1], B, cf(2)));
  else check('review: proof with s + L (non-canonical) is rejected', true);
  check('review: canonical proof still verifies', V2.verifyEval(ev[1], p5.K[1], B, cf(2)));
  const ID = new Uint8Array(32);
  check('review: identity blinded element is refused', thr(() => V2.evaluate(g5[0], p5.K[0], ID, cf(1)), /blinded/));
  check('review: identity answer is rejected', !V2.verifyEval({ ...ev[0], Z: ID }, p5.K[0], B, cf(1)));
  check('review: non-point answer is rejected', !V2.verifyEval({ ...ev[0], Z: S.randombytes_buf(32).fill(255) }, p5.K[0], B, cf(1)));
  check('review: non-point blinded element is refused', thr(() => V2.evaluate(g5[0], p5.K[0], new Uint8Array(32).fill(255), cf(1))));
  check('review: t below 2 or above n is refused', thr(() => V2.setup({ pwPrime: pw, entropy: ent, account: 'a', epoch: 1, t: 1 })) && thr(() => V2.setup({ pwPrime: pw, entropy: ent, account: 'a', epoch: 1, t: 6, n: 5 })) && thr(() => V2.splitScalar(V2.SYSTEM_RNG.scalar(), 3, 256)));
  check('review: tampered pub.t is refused', thr(() => V2.finish({ pub: { ...p5, t: 1 }, pwPrime: pw, r, B, ctx: cf, evals: ev })) && thr(() => V2.finish({ pub: { ...p5, t: 0 }, pwPrime: pw, r, B, ctx: cf, evals: ev })));
  check('review: guardian index outside 1..255 refused in context', thr(() => cf(0)) && thr(() => cf(256)) && thr(() => cf(1.5)));
  check('review: negative or huge epoch refused in context', thr(() => V2.evalContext({ account: 'a', epoch: -1, i: 1, sessionPk: spk, nonce: non })) && thr(() => V2.evalContext({ account: 'a', epoch: 2 ** 60, i: 1, sessionPk: spk, nonce: non })));
  check('review: empty account refused in context', thr(() => V2.evalContext({ account: '', epoch: 1, i: 1, sessionPk: spk, nonce: non })));
  // production evaluations draw a fresh proof nonce every time
  const e1 = V2.evaluate(g5[0], p5.K[0], B, cf(1)), e2 = V2.evaluate(g5[0], p5.K[0], B, cf(1));
  check('review: two evaluations use fresh nonces (same Z, different proof)', same(e1.Z, e2.Z) && !same(e1.s, e2.s) && !same(e1.c, e2.c));
  const ls = {}, l1 = V2.evaluateLimited(g5[0], p5.K[0], B, cf(1), ls, 'acct-rv', 1000), l2 = V2.evaluateLimited(g5[0], p5.K[0], B, cf(1), ls, 'acct-rv', 1001);
  check('review: limited evaluations use fresh nonces too', !same(l1.eval.s, l2.eval.s));
  // account names that used to collide with object built-ins or limiter fields
  for (const name of ['__proto__', 'constructor', '__last', '__cooldownUntil', 'hasOwnProperty']) {
    const st = {}; const res = V2.evaluateLimited(g5[0], p5.K[0], B, cf(1), st, name, 5000);
    check(`review: account named "${name}" is limited like any other`, !res.refused && V2.attempts(st, name).length === 1 && st.__last === 5000);
  }
}

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
