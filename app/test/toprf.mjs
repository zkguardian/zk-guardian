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
  return V2.finish({ pub, pwPrime: pw, r, B, ctx, evals });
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
  check('envelope refuses another epoch', V2.finish({ pub: pub2, pwPrime: pwP, r, B, ctx, evals }) === null);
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

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
