import * as Z from '../src/core.js';
import * as E from '../src/engine.js';
await Z.ready();
let pass = 0, fail = 0;
const check = (n, ok) => { console.log((ok ? 'PASS ' : 'FAIL ') + n); ok ? pass++ : fail++; };

for (const delaySec of [0, E.DELAY_SEC]) {
  const w = E.createWallet(), id = E.newIdentity(), veto = Z.S.crypto_sign_keypair(), clock = new E.Clock();
  const gs = Array.from({ length: 5 }, (_, i) => new Z.Guardian(`guardian-${i + 1}`, `G${i + 1}`));
  const e = E.enroll({ wallet: w, identity: id, guardians: gs, account: 'acct-x', epoch: 1, delaySec, vetoPk: veto.publicKey });
  gs[0].online = false; gs[3].online = false; // 2 guardians unreachable
  const kp = Z.S.crypto_kx_keypair();
  const shares = [];
  const offline = E.askGuardian({ g: gs[0], identity: id, account: 'acct-x', epoch: 1, requesterKp: kp, clock });
  check(`offline guardian is unreachable (delay=${delaySec})`, offline.resp.error === 'Unreachable');
  const resps = [1, 2, 4].map((i) => [i, E.askGuardian({ g: gs[i], identity: id, account: 'acct-x', epoch: 1, requesterKp: kp, clock }).resp]);
  if (delaySec) {
    check('claim before delay is refused', resps.every(([i, r]) => gs[i].claimPending(r.id, clock.now()).error === 'TimeLocked'));
    clock.forward(E.DELAY_SEC + 1);
  }
  for (let [i, r] of resps) {
    if (r.pending) r = gs[i].claimPending(r.id, clock.now());
    check(`guardian ${i + 1} releases`, !!r.ok);
    if (r.ok) shares.push(Z.openReleased(r, kp));
  }
  const rb = E.rebuild(shares, e.secretCommitment);
  check('rebuilt secret matches commitment', rb.ok);
  const w2 = E.describeWallet(rb.secret);
  check('same addresses on all chains', w2.accounts.every((a, i) => a.address === w.accounts[i].address));
  check('signatures verify', E.proveControl(w2, 'hi').every((s) => s.ok));
}
for (const a of E.ATTACKS) {
  const r = a.run();
  const expectBlocked = a.id !== 'collude3';
  check(`attack ${a.id}: ${r.title}`, r.blocked === expectBlocked);
}

// Regression: vetoing a thief's recovery must not lock the real owner out of the epoch.
{
  const L = E.labSetup({ delaySec: E.DELAY_SEC });
  const atk = Z.S.crypto_kx_keypair(), own = Z.S.crypto_kx_keypair();
  const g3 = L.guardians.slice(0, 3);
  const ask = (g, kp) => E.askGuardian({ g, identity: L.identity, account: L.account, epoch: L.epoch, requesterKp: kp, clock: L.clock }).resp;
  const thief = g3.map((g) => ask(g, atk));
  check('thief request shows its device fingerprint', thief.every((r) => r.pending && r.deviceFp && r.deviceFp === Z.fp(atk.publicKey)));
  g3.forEach((g, i) => g.cancel(thief[i].id, Z.S.crypto_sign_detached(Z.utf8('zk-guardian:veto:v1:' + thief[i].id), L.veto.privateKey)));
  const mine = g3.map((g) => ask(g, own));
  check('owner can still recover after cancelling the thief', mine.every((r) => r.pending));
  L.clock.forward(E.DELAY_SEC + 1);
  const rel = g3.map((g, i) => g.claimPending(mine[i].id, L.clock.now()));
  check('owner collects all 3 shards after the delay', rel.every((r) => r.ok));
  const again = g3.map((g) => ask(g, own));
  check('after a release, that guardian refuses a second release this epoch', again.every((r) => r.error === 'NullifierReplayed'));
  const spam = Array.from({ length: 4 }, () => ask(L.guardians[3], atk));
  check('open time-locked requests per owner are capped at 3', spam.slice(0, 3).every((r) => r.pending) && spam[3].error === 'TooManyPending');
}


// Recovery passphrase: a brand-new device knows only the account and the passphrase.
{
  const L = E.labSetup({ delaySec: 0 });
  check('lab identity carries a 6-word passphrase', L.identity.phrase.split(' ').length === 6);
  const params = L.guardians[0].handleParams(L.account);
  const again = E.identityFromPassphrase('  ' + L.identity.phrase.toUpperCase() + ' ', params);
  check('passphrase (any case/spacing) + served params re-derive the identity', Z.S.memcmp(again.att, L.identity.att));
  const kp = Z.S.crypto_kx_keypair();
  const got = L.guardians.slice(0, 3).map((g) => E.askGuardian({ g, identity: again, account: L.account, epoch: L.epoch, requesterKp: kp, clock: L.clock }).resp);
  check('re-derived identity gets all 3 shards', got.every((r) => r.sealed));
  const wrong = E.identityFromPassphrase(E.generatePassphrase(), params);
  const w = E.askGuardian({ g: L.guardians[3], identity: wrong, account: L.account, epoch: L.epoch, requesterKp: kp, clock: L.clock }).resp;
  check('wrong passphrase gets the uniform Denied', w.error === 'Denied');
  const f1 = L.guardians[1].handleParams('acct-unknown'), f2 = L.guardians[1].handleParams('acct-unknown');
  check('unknown accounts get stable fake params that look real', Z.hex(f1.kdfSalt) === Z.hex(f2.kdfSalt) && f1.memKiB === params.memKiB && Z.hex(f1.kdfSalt) !== Z.hex(params.kdfSalt));
  let threw = false; try { Z.deriveAttestation('x y z', { ...params, ops: 1 }); } catch { threw = true; }
  check('cheap KDF parameters from a guardian are refused', threw);
  const refuses = (p) => { try { E.identityFromPassphrase(p, params); return false; } catch { return true; } };
  check('human-made passphrase is refused (generated only)', refuses('correct horse battery staple on mondays'));
  check('5 listed words are refused', refuses('abandon ability able about above'));
  check('a misspelled word is caught before any key derivation', refuses(L.identity.phrase.replace(/^\S+/, 'zzzz')));
}

console.log(`\n${pass} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
