// pilot.mjs - real-device mode end to end, every hop through text codes and a
// JSON save/reload of each device (as the browser does with localStorage).
import * as Z from '../src/core.js';
import * as E from '../src/engine.js';
import * as P from '../src/pilot.js';
await Z.ready();
let pass = 0, fail = 0;
const check = (name, ok) => { console.log((ok ? 'PASS ' : 'FAIL ') + name); ok ? pass++ : fail++; };
const reload = (obj) => P.unpack(P.pack(obj));            // simulate closing and reopening the app
const throwsMsg = (fn) => { try { fn(); return null; } catch (e) { return e.message; } };

for (const delay of [0, 72 * 3600]) {
  console.log(`--- delay ${delay ? '72 h' : 'off'} ---`);
  let gs = ['Mom', 'Best friend', 'Sister', 'Lawyer', 'Brother'].map((n) => P.newGuardianDevice(n));
  const joins = gs.map(P.joinCode);
  check('JOIN codes are short enough to text', joins.every((j) => j.length < 200));
  const setup = P.ownerSetup({ joinCodes: joins, ownerLabel: 'Maya', delaySec: delay });
  const passphrase = setup.identity.phrase;
  const addresses = setup.record.addresses.map((a) => a.address);
  let owner = reload(setup.record);
  check('INVITE codes reveal no share (sealed to the guardian phone)', setup.invites.every((i) => !i.code.includes(Z.hex(setup.record.secretCommitment).slice(0, 8))));
  check('an invite only opens on its own guardian phone', /different guardian phone/.test(throwsMsg(() => P.acceptInvite(gs[1], setup.invites[0].code))));
  gs.forEach((g, i) => P.acceptInvite(g, setup.invites[i].code));
  gs = gs.map(reload);
  check('each guardian phone stores exactly one piece', gs.every((g) => g.enrollments.length === 1));
  Z.S.memzero(setup.wallet.entropy);

  // All devices lost. New phone, 3 guardians: Mom, Sister, Brother.
  let phone = P.newPhone();
  let now = Math.floor(Date.now() / 1000);
  const picks = [0, 2, 4];
  const chals = picks.map((i) => P.guardianChallenge(gs[i], 0, now));
  gs = gs.map(reload);
  // A wrong passphrase is caught on the phone before anything is sent.
  check('wrong passphrase: caught on the phone', /passphrase is wrong/.test(throwsMsg(() => P.phoneProof(P.newPhone(), chals[0], E.generatePassphrase(), now))));
  // Signed codes (v0.9).
  const fake = P.newGuardianDevice('Attacker');
  const realChal = P.decode(chals[0], 'CHAL');
  const forge = (obj, sk) => P.encode('CHAL', { ...obj, sig: Z.S.crypto_sign_detached(Z.utf8('zk-guardian:pilot-code:v1:CHAL:' + P.pack(obj)), sk) });
  const { type: _t, sig: _s, ...body } = realChal;
  check('tampered CHAL (changed owner name) is refused', /not signed by a guardian/.test(throwsMsg(() => P.phoneProof(P.newPhone(), P.encode('CHAL', { ...body, owner: 'Mallory', sig: realChal.sig }), passphrase, now))));
  check('CHAL signed by an outsider key is refused', /not signed by a guardian/.test(throwsMsg(() => P.phoneProof(P.newPhone(), forge(body, fake.sigSk), passphrase, now))));
  const fakeRoster = [...body.roster]; fakeRoster[0] = fake.sigPk;
  check('CHAL with a swapped-in roster key fails the account binding', /does not belong to your wallet/.test(throwsMsg(() => P.phoneProof(P.newPhone(), forge({ ...body, roster: fakeRoster }, fake.sigSk), passphrase, now))));
  check('owner setup refuses pre-v0.9 JOIN codes', /older version/.test(throwsMsg(() => P.ownerSetup({ joinCodes: gs.map((g) => { const j = P.decode(P.joinCode(g), 'JOIN'); return P.encode('JOIN', { name: j.name, pk: j.pk }); }) }))));
  const proofs = picks.map((_, k) => P.phoneProof(phone, P.guardianChallenge(gs[picks[k]], 0, now), '  ' + passphrase.toUpperCase(), now));
  phone = reload(phone);
  now += 300; // five minutes of texting back and forth
  const answers = picks.map((i, k) => P.guardianHandleProof(gs[i], proofs[k], now));
  gs = gs.map(reload);
  if (!delay) {
    check('no delay: each guardian answers with a SHARE code', answers.every((a) => a.kind === 'share'));
  } else {
    check('with delay: each guardian holds a pending release', answers.every((a) => a.kind === 'pending'));
    check('guardian sees the requesting device key', answers.every((a) => a.deviceFp === Z.fp(phone.kpPk)));
    const early = P.guardianRelease(gs[0], 0, answers[0].id, now + 60);
    check('release before the delay is refused', early.kind === 'error' && early.error === 'TimeLocked');
    // A thief with the passphrase also asks guardian 3 (Brother); the owner cancels it.
    const thief = P.newPhone();
    const tAns = P.guardianHandleProof(gs[4], P.phoneProof(thief, P.guardianChallenge(gs[4], 0, now), passphrase, now), now);
    check('thief request is pending, from a different device key', tAns.kind === 'pending' && tAns.deviceFp !== answers[2].deviceFp);
    check('a forged cancel does nothing', !P.guardianCancel(gs[4], P.ownerCancelCode({ ...owner, vetoSk: Z.S.crypto_sign_keypair().privateKey }, tAns.id)));
    check("the owner's cancel code stops the thief", P.guardianCancel(gs[4], P.ownerCancelCode(owner, tAns.id)));
    gs = gs.map(reload);
    check('the thief gets nothing after the delay', P.guardianRelease(gs[4], 0, tAns.id, now + delay + 1).error === 'Cancelled');
    now += delay + 1;
    answers.forEach((a, k) => { answers[k] = P.guardianRelease(gs[picks[k]], a.idx, a.id, now); });
    check('after the delay, the owner\'s requests release SHARE codes', answers.every((a) => a.kind === 'share'));
  }
  const otherPhone = P.newPhone(); otherPhone.account = phone.account; otherPhone.roster = phone.roster;
  check('a SHARE code is useless on any other phone', /not made for this phone/.test(throwsMsg(() => P.phoneAcceptShare(otherPhone, answers[0].code))));
  const sh = P.decode(answers[0].code, 'SHARE'); const { type: _u, sig: _v, ...shBody } = sh;
  check('SHARE claiming another guardian is refused', /not signed by that guardian/.test(throwsMsg(() => P.phoneAcceptShare(phone, P.encode('SHARE', { ...shBody, guardianId: 'guardian-2', sig: sh.sig })))));
  check('unsigned SHARE is refused', /not signed/.test(throwsMsg(() => P.phoneAcceptShare(phone, P.encode('SHARE', shBody)))));
  answers.forEach((a) => P.phoneAcceptShare(phone, a.code));
  phone = reload(phone);
  const w = P.phoneRebuild(phone);
  check('3 pieces rebuild the wallet: same addresses on every chain', w.accounts.every((a, i) => a.address === addresses[i]));
  check('rebuilt keys sign', E.proveControl(w, 'pilot test').every((r) => r.ok));
  const again = P.guardianHandleProof(gs[0], P.phoneProof(P.newPhone(), P.guardianChallenge(gs[0], 0, now), passphrase, now), now);
  check('a guardian releases only once per epoch', again.kind === 'error' && again.error === 'NullifierReplayed');
  check('stale challenge (over 15 min) refused', (() => { const c = P.guardianChallenge(gs[1], 0, now); const pr = P.phoneProof(P.newPhone(), c, passphrase, now); const r = P.guardianHandleProof(gs[1], pr, now + 16 * 60); return r.error === 'UnknownChallenge'; })());
}

{
  console.log('--- practice, check-ins, backups (v0.10) ---');
  const now = Math.floor(Date.now() / 1000);
  const gs = ['Mom', 'Dad', 'Sam', 'Ana', 'Leo'].map((n) => P.newGuardianDevice(n));
  const setup = P.ownerSetup({ joinCodes: gs.map(P.joinCode), ownerLabel: 'Maya' });
  gs.forEach((g, i) => P.acceptInvite(g, setup.invites[i].code));
  const phrase = setup.identity.phrase;
  const rec = reload(setup.record);
  check('practice on the owner phone: right words pass', P.ownerPracticeCheck(rec, phrase) === true);
  check('practice on the owner phone: wrong words fail', P.ownerPracticeCheck(rec, E.generatePassphrase()) === false);
  check('practice tolerates capitals and extra spaces', P.ownerPracticeCheck(rec, '  ' + phrase.toUpperCase().replace(/ /g, '   ')) === true);
  const chal = P.guardianChallenge(gs[2], 0, now);
  const pr = P.practiceWithChallenge(chal, phrase);
  check('practice with a guardian challenge: right words pass', pr.ok === true && pr.owner === 'Maya');
  check('practice with a guardian challenge: wrong words fail', P.practiceWithChallenge(chal, E.generatePassphrase()).ok === false);
  const g2 = reload(gs[2]);
  check('practice releases nothing and spends nothing', JSON.stringify(P.pack(g2.enrollments)) === JSON.stringify(P.pack(gs[2].enrollments)) && P.pendingOf(gs[2]).length === 0);
  // Check-ins
  const alive = P.aliveCode(gs[3], 0, now);
  const r = P.ownerCheckIn(rec, alive, now);
  check('a guardian check-in is verified and recorded', r.name === 'Ana' && rec.lastSeen['guardian-4'] === now);
  const a = P.decode(alive, 'ALIVE'); const { type: _t, sig, ...body } = a;
  check('a forged check-in (other guardian id) is refused', /not signed by that guardian/.test(throwsMsg(() => P.ownerCheckIn(rec, P.encode('ALIVE', { ...body, guardianId: 'guardian-1', sig }), now))));
  check('a check-in from an outsider key is refused', /not signed/.test(throwsMsg(() => P.ownerCheckIn(rec, P.aliveCode(Object.assign(P.newGuardianDevice('X'), { enrollments: gs[3].enrollments }), 0, now), now))));
  // Backup files
  const b = P.exportGuardianBackup(gs[0]);
  check('backup file holds no readable secrets', !b.file.includes('Maya') && !b.file.includes(Z.hex(gs[0].boxSk).slice(0, 12)));
  check('backup code is a generated 6-word code', b.code.split(' ').length === 6);
  const restored = P.importGuardianBackup(b.file, b.code);
  const c2 = P.guardianChallenge(restored, 0, now);
  const pf = P.phoneProof(P.newPhone(), c2, phrase, now);
  check('a restored guardian can still answer a real recovery', P.guardianHandleProof(restored, pf, now).kind === 'share');
  check('wrong backup code is refused', /Wrong backup code/.test(throwsMsg(() => P.importGuardianBackup(b.file, E.generatePassphrase()))));
  const f = JSON.parse(b.file); const ct = Z.S.from_base64(f.ct); ct[5] ^= 1; f.ct = Z.S.to_base64(ct);
  check('a changed backup file is refused', /changed/.test(throwsMsg(() => P.importGuardianBackup(JSON.stringify(f), b.code))));
  const weak = JSON.parse(b.file); weak.kdf.memKiB = 1024;
  check('a backup file with weakened settings is refused', /unusual settings/.test(throwsMsg(() => P.importGuardianBackup(JSON.stringify(weak), b.code))));
}
check('garbage is rejected with a clear message', /not a ZK-Guardian code/.test(throwsMsg(() => P.decode('hello', 'CHAL'))));
check('wrong code type is named', /is a JOIN code/.test(throwsMsg(() => P.decode(P.joinCode(P.newGuardianDevice('x')), 'CHAL'))));
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
