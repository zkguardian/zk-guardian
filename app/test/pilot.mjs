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

{
  console.log('--- family mode: heir path (v0.11) ---');
  const DAY = 86400, t0 = Math.floor(Date.now() / 1000);
  const mk = () => ['Mom', 'Dad', 'Sam', 'Ana', 'Leo'].map((n) => P.newGuardianDevice(n));
  check('heir waiting period under 30 days is refused', /at least 30 days/.test(throwsMsg(() => P.ownerSetup({ joinCodes: mk().map(P.joinCode), heirCode: P.heirSetup('Kid').code, heirWaitSec: 7 * DAY }))));
  const gs = mk();
  const heir = P.heirSetup('Kid');
  { const h = P.decode(heir.code, 'HEIR'); check('the heir code holds only public values (label, commitment, KDF params)', Object.keys(h).sort().join() === 'C,label,params,type' && !('att' in h.params) && !JSON.stringify(P.pack(h)).includes(heir.phrase)); }
  const setup = P.ownerSetup({ joinCodes: gs.map(P.joinCode), ownerLabel: 'Maya', heirCode: heir.code, heirWaitSec: 30 * DAY, now: t0 });
  gs.forEach((g, i) => P.acceptInvite(g, setup.invites[i].code));
  const rec = setup.record, ownerPhrase = setup.identity.phrase;
  const addrs = rec.addresses.map((a) => a.address);
  check('heir path is closed while the owner is active', /active recently/.test(throwsMsg(() => P.guardianHeirChallenge(gs[0], 0, t0 + 10 * DAY))));
  // A pulse at day 20 restarts the clock.
  const pulse = P.ownerPulseCode(rec, t0 + 20 * DAY);
  gs.forEach((g) => P.guardianPulse(g, pulse, t0 + 20 * DAY));
  check("owner's 'I'm still here' code restarts the heir clock", /active recently/.test(throwsMsg(() => P.guardianHeirChallenge(gs[0], 0, t0 + 35 * DAY))));
  const fakeRec = { ...rec, vetoSk: Z.S.crypto_sign_keypair().privateKey };
  check('a forged pulse (not the owner key) is refused', /not signed by the owner/.test(throwsMsg(() => P.guardianPulse(gs[0], P.ownerPulseCode(fakeRec, t0 + 40 * DAY), t0 + 40 * DAY))));
  // Owner silent from day 20; heir opens at day 50.
  const T = t0 + 51 * DAY;
  const hc = P.guardianHeirChallenge(gs[0], 0, T);
  check("the owner's own words do not work on the heir path", /does not belong/.test(throwsMsg(() => P.phoneProof(P.newPhone(), hc, ownerPhrase, T))));
  check("the heir's words do not work on the owner path", /does not belong/.test(throwsMsg(() => P.phoneProof(P.newPhone(), P.guardianChallenge(gs[0], 0, T), heir.phrase, T))));
  const hb = P.decode(hc, 'CHAL'); const { type: _a, sig: _b, ...hbody } = hb;
  check('a heir challenge re-pointed at another wallet is refused', /not signed/.test(throwsMsg(() => P.phoneProof(P.newPhone(), P.encode('CHAL', { ...hbody, ownerAccount: 'acct-other', sig: hb.sig }), heir.phrase, T))));
  // Heir recovers with 3 guardians; every release waits 72 h.
  const phone = P.newPhone();
  const pend = [0, 2, 4].map((k) => { const pr = P.phoneProof(phone, P.guardianHeirChallenge(gs[k], 0, T), heir.phrase, T); return { k, r: P.guardianHandleProof(gs[k], pr, T) }; });
  check('heir requests always wait 7 days (even with the owner delay off)', pend.every((x) => x.r.kind === 'pending' && x.r.heir && x.r.releaseAt - T === 7 * 86400));
  check('guardians see the heir request as a heir request', P.pendingOf(gs[0]).some((p) => p.heir && p.heirLabel === 'Kid'));
  check('release refused before the 7 days pass', P.guardianRelease(gs[0], 0, pend[0].r.id, T + 6 * 86400, true).error === 'TimeLocked');
  const T2 = T + 7 * 86400 + 3600;
  pend.forEach((x) => P.phoneAcceptShare(phone, P.guardianRelease(gs[x.k], 0, x.r.id, T2, true).code));
  const w = P.phoneRebuild(phone);
  check('the heir rebuilds the same wallet (same addresses)', w.accounts.every((a, i) => a.address === addrs[i]));
  // The owner can stop a heir recovery: cancel, or come back during the delay.
  const gs2 = mk(); const heir2 = P.heirSetup('Kid');
  const s2 = P.ownerSetup({ joinCodes: gs2.map(P.joinCode), ownerLabel: 'Maya', heirCode: heir2.code, heirWaitSec: 30 * DAY, now: t0 });
  gs2.forEach((g, i) => P.acceptInvite(g, s2.invites[i].code));
  const U = t0 + 31 * DAY;
  const r1 = P.guardianHandleProof(gs2[1], P.phoneProof(P.newPhone(), P.guardianHeirChallenge(gs2[1], 0, U), heir2.phrase, U), U);
  check("the owner's cancel code stops a heir recovery", P.guardianCancel(gs2[1], P.ownerCancelCode(s2.record, r1.id)) && P.guardianRelease(gs2[1], 0, r1.id, U + 8 * 86400, true).error);
  const r2 = P.guardianHandleProof(gs2[3], P.phoneProof(P.newPhone(), P.guardianHeirChallenge(gs2[3], 0, U), heir2.phrase, U), U);
  P.guardianPulse(gs2[3], P.ownerPulseCode(s2.record, U + DAY), U + DAY);
  check('if the owner shows up during the delay, the heir release is refused', P.guardianRelease(gs2[3], 0, r2.id, U + 8 * 86400, true).error === 'OwnerActive');
  // A real owner recovery also counts as 'alive'.
  const gs3 = mk(); const s3 = P.ownerSetup({ joinCodes: gs3.map(P.joinCode), ownerLabel: 'Maya', heirCode: P.heirSetup('Kid').code, heirWaitSec: 30 * DAY, now: t0 });
  gs3.forEach((g, i) => P.acceptInvite(g, s3.invites[i].code));
  const V = t0 + 40 * DAY;
  P.guardianHandleProof(gs3[0], P.phoneProof(P.newPhone(), P.guardianChallenge(gs3[0], 0, V), s3.identity.phrase, V), V);
  check("the owner's own recovery restarts the heir clock", /active recently/.test(throwsMsg(() => P.guardianHeirChallenge(gs3[0], 0, V + DAY))));
  const gs4 = mk(); const s4 = P.ownerSetup({ joinCodes: gs4.map(P.joinCode), ownerLabel: 'Maya', now: t0 });
  gs4.forEach((g, i) => P.acceptInvite(g, s4.invites[i].code));
  check('a wallet without an heir has no heir path', /no heir/.test(throwsMsg(() => P.guardianHeirChallenge(gs4[0], 0, t0 + 400 * DAY))));
}
check('garbage is rejected with a clear message', /not a ZK-Guardian code/.test(throwsMsg(() => P.decode('hello', 'CHAL'))));
check('wrong code type is named', /is a JOIN code/.test(throwsMsg(() => P.decode(P.joinCode(P.newGuardianDevice('x')), 'CHAL'))));

// Recovery readiness checklist.
{
  const now = 1_800_000_000;
  const rec = { lastSeen: {}, heir: null };
  const r0 = P.readiness(rec, now);
  check('readiness starts at 0 with a next step', r0.score === 0 && r0.total === 3 && /practice/i.test(r0.next));
  rec.lastPractice = now - 10 * 86400;
  ['guardian-1', 'guardian-2', 'guardian-3'].forEach((g) => { rec.lastSeen[g] = now - 86400; });
  const r1 = P.readiness(rec, now);
  check('practice + 3 fresh check-ins = 2 of 3, asks for a 4th', r1.score === 2 && /check-in/i.test(r1.next));
  rec.lastSeen['guardian-4'] = now - 86400;
  check('4 fresh check-ins = 3 of 3', P.readiness(rec, now).score === 3);
  check('old practice and old check-ins expire', P.readiness(rec, now + 400 * 86400).score === 0);
  check('heir shows as optional, not scored', P.readiness({ ...rec, heir: { label: 'Kid' } }, now).optional[0].ok === true && P.readiness({ ...rec, heir: { label: 'Kid' } }, now).score === 3);
}


// One person, several wallets.
{
  const anaPhone = P.newGuardianDevice('Ana');
  const others = ['A', 'B', 'C', 'D'].map((n) => P.newGuardianDevice(n));
  const joins1 = [anaPhone, ...others].map(P.joinCode);
  check("owner's own guardian phone is detected among the 5", P.joinIsFrom(anaPhone, joins1) && !P.joinIsFrom(P.newGuardianDevice('X'), joins1));
  check('backup status: no pieces, nothing needed', P.backupStatus(anaPhone).needed === false);
  const w1 = P.ownerSetup({ joinCodes: joins1, ownerLabel: 'Dad' });
  P.acceptInvite(anaPhone, w1.invites[0].code);
  check('backup status: one piece, never backed up', P.backupStatus(anaPhone).never === true && P.backupStatus(anaPhone).missing === 1);
  const b1 = P.exportGuardianBackup(anaPhone, 1_800_000_000);
  check('after a backup: up to date', P.backupStatus(anaPhone).needed === false && P.backupStatus(anaPhone).total === 1);
  const more = ['E', 'F', 'G', 'H'].map((n) => P.newGuardianDevice(n));
  const w2 = P.ownerSetup({ joinCodes: [anaPhone, ...more].map(P.joinCode), ownerLabel: 'Aunt' });
  P.acceptInvite(anaPhone, w2.invites[0].code);
  const st = P.backupStatus(anaPhone);
  check('a second wallet makes the old backup stale (1 missing of 2)', st.needed && st.missing === 1 && st.total === 2);
  check('guardian lists both wallets', P.walletsGuarded(anaPhone).map((w) => w.owner).join(',') === 'Dad,Aunt');
  const restored = P.importGuardianBackup(b1.file, b1.code);
  check('the old backup restores only the first wallet and knows it', restored.enrollments.length === 1 && P.backupStatus(restored).needed === false);
  P.exportGuardianBackup(anaPhone, 1_800_000_100);
  check('a new backup covers both wallets', P.backupStatus(anaPhone).needed === false && P.backupStatus(anaPhone).total === 2);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
