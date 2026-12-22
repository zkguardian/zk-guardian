// Tests for the DRAFT guardian-replacement state machine (src/rotation.js).
import * as Z from '../src/core.js';
import * as R from '../src/rotation.js';
await Z.ready();
const S = Z.S;
let pass = 0, fail = 0;
const check = (name, ok) => { ok ? pass++ : (fail++, console.log('FAIL', name)); };
const kp = () => S.crypto_sign_keypair();
const H = (s) => S.crypto_generichash(32, Z.utf8(s));
const H72 = R.ROTATION.WINDOW, DAY = 86400;

const account = 'acct-rot';
const veto = kp();
const g = Array.from({ length: 6 }, kp);          // g[0..4] old set, g[5] = replacement for g[4]
const oldRoster = g.slice(0, 5).map((k) => k.publicKey);
const newRoster = [...oldRoster.slice(0, 4), g[5].publicKey];
const mk = (i, epoch = 1) => R.guardianEnroll({ account, epoch, roster: oldRoster, shareHash: H('old' + i), vetoPk: veto.publicKey });

// ---- chain basics
const st = g.slice(0, 5).map((_, i) => mk(i));
check('roster hash is order-sensitive', !S.memcmp(R.rosterHash(oldRoster), R.rosterHash([...oldRoster].reverse())));
check('epoch link depends on epoch', !S.memcmp(R.epochLink(account, 1, R.rosterHash(oldRoster)), R.epochLink(account, 2, R.rosterHash(oldRoster))));
check('epoch link depends on account', !S.memcmp(R.epochLink(account, 1, R.rosterHash(oldRoster)), R.epochLink('other', 1, R.rosterHash(oldRoster))));

// ---- invites
const t0 = 1_800_000_000;
const inv = (prev = st[0].link, epoch = 2, shareHash = H('x')) => R.signInvite(veto.privateKey, { account, epoch, prev, roster: newRoster, shareHash });
check('invite for e+1 linking to current epoch accepted', R.guardianOnInvite(st[0], inv(st[0].link, 2, H('new0'))).ok);
check('invite with wrong link refused', !R.guardianOnInvite(mk(1), inv(S.randombytes_buf(32))).ok);
check('invite skipping an epoch refused', !R.guardianOnInvite(mk(1), inv(st[1].link, 3)).ok);
check('invite for an old epoch refused', /rollback/.test(R.guardianOnInvite(mk(1), inv(st[1].link, 1)).reason));
check('invite for another account refused', !R.guardianOnInvite(mk(1), { ...inv(st[1].link), account: 'x' }).ok);
{ const t1 = mk(1); const u = { ...inv(t1.link) }; delete u.sig;
  check('unsigned invite refused', /not signed/.test(R.guardianOnInvite(t1, u).reason));
  const forged = R.signInvite(kp().privateKey, { account, epoch: 2, prev: t1.link, roster: newRoster, shareHash: H('evil') });
  check('invite signed by someone else refused', /not signed/.test(R.guardianOnInvite(t1, forged).reason));
  const good = inv(t1.link, 2, H('good')); R.guardianOnInvite(t1, good);
  check('signed pending invite cannot be swapped by an unsigned one', !R.guardianOnInvite(t1, { ...good, shareHash: H('evil'), sig: good.sig }).ok && S.memcmp(t1.pending.shareHash, H('good')));
  check('invite with a changed roster but old signature refused', !R.guardianOnInvite(mk(1), { ...inv(mk(1).link), roster: oldRoster }).ok); }
for (let i = 1; i < 4; i++) R.guardianOnInvite(st[i], inv(st[i].link, 2, H('new' + i)));
const g5 = R.guardianEnroll({ account, epoch: 2, roster: newRoster, shareHash: H('new4'), vetoPk: veto.publicKey }); // brand-new guardian starts at epoch 2

// ---- owner side: acceptances
const rot = R.ownerRotation({ account, fromEpoch: 1, oldRoster, newRoster, startedAt: t0 });
st.forEach((s) => R.guardianRotationStarted(s, t0));
const acc = (k, over = {}) => R.signAccepted(k.privateKey, k.publicKey, { account, epoch: 2, rosterHash: rot.newRosterHash, ...over });
check('1 acceptance counted', R.ownerAddAccepted(rot, acc(g[0])) === 1);
check('duplicate acceptance not double-counted', R.ownerAddAccepted(rot, acc(g[0])) === 1);
check('acceptance from a removed guardian ignored', R.ownerAddAccepted(rot, acc(g[4])) === 1);
check('acceptance for the wrong epoch ignored', R.ownerAddAccepted(rot, acc(g[1], { epoch: 3 })) === 1);
const forged = { ...acc(g[1]), sig: S.randombytes_buf(64) };
check('forged acceptance ignored', R.ownerAddAccepted(rot, forged) === 1);
R.ownerAddAccepted(rot, acc(g[1])); R.ownerAddAccepted(rot, acc(g[2]));
check('3 of 5 accepted is not enough to commit', !R.ownerCanCommit(rot, t0 + H72 + 1).ok);
R.ownerAddAccepted(rot, acc(g[5]));
check('4 of 5 accepted but window still open: wait', R.ownerCanCommit(rot, t0 + H72 - 60).waitSec === 60);
let threw = false; try { R.ownerCommit(rot, veto.privateKey, t0 + 10); } catch { threw = true; }
check('owner commit before 72h throws', threw);
check('4 of 5 accepted and window passed: can commit', R.ownerCanCommit(rot, t0 + H72).ok);
const tC = t0 + H72 + 5;
const commit = R.ownerCommit(rot, veto.privateKey, tC);

// ---- guardian side: commit checks
const fresh = () => { const s = mk(0); R.guardianOnInvite(s, inv(s.link, 2, H('new0'))); R.guardianRotationStarted(s, t0); return s; };
check('commit not signed by veto key refused', /owner/.test(R.guardianOnCommit(fresh(), { ...commit, sig: S.crypto_sign_detached(Z.utf8('x'), kp().privateKey) }, g[0].privateKey, g[0].publicKey, tC).reason));
const early = R.signCommit(veto.privateKey, { account, epoch: 2, roster: newRoster, startedAt: t0, ts: t0 + 100, accepted: rot.accepted });
check('commit dated inside the window refused', /72-hour/.test(R.guardianOnCommit(fresh(), early, g[0].privateKey, g[0].publicKey, tC).reason));
check('commit received inside the window refused', /72-hour/.test(R.guardianOnCommit(fresh(), commit, g[0].privateKey, g[0].publicKey, t0 + 50).reason));
const thin = R.signCommit(veto.privateKey, { account, epoch: 2, roster: newRoster, startedAt: t0, ts: tC, accepted: rot.accepted.slice(0, 3) });
check('commit with only 3 acceptances refused', /4 of 5/.test(R.guardianOnCommit(fresh(), thin, g[0].privateKey, g[0].publicKey, tC).reason));
const noReq = mk(0); R.guardianOnInvite(noReq, inv(noReq.link, 2, H('new0')));
check('commit without a matching rotation request refused', /request/.test(R.guardianOnCommit(noReq, commit, g[0].privateKey, g[0].publicKey, tC).reason));
const swapped = { ...commit, roster: [...newRoster].reverse() };
check('commit with tampered roster refused', !R.guardianOnCommit(fresh(), swapped, g[0].privateKey, g[0].publicKey, tC).ok);
const noInv = mk(1); R.guardianRotationStarted(noInv, t0);
check('staying guardian without the invite asked to process it first', /invite/.test(R.guardianOnCommit(noInv, commit, g[1].privateKey, g[1].publicKey, tC).reason));

// ---- the real commit
const results = st.map((s, i) => R.guardianOnCommit(s, commit, g[i].privateKey, g[i].publicKey, tC + i));
check('all 5 old guardians accept the commit', results.every((r) => r.ok));
check('staying guardians move to epoch 2', st.slice(0, 4).every((s) => s.epoch === 2 && s.minEpoch === 2 && !s.retired));
check('staying guardian holds its new piece', S.memcmp(st[0].shareHash, H('new0')));
check('removed guardian is retired and forgets its piece', st[4].retired && st[4].shareHash === null && st[4].minEpoch === 2);
check('new link matches a fresh epoch-2 enrolment', S.memcmp(st[0].link, g5.link));
check('replayed commit refused', !R.guardianOnCommit(st[0], commit, g[0].privateKey, g[0].publicKey, tC + 99).ok);
check('epoch-1 messages refused after commit', !R.guardianAcceptsEpoch(st[0], 1) && R.guardianAcceptsEpoch(st[0], 2));
check('old invite replay after commit refused', !R.guardianOnInvite(st[1], inv(R.epochLink(account, 1, R.rosterHash(oldRoster)))).ok);

// ---- deletion receipts and sweep advice
check('receipts verify', results.every((r) => R.verifyDeleted(r.receipt)));
check('receipt names the old epoch and old piece', results[0].receipt.epoch === 1 && S.memcmp(results[0].receipt.shareHash, H('old0')));
const bad = { ...results[1].receipt, ts: results[1].receipt.ts + 1 };
check('tampered receipt rejected', !R.verifyDeleted(bad) && !R.ownerAddDeleted(rot, bad));
const outsider = R.signDeleted(g[5].privateKey, g[5].publicKey, { account, epoch: 1, shareHash: H('x'), ts: tC });
check('receipt from someone outside the old set rejected', !R.ownerAddDeleted(rot, outsider));
check('before receipts: 5 old pieces may exist (1 removed + 4 silent)', R.possiblyAliveOldPieces(rot).total === 5);
check('no sweep advice before the 14-day grace', R.sweepAdvice(rot, tC + DAY).level === 'none');
check('strong sweep advice if >= 3 old pieces remain after 14 days', R.sweepAdvice(rot, tC + 15 * DAY).level === 'strong');
for (const r of results) R.ownerAddDeleted(rot, r.receipt);
R.ownerAddDeleted(rot, results[0].receipt);
check('duplicate receipts counted once', rot.deleted.length === 5);
check('after receipts: only the removed guardian is uncertain', R.possiblyAliveOldPieces(rot).total === 1);
check('no sweep needed after receipts', R.sweepAdvice(rot, tC + 15 * DAY).level === 'none');
check('sweep recommended after 2 replacements in a year', R.sweepAdvice(rot, tC + 15 * DAY, { replacementsLast12Months: 2 }).level === 'recommended');
check('sweep recommended if words may have been seen', R.sweepAdvice(rot, tC, { passphraseMayBeSeen: true }).level === 'recommended');
const distrust = R.ownerRotation({ account, fromEpoch: 1, oldRoster, newRoster, startedAt: t0, reason: 'distrust' });
check('distrust: sweep now, even with receipts', R.sweepAdvice(distrust, t0).level === 'now');

// ---- a guardian offline during the invite but removed still retires cleanly
const offline = mk(4); R.guardianRotationStarted(offline, t0);
const r4 = R.guardianOnCommit(offline, commit, g[4].privateKey, g[4].publicKey, tC);
check('offline removed guardian retires from the commit alone', r4.ok && r4.retired && offline.minEpoch === 2);

// ---- second rotation chains from epoch 2
const rot2 = R.ownerRotation({ account, fromEpoch: 2, oldRoster: newRoster, newRoster: oldRoster, startedAt: tC + 30 * DAY });
check('second rotation targets epoch 3', rot2.toEpoch === 3);
check('epoch-3 invite must link to epoch 2', R.guardianOnInvite(st[0], R.signInvite(veto.privateKey, { account, epoch: 3, prev: st[0].link, roster: oldRoster, shareHash: H('e3') })).ok);

console.log(`rotation: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
