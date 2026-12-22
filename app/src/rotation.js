// Guardian replacement (epoch rotation) as a pure, transport-independent state machine.
// Spec: docs/DESIGN_HARDENING.md section 1 and "Review round 2". Draft, test networks only, not audited.
//
// Rotation is a recovery with a different ending: the owner proves who they are to 3 guardians, waits out
// the 72-hour window, and re-splits under epoch e+1 instead of restoring a wallet. This module holds only
// the rules: who accepts what, when a commit is valid, which old pieces may still exist, and when to sweep.
// Moving messages around (codes, links, a relay) happens elsewhere.
import { S, utf8 } from './core.js';

export const ROTATION = {
  WINDOW: 72 * 3600,        // owner finalization is only valid after the 72-hour cancel window
  COMMIT_MIN: 4,            // new epoch activates after 4 of 5 new guardians accept (one spare above 3)
  RECEIPT_GRACE: 14 * 86400,
  YEAR: 365 * 86400,
};
const TAG = {
  link: 'zk-guardian:epoch-link:v1', roster: 'zk-guardian:roster:v1', invite: 'zk-guardian:rotation:invite:v1',
  accepted: 'zk-guardian:rotation:accepted:v1', commit: 'zk-guardian:rotation:commit:v1', deleted: 'zk-guardian:rotation:deleted:v1',
};
const u64be = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; };
function T(...fields) {
  const st = S.crypto_generichash_init(null, 32);
  for (let f of fields) { if (typeof f === 'string') f = utf8(f); S.crypto_generichash_update(st, u64be(f.length)); if (f.length) S.crypto_generichash_update(st, f); }
  return S.crypto_generichash_final(st, 32);
}
const eq = (a, b) => a instanceof Uint8Array && b instanceof Uint8Array && a.length === b.length && S.memcmp(a, b);
const hex = (b) => S.to_hex(b);
const sign = (msg, sk) => S.crypto_sign_detached(msg, sk);
const verify = (sig, msg, pk) => { try { return S.crypto_sign_verify_detached(sig, msg, pk); } catch { return false; } };

// Roster = the 5 guardians' identity public keys, in order. Its hash names the guardian set of an epoch.
export const rosterHash = (roster) => T(TAG.roster, ...roster);
// Every epoch points to the one before it, so an old INVITE can't be replayed into a newer chain.
export const epochLink = (account, epoch, rHash) => T(TAG.link, account, u64be(epoch), rHash);

// ---------------------------------------------------------------- signed messages
const inviteMsg = (v) => T(TAG.invite, v.account, u64be(v.epoch), v.prev, rosterHash(v.roster), v.shareHash);
const acceptedMsg = (a) => T(TAG.accepted, a.account, u64be(a.epoch), a.rosterHash);
const commitMsg = (c) => T(TAG.commit, c.account, u64be(c.epoch), c.rosterHash, u64be(c.startedAt), u64be(c.ts), ...c.accepted.map((a) => a.sig));
const deletedMsg = (d) => T(TAG.deleted, d.account, u64be(d.epoch), d.shareHash, u64be(d.ts));

// The owner signs every INVITE with the veto key, so only the owner can start or change a pending rotation
// (review Dec 22: an unsigned INVITE that links to the current epoch could otherwise overwrite the pending state).
// The sealed piece itself travels sealed to the guardian; shareHash lets the guardian check it after opening.
export function signInvite(vetoSk, { account, epoch, prev, roster, shareHash }) {
  const v = { account, epoch, prev, roster, shareHash };
  return { ...v, sig: sign(inviteMsg(v), vetoSk) };
}
// A new guardian confirms it holds its piece of epoch e+1.
export function signAccepted(guardianSk, guardianPk, { account, epoch, rosterHash: rh }) {
  const a = { account, epoch, rosterHash: rh, guardianPk };
  return { ...a, sig: sign(acceptedMsg(a), guardianSk) };
}
// The owner finalizes the rotation with the veto key, after the window and with enough acceptances.
export function signCommit(vetoSk, { account, epoch, roster, startedAt, ts, accepted }) {
  const c = { account, epoch, roster, rosterHash: rosterHash(roster), startedAt, ts, accepted };
  return { ...c, sig: sign(commitMsg(c), vetoSk) };
}
// A guardian says it deleted its old piece. It's a claim at a point in time, not proof (see sweep advice).
export function signDeleted(guardianSk, guardianPk, { account, epoch, shareHash, ts }) {
  const d = { account, epoch, shareHash, ts, guardianPk };
  return { ...d, sig: sign(deletedMsg(d), guardianSk) };
}
export const verifyDeleted = (d) => verify(d.sig, deletedMsg(d), d.guardianPk);

// Count valid, distinct acceptances from members of the new roster.
export function countAccepted(accepted, roster, account, epoch, rh) {
  const seen = new Set();
  for (const a of accepted || []) {
    if (a.account !== account || a.epoch !== epoch || !eq(a.rosterHash, rh)) continue;
    if (!roster.some((pk) => eq(pk, a.guardianPk))) continue;
    if (!verify(a.sig, acceptedMsg(a), a.guardianPk)) continue;
    seen.add(hex(a.guardianPk));
  }
  return seen.size;
}

// ---------------------------------------------------------------- guardian side
// Per account: { epoch, rosterHash, link, shareHash, minEpoch, vetoPk, pending?, rotationStartedAt? }
export function guardianEnroll({ account, epoch = 1, roster, shareHash, vetoPk }) {
  const rh = rosterHash(roster);
  return { account, epoch, rosterHash: rh, roster, link: epochLink(account, epoch, rh), shareHash, minEpoch: epoch, vetoPk };
}
// Called when a rotation request passes the same checks as a recovery (owner proof, then the window starts).
export function guardianRotationStarted(st, now) { st.rotationStartedAt = now; return st; }

// Refuse anything aimed at an older epoch (rollback / replay).
export function guardianAcceptsEpoch(st, epoch) { return epoch >= st.minEpoch; }

// INVITE for epoch e+1: must point at exactly this guardian's current epoch.
export function guardianOnInvite(st, inv) {
  if (inv.account !== st.account) return { ok: false, reason: 'wrong account' };
  if (inv.epoch !== st.epoch + 1) return { ok: false, reason: inv.epoch <= st.epoch ? 'old epoch (rollback refused)' : 'skips an epoch' };
  if (!eq(inv.prev, st.link)) return { ok: false, reason: 'does not link to the current epoch' };
  if (!Array.isArray(inv.roster) || inv.roster.length !== 5) return { ok: false, reason: 'malformed guardian set' };
  if (!(inv.sig instanceof Uint8Array) || !verify(inv.sig, inviteMsg(inv), st.vetoPk)) return { ok: false, reason: 'invite not signed by the owner' };
  st.pending = { epoch: inv.epoch, roster: inv.roster, rosterHash: rosterHash(inv.roster), shareHash: inv.shareHash };
  return { ok: true };
}

// COMMIT: the owner's finalization. Valid only with the veto signature, after the window, with >= 4 acceptances.
// Staying guardians switch to the new epoch; everyone with an old piece deletes it and returns a receipt.
export function guardianOnCommit(st, commit, guardianSk, guardianPk, now, R = ROTATION) {
  if (commit.account !== st.account) return { ok: false, reason: 'wrong account' };
  if (commit.epoch <= st.minEpoch && commit.epoch <= st.epoch) return { ok: false, reason: 'old or repeated commit' };
  if (commit.epoch !== st.epoch + 1) return { ok: false, reason: 'skips an epoch' };
  if (!verify(commit.sig, commitMsg(commit), st.vetoPk)) return { ok: false, reason: 'not signed by the owner' };
  if (st.rotationStartedAt == null || commit.startedAt !== st.rotationStartedAt) return { ok: false, reason: 'no matching rotation request' };
  if (now < st.rotationStartedAt + R.WINDOW || commit.ts < st.rotationStartedAt + R.WINDOW) return { ok: false, reason: 'too early: the 72-hour window has not passed' };
  // The commit carries the new roster, so every guardian (staying, removed, or offline during the invite) can tell where it stands.
  const newRoster = commit.roster, rh = rosterHash(newRoster || []);
  if (!Array.isArray(newRoster) || newRoster.length !== 5 || !eq(rh, commit.rosterHash)) return { ok: false, reason: 'malformed guardian set' };
  if (countAccepted(commit.accepted, newRoster, st.account, commit.epoch, rh) < R.COMMIT_MIN) return { ok: false, reason: 'fewer than 4 of 5 new guardians accepted' };
  const inNewSet = newRoster.some((pk) => eq(pk, guardianPk));
  if (inNewSet && (!st.pending || st.pending.epoch !== commit.epoch || !eq(st.pending.rosterHash, rh))) return { ok: false, reason: 'process the invite for this epoch first' };
  const receipt = signDeleted(guardianSk, guardianPk, { account: st.account, epoch: st.epoch, shareHash: st.shareHash, ts: now });
  if (inNewSet) {
    Object.assign(st, { epoch: commit.epoch, roster: newRoster, rosterHash: rh, link: epochLink(st.account, commit.epoch, rh), shareHash: st.pending.shareHash, minEpoch: commit.epoch });
  } else {
    Object.assign(st, { retired: true, minEpoch: commit.epoch, shareHash: null });
  }
  delete st.pending; delete st.rotationStartedAt;
  return { ok: true, receipt, retired: !inNewSet };
}

// ---------------------------------------------------------------- owner side
// Tracks one rotation: old and new rosters, acceptances, deletion receipts, and what to advise.
export function ownerRotation({ account, fromEpoch, oldRoster, newRoster, startedAt, reason = 'routine' }) {
  return { account, fromEpoch, toEpoch: fromEpoch + 1, oldRoster, newRoster, newRosterHash: rosterHash(newRoster), startedAt, reason, accepted: [], deleted: [] };
}
export function ownerAddAccepted(rot, a) { rot.accepted.push(a); return countAccepted(rot.accepted, rot.newRoster, rot.account, rot.toEpoch, rot.newRosterHash); }
export function ownerAddDeleted(rot, d) {
  if (d.account !== rot.account || d.epoch !== rot.fromEpoch || !verifyDeleted(d)) return false;
  if (!rot.oldRoster.some((pk) => eq(pk, d.guardianPk))) return false;
  if (!rot.deleted.some((x) => eq(x.guardianPk, d.guardianPk))) rot.deleted.push(d);
  return true;
}
export function ownerCanCommit(rot, now, R = ROTATION) {
  const n = countAccepted(rot.accepted, rot.newRoster, rot.account, rot.toEpoch, rot.newRosterHash);
  if (n < R.COMMIT_MIN) return { ok: false, reason: `${n} of 5 new guardians accepted; need ${R.COMMIT_MIN}` };
  if (now < rot.startedAt + R.WINDOW) return { ok: false, reason: 'wait for the 72-hour window to pass', waitSec: rot.startedAt + R.WINDOW - now };
  return { ok: true };
}
export function ownerCommit(rot, vetoSk, now) {
  const c = ownerCanCommit(rot, now);
  if (!c.ok) throw new Error(c.reason);
  rot.committedAt = now;
  return signCommit(vetoSk, { account: rot.account, epoch: rot.toEpoch, roster: rot.newRoster, startedAt: rot.startedAt, ts: now, accepted: rot.accepted });
}
// Old pieces that may still exist: removed guardians, plus old guardians who haven't returned a receipt.
export function possiblyAliveOldPieces(rot) {
  const removed = rot.oldRoster.filter((pk) => !rot.newRoster.some((n) => eq(n, pk)));
  const silent = rot.oldRoster.filter((pk) => !removed.includes(pk) && !rot.deleted.some((d) => eq(d.guardianPk, pk)));
  return { removed: removed.length, noReceipt: silent.length, total: removed.length + silent.length };
}
// When to move the coins to a new seed (the only real revocation). Returns 'now', 'strong', 'recommended' or 'none'.
export function sweepAdvice(rot, now, { replacementsLast12Months = 0, passphraseMayBeSeen = false } = {}, R = ROTATION) {
  if (rot.reason === 'distrust' || rot.reason === 'theft' || rot.reason === 'coercion') return { level: 'now', why: 'A guardian was removed because they may not be trustworthy. Old pieces can only be made useless by moving the coins to a new wallet.' };
  const alive = possiblyAliveOldPieces(rot);
  const graceOver = rot.committedAt != null && now >= rot.committedAt + R.RECEIPT_GRACE;
  if (graceOver && alive.total >= 3) return { level: 'strong', why: `${alive.total} old pieces may still exist 14 days after the switch. 3 old pieces could rebuild the old wallet.` };
  if (replacementsLast12Months >= 2 || passphraseMayBeSeen) return { level: 'recommended', why: passphraseMayBeSeen ? 'Your words may have been seen.' : 'Two or more guardians were replaced within a year.' };
  return { level: 'none', why: alive.total ? `Waiting on ${alive.noReceipt} deletion receipt(s).` : 'All old pieces reported deleted.' };
}
