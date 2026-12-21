// pilot.js - ZK-Guardian across real, separate devices with no server.
//
// Devices exchange short text codes (copy-paste through any messenger):
//
//   guardian  -> owner     JOIN    guardian's name + a public key made on the guardian's phone
//   owner     -> guardian  INVITE  the guardian's enrollment, sealed to that public key (crypto_box_seal)
//   guardian  -> new phone CHAL    account, public passphrase settings, a one-time challenge
//   new phone -> guardian  PROOF   zero-knowledge proof bound to the challenge and the phone's key
//   guardian  -> new phone SHARE   the shard, encrypted to the new phone only (or: waiting for the delay)
//   owner     -> guardian  CANCEL  signed by the owner's cancel key, stops a pending recovery
//
// v0.9: every guardian phone has an Ed25519 signing key, sent in its JOIN code.
// The owner pins the five keys (the roster) and binds them into the account id:
// account = "acct-" + fp(tag || C || roster), where C is the owner's identity
// commitment. CHAL and SHARE codes are signed by the guardian. A recovering phone
// recomputes C from the typed passphrase, so it can check that a CHAL's roster
// really belongs to this wallet and that the CHAL was signed by the right guardian.
// Someone who is not one of the guardians cannot make a CHAL the phone accepts.
//
// Codes carry only public data or data encrypted to the receiving device. The
// guardian logic (checks, time-lock, nullifier) is the same Guardian class the
// rest of the app and the tests use; this file only stores it and moves bytes.
import * as Z from './core.js';
import * as E from './engine.js';

const S = new Proxy({}, { get: (_, k) => Z.S[k] }); // libsodium is ready only after Z.ready()
export const VERSION = 'ZKG1';
export const PILOT_FRESHNESS = 15 * 60; // copy-paste is slow: challenges and proofs live 15 minutes here

// ---------------------------------------------------------------- encoding
const b64u = (b) => S.to_base64(b, S.base64_variants.URLSAFE_NO_PADDING);
const unb64u = (s) => S.from_base64(s, S.base64_variants.URLSAFE_NO_PADDING);

// JSON with byte arrays as {"$":"base64url"}, Maps as {"$m":[...]}, Sets as {"$s":[...]}.
export function pack(v) {
  return JSON.stringify(v, (k, x) => {
    if (x instanceof Uint8Array) return { $: b64u(x) };
    if (x instanceof Map) return { $m: [...x.entries()] };
    if (x instanceof Set) return { $s: [...x] };
    return x;
  });
}
export function unpack(s) {
  return JSON.parse(s, (k, x) => {
    if (x && typeof x === 'object' && !Array.isArray(x)) {
      if (typeof x.$ === 'string' && Object.keys(x).length === 1) return x.$ ? unb64u(x.$) : new Uint8Array(0);
      if (Array.isArray(x.$m)) return new Map(x.$m);
      if (Array.isArray(x.$s)) return new Set(x.$s);
    }
    return x;
  });
}
export function encode(type, obj) { return `${VERSION}-${type}-${b64u(Z.utf8(pack(obj)))}`; }
export function decode(code, type) {
  const m = String(code).trim().replace(/\s+/g, '').match(/^ZKG1-([A-Z]+)-([A-Za-z0-9_-]+)$/);
  if (!m) throw new Error('That is not a ZK-Guardian code. Copy the whole code, starting with ZKG1-.');
  if (type && m[1] !== type) throw new Error(`This is a ${m[1]} code, but a ${type} code is needed here.`);
  let obj;
  try { obj = unpack(new TextDecoder().decode(unb64u(m[2]))); } catch { throw new Error('The code is damaged. Copy it again in full.'); }
  return { type: m[1], ...obj };
}

// ---------------------------------------------------------------- signed codes
const SIG_TAG = 'zk-guardian:pilot-code:v1:';
const ROSTER_TAG = 'zk-guardian:pilot-roster:v1';
function signed(type, obj, sk) {
  const sig = S.crypto_sign_detached(Z.utf8(SIG_TAG + type + ':' + pack(obj)), sk);
  return encode(type, { ...obj, sig });
}
function verifySigned(c, pk) {
  const { type, sig, ...obj } = c;
  if (!(sig instanceof Uint8Array) || !(pk instanceof Uint8Array)) return false;
  try { return S.crypto_sign_verify_detached(sig, Z.utf8(SIG_TAG + type + ':' + pack(obj)), pk); } catch { return false; }
}
export function accountFor(C, roster) {
  const parts = [Z.utf8(ROSTER_TAG), C, ...roster];
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0; for (const p of parts) { all.set(p, o); o += p.length; }
  return 'acct-' + Z.fp(all);
}
const HEIR_TAG = 'zk-guardian:pilot-heir:v1';
// The heir's id is bound to the heir's own identity commitment, the roster and the
// owner's account, so a heir passphrase only ever opens this one wallet.
export function heirAccountFor(Ch, roster, ownerAccount) {
  const parts = [Z.utf8(HEIR_TAG), Ch, ...roster, Z.utf8(ownerAccount)];
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0; for (const p of parts) { all.set(p, o); o += p.length; }
  return 'heir-' + Z.fp(all);
}
export const HEIR_MIN_WAIT = 30 * 86400;          // at least 30 days of owner silence
export const HEIR_DEFAULT_WAIT = 180 * 86400;     // default 6 months
export const HEIR_DELAY = 7 * 86400;               // heir releases always wait 7 days (owner can cancel; guardians call first)
const rosterIndex = (guardianId) => { const m = /^guardian-([1-9])$/.exec(guardianId); return m ? +m[1] - 1 : -1; };
const sameRoster = (a, b) => a.length === b.length && a.every((k, i) => Z.S.memcmp(k, b[i]));
export const guardianKeyFp = (dev) => Z.fp(ensureSigKey(dev).sigPk);
function ensureSigKey(dev) {
  if (!dev.sigPk) { const k = S.crypto_sign_keypair(); dev.sigPk = k.publicKey; dev.sigSk = k.privateKey; } // pre-v0.9 devices
  return dev;
}

// ---------------------------------------------------------------- guardian device
export function newGuardianDevice(name) {
  const box = S.crypto_box_keypair();
  return ensureSigKey({ name: String(name || 'Guardian').slice(0, 40), boxPk: box.publicKey, boxSk: box.privateKey, enrollments: [] });
}
export const joinCode = (dev) => encode('JOIN', { name: dev.name, pk: dev.boxPk, sigPk: ensureSigKey(dev).sigPk });

function guardianFor(dev, e) {
  const g = new Z.Guardian(e.guardianId, dev.name);
  g.enroll({ account: e.account, epoch: e.epoch, C: e.C, sealed: e.sealed, storageKey: e.storageKey, vetoPk: e.vetoPk, delaySec: e.delaySec, params: e.params });
  g.freshness = PILOT_FRESHNESS;
  g.challenges = e.state.challenges; g.spent = e.state.spent; g.pending = e.state.pending;
  return g;
}

function guardianForHeir(dev, e) {
  const g = new Z.Guardian(e.guardianId, dev.name);
  g.enroll({ account: e.heir.account, epoch: e.epoch, C: e.heir.C, sealed: e.sealed, storageKey: e.storageKey, vetoPk: e.vetoPk,
    delaySec: Math.max(e.delaySec || 0, HEIR_DELAY), params: e.heir.params });
  g.freshness = PILOT_FRESHNESS;
  if (!e.heirState) e.heirState = { challenges: new Map(), spent: new Set(), pending: new Map() };
  g.challenges = e.heirState.challenges; g.spent = e.heirState.spent; g.pending = e.heirState.pending;
  return g;
}
const ownerQuietFor = (e, now) => now - (e.lastOwnerSeen || 0);
export const heirOpensAt = (e) => (e.lastOwnerSeen || 0) + (e.heir?.waitSec || 0);

export function acceptInvite(dev, code) {
  const c = decode(code, 'INVITE');
  if (!Z.S.memcmp(c.to, dev.boxPk)) throw new Error('This invite was made for a different guardian phone.');
  let e;
  try { e = unpack(new TextDecoder().decode(S.crypto_box_seal_open(c.box, dev.boxPk, dev.boxSk))); } catch { throw new Error('This invite could not be opened on this phone.'); }
  if (dev.enrollments.some((x) => x.account === e.account && x.epoch === e.epoch)) throw new Error('You already hold a piece for this wallet.');
  e.state = { challenges: new Map(), spent: new Set(), pending: new Map() };
  dev.enrollments.push(e);
  return e;
}

export function guardianChallenge(dev, idx, now) {
  const e = dev.enrollments[idx];
  if (!e.roster) throw new Error('This wallet was set up before signed codes (v0.9). The owner needs to set it up again.');
  const g = guardianFor(dev, e);
  for (const [k, t] of g.challenges) if (now - t > PILOT_FRESHNESS) g.challenges.delete(k);
  const nonce = g.issueChallenge(now);
  return signed('CHAL', { account: e.account, epoch: e.epoch, guardianId: e.guardianId, guardianName: dev.name, owner: e.ownerLabel,
    nonce, ts: now, params: e.params, secretCommitment: e.secretCommitment, delaySec: e.delaySec, roster: e.roster }, dev.sigSk);
}

// Family mode: a challenge for the owner's named heir. Refused while the owner has
// been active recently; the heir path opens only after the owner's chosen silence.
export function guardianHeirChallenge(dev, idx, now) {
  const e = dev.enrollments[idx];
  if (!e.heir) throw new Error('This wallet has no heir.');
  if (ownerQuietFor(e, now) < e.heir.waitSec) {
    throw new Error(`${e.ownerLabel} was active recently. The heir path opens on ${new Date(heirOpensAt(e) * 1000).toLocaleDateString()} if ${e.ownerLabel} stays silent until then.`);
  }
  const g = guardianForHeir(dev, e);
  for (const [k, t] of g.challenges) if (now - t > PILOT_FRESHNESS) g.challenges.delete(k);
  const nonce = g.issueChallenge(now);
  return signed('CHAL', { role: 'heir', account: e.heir.account, ownerAccount: e.account, epoch: e.epoch, guardianId: e.guardianId, guardianName: dev.name,
    owner: e.ownerLabel, heir: e.heir.label, nonce, ts: now, params: e.heir.params, secretCommitment: e.secretCommitment,
    delaySec: Math.max(e.delaySec || 0, HEIR_DELAY), roster: e.roster }, dev.sigSk);
}

// The owner's "I'm still here" code, signed with the owner's cancel key. Guardians
// that receive it restart the heir waiting period.
export function ownerPulseCode(record, now) {
  const sig = S.crypto_sign_detached(Z.utf8(`zk-guardian:pulse:v1:${record.account}:${now}`), record.vetoSk);
  return encode('PULSE', { account: record.account, ts: now, sig });
}
export function guardianPulse(dev, code, now) {
  const c = decode(code, 'PULSE');
  const e = dev.enrollments.find((x) => x.account === c.account);
  if (!e) throw new Error('You hold no piece for this wallet.');
  if (!Number.isFinite(c.ts) || c.ts > now + 86400) throw new Error('This code has an impossible date.');
  if (!S.crypto_sign_verify_detached(c.sig, Z.utf8(`zk-guardian:pulse:v1:${c.account}:${c.ts}`), e.vetoPk)) throw new Error("This code is not signed by the owner's cancel key.");
  if (!(e.lastOwnerSeen >= c.ts)) e.lastOwnerSeen = c.ts;
  return { owner: e.ownerLabel, ts: c.ts };
}

// Returns { kind: 'share', code } | { kind: 'pending', id, releaseAt, deviceFp } | { kind: 'error', error, detail }
export function guardianHandleProof(dev, code, now) {
  const c = decode(code, 'PROOF');
  let idx = dev.enrollments.findIndex((x) => x.account === c.account && x.guardianId === c.guardianId);
  let heir = false;
  if (idx < 0) {
    idx = dev.enrollments.findIndex((x) => x.heir && x.heir.account === c.account && x.guardianId === c.guardianId);
    heir = idx >= 0;
  }
  if (idx < 0) return { kind: 'error', error: 'Denied', detail: 'not the enrolled owner (uniform answer)' };
  const e = dev.enrollments[idx];
  if (heir && ownerQuietFor(e, now) < e.heir.waitSec) return { kind: 'error', error: 'OwnerActive', detail: 'the owner was active recently; the heir path is closed' };
  const g = heir ? guardianForHeir(dev, e) : guardianFor(dev, e);
  const r = g.handleRecovery({ guardian: c.guardianId, account: c.account, requesterPk: c.requesterPk,
    proof: { C: c.C, N: c.N, nonce: c.nonce, ts: c.ts, ctx: c.requesterPk, proof: c.proof } }, now);
  if (r.error) return { kind: 'error', error: r.error, detail: r.detail };
  if (!heir) e.lastOwnerSeen = Math.max(e.lastOwnerSeen || 0, now); // a proven owner is alive: restart the heir clock
  if (r.pending) return { kind: 'pending', idx, heir, id: r.id, releaseAt: r.releaseAt, deviceFp: r.deviceFp };
  return { kind: 'share', code: shareCode(dev, e, r, heir) };
}

export function guardianRelease(dev, idx, id, now, heir = false) {
  const e = dev.enrollments[idx];
  // The owner may have come back while the heir request waited: refuse then too.
  if (heir && ownerQuietFor(e, now) < e.heir.waitSec) return { kind: 'error', error: 'OwnerActive', detail: 'the owner was active recently; the heir path is closed' };
  const r = (heir ? guardianForHeir(dev, e) : guardianFor(dev, e)).claimPending(id, now);
  if (r.error) return { kind: 'error', error: r.error, detail: r.detail };
  return { kind: 'share', code: shareCode(dev, e, r, heir) };
}

export function guardianCancel(dev, code) {
  const c = decode(code, 'CANCEL');
  for (const e of dev.enrollments) {
    if (e.account !== c.account) continue;
    if (guardianFor(dev, e).cancel(c.id, c.sig)) return true;
    if (e.heir && guardianForHeir(dev, e).cancel(c.id, c.sig)) { e.lastOwnerSeen = Math.max(e.lastOwnerSeen || 0, Math.floor(Date.now() / 1000)); return true; }
  }
  return false;
}

export const pendingOf = (dev) => dev.enrollments.flatMap((e, idx) => [
  ...[...e.state.pending.values()].map((p) => ({ idx, account: e.account, owner: e.ownerLabel, heir: false, ...p })),
  ...[...(e.heirState?.pending?.values() || [])].map((p) => ({ idx, account: e.account, owner: e.ownerLabel, heir: true, heirLabel: e.heir.label, ...p })),
]);

const shareCode = (dev, e, r, heir = false) => signed('SHARE', { account: heir ? e.heir.account : e.account, guardianId: e.guardianId, sealed: r.sealed, guardianPk: r.guardianPk }, ensureSigKey(dev).sigSk);

// ---------------------------------------------------------------- owner
// Five JOIN codes in, five INVITE codes out. The wallet secret is wiped at the end;
// the returned record holds only public data and the owner's cancel key.
// Family mode: the heir makes their own 6 words on their own phone and sends this
// code. It holds only public values, so the owner never learns the heir's words.
export function heirSetup(label) {
  const identity = E.newIdentity();
  const C = Z.commitment(identity.att, identity.salt);
  S.memzero(identity.att);
  return { phrase: identity.phrase, code: encode('HEIR', { label: String(label || 'Heir').slice(0, 40), C, params: identity.params }) };
}

export function ownerSetup({ joinCodes, ownerLabel = 'Owner', delaySec = 0, wallet = E.createWallet(), identity = E.newIdentity(),
  heirCode = null, heirWaitSec = HEIR_DEFAULT_WAIT, now = Math.floor(Date.now() / 1000) }) {
  const joins = joinCodes.map((j) => decode(j, 'JOIN'));
  if (joins.length !== E.N) throw new Error(`Need exactly ${E.N} guardian codes.`);
  const keys = new Set(joins.map((j) => Z.hex(j.pk)));
  if (keys.size !== E.N) throw new Error('Two guardian codes are the same. Each guardian must make their own.');
  if (joins.some((j) => !(j.sigPk instanceof Uint8Array) || j.sigPk.length !== 32)) throw new Error('A guardian code is from an older version. Ask that guardian to reload the page and send a new code.');
  const roster = joins.map((j) => j.sigPk);
  if (new Set(roster.map(Z.hex)).size !== E.N) throw new Error('Two guardian codes share a signing key. Each guardian must use their own phone.');
  const veto = S.crypto_sign_keypair();
  const C = Z.commitment(identity.att, identity.salt);
  const account = accountFor(C, roster);
  let heir = null;
  if (heirCode) {
    const h = decode(heirCode, 'HEIR');
    if (!(h.C instanceof Uint8Array) || h.C.length !== 32 || !h.params) throw new Error('That heir code is damaged.');
    if (Z.S.memcmp(h.C, C)) throw new Error('The heir must use their own 6 words, not yours.');
    if (!(heirWaitSec >= HEIR_MIN_WAIT)) throw new Error('The heir waiting period must be at least 30 days.');
    heir = { label: h.label, C: h.C, params: h.params, waitSec: heirWaitSec, account: heirAccountFor(h.C, roster, account) };
  }
  const epoch = 1;
  const shares = Z.shamirSplit(wallet.entropy, E.T, E.N);
  const invites = joins.map((j, i) => {
    const guardianId = `guardian-${i + 1}`;
    const storageKey = S.randombytes_buf(32);
    const sealed = Z.seal(shares[i], storageKey, { account, guardian: guardianId, index: i + 1, epoch });
    const e = { account, epoch, guardianId, ownerLabel: String(ownerLabel).slice(0, 40), C, sealed, storageKey,
      params: identity.params, vetoPk: veto.publicKey, delaySec, secretCommitment: wallet.commitment, roster, heir, lastOwnerSeen: now };
    const code = encode('INVITE', { name: j.name, to: j.pk, box: S.crypto_box_seal(Z.utf8(pack(e)), j.pk) });
    S.memzero(storageKey);
    return { guardian: j.name, code };
  });
  shares.forEach((s) => S.memzero(s));
  const record = { account, epoch, ownerLabel, guardians: joins.map((j) => j.name), roster, params: identity.params, lastSeen: {}, heir: heir && { label: heir.label, waitSec: heir.waitSec }, vetoPk: veto.publicKey, vetoSk: veto.privateKey,
    addresses: wallet.accounts.map((a) => ({ chain: a.chain.name, address: a.address })), secretCommitment: wallet.commitment };
  return { wallet, identity, record, invites };
}

export function ownerCancelCode(record, pendingId) {
  const sig = S.crypto_sign_detached(Z.utf8('zk-guardian:veto:v1:' + pendingId), record.vetoSk);
  return encode('CANCEL', { account: record.account, id: String(pendingId), sig });
}

// ---------------------------------------------------------------- new phone
export function newPhone() { const kp = S.crypto_kx_keypair(); return { kpPk: kp.publicKey, kpSk: kp.privateKey, account: null, secretCommitment: null, shares: {}, answered: [] }; }

export function phoneProof(phone, chalCode, passphrase, now) {
  const c = decode(chalCode, 'CHAL');
  if (phone.account && phone.account !== c.account) throw new Error('This challenge is for a different wallet than the other pieces.');
  const roster = Array.isArray(c.roster) ? c.roster : [];
  const gi = rosterIndex(c.guardianId);
  if (roster.length !== E.N || gi < 0 || gi >= E.N || !verifySigned(c, roster[gi])) throw new Error('This challenge is not signed by a guardian. Do not use it, and ask the guardian directly.');
  if (phone.roster && !sameRoster(phone.roster, roster)) throw new Error('This challenge lists different guardians than the earlier ones. It may be fake.');
  const id = E.identityFromPassphrase(passphrase, c.params);
  const C = Z.commitment(id.att, id.salt);
  if (bindingOf(c, C, roster) !== c.account) { S.memzero(id.att); throw new Error('This challenge does not belong to your wallet, or the passphrase is wrong. Check the passphrase; if it is right, the challenge may be fake.'); }
  const pr = Z.makeProof(id.att, id.salt, Z.recoveryDomain(c.account, c.epoch), c.nonce, now, phone.kpPk);
  S.memzero(id.att);
  phone.account = c.account; phone.secretCommitment = c.secretCommitment; phone.roster = roster;
  phone.walletAccount = c.role === 'heir' ? String(c.ownerAccount) : c.account; // the wallet the pieces were sealed for
  return encode('PROOF', { account: c.account, guardianId: c.guardianId, requesterPk: phone.kpPk, C: pr.C, N: pr.N, nonce: pr.nonce, ts: pr.ts, proof: pr.proof });
}

export function phoneAcceptShare(phone, code) {
  const c = decode(code, 'SHARE');
  if (phone.account && c.account !== phone.account) throw new Error('This piece belongs to a different wallet.');
  const gi = rosterIndex(c.guardianId);
  if (!phone.roster || gi < 0 || !verifySigned(c, phone.roster[gi])) throw new Error('This piece is not signed by that guardian. Do not use it.');
  const share = Z.openReleased({ sealed: c.sealed, guardianPk: c.guardianPk }, { publicKey: phone.kpPk, privateKey: phone.kpSk });
  if (!share) throw new Error('This piece was not made for this phone. Ask the guardian again from this phone.');
  if (c.sealed.meta.account !== (phone.walletAccount || phone.account) || c.sealed.meta.guardian !== c.guardianId) throw new Error('This piece does not match the wallet.');
  phone.shares[c.guardianId] = share;
  return Object.keys(phone.shares).length;
}

// Try every 3-of-n subset until one matches the wallet's public fingerprint.
export function phoneRebuild(phone) {
  const list = Object.values(phone.shares);
  if (list.length < E.T) throw new Error(`Need ${E.T} pieces, have ${list.length}.`);
  for (let a = 0; a < list.length; a++) for (let b = a + 1; b < list.length; b++) for (let c = b + 1; c < list.length; c++) {
    const { secret, ok } = E.rebuild([list[a], list[b], list[c]], phone.secretCommitment);
    if (ok) return E.describeWallet(secret);
    S.memzero(secret);
  }
  throw new Error('The pieces do not rebuild this wallet. One guardian may have sent a wrong piece.');
}

// ---------------------------------------------------------------- practice (v0.10)
// Check the 6 words without starting a recovery: nothing is sent, nothing is spent.
// The owner's own phone checks against its record; a new phone checks against any
// guardian's signed challenge code (same binding the real recovery uses).
export function ownerPracticeCheck(record, passphrase) {
  if (!record.params) throw new Error('This wallet was set up before practice checks existed. Use a guardian challenge code instead.');
  const id = E.identityFromPassphrase(passphrase, record.params);
  const ok = accountFor(Z.commitment(id.att, id.salt), record.roster) === record.account;
  S.memzero(id.att);
  return ok;
}
const bindingOf = (c, C, roster) => (c.role === 'heir' ? heirAccountFor(C, roster, String(c.ownerAccount || '')) : accountFor(C, roster));

export function practiceWithChallenge(chalCode, passphrase) {
  const c = decode(chalCode, 'CHAL');
  const roster = Array.isArray(c.roster) ? c.roster : [];
  const gi = rosterIndex(c.guardianId);
  if (roster.length !== E.N || gi < 0 || !verifySigned(c, roster[gi])) throw new Error('This challenge is not signed by a guardian. Do not use it.');
  const id = E.identityFromPassphrase(passphrase, c.params);
  const ok = bindingOf(c, Z.commitment(id.att, id.salt), roster) === c.account;
  S.memzero(id.att);
  return { ok, owner: c.owner, guardian: c.guardianName, heir: c.role === 'heir' };
}

// ---------------------------------------------------------------- guardian check-ins (v0.10)
// A guardian sends a signed "still here" code; the owner sees who is reachable and
// can re-share while 3 guardians remain.
export function aliveCode(dev, idx, now) {
  const e = dev.enrollments[idx];
  if (!e?.roster) throw new Error('Check-ins need a wallet set up with v0.9 or later.');
  return signed('ALIVE', { account: e.account, guardianId: e.guardianId, guardianName: dev.name, ts: now }, ensureSigKey(dev).sigSk);
}
export function ownerCheckIn(record, code, now) {
  const c = decode(code, 'ALIVE');
  if (c.account !== record.account) throw new Error('This check-in is for a different wallet.');
  const gi = rosterIndex(c.guardianId);
  if (!record.roster || gi < 0 || !verifySigned(c, record.roster[gi])) throw new Error('This check-in is not signed by that guardian.');
  if (!Number.isFinite(c.ts) || c.ts > now + 86400) throw new Error('This check-in has an impossible date.');
  record.lastSeen = record.lastSeen || {};
  if (!(record.lastSeen[c.guardianId] >= c.ts)) record.lastSeen[c.guardianId] = c.ts;
  return { name: record.guardians[gi], ts: c.ts };
}

// ---------------------------------------------------------------- guardian backup file (v0.10)
// Browsers can delete a site's storage. A guardian can save an encrypted backup
// file anywhere (email, cloud drive) and restore it on any phone. It is locked with
// a generated 6-word backup code (66 bits) hardened by Argon2id, so a copied file
// alone is useless. Keep the code apart from the file.
const BACKUP_AAD = 'zk-guardian:guardian-backup:v1';
export function exportGuardianBackup(dev, now = Math.floor(Date.now() / 1000)) {
  ensureSigKey(dev);
  markBackedUp(dev, now); // recorded inside the backup too, so a restored phone knows what it covers
  const code = E.generatePassphrase();
  const salt = S.randombytes_buf(16), ops = 3, memKiB = 65536;
  const key = S.crypto_pwhash(32, Z.utf8(Z.normalizePassphrase(code)), salt, ops, memKiB * 1024, S.crypto_pwhash_ALG_ARGON2ID13);
  const nonce = S.randombytes_buf(24);
  const ct = S.crypto_aead_xchacha20poly1305_ietf_encrypt(Z.utf8(pack(dev)), Z.utf8(BACKUP_AAD), null, nonce, key);
  S.memzero(key);
  const file = JSON.stringify({ zkg: 'guardian-backup', v: 1, name: dev.name, kdf: { alg: 'argon2id', ops, memKiB, salt: S.to_base64(salt) },
    nonce: S.to_base64(nonce), ct: S.to_base64(ct) });
  return { code, file };
}
export function importGuardianBackup(fileText, code) {
  let f;
  try { f = JSON.parse(fileText); } catch { throw new Error('That is not a ZK-Guardian backup file.'); }
  if (f?.zkg !== 'guardian-backup' || f.v !== 1 || f.kdf?.alg !== 'argon2id') throw new Error('That is not a ZK-Guardian backup file.');
  if (!(f.kdf.ops >= 3 && f.kdf.ops <= 10 && f.kdf.memKiB >= 65536 && f.kdf.memKiB <= 1048576)) throw new Error('This backup file has unusual settings and was refused.');
  E.checkPassphrase(code);
  const key = S.crypto_pwhash(32, Z.utf8(Z.normalizePassphrase(code)), S.from_base64(f.kdf.salt), f.kdf.ops, f.kdf.memKiB * 1024, S.crypto_pwhash_ALG_ARGON2ID13);
  let pt;
  try { pt = S.crypto_aead_xchacha20poly1305_ietf_decrypt(null, S.from_base64(f.ct), Z.utf8(BACKUP_AAD), S.from_base64(f.nonce), key); }
  catch { throw new Error('Wrong backup code, or the file was changed.'); }
  finally { S.memzero(key); }
  const dev = unpack(S.to_string(pt));
  if (!(dev?.boxSk instanceof Uint8Array) || !Array.isArray(dev.enrollments)) throw new Error('The backup file is damaged.');
  return ensureSigKey(dev);
}


// Recovery readiness: a plain checklist of what keeps this wallet recoverable over the years.
// Uses only the owner's own record; nothing is sent anywhere.
export function readiness(record, now) {
  const YEAR = 365 * 86400, HALF = 183 * 86400;
  const fresh = Object.values(record.lastSeen || {}).filter((t) => now - t < HALF).length;
  const checks = [
    { ok: !!record.lastPractice && now - record.lastPractice < YEAR, label: 'Practiced your 6 words in the last 12 months', fix: 'Do a practice check below.' },
    { ok: fresh >= 4, label: `At least 4 guardians checked in within 6 months (${fresh} so far)`, fix: 'Ask your guardians to send a check-in code.' },
    { ok: fresh >= 3, label: 'Enough guardians active to recover (3 of 5)', fix: 'If fewer than 3 respond, set up a new wallet with new guardians soon.' },
  ];
  const optional = [{ ok: !!record.heir, label: record.heir ? `Heir named: ${record.heir.label}` : 'No heir named (optional: family mode)' }];
  const score = checks.filter((c) => c.ok).length;
  return { score, total: checks.length, checks, optional, next: checks.find((c) => !c.ok)?.fix || 'All set. Do your yearly practice drill to keep it that way.' };
}

// ---------------------------------------------------------------- one person, several wallets
// A guardian can protect several wallets (a parent, a sibling, a friend). One phone then holds
// several pieces, so its backup must stay current, and nobody may guard their own wallet.
export function joinIsFrom(dev, joinCodes) {
  if (!dev) return false;
  const mine = ensureSigKey(dev).sigPk;
  return joinCodes.some((j) => { try { const c = decode(j, 'JOIN'); return c.sigPk instanceof Uint8Array && c.sigPk.length === mine.length && Z.S.memcmp(c.sigPk, mine); } catch { return false; } });
}
export function markBackedUp(dev, now) { dev.backupAt = now; dev.backupAccounts = dev.enrollments.map((e) => e.account + ':' + e.epoch); }
export function backupStatus(dev) {
  const n = dev.enrollments.length;
  if (!n) return { needed: false, missing: 0, total: 0 };
  if (!dev.backupAt) return { needed: true, never: true, missing: n, total: n };
  const have = new Set(dev.backupAccounts || []);
  const missing = dev.enrollments.filter((e) => !have.has(e.account + ':' + e.epoch)).length;
  return { needed: missing > 0, never: false, missing, total: n, at: dev.backupAt };
}
export const walletsGuarded = (dev) => dev.enrollments.map((e) => ({ owner: e.ownerLabel, account: e.account, heir: e.heir?.label || null }));
