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

// ---------------------------------------------------------------- guardian device
export function newGuardianDevice(name) {
  const box = S.crypto_box_keypair();
  return { name: String(name || 'Guardian').slice(0, 40), boxPk: box.publicKey, boxSk: box.privateKey, enrollments: [] };
}
export const joinCode = (dev) => encode('JOIN', { name: dev.name, pk: dev.boxPk });

function guardianFor(dev, e) {
  const g = new Z.Guardian(e.guardianId, dev.name);
  g.enroll({ account: e.account, epoch: e.epoch, C: e.C, sealed: e.sealed, storageKey: e.storageKey, vetoPk: e.vetoPk, delaySec: e.delaySec, params: e.params });
  g.freshness = PILOT_FRESHNESS;
  g.challenges = e.state.challenges; g.spent = e.state.spent; g.pending = e.state.pending;
  return g;
}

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
  const g = guardianFor(dev, e);
  for (const [k, t] of g.challenges) if (now - t > PILOT_FRESHNESS) g.challenges.delete(k);
  const nonce = g.issueChallenge(now);
  return encode('CHAL', { account: e.account, epoch: e.epoch, guardianId: e.guardianId, guardianName: dev.name, owner: e.ownerLabel,
    nonce, ts: now, params: e.params, secretCommitment: e.secretCommitment, delaySec: e.delaySec });
}

// Returns { kind: 'share', code } | { kind: 'pending', id, releaseAt, deviceFp } | { kind: 'error', error, detail }
export function guardianHandleProof(dev, code, now) {
  const c = decode(code, 'PROOF');
  const idx = dev.enrollments.findIndex((x) => x.account === c.account && x.guardianId === c.guardianId);
  if (idx < 0) return { kind: 'error', error: 'Denied', detail: 'not the enrolled owner (uniform answer)' };
  const e = dev.enrollments[idx];
  const g = guardianFor(dev, e);
  const r = g.handleRecovery({ guardian: c.guardianId, account: c.account, requesterPk: c.requesterPk,
    proof: { C: c.C, N: c.N, nonce: c.nonce, ts: c.ts, ctx: c.requesterPk, proof: c.proof } }, now);
  if (r.error) return { kind: 'error', error: r.error, detail: r.detail };
  if (r.pending) return { kind: 'pending', idx, id: r.id, releaseAt: r.releaseAt, deviceFp: r.deviceFp };
  return { kind: 'share', code: shareCode(e, r) };
}

export function guardianRelease(dev, idx, id, now) {
  const e = dev.enrollments[idx];
  const r = guardianFor(dev, e).claimPending(id, now);
  if (r.error) return { kind: 'error', error: r.error, detail: r.detail };
  return { kind: 'share', code: shareCode(e, r) };
}

export function guardianCancel(dev, code) {
  const c = decode(code, 'CANCEL');
  for (const e of dev.enrollments) if (e.account === c.account && guardianFor(dev, e).cancel(c.id, c.sig)) return true;
  return false;
}

export const pendingOf = (dev) => dev.enrollments.flatMap((e, idx) => [...e.state.pending.values()].map((p) => ({ idx, account: e.account, owner: e.ownerLabel, ...p })));

const shareCode = (e, r) => encode('SHARE', { account: e.account, guardianId: e.guardianId, sealed: r.sealed, guardianPk: r.guardianPk });

// ---------------------------------------------------------------- owner
// Five JOIN codes in, five INVITE codes out. The wallet secret is wiped at the end;
// the returned record holds only public data and the owner's cancel key.
export function ownerSetup({ joinCodes, ownerLabel = 'Owner', delaySec = 0, wallet = E.createWallet(), identity = E.newIdentity() }) {
  const joins = joinCodes.map((j) => decode(j, 'JOIN'));
  if (joins.length !== E.N) throw new Error(`Need exactly ${E.N} guardian codes.`);
  const keys = new Set(joins.map((j) => Z.hex(j.pk)));
  if (keys.size !== E.N) throw new Error('Two guardian codes are the same. Each guardian must make their own.');
  const veto = S.crypto_sign_keypair();
  const C = Z.commitment(identity.att, identity.salt);
  const account = 'acct-' + Z.fp(C).slice(0, 12);
  const epoch = 1;
  const shares = Z.shamirSplit(wallet.entropy, E.T, E.N);
  const invites = joins.map((j, i) => {
    const guardianId = `guardian-${i + 1}`;
    const storageKey = S.randombytes_buf(32);
    const sealed = Z.seal(shares[i], storageKey, { account, guardian: guardianId, index: i + 1, epoch });
    const e = { account, epoch, guardianId, ownerLabel: String(ownerLabel).slice(0, 40), C, sealed, storageKey,
      params: identity.params, vetoPk: veto.publicKey, delaySec, secretCommitment: wallet.commitment };
    const code = encode('INVITE', { name: j.name, to: j.pk, box: S.crypto_box_seal(Z.utf8(pack(e)), j.pk) });
    S.memzero(storageKey);
    return { guardian: j.name, code };
  });
  shares.forEach((s) => S.memzero(s));
  const record = { account, epoch, ownerLabel, guardians: joins.map((j) => j.name), vetoPk: veto.publicKey, vetoSk: veto.privateKey,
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
  const id = E.identityFromPassphrase(passphrase, c.params);
  const pr = Z.makeProof(id.att, id.salt, Z.recoveryDomain(c.account, c.epoch), c.nonce, now, phone.kpPk);
  S.memzero(id.att);
  phone.account = c.account; phone.secretCommitment = c.secretCommitment;
  return encode('PROOF', { account: c.account, guardianId: c.guardianId, requesterPk: phone.kpPk, C: pr.C, N: pr.N, nonce: pr.nonce, ts: pr.ts, proof: pr.proof });
}

export function phoneAcceptShare(phone, code) {
  const c = decode(code, 'SHARE');
  if (phone.account && c.account !== phone.account) throw new Error('This piece belongs to a different wallet.');
  const share = Z.openReleased({ sealed: c.sealed, guardianPk: c.guardianPk }, { publicKey: phone.kpPk, privateKey: phone.kpSk });
  if (!share) throw new Error('This piece was not made for this phone. Ask the guardian again from this phone.');
  if (c.sealed.meta.account !== phone.account || c.sealed.meta.guardian !== c.guardianId) throw new Error('This piece does not match the wallet.');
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
