// Tests for the DRAFT message layer (src/messages.js): strict encoding, padding, transport,
// and a full v2 recovery plus a guardian replacement carried end to end as bytes.
import * as Z from '../src/core.js';
import * as V2 from '../src/toprf.js';
import * as R from '../src/rotation.js';
import * as M from '../src/messages.js';
await Z.ready();
const S = Z.S;
let pass = 0, fail = 0;
const check = (name, ok) => { ok ? pass++ : (fail++, console.log('FAIL', name)); };
const same = (a, b) => a && b && a.length === b.length && S.memcmp(a, b);
const throws = (f, re) => { try { f(); return false; } catch (e) { return re ? re.test(e.message) : true; } };
const rb = (n) => S.randombytes_buf(n);

// ---- round trips and canonical form
const req = { account: 'acct-maya', epoch: 3, i: 2, sessionPk: rb(32), nonce: rb(32), B: rb(32) };
const enc = M.encode('EVAL_REQUEST', req);
const dec = M.decode(enc, 'EVAL_REQUEST');
check('request round-trips', dec.account === req.account && dec.epoch === 3 && dec.i === 2 && same(dec.B, req.B));
check('re-encoding gives identical bytes', same(M.encode('EVAL_REQUEST', dec), enc));
check('decode without expected type reports the type', M.decode(enc).type === 'EVAL_REQUEST');
check('frame starts with magic and version', same(enc.subarray(0, 4), M.MAGIC) && enc[4] === 0x01 && enc[5] === M.VERSION);

// ---- strictness
check('wrong expected type refused', throws(() => M.decode(enc, 'EVAL_RESPONSE'), /expected/));
check('trailing byte refused', throws(() => M.decode(Z.concat(enc, Uint8Array.of(0)), 'EVAL_REQUEST'), /trailing/));
check('truncated message refused', throws(() => M.decode(enc.subarray(0, enc.length - 1), 'EVAL_REQUEST'), /truncated/));
const badMagic = enc.slice(); badMagic[0] ^= 1;
check('bad magic refused', throws(() => M.decode(badMagic), /magic/));
const badVer = enc.slice(); badVer[5] = 9;
check('unknown version refused', throws(() => M.decode(badVer), /version/));
const badType = enc.slice(); badType[4] = 0x7f;
check('unknown type refused', throws(() => M.decode(badType), /type/));
check('wrong fixed length refused on encode', throws(() => M.encode('EVAL_REQUEST', { ...req, B: rb(31) }), /32 bytes/));
check('missing field refused on encode', throws(() => { const r2 = { ...req }; delete r2.B; M.encode('EVAL_REQUEST', r2); }, /missing field B/));
check('negative or fractional integers refused', throws(() => M.encode('EVAL_REQUEST', { ...req, epoch: -1 })) && throws(() => M.encode('EVAL_REQUEST', { ...req, epoch: 1.5 })));
check('guardian index above 255 refused', throws(() => M.encode('EVAL_REQUEST', { ...req, i: 256 })));
check('overlong account string refused', throws(() => M.encode('EVAL_REQUEST', { ...req, account: 'x'.repeat(300) }), /too long/));
// a field whose length prefix lies (claims 31 of B's 32 bytes): the leftover byte is caught as trailing
const lie = enc.slice(); lie[lie.length - 33] = 31;
check('lying length prefix refused', throws(() => M.decode(lie, 'EVAL_REQUEST'), /trailing bytes|expected 32/));
// invalid UTF-8 in account
const utfBad = M.encode('EVAL_REQUEST', { ...req, account: 'ab' }); utfBad[6 + 4] = 0xff;
check('invalid UTF-8 refused', throws(() => M.decode(utfBad, 'EVAL_REQUEST')));
const longList = { account: 'a', epoch: 1, prev: rb(32), roster: Array.from({ length: 17 }, () => rb(32)), shareHash: rb(32), sig: rb(64), sealedPiece: rb(10) };
check('list longer than 16 refused', throws(() => M.encode('INVITE', longList), /list/));

// ---- padding
const p1 = M.pad(enc);
check('small message pads to 4 KiB', p1.length === 4096 && same(M.unpad(p1), enc));
const big = M.encode('INVITE', { ...longList, roster: longList.roster.slice(0, 5), sealedPiece: rb(5000) });
check('large message pads to 16 KiB', M.pad(big).length === 16384 && same(M.unpad(M.pad(big)), big));
check('message over 16 KiB refused', throws(() => M.pad(rb(20000)), /too large/));
const dirty = p1.slice(); dirty[4095] = 1;
check('non-zero padding refused', throws(() => M.unpad(dirty), /padding/));
check('unpadded size refused', throws(() => M.unpad(rb(1000)), /size/));
const resp = M.encode('EVAL_RESPONSE', { i: 1, Z: rb(32), c: rb(32), s: rb(32) });
const refusal = M.encode('REFUSAL', { reason: M.REFUSAL_REASON.SLOW_DOWN, waitSec: 3600 });
check('request, answer and refusal all travel at the same size', M.pad(enc).length === M.pad(resp).length && M.pad(resp).length === M.pad(refusal).length);
const boxKp = S.crypto_box_keypair();
const sResp = M.sealForTransport(resp, boxKp.publicKey), sRef = M.sealForTransport(refusal, boxKp.publicKey);
check('sealed answer and sealed refusal are both exactly 4096 bytes', sResp.length === 4096 && sRef.length === 4096);
check('sealed bytes open back to the same message', same(M.openFromTransport(sResp, boxKp.publicKey, boxKp.privateKey), resp));
check('sealed large message is exactly 16384 bytes', M.sealForTransport(big, boxKp.publicKey).length === 16384);
check('sealed message opens only with the right key', throws(() => M.openFromTransport(sResp, S.crypto_box_keypair().publicKey, S.crypto_box_keypair().privateKey), /cannot open/));

// ---- transport
const T = new M.MemoryTransport();
const box = rb(32);
check('transport refuses unpadded bytes', throws(() => T.send(box, enc), /unpadded/));
T.send(box, p1);
check('transport delivers once', T.receive(box).length === 1 && T.receive(box).length === 0);
check('transport refuses bad mailbox id', throws(() => T.send(rb(16), p1), /mailbox/));

// ---- full v2 recovery carried as bytes over the transport
const salt = rb(16);
const pw = V2.hardenPassphrase('abandon ability able about above absent', salt, 2, 8 * 1024 * 1024);
const entropy = rb(32);
const { pub, guardians } = V2.setup({ pwPrime: pw, entropy, account: 'acct-maya', epoch: 1 });
const session = S.crypto_box_keypair();
const { r, B } = V2.blind(pw);
const boxes = guardians.map(() => ({ toG: rb(32), toPhone: rb(32) }));
const nonce = rb(32);
const gBox = guardians.map(() => S.crypto_box_keypair());
for (const j of [0, 2, 4]) T.send(boxes[j].toG, M.sealForTransport(M.encode('EVAL_REQUEST', { account: 'acct-maya', epoch: 1, i: j + 1, sessionPk: session.publicKey, nonce, B }), gBox[j].publicKey));
for (const j of [0, 2, 4]) { // each guardian: receive, decode strictly, derive context itself, answer
  const [pk] = T.receive(boxes[j].toG); const m = M.decode(M.openFromTransport(pk, gBox[j].publicKey, gBox[j].privateKey), 'EVAL_REQUEST');
  const ctx = V2.evalContext({ account: m.account, epoch: m.epoch, i: m.i, sessionPk: m.sessionPk, nonce: m.nonce });
  const e = V2.evaluate(guardians[j], pub.K[j], m.B, ctx);
  T.send(boxes[j].toPhone, M.sealForTransport(M.encode('EVAL_RESPONSE', e), session.publicKey));
}
const evals = [0, 2, 4].map((j) => M.decode(M.openFromTransport(T.receive(boxes[j].toPhone)[0], session.publicKey, session.privateKey), 'EVAL_RESPONSE'));
// the phone checks each answer against its own context for that guardian
const ctxFor = (i) => V2.evalContext({ account: 'acct-maya', epoch: 1, i, sessionPk: session.publicKey, nonce });
check('every answer verifies after the round trip', evals.every((e) => V2.verifyEval(e, pub.K[e.i - 1], B, ctxFor(e.i))));
const out = V2.finish({ pub, pwPrime: pw, r, B, ctx: ctxFor, evals });
let oneCtxFails = false; try { V2.finish({ pub, pwPrime: pw, r, B, ctx: ctxFor(1), evals }); } catch { oneCtxFails = true; }
check('one shared context for all guardians is refused (each context names its guardian)', oneCtxFails);
check('wallet opens from answers that crossed the transport', out && same(out, entropy));
check('every sealed message on the wire was exactly 4096 bytes', T.log.every((x) => x.size === 4096));

// ---- guardian replacement carried as bytes
const kp = () => S.crypto_sign_keypair();
const veto = kp(); const g = Array.from({ length: 6 }, kp);
const oldRoster = g.slice(0, 5).map((k) => k.publicKey), newRoster = [...oldRoster.slice(0, 4), g[5].publicKey];
const rot = R.ownerRotation({ account: 'acct-maya', fromEpoch: 1, oldRoster, newRoster, startedAt: 1_800_000_000 });
for (const k of [g[0], g[1], g[2], g[5]]) {
  const a = R.signAccepted(k.privateKey, k.publicKey, { account: 'acct-maya', epoch: 2, rosterHash: rot.newRosterHash });
  R.ownerAddAccepted(rot, M.decode(M.encode('ACCEPTED', a), 'ACCEPTED'));
}
const commit = R.ownerCommit(rot, veto.privateKey, 1_800_000_000 + R.ROTATION.WINDOW + 1);
const commitBack = M.decode(M.unpad(M.pad(M.encode('COMMIT', commit))), 'COMMIT');
const st = R.guardianEnroll({ account: 'acct-maya', epoch: 1, roster: oldRoster, shareHash: rb(32), vetoPk: veto.publicKey });
R.guardianOnInvite(st, M.decode(M.encode('INVITE', { ...R.signInvite(veto.privateKey, { account: 'acct-maya', epoch: 2, prev: st.link, roster: newRoster, shareHash: rb(32) }), sealedPiece: rb(48) }), 'INVITE'));
R.guardianRotationStarted(st, 1_800_000_000);
const res = R.guardianOnCommit(st, commitBack, g[0].privateKey, g[0].publicKey, 1_800_000_000 + R.ROTATION.WINDOW + 5);
check('signed invite and commit survive encoding; guardian moves to epoch 2', res.ok && st.epoch === 2);
const rec = M.decode(M.encode('DELETED', res.receipt), 'DELETED');
check('deletion receipt still verifies after encoding', R.verifyDeleted(rec) && R.ownerAddDeleted(rot, rec));
const tampered = M.encode('COMMIT', commit); tampered[tampered.length - 70] ^= 1; // flip a byte inside the last acceptance or sig area
let tOk = true; try { const c2 = M.decode(tampered, 'COMMIT'); const st2 = R.guardianEnroll({ account: 'acct-maya', epoch: 1, roster: oldRoster, shareHash: rb(32), vetoPk: veto.publicKey }); R.guardianOnInvite(st2, R.signInvite(veto.privateKey, { account: 'acct-maya', epoch: 2, prev: st2.link, roster: newRoster, shareHash: rb(32) })); R.guardianRotationStarted(st2, 1_800_000_000); tOk = !R.guardianOnCommit(st2, c2, g[1].privateKey, g[1].publicKey, 1_800_000_000 + R.ROTATION.WINDOW + 5).ok; } catch { tOk = true; }
check('a flipped byte in a commit is refused', tOk);
check('message hash is stable and domain-separated', same(M.msgHash(enc), M.msgHash(enc.slice())) && !same(M.msgHash(enc), S.crypto_generichash(32, enc)));

// ---- review Dec 22: one negative test per decoder rule, built by byte surgery
const u32b = (n) => Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const fld = (b) => Z.concat(u32b(b.length), b);
const frame = (code, ...fields) => Z.concat(Uint8Array.of(0x5a, 0x4b, 0x47, 0x32, code, 1), ...fields);
const u64b = (hi, lo) => Z.concat(u32b(hi), u32b(lo));
const okReq = (over = {}) => { const f = { account: fld(Z.utf8('acct')), epoch: fld(u64b(0, 1)), i: fld(Uint8Array.of(1)), spk: fld(rb(32)), non: fld(rb(32)), B: fld(rb(32)), ...over }; return frame(0x01, f.account, f.epoch, f.i, f.spk, f.non, f.B); };
check('surgery baseline decodes', M.decode(okReq(), 'EVAL_REQUEST').account === 'acct');
check('rule: integer at 2^53 refused', throws(() => M.decode(okReq({ epoch: fld(u64b(0x200000, 0)) }), 'EVAL_REQUEST'), /too large/));
check('rule: 2^53 - 1 accepted', M.decode(okReq({ epoch: fld(u64b(0x1fffff, 0xffffffff)) }), 'EVAL_REQUEST').epoch === 2 ** 53 - 1);
check('rule: integer field of 7 bytes refused', throws(() => M.decode(okReq({ epoch: fld(rb(7)) }), 'EVAL_REQUEST'), /bad integer/));
check('rule: one-byte field of 2 bytes refused', throws(() => M.decode(okReq({ i: fld(Uint8Array.of(0, 1)) }), 'EVAL_REQUEST'), /bad byte/));
check('rule: guardian index 0 refused', throws(() => M.decode(okReq({ i: fld(Uint8Array.of(0)) }), 'EVAL_REQUEST'), /invalid/));
check('rule: fixed 32-byte field of 31 bytes refused', throws(() => M.decode(okReq({ B: fld(rb(31)) }), 'EVAL_REQUEST'), /expected 32 bytes/));
check('rule: string over 256 bytes refused on decode', throws(() => M.decode(okReq({ account: fld(Z.utf8('x'.repeat(300))) }), 'EVAL_REQUEST'), /too long/));
check('rule: empty string refused on decode', throws(() => M.decode(okReq({ account: fld(new Uint8Array(0)) }), 'EVAL_REQUEST'), /empty/));
{ const bomBytes = okReq({ account: fld(Z.concat(Uint8Array.of(0xef, 0xbb, 0xbf), Z.utf8('acct'))) });
  const m = M.decode(bomBytes, 'EVAL_REQUEST');
  check('rule: a leading byte-order mark is kept, so it names a different account', m.account === '\ufeffacct' && m.account !== 'acct');
  check('rule: that account re-encodes to the identical bytes (one encoding each)', same(M.encode('EVAL_REQUEST', m), bomBytes)); }
check('rule: an account starting with U+FEFF survives a round trip', M.decode(M.encode('EVAL_REQUEST', { ...req, account: '\ufeffmaya' }), 'EVAL_REQUEST').account === '\ufeffmaya');
check('rule: field over 64 KiB refused on decode', throws(() => M.decode(frame(0x10, fld(Z.utf8('a')), fld(u64b(0, 2)), fld(rb(32)), fld(Z.concat(u32b(0))), fld(rb(32)), fld(rb(64)), fld(new Uint8Array(70000))), 'INVITE'), /field too large/));
check('rule: field over 64 KiB refused on encode', throws(() => M.encode('INVITE', { ...longList, roster: longList.roster.slice(0, 5), sealedPiece: rb(70000) }), /field too large/));
const rosterList = (count, items) => fld(Z.concat(u32b(count), ...items.map((x) => fld(x))));
const inv5 = (rl) => frame(0x10, fld(Z.utf8('a')), fld(u64b(0, 2)), fld(rb(32)), rl, fld(rb(32)), fld(rb(64)), fld(rb(8)));
check('surgery baseline invite decodes', M.decode(inv5(rosterList(5, Array.from({ length: 5 }, () => rb(32)))), 'INVITE').roster.length === 5);
check('rule: list with an extra item after its count refused', throws(() => M.decode(inv5(rosterList(5, Array.from({ length: 6 }, () => rb(32)))), 'INVITE'), /trailing bytes in list/));
check('rule: list count over 16 refused on decode', throws(() => M.decode(inv5(rosterList(17, Array.from({ length: 17 }, () => rb(32)))), 'INVITE'), /list too long/));
check('rule: roster of 4 refused', throws(() => M.decode(inv5(rosterList(4, Array.from({ length: 4 }, () => rb(32)))), 'INVITE'), /invalid/));
// nested type: a DELETED message where an ACCEPTED belongs inside a COMMIT
const realCommit = M.encode('COMMIT', commit);
const delMsg = M.encode('DELETED', res.receipt);
const cm = M.decode(realCommit, 'COMMIT');
const cmFields = [fld(Z.utf8(cm.account)), fld(u64b(0, cm.epoch)), fld(Z.concat(u32b(5), ...cm.roster.map((x) => fld(x)))), fld(cm.rosterHash), fld(u64b(0, cm.startedAt)), fld(u64b(0, cm.ts))];
const nested = frame(0x12, ...cmFields, fld(Z.concat(u32b(1), fld(delMsg))), fld(cm.sig));
check('rule: wrong message type nested inside a commit refused', throws(() => M.decode(nested, 'COMMIT'), /expected ACCEPTED/));
check('rule: refusal reason 0 refused', throws(() => M.decode(frame(0x03, fld(Uint8Array.of(0)), fld(u64b(0, 1))), 'REFUSAL'), /invalid/));
check('rule: encode rejects non-string, empty and malformed accounts', throws(() => M.encode('EVAL_REQUEST', { ...req, account: undefined }), /string expected/) && throws(() => M.encode('EVAL_REQUEST', { ...req, account: '' }), /string expected/) && throws(() => M.encode('EVAL_REQUEST', { ...req, account: 'a\ud800' }), /string expected/) && throws(() => M.encode('EVAL_REQUEST', { ...req, account: 123 }), /string expected/));
check('rule: unpad refuses a length prefix past the end', throws(() => { const x = new Uint8Array(4096); x.set(u32b(5000)); M.unpad(x); }, /bad padded length/));
check('rule: unpad refuses a small message padded to the large bucket', throws(() => { const x = new Uint8Array(16384); x.set(u32b(10)); M.unpad(x); }, /larger bucket/));
check('rule: padding helpers and transport refuse non-bytes', throws(() => M.pad('hello'), /bytes expected/) && throws(() => M.unpad(new Array(4096).fill(0)), /bytes expected/) && throws(() => T.send(rb(32), new Array(4096).fill(0)), /unpadded/) && throws(() => T.receive('box'), /mailbox/));
check('rule: decoding a Node Buffer returns independent copies', (() => { const buf = Buffer.from(enc); const m = M.decode(buf, 'EVAL_REQUEST'); buf.fill(0); return same(m.B, req.B); })());
check('rule: message type table cannot be changed at runtime', throws(() => { 'use strict'; M.TYPES.EVAL_REQUEST.code = 9; }) || M.TYPES.EVAL_REQUEST.code === 0x01);

console.log(`messages: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
