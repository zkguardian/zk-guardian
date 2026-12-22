// DRAFT: one canonical byte format for every v2 recovery and guardian-replacement message,
// plus padding and an abstract transport. No UI, no storage, no network: the relay, links or
// QR codes that move these bytes live elsewhere. Test networks only, not audited.
//
// Frame:   "ZKG2" | type (1 byte) | version (1 byte) | fields...
// Field:   u32 big-endian length | bytes      (every field, in a fixed order per type)
// Integer: 8-byte big-endian inside a field;  list: u32 count, then each item as a field.
// Decoding is strict: unknown type or version, wrong field count, wrong fixed length,
// non-UTF-8 strings, oversized lists and trailing bytes are all refused. One message has
// exactly one encoding, so signatures and hashes over these bytes are unambiguous.
import { S, utf8 } from './core.js';

export const MAGIC = Uint8Array.of(0x5a, 0x4b, 0x47, 0x32); // "ZKG2"
export const VERSION = 1;
const MAX_FIELD = 64 * 1024, MAX_LIST = 16, MAX_STR = 256;

// Field kinds: 'str' (UTF-8, ≤256 bytes), 'u64', 'u8', fixed byte lengths as numbers, ['list', kind].
export const TYPES = {
  EVAL_REQUEST:  { code: 0x01, fields: [['account', 'str'], ['epoch', 'u64'], ['i', 'u8'], ['sessionPk', 32], ['nonce', 32], ['B', 32]] },
  EVAL_RESPONSE: { code: 0x02, fields: [['i', 'u8'], ['Z', 32], ['c', 32], ['s', 32]] },
  // One refusal shape for every reason, so a refusal looks the same whether the account exists or not.
  REFUSAL:       { code: 0x03, fields: [['reason', 'u8'], ['waitSec', 'u64']] },
  INVITE:        { code: 0x10, fields: [['account', 'str'], ['epoch', 'u64'], ['prev', 32], ['roster', ['list', 32]], ['shareHash', 32], ['sealedPiece', 'bytes']] },
  ACCEPTED:      { code: 0x11, fields: [['account', 'str'], ['epoch', 'u64'], ['rosterHash', 32], ['guardianPk', 32], ['sig', 64]] },
  COMMIT:        { code: 0x12, fields: [['account', 'str'], ['epoch', 'u64'], ['roster', ['list', 32]], ['rosterHash', 32], ['startedAt', 'u64'], ['ts', 'u64'], ['accepted', ['list', 'ACCEPTED']], ['sig', 64]] },
  DELETED:       { code: 0x13, fields: [['account', 'str'], ['epoch', 'u64'], ['shareHash', 32], ['ts', 'u64'], ['guardianPk', 32], ['sig', 64]] },
};
export const REFUSAL_REASON = { SLOW_DOWN: 1, WEEKLY_CAP: 2, COOLDOWN: 3, UNKNOWN_FACTOR: 4 };
const BY_CODE = Object.fromEntries(Object.entries(TYPES).map(([name, t]) => [t.code, name]));

const u32 = (n) => Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const u64 = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n)); return b; };
const rd64 = (b) => { const v = new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0); if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('integer too large'); return Number(v); };
const td = new TextDecoder('utf-8', { fatal: true });

class W { constructor() { this.parts = []; } put(b) { this.parts.push(u32(b.length), b); } bytes() { let n = 0; for (const p of this.parts) n += p.length; const o = new Uint8Array(n); let i = 0; for (const p of this.parts) { o.set(p, i); i += p.length; } return o; } }
class R {
  constructor(b, off = 0) { this.b = b; this.i = off; }
  take(n) { if (this.i + n > this.b.length) throw new Error('truncated'); const o = this.b.subarray(this.i, this.i + n); this.i += n; return o; }
  field() { const h = this.take(4); const n = ((h[0] << 24) >>> 0) + (h[1] << 16) + (h[2] << 8) + h[3]; if (n > MAX_FIELD) throw new Error('field too large'); return this.take(n); }
  end() { if (this.i !== this.b.length) throw new Error('trailing bytes'); }
}

function encField(kind, v) {
  if (kind === 'str') { const b = utf8(String(v)); if (b.length > MAX_STR) throw new Error('string too long'); return b; }
  if (kind === 'u64') { if (!Number.isSafeInteger(v) || v < 0) throw new Error('bad integer'); return u64(v); }
  if (kind === 'u8') { if (!Number.isInteger(v) || v < 0 || v > 255) throw new Error('bad byte'); return Uint8Array.of(v); }
  if (kind === 'bytes') { if (!(v instanceof Uint8Array)) throw new Error('bytes expected'); return v; }
  if (typeof kind === 'number') { if (!(v instanceof Uint8Array) || v.length !== kind) throw new Error(`expected ${kind} bytes`); return v; }
  if (Array.isArray(kind) && kind[0] === 'list') {
    if (!Array.isArray(v) || v.length > MAX_LIST) throw new Error('bad list');
    const w = new W(); w.parts.push(u32(v.length));
    for (const item of v) w.put(TYPES[kind[1]] ? encode(kind[1], item) : encField(kind[1], item));
    return w.bytes();
  }
  throw new Error('unknown field kind');
}
function decField(kind, b) {
  if (kind === 'str') { if (b.length > MAX_STR) throw new Error('string too long'); return td.decode(b); }
  if (kind === 'u64') { if (b.length !== 8) throw new Error('bad integer'); return rd64(b); }
  if (kind === 'u8') { if (b.length !== 1) throw new Error('bad byte'); return b[0]; }
  if (kind === 'bytes') return b.slice();
  if (typeof kind === 'number') { if (b.length !== kind) throw new Error(`expected ${kind} bytes`); return b.slice(); }
  if (Array.isArray(kind) && kind[0] === 'list') {
    const r = new R(b); const c = r.take(4); const n = ((c[0] << 24) >>> 0) + (c[1] << 16) + (c[2] << 8) + c[3];
    if (n > MAX_LIST) throw new Error('list too long');
    const out = []; for (let j = 0; j < n; j++) { const f = r.field(); out.push(TYPES[kind[1]] ? decode(f, kind[1]) : decField(kind[1], f)); }
    r.end(); return out;
  }
  throw new Error('unknown field kind');
}

export function encode(typeName, msg) {
  const t = TYPES[typeName]; if (!t) throw new Error('unknown message type');
  const w = new W();
  for (const [name, kind] of t.fields) { if (!(name in msg)) throw new Error(`missing field ${name}`); w.put(encField(kind, msg[name])); }
  const body = w.bytes(); const o = new Uint8Array(6 + body.length);
  o.set(MAGIC); o[4] = t.code; o[5] = VERSION; o.set(body, 6); return o;
}
// Returns { type, msg }. If expectType is given, any other type is refused.
export function decode(bytes, expectType) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 6) throw new Error('truncated');
  for (let j = 0; j < 4; j++) if (bytes[j] !== MAGIC[j]) throw new Error('bad magic');
  const type = BY_CODE[bytes[4]]; if (!type) throw new Error('unknown message type');
  if (bytes[5] !== VERSION) throw new Error('unsupported version');
  if (expectType && type !== expectType) throw new Error(`expected ${expectType}`);
  const r = new R(bytes, 6); const msg = {};
  for (const [name, kind] of TYPES[type].fields) msg[name] = decField(kind, r.field());
  r.end();
  return expectType ? msg : { type, msg };
}
// Hash of an encoded message, for "this answers that" bindings and logs.
const MSG_TAG = utf8('zk-guardian:msg:v1');
export const msgHash = (bytes) => { const st = S.crypto_generichash_init(null, 32); S.crypto_generichash_update(st, MSG_TAG); S.crypto_generichash_update(st, bytes); return S.crypto_generichash_final(st, 32); };

// ---------------------------------------------------------------- padding (DESIGN_HARDENING 3.1)
// Every message travels padded to 4 KiB, or 16 KiB if larger, so sizes don't reveal the message type.
export const BUCKETS = [4096, 16384];
export function pad(bytes) {
  const need = bytes.length + 4; const size = BUCKETS.find((b) => need <= b);
  if (!size) throw new Error('message too large to pad');
  const o = new Uint8Array(size); o.set(u32(bytes.length)); o.set(bytes, 4); return o;
}
export function unpad(padded) {
  if (!BUCKETS.includes(padded.length)) throw new Error('bad padded size');
  const n = ((padded[0] << 24) >>> 0) + (padded[1] << 16) + (padded[2] << 8) + padded[3];
  if (n > padded.length - 4) throw new Error('bad padded length');
  for (let j = 4 + n; j < padded.length; j++) if (padded[j] !== 0) throw new Error('bad padding');
  return padded.slice(4, 4 + n);
}

// ---------------------------------------------------------------- transport interface
// Anything that moves opaque padded bytes between two parties implements:
//   send(mailbox: Uint8Array(32), padded: Uint8Array) -> void
//   receive(mailbox: Uint8Array(32)) -> Uint8Array[]   (and removes them)
// Mailbox ids are pairwise random values (H(shared secret) in the relay design). The transport
// sees only mailbox ids and padded ciphertext; sealing and signatures happen above this layer.
// MemoryTransport is the reference implementation used by tests.
export class MemoryTransport {
  constructor() { this.boxes = new Map(); this.log = []; }
  send(mailbox, padded) {
    if (!(mailbox instanceof Uint8Array) || mailbox.length !== 32) throw new Error('bad mailbox');
    if (!BUCKETS.includes(padded.length)) throw new Error('refusing unpadded message');
    const k = S.to_hex(mailbox); if (!this.boxes.has(k)) this.boxes.set(k, []);
    this.boxes.get(k).push(padded.slice()); this.log.push({ mailbox: k, size: padded.length });
  }
  receive(mailbox) { const k = S.to_hex(mailbox); const m = this.boxes.get(k) || []; this.boxes.delete(k); return m; }
}
