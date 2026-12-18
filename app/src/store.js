// store.js - encrypted at-rest storage for the real-phone pilot.
//
// Each role's state (guardian piece and keys, owner veto key, recovering phone's
// collected pieces) is kept in localStorage encrypted with AES-256-GCM. The key is
// a WebCrypto key created with extractable:false and kept in IndexedDB: page code
// can use it, but it can never be read out, so a copied localStorage file, a backup
// or a sync of browser data contains only ciphertext.
//
// What this does NOT protect against: malicious code running inside this page
// (it can ask the browser to decrypt), or someone using the unlocked device itself.
// That is documented in docs/THREAT_MODEL.md.
//
// Reads are synchronous from an in-memory copy filled once by init(); writes update
// memory at once and are encrypted and persisted in order in the background.

const PREFIX = 'ZKGE1:';
const DB = 'zkg-keys', STORE = 'keys', KEY_ID = 'pilot-aes-gcm-v1';
const AAD_TAG = 'zk-guardian:pilot-store:v1:';

const mem = {};
let key = null, ready = false, mode = 'none', chain = Promise.resolve();

const b64 = (u8) => btoa(String.fromCharCode(...u8));
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const enc = new TextEncoder(), dec = new TextDecoder();

function idb(op) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open(DB, 1);
    open.onupgradeneeded = () => open.result.createObjectStore(STORE);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction(STORE, op.write ? 'readwrite' : 'readonly');
      const req = op.write ? tx.objectStore(STORE).put(op.value, KEY_ID) : tx.objectStore(STORE).get(KEY_ID);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
      tx.oncomplete = () => open.result.close();
    };
  });
}

async function getKey() {
  let k = await idb({});
  if (!k) {
    k = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    await idb({ write: true, value: k });
  }
  return k;
}

async function seal(name, text) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(AAD_TAG + name) }, key, enc.encode(text)));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return PREFIX + b64(out);
}

async function open_(name, stored) {
  const raw = unb64(stored.slice(PREFIX.length));
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12), additionalData: enc.encode(AAD_TAG + name) }, key, raw.slice(12));
  return dec.decode(pt);
}

// Load and decrypt every name once. Plain (pre-v0.8) values are migrated to
// encrypted form. Returns 'encrypted', or 'plain' if this browser cannot do it.
export async function init(names) {
  try {
    if (!globalThis.crypto?.subtle || !globalThis.indexedDB) throw new Error('no WebCrypto/IndexedDB');
    key = await getKey();
    mode = 'encrypted';
  } catch { mode = 'plain'; }
  for (const n of names) {
    const v = localStorage.getItem(n);
    if (v == null) { mem[n] = null; continue; }
    if (v.startsWith(PREFIX)) {
      try { mem[n] = await open_(n, v); } catch { mem[n] = null; mem['__err_' + n] = true; }
    } else {
      mem[n] = v;
      if (mode === 'encrypted') localStorage.setItem(n, await seal(n, v)); // migrate
    }
  }
  ready = true;
  return mode;
}

export const isReady = () => ready;
export const storageMode = () => mode;
export const unreadable = (n) => !!mem['__err_' + n];
export const get = (n) => (n in mem ? mem[n] : null);

export function set(n, text) {
  mem[n] = text ?? null;
  delete mem['__err_' + n];
  chain = chain.then(async () => {
    if (text == null) { localStorage.removeItem(n); return; }
    localStorage.setItem(n, mode === 'encrypted' ? await seal(n, text) : text);
  }).catch(() => {});
  return chain;
}

export const flushed = () => chain;
