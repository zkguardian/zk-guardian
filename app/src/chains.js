// chains.js - chain adapters. One 32-byte secret (BIP-39 entropy) -> 24 words ->
// BIP-39 seed -> each chain's standard path. Same paths as the C++ adapters:
//   Bitcoin  taproot   m/86'/1'/0'/0/0   (coin type 1 = test networks; signet address)
//   Ethereum secp256k1 m/44'/60'/0'/0/0
//   Solana   ed25519   m/44'/501'/0'/0'  (SLIP-10)
// Each adapter can sign a message with the recovered key and verify it against
// the address, which proves the recovered key controls that address.

import { entropyToMnemonic, mnemonicToSeedSync, mnemonicToEntropy } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english';
import { HDKey } from '@scure/bip32';
import { secp256k1, schnorr } from '@noble/curves/secp256k1';
import { ed25519 } from '@noble/curves/ed25519';
import { keccak_256 } from '@noble/hashes/sha3';
import { sha256 } from '@noble/hashes/sha256';
import { hmac } from '@noble/hashes/hmac';
import { sha512 } from '@noble/hashes/sha512';
import { bech32m, base58 } from '@scure/base';

const te = new TextEncoder();
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };

export const toWords = (entropy) => entropyToMnemonic(entropy, wordlist);
export const fromWords = (words) => mnemonicToEntropy(words, wordlist);
export const seedOf = (entropy) => mnemonicToSeedSync(toWords(entropy), '');

// ---- Bitcoin (BIP-86 key-path taproot)
function taprootTweak(xonly) {
  const t = schnorr.utils.taggedHash('TapTweak', xonly);
  const P = schnorr.utils.lift_x(BigInt('0x' + hex(xonly)));
  const Q = P.add(secp256k1.ProjectivePoint.BASE.multiply(BigInt('0x' + hex(t)) % secp256k1.CURVE.n));
  return { Q, t, P };
}
export const bitcoin = {
  name: 'Bitcoin', network: 'signet', path: "m/86'/1'/0'/0/0", color: 'amber',
  derive(seed) {
    const k = HDKey.fromMasterSeed(seed).derive(this.path);
    const xonly = k.publicKey.slice(1);
    const { Q } = taprootTweak(xonly);
    const out = Q.toRawBytes(true).slice(1);
    return { address: bech32m.encode('tb', [1, ...bech32m.toWords(out)]), priv: k.privateKey, outKey: out, xonly };
  },
  sign(acct, msg) { // BIP-340 Schnorr with the tweaked (output) key
    const { t, P } = taprootTweak(acct.xonly);
    let d = BigInt('0x' + hex(acct.priv));
    if (secp256k1.ProjectivePoint.BASE.multiply(d).y % 2n === 1n) d = secp256k1.CURVE.n - d; // even-y
    const dt = (d + BigInt('0x' + hex(t))) % secp256k1.CURVE.n;
    const m = sha256(te.encode(msg));
    const sig = schnorr.sign(m, dt.toString(16).padStart(64, '0'));
    return { sig: hex(sig), ok: schnorr.verify(sig, m, acct.outKey) };
  },
};

// ---- Ethereum (EIP-55 address, EIP-191 personal_sign, recover-to-address check)
function eip55(addrHex) {
  const h = hex(keccak_256(te.encode(addrHex)));
  return '0x' + [...addrHex].map((c, i) => (parseInt(h[i], 16) >= 8 ? c.toUpperCase() : c)).join('');
}
const ethAddr = (uncompressed) => eip55(hex(keccak_256(uncompressed.slice(1)).slice(12)));
export const ethereum = {
  name: 'Ethereum', network: 'Sepolia', path: "m/44'/60'/0'/0/0", color: 'cyan',
  derive(seed) {
    const k = HDKey.fromMasterSeed(seed).derive(this.path);
    return { address: ethAddr(secp256k1.getPublicKey(k.privateKey, false)), priv: k.privateKey };
  },
  sign(acct, msg) {
    const m = te.encode(msg);
    const h = keccak_256(cat(te.encode('\x19Ethereum Signed Message:\n' + m.length), m));
    const s = secp256k1.sign(h, acct.priv);
    const recovered = ethAddr(s.recoverPublicKey(h).toRawBytes(false));
    return { sig: s.toCompactHex() + (27 + s.recovery).toString(16), ok: recovered === acct.address };
  },
};

// ---- Solana (SLIP-10 ed25519, all-hardened path)
function slip10(seed, path) {
  let I = hmac(sha512, te.encode('ed25519 seed'), seed);
  let k = I.slice(0, 32), c = I.slice(32);
  for (const seg of path.split('/').slice(1)) {
    const idx = (parseInt(seg, 10) | 0x80000000) >>> 0;
    const ib = Uint8Array.of(idx >>> 24, (idx >>> 16) & 255, (idx >>> 8) & 255, idx & 255);
    I = hmac(sha512, c, cat(Uint8Array.of(0), k, ib));
    k = I.slice(0, 32); c = I.slice(32);
  }
  return k;
}
export const solana = {
  name: 'Solana', network: 'devnet', path: "m/44'/501'/0'/0'", color: 'mint',
  derive(seed) {
    const priv = slip10(seed, this.path);
    const pub = ed25519.getPublicKey(priv);
    return { address: base58.encode(pub), priv, pub };
  },
  sign(acct, msg) {
    const m = te.encode(msg);
    const sig = ed25519.sign(m, acct.priv);
    return { sig: hex(sig), ok: ed25519.verify(sig, m, base58.decode(acct.address)) };
  },
};

export const CHAINS = [bitcoin, ethereum, solana];
