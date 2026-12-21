import { fileURLToPath } from 'node:url';
// Cross-check the JS port against the C++ reference (zkg_xcheck) and official vectors.
import { execFileSync } from 'node:child_process';
import * as Z from '../src/core.js';
import * as K from '../src/chains.js';
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { schnorr, secp256k1 } from '@noble/curves/secp256k1';
import { bech32m } from '@scure/base';

await Z.ready(); const S = Z.S;
let pass = 0, fail = 0;
const check = (name, ok) => { console.log((ok ? 'PASS ' : 'FAIL ') + name); ok ? pass++ : fail++; };

// --- Official BIP-86 vector (mainnet path, "abandon ... about")
{
  const m = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
  const k = HDKey.fromMasterSeed(mnemonicToSeedSync(m, '')).derive("m/86'/0'/0'/0/0");
  const xonly = k.publicKey.slice(1);
  const t = schnorr.utils.taggedHash('TapTweak', xonly);
  const P = schnorr.utils.lift_x(BigInt('0x' + Z.hex(xonly)));
  const Q = P.add(secp256k1.ProjectivePoint.BASE.multiply(BigInt('0x' + Z.hex(t)))).toRawBytes(true).slice(1);
  check('BIP-86 official vector', bech32m.encode('bc', [1, ...bech32m.toWords(Q)]) === 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr');
}

// --- Build JS-side artifacts
const entropy = S.randombytes_buf(32);
const shares = Z.shamirSplit(entropy, 3, 5);
const att = S.randombytes_buf(32), salt = S.randombytes_buf(32);
const account = 'acct-demo', epoch = 1, domain = Z.recoveryDomain(account, epoch);
const nonce = S.randombytes_buf(32), ts = Math.floor(Date.now() / 1000), ctx = S.crypto_kx_keypair().publicKey;
const pr = Z.makeProof(att, salt, domain, nonce, ts, ctx);
check('JS verifies its own proof', Z.checkProof(pr, domain) === 'ok');
const key = S.randombytes_buf(32);
const sealed = Z.seal(shares[1], key, { account, guardian: 'guardian-2', index: 2, epoch });
check('2 shares give the wrong secret', Z.hex(Z.shamirInterpolate([shares[0], shares[3]])) !== Z.hex(entropy));
check('any 3 shares rebuild the secret', [[0,1,2],[0,2,4],[1,3,4],[2,3,4]].every(ix => Z.hex(Z.shamirCombine(ix.map(i => shares[i]), 3)) === Z.hex(entropy)));

const PP = Z.newIdentityParams();
const PASS_TYPED = '  Velvet ORBIT trumpet  canal mixture wonder ';
const passAtt = Z.deriveAttestation(PASS_TYPED, PP);
const lines = {
  domain: Z.hex(Z.utf8(domain)), C: Z.hex(pr.C), N: Z.hex(pr.N), nonce: Z.hex(nonce), ts: String(ts), ctx: Z.hex(ctx), proof: Z.hex(pr.proof),
  att: Z.hex(att), salt: Z.hex(salt),
  account: Z.hex(Z.utf8(account)), guardian: Z.hex(Z.utf8('guardian-2')), index: '2', epoch: '1',
  seal_nonce: Z.hex(sealed.nonce), seal_ct: Z.hex(sealed.ct), seal_key: Z.hex(key),
  share_a: Z.hex(shares[0]), share_b: Z.hex(shares[2]), share_c: Z.hex(shares[4]),
  entropy: Z.hex(entropy),
  pass: Z.hex(Z.utf8(PASS_TYPED)), kdf_salt: Z.hex(PP.kdfSalt), kdf_ops: String(PP.ops), kdf_mem_kib: String(PP.memKiB),
};
const out = execFileSync(process.env.ZKG_XCHECK || fileURLToPath(new URL('../../build/zkg_xcheck', import.meta.url)), { input: Object.entries(lines).map(([k, v]) => `${k} ${v}`).join('\n') }).toString();
const r = Object.fromEntries(out.trim().split('\n').map(l => l.split(' ')));

check('C++ verifies the JS zero-knowledge proof', r.js_proof_verifies === 'yes');
check('C++ rejects the JS proof with a swapped requester key', r.js_proof_tampered_ctx_rejected === 'yes');
check('C++ opens the JS-sealed shard', r.cxx_unsealed === Z.hex(shares[1]));
check('C++ rebuilds the secret from JS shares', r.cxx_combined === Z.hex(entropy));
check('same identity commitment C', r.cxx_C === Z.hex(pr.C));
check('same nullifier N', r.cxx_N === Z.hex(pr.N));
check('JS verifies the C++ zero-knowledge proof', Z.checkProof({ C: Z.unhex(r.cxx_C), N: Z.unhex(r.cxx_N), nonce, ts, ctx, proof: Z.unhex(r.cxx_proof) }, domain) === 'ok');
check('same passphrase identity secret (Argon2id, normalized input)', r.cxx_pass_att === Z.hex(passAtt));
check('same master-secret commitment', r.cxx_secret_commitment === Z.hex(Z.secretCommitment(entropy)));
const seed = K.seedOf(entropy);
const a = K.CHAINS.map(c => c.derive(seed));
check('same Bitcoin address  ' + a[0].address, r.cxx_btc === a[0].address);
check('same Ethereum address ' + a[1].address, r.cxx_eth === a[1].address);
check('same Solana address   ' + a[2].address, r.cxx_sol === a[2].address);
for (const [i, c] of K.CHAINS.entries()) check(`${c.name} signature by recovered key verifies`, c.sign(a[i], 'zk-guardian demo').ok);
check('words round-trip', Z.hex(K.fromWords(K.toWords(entropy))) === Z.hex(entropy));
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
