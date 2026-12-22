// app.js - ZK-Guardian live demo UI. All cryptography comes from core.js/chains.js
// via engine.js; this file only drives the flow and draws it.
import * as Z from './core.js';
import * as E from './engine.js';
import * as P from './pilot.js';
import * as S from './store.js';
import * as Q from './qr.js';
import * as V2 from './toprf.js';
import MARK from './mark.b64';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const short = (h, n = 10) => (h.length > 2 * n + 1 ? `${h.slice(0, n)}…${h.slice(-6)}` : h);

const STEPS = [
  ['create', 'Create wallet'], ['guardians', 'Pick guardians'], ['lose', 'Lose it'],
  ['recover', 'Recover'], ['attacks', 'Attack lab'], ['real', "What's real"],
];
const NAMES = ['Mom', 'Best friend', 'Sister', 'Lawyer', 'Brother'];

let st;
function fresh() {
  st = {
    step: 'create', done: new Set(), wallet: null, original: null, identity: null, veto: null,
    guardians: NAMES.map((n, i) => new Z.Guardian(`guardian-${i + 1}`, n)), enr: null, delay: true,
    lost: false, rec: null, recovered: null, proofs: null, attacks: {}, clock: new E.Clock(),
    ringState: Array(5).fill('idle'), busy: false,
  };
  $('log').innerHTML = '';
  setStatus('Start by creating a wallet.');
}

// ------------------------------------------------------------ log + status
function log(title, ...lines) {
  const p = document.createElement('p');
  p.innerHTML = `<b>${esc(title)}</b>` + lines.map((l) => `<code>${esc(l)}</code>`).join('');
  const box = $('log'); box.prepend(p);
  while (box.children.length > 60) box.lastChild.remove();
}
function setStatus(t) { $('status').textContent = t; }

// ------------------------------------------------------------ the ring (the picture)
const COLORS = { idle: '#334155', sealed: '#38bdf8', offline: '#1e293b', asking: '#fbbf24', pending: '#fbbf24', released: '#34d399', refused: '#f87171' };
function drawRing() {
  const cx = 200, cy = 175, R = 130;
  const phoneCol = st.recovered ? '#34d399' : st.lost ? '#f87171' : st.wallet ? '#38bdf8' : '#475569';
  let s = `<circle cx="${cx}" cy="${cy}" r="${R}" fill="none" stroke="#1e2a40" stroke-dasharray="3 7"/>`;
  st.guardians.forEach((g, i) => {
    const a = -Math.PI / 2 + (i * 2 * Math.PI) / 5, x = cx + R * Math.cos(a), y = cy + R * Math.sin(a);
    const k = !g.online ? 'offline' : st.ringState[i];
    const col = COLORS[k];
    if (k === 'released') s += `<line x1="${x}" y1="${y}" x2="${cx}" y2="${cy}" stroke="#34d399" stroke-width="3" opacity=".7"/>`;
    if (k === 'asking' || k === 'pending') s += `<line x1="${x}" y1="${y}" x2="${cx}" y2="${cy}" stroke="#fbbf24" stroke-width="2" stroke-dasharray="5 6" opacity=".7"/>`;
    s += `<g transform="translate(${x} ${y})">
      <circle r="27" fill="#0b1322" stroke="${col}" stroke-width="3"/>
      <circle cy="-6" r="7" fill="${col}"/><path d="M-12 13 a12 10 0 0 1 24 0 z" fill="${col}"/>
      ${k === 'offline' ? '<path d="M-9 -9 L9 9 M9 -9 L-9 9" stroke="#f87171" stroke-width="3" stroke-linecap="round"/>' : ''}
      ${k === 'pending' ? '<circle cx="19" cy="-19" r="9" fill="#fbbf24"/><path d="M19 -24 v5 h4" stroke="#0b1322" stroke-width="2" fill="none"/>' : ''}
      ${k === 'released' ? '<circle cx="19" cy="-19" r="9" fill="#34d399"/><path d="M15 -19 l3 3 l5 -6" stroke="#0b1322" stroke-width="2.2" fill="none"/>' : ''}
      ${k === 'refused' ? '<circle cx="19" cy="-19" r="9" fill="#f87171"/><path d="M15 -23 l8 8 M23 -23 l-8 8" stroke="#0b1322" stroke-width="2.2"/>' : ''}
      <text y="${y > cy + 10 ? 46 : -36}" text-anchor="middle" fill="#9fb0c8" font-size="13" font-family="Inter,sans-serif">${esc(g.name)}</text></g>`;
  });
  s += `<g transform="translate(${cx} ${cy})">
    <rect x="-24" y="-40" width="48" height="80" rx="9" fill="#0b1322" stroke="${phoneCol}" stroke-width="3"/>
    <path d="M0 -20 C8 -16 14 -15 18 -14 C18 2 12 14 0 22 C-12 14 -18 2 -18 -14 C-14 -15 -8 -16 0 -20Z" fill="none" stroke="${phoneCol}" stroke-width="2.4"/>
    ${st.lost && !st.recovered ? '<path d="M-14 -30 L14 30 M14 -30 L-14 30" stroke="#f87171" stroke-width="3" opacity=".8"/>' : ''}</g>`;
  $('ring').innerHTML = s;
}

// ------------------------------------------------------------ steps
function nav() {
  $('steps').innerHTML = STEPS.map(([k, n]) => `<button data-s="${k}" class="${k === st.step ? 'on' : ''} ${st.done.has(k) ? 'done' : ''}">${n}</button>`).join('');
}
function go(step) { st.step = step; render(); }
function render() {
  document.body.classList.toggle('pilot', st.mode === 'pilot' || st.mode === 'about');
  if (st.mode === 'about') { $('view').innerHTML = aboutView(); return; }
  if (st.mode === 'pilot') { $('view').innerHTML = pilotView(); return; }
  nav(); drawRing(); $('view').innerHTML = VIEWS[st.step]();
}

const acctRows = (w, ref) => w.accounts.map((a, i) => {
  const same = ref && ref[i] === a.address;
  return `<div class="acct"><span class="chip c-${a.chain.color}">${a.chain.name}</span>
    <span class="mono" title="${esc(a.address)}">${esc(short(a.address, 12))}</span>
    <span class="dim" style="font-size:13px">${ref ? (same ? '<span class="ok">same address ✓</span>' : '<span class="bad">different</span>') : a.chain.network}</span></div>`;
}).join('');

const VIEWS = {
  create: () => `<div class="panel"><h2>Create a wallet</h2>
    <p>A normal self-custody wallet: 24 recovery words that unlock Bitcoin, Ethereum and Solana addresses using each chain's standard path.</p>
    ${st.wallet ? `<div class="words" id="words">${st.wallet.words.map((w, i) => `<span><i>${i + 1}</i>${esc(w)}</span>`).join('')}</div>
      <div class="acts"><button id="reveal">Show test words</button></div>
      <div class="accts">${acctRows(st.wallet)}</div>
      <div class="note">These are throwaway test words made in your browser. In a real app they never leave your device and you would never show them on screen.</div>
      <div class="result" style="margin-top:12px"><b>Your recovery passphrase:</b> <span class="mono">${esc(st.identity.phrase)}</span>
        <small class="dim" style="display:block;margin-top:6px">6 random words. Memorize or write it down: it's the only thing you need to prove it's you after losing every device. It's not the 24 words, and it can't open the wallet on its own.</small></div>
      <div class="acts"><button class="go" data-go="guardians">Next: pick guardians</button></div>`
    : `<div class="acts"><button class="go" id="create">Create a test wallet</button></div>`}</div>`,

  guardians: () => {
    if (!st.wallet) return need('create');
    const g = st.guardians;
    return `<div class="panel"><h2>Pick 5 guardians</h2>
    <p>Each one gets an encrypted shard. Any 3 can help you recover. Any 2 learn nothing.</p>
    <div class="gl">${g.map((x, i) => `<div class="g"><div><input id="gn${i}" value="${esc(x.name)}" ${st.enr ? 'disabled' : ''} aria-label="Guardian ${i + 1} name">
      ${st.enr ? `<small class="mono">shard ${i + 1} sealed · ${short(Z.hex(st.enr.enrolled[i].sealed.ct), 8)}</small>` : ''}</div></div>`).join('')}</div>
    <label class="toggle"><input type="checkbox" id="delay" ${st.delay ? 'checked' : ''} ${st.enr ? 'disabled' : ''}> 72-hour recovery delay with alerts to my other devices (recommended)</label>
    ${st.enr ? `<div class="result"><span class="ok">Enrolled.</span> Each guardian stores only: its sealed shard, your identity commitment <span class="mono">${Z.fp(st.enr.C)}</span>, and your alert-cancel key.</div>
      <div class="note">Guardians also store the public passphrase settings (salt, Argon2id cost), so a brand-new phone needs only your account name and your passphrase.</div>
      <div class="acts"><button class="go" data-go="lose">Next: lose your phone</button></div>`
    : `<div class="acts"><button class="go" id="enroll">Split, seal and enroll</button></div>`}</div>`;
  },

  lose: () => {
    if (!st.enr) return need('guardians');
    return `<div class="panel"><h2>Lose it</h2>
    <p>Your phone is gone, and with it the 24 words. All that's left: your laptop (it can cancel recoveries) and the ability to prove who you are.</p>
    ${st.lost ? `<div class="result"><span class="bad">Phone gone.</span> This browser has wiped the wallet. Only the public addresses are kept, to compare against after recovery.</div>
      <p class="dim" style="margin-top:12px">Real life is messy. Make up to 2 guardians unreachable:</p>
      <div class="gl">${st.guardians.map((g, i) => `<div class="g"><div>${esc(g.name)}</div><button data-off="${i}">${g.online ? 'Make unreachable' : 'Bring back'}</button></div>`).join('')}</div>
      <div class="acts"><button class="go" data-go="recover">Next: recover</button></div>`
    : `<div class="acts"><button class="go" id="lose">Drop the phone in a lake</button></div>`}</div>`;
  },

  recover: () => {
    if (!st.lost) return need('lose');
    const r = st.rec;
    const pend = r ? Object.values(r.res).filter((x) => x.pending) : [];
    const have = r ? Object.values(r.res).filter((x) => x.share).length : 0;
    return `<div class="panel"><h2>Recover from 3 guardians</h2>
    <p>Your new phone asks each guardian for a challenge, answers with a zero-knowledge proof that you are the enrolled owner, and receives a shard encrypted to this phone only.</p>
    <label class="dim" for="phrase">Type your recovery passphrase</label>
    <div class="acts" style="margin-top:6px"><input id="phrase" class="mono" autocomplete="off" spellcheck="false" style="flex:1;min-width:220px" value="${esc(st.typed || '')}" placeholder="six words" ${st.rec ? 'disabled' : ''}>
    ${st.rec ? '' : '<button id="fillphrase">Fill in mine (demo)</button>'}</div>
    <div class="gl">${st.guardians.map((g, i) => {
      const x = r?.res[i];
      const label = !x ? '' : x.share ? '<span class="ok">shard received</span>' : x.pending ? '<span class="warn">time-locked</span>' : `<span class="bad">${esc(x.error)}</span>`;
      return `<div class="g"><div>${esc(g.name)}<small>${label}</small></div><button data-ask="${i}" ${x?.share || x?.pending || st.recovered ? 'disabled' : ''}>Ask</button></div>`;
    }).join('')}</div>
    ${pend.length ? `<div class="alert"><b>Alert on your laptop:</b> "A recovery was started from a new device (key <span class="mono">${esc(pend[0].deviceFp || '')}</span>). If this wasn't you, cancel it." <small class="dim" style="display:block;margin-top:6px">Your new phone shows the same key, so you can tell your own request from a thief's. Cancelling a thief's request never locks you out.</small><div class="acts"><button id="itsme">That's me, keep going</button><button id="ff">Fast-forward 72 hours</button></div></div>` : ''}
    ${have >= 3 && !st.recovered ? `<div class="acts"><button class="go" id="rebuild">Rebuild the wallet</button></div>` : ''}
    ${st.recovered ? `<div class="result"><span class="ok">Recovered.</span> The rebuilt secret matches the commitment made at setup.</div>
      <div class="accts">${acctRows(st.recovered, st.original)}</div>
      ${st.proofs ? `<div class="result">Signed "I control this wallet" with each recovered key: ${st.proofs.map((p) => `${p.chain} <span class="${p.ok ? 'ok' : 'bad'}">${p.ok ? 'verified ✓' : 'failed'}</span>`).join(' · ')}</div>` : `<div class="acts"><button id="prove">Prove control on every chain</button></div>`}
      <div class="acts"><button class="go" data-go="attacks">Next: attack it</button></div>` : ''}
    </div>`;
  },

  attacks: () => `<div class="panel"><h2>Attack lab</h2>
    <p>Each attack runs against a fresh throwaway setup, using the same code. One of them succeeds on purpose: that's the honest limit of any 3-of-5 scheme.</p>
    <div class="acts"><button class="go" id="runall">Run all attacks</button></div>
    <div class="attacks">${E.ATTACKS.map((a) => {
      const r = st.attacks[a.id];
      return `<div class="atk ${r ? (r.blocked ? 'blocked' : 'open') : ''}"><b>${esc(a.name)}</b><p>${esc(a.blurb)}</p>
        ${r ? `<div class="out ${r.blocked ? 'ok' : 'bad'}">${esc(r.title)}</div><p>${esc(r.detail)}</p>${r.steps.length ? `<ul>${r.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ul>` : ''}`
        : `<button data-atk="${a.id}">Run</button>`}</div>`;
    }).join('')}</div></div>`,

  real: () => `<div class="panel"><h2>What's real, what's simulated</h2>
    <p>The point of this page is proof, so here is exactly what it does and doesn't show.</p>
    <div class="real">
      <div><h3 class="ok">Real</h3><ul><li>Shamir 3-of-5 splitting over GF(2^8)</li><li>XChaCha20-Poly1305 sealed shards</li><li>Chaum-Pedersen zero-knowledge proof on ristretto255, bound to a one-time challenge and your session key</li><li>Replay, freshness and key-swap checks</li><li>BIP-39 words, Bitcoin taproot, Ethereum and Solana keys and signatures</li><li>72-hour delay with a cancel key</li><li>Recovery passphrase: 6 random words hardened with Argon2id (64 MiB); a new phone needs only the account name and the passphrase</li></ul></div>
      <div><h3 class="warn">Simulated</h3><ul><li>Guardians run inside this page, not on 5 separate phones</li><li>Signs messages; does not broadcast transactions (the C++ build does, on a Bitcoin test network)</li><li>Nothing is saved: reload and it's gone</li></ul></div>
      <div><h3 class="bad">Known limits</h3><ul><li>3 colluding guardians can rebuild the wallet</li><li>Replacing a guardian doesn't cancel their old shard; move funds to a new wallet to be sure</li><li>No inheritance path yet</li><li>No independent security audit yet</li></ul></div>
    </div>
    <div class="result">This browser build is cross-checked against the C++ reference: the C++ verifier accepts proofs made here and this page accepts proofs made in C++; shards sealed here open there; both derive identical addresses on all three chains (19 of 19 checks).</div></div>`,
};
const need = (s) => `<div class="panel"><p>Do "${STEPS.find(([k]) => k === s)[1]}" first.</p><button class="go" data-go="${s}">Go there</button></div>`;

// ------------------------------------------------------------ actions
const A = {
  create() {
    st.wallet = E.createWallet();
    st.original = st.wallet.accounts.map((a) => a.address);
    st.identity = E.newIdentity();
    st.veto = Z.S.crypto_sign_keypair();
    st.done.add('create');
    log('Wallet created', `24 words from 256 bits of randomness`, `secret commitment (public) ${Z.fp(st.wallet.commitment)}`,
      ...st.wallet.accounts.map((a) => `${a.chain.name.padEnd(9)}${a.chain.path}  ${short(a.address, 12)}`));
    setStatus('Wallet created on your phone.');
  },
  enroll() {
    st.guardians.forEach((g, i) => { const v = $('gn' + i)?.value.trim(); if (v) g.name = v.slice(0, 24); });
    st.delay = $('delay') ? $('delay').checked : st.delay;
    const account = 'acct-' + Z.fp(st.wallet.commitment).slice(0, 8);
    st.enr = E.enroll({ wallet: st.wallet, identity: st.identity, guardians: st.guardians, account, epoch: 1, delaySec: st.delay ? E.DELAY_SEC : 0, vetoPk: st.veto.publicKey });
    st.ringState = Array(5).fill('sealed');
    st.done.add('guardians');
    log('Split 3-of-5 and sealed', 'Shamir over GF(2^8), 33-byte shares',
      ...st.enr.enrolled.map((e, i) => `${st.guardians[i].name}: XChaCha20-Poly1305 ${short(Z.hex(e.sealed.ct), 8)}`),
      `identity commitment C = x·G  ${Z.fp(st.enr.C)}`, st.delay ? 'release delay: 72 h, cancel key enrolled' : 'release delay: off');
    setStatus('5 guardians each hold one sealed shard. None can open the wallet alone.');
  },
  lose() {
    Z.S.memzero(st.wallet.entropy);
    Z.S.memzero(st.identity.att);
    st.wallet = null; st.lost = true; st.done.add('lose');
    log('Phone lost', 'wallet secret wiped from this device', 'identity secret wiped too; kept: public addresses (for comparison), laptop cancel key, and the passphrase in your head');
    setStatus('Phone gone. The wallet only exists as 5 shards now.');
  },
  toggle(i) {
    const g = st.guardians[i];
    const offline = st.guardians.filter((x) => !x.online).length;
    if (g.online && offline >= 2) { setStatus('Keep at least 3 reachable, or recovery waits until one comes back.'); return; }
    g.online = !g.online;
    log(`${g.name} ${g.online ? 'reachable again' : 'unreachable'}`);
  },
  ask(i) {
    const g = st.guardians[i];
    if (!st.rec) {
      const typed = ($('phrase')?.value ?? st.typed ?? '').trim();
      if (!typed) { setStatus('Type your recovery passphrase first.'); return; }
      const params = g.handleParams(st.enr.account);
      if (params.error) { setStatus(`${g.name} is unreachable. Ask another guardian.`); return; }
      let id;
      try { id = E.identityFromPassphrase(typed, params); } catch (e) { setStatus(e.message); return; }
      st.typed = typed;
      st.rec = { kp: Z.S.crypto_kx_keypair(), res: {}, identity: id };
      log('New phone', `public settings from ${g.name}: Argon2id ${params.memKiB / 1024} MiB × ${params.ops}`, 'identity re-derived from the typed passphrase',
        `device key ${Z.fp(st.rec.kp.publicKey)} (shown in the alert on your laptop)`);
    }
    st.ringState[i] = 'asking';
    const out = E.askGuardian({ g, identity: st.rec.identity, account: st.enr.account, epoch: st.enr.epoch, requesterKp: st.rec.kp, clock: st.clock });
    const r = out.resp;
    const pr = out.proof.proof;
    if (r.ok) {
      st.rec.res[i] = { share: Z.openReleased(r, st.rec.kp) };
      st.ringState[i] = 'released';
    } else if (r.pending) {
      st.rec.res[i] = { pending: true, id: r.id, deviceFp: r.deviceFp };
      st.ringState[i] = 'pending';
    } else {
      st.rec.res[i] = { error: r.error };
      st.ringState[i] = g.online ? 'refused' : 'sealed';
    }
    log(`${g.name}: ${r.ok ? 'shard released' : r.pending ? 'proof verified, 72 h time-lock started' : r.error}`,
      `challenge ${short(Z.hex(out.nonce), 8)}`, `proof c ${short(Z.hex(pr.slice(1, 33)), 8)}  s ${short(Z.hex(pr.slice(33)), 8)}`,
      r.ok ? 'released shard encrypted to this phone (X25519 session)' : r.detail || '');
    const have = Object.values(st.rec.res).filter((x) => x.share).length;
    const pend = Object.values(st.rec.res).filter((x) => x.pending).length;
    setStatus(have >= 3 ? '3 shards in hand. Rebuild the wallet.' : pend ? `${pend} ${pend === 1 ? 'guardian' : 'guardians'} verified you and started the 72-hour delay.` : `${have} of 3 shards received.`);
  },
  fastforward() {
    st.clock.forward(E.DELAY_SEC + 60);
    log('72 hours later', 'no cancel from the owner');
    for (const [i, x] of Object.entries(st.rec.res)) {
      if (!x.pending) continue;
      const r = st.guardians[i].claimPending(x.id, st.clock.now());
      if (r.ok) { st.rec.res[i] = { share: Z.openReleased(r, st.rec.kp) }; st.ringState[i] = 'released'; log(`${st.guardians[i].name}: delay over, shard released`); }
      else { st.rec.res[i] = { error: r.error }; st.ringState[i] = 'refused'; }
    }
    const have = Object.values(st.rec.res).filter((x) => x.share).length;
    setStatus(have >= 3 ? '3 shards in hand. Rebuild the wallet.' : `${have} shards so far. Ask more guardians.`);
  },
  rebuild() {
    const shares = Object.values(st.rec.res).filter((x) => x.share).map((x) => x.share).slice(0, 3);
    const r = E.rebuild(shares, st.enr.secretCommitment);
    log('Rebuild', `Lagrange interpolation over 3 shares`, `commitment match: ${r.ok ? 'yes' : 'NO'}`);
    if (!r.ok) { setStatus('Rebuild failed the commitment check.'); return; }
    st.recovered = E.describeWallet(r.secret);
    st.done.add('recover');
    log('Wallet restored', ...st.recovered.accounts.map((a, i) => `${a.chain.name.padEnd(9)}${short(a.address, 12)} ${a.address === st.original[i] ? '= original' : '≠ original'}`));
    setStatus('Wallet recovered. Same addresses as before.');
  },
  prove() {
    st.proofs = E.proveControl(st.recovered, 'I control this ZK-Guardian test wallet');
    log('Proof of control', ...st.proofs.map((p) => `${p.chain.padEnd(9)}sig ${short(p.sig, 10)}  ${p.ok ? 'verified' : 'FAILED'}`));
  },
  attack(id) {
    const a = E.ATTACKS.find((x) => x.id === id);
    const r = a.run();
    st.attacks[id] = r;
    if (Object.keys(st.attacks).length === E.ATTACKS.length) st.done.add('attacks');
    log(`Attack: ${a.name}`, r.title, ...r.steps);
  },
};

// ------------------------------------------------------------ events
function act(fn) { if (st.busy) return; try { fn(); } catch (e) { log('Error', e.message); setStatus('Something went wrong: ' + e.message); } render(); }

// ------------------------------------------------------------ real phones (pilot)
// Each device keeps its own role's data in this browser, encrypted at rest
// (store.js: AES-256-GCM, non-extractable key in IndexedDB). Codes move between
// phones by copy-paste through any messenger. No server.
const LS = { guardian: 'zkg.pilot.guardian.v1', owner: 'zkg.pilot.owner.v1', phone: 'zkg.pilot.phone.v1', draft: 'zkg.pilot.draft.v1' };

// ---- links: any code can travel as a link that opens the right screen and fills it in.
// The code rides in the #fragment, which browsers never send to the web server, and
// the address bar is cleaned right after opening so it doesn't sit in history.
const BASE = () => location.href.split('#')[0];

// ---- install as an app (home screen). Android/desktop Chrome give a prompt; iPhone needs Share > Add to Home Screen.
let installEvt = null;
window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installEvt = e; if (st.mode === 'pilot') render(); });
const standalone = () => matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
const isIOS = () => /iPhone|iPad|iPod/.test(navigator.userAgent);
const installBtn = () => (standalone() || (!installEvt && !isIOS()) ? '' : '<button data-install="1">Install the app</button>');
const linkFor = (code) => `${BASE()}#pilot/code/${code}`;
const GUARDIAN_LINK = () => `${BASE()}#pilot/guardian`;
async function shareLink(url, text) {
  try { if (navigator.share) { await navigator.share({ text, url }); return 'Shared.'; } } catch (e) { if (e?.name === 'AbortError') return ''; }
  try { await navigator.clipboard.writeText(url); return 'Link copied. Paste it into a text, WhatsApp, Signal or email.'; } catch { return 'Copy this link: ' + url; }
}
const ROUTE = { JOIN: ['owner', null], INVITE: ['guardian', 'inv'], CHAL: ['phone', 'chal'], PROOF: ['guardian', 'proof'], SHARE: ['phone', 'share'], CANCEL: ['guardian', 'cancel'], ALIVE: ['owner', 'alive'], HEIR: ['owner', 'heir'], PULSE: ['guardian', 'pulse'] };
function openFromHash() {
  const h = decodeURIComponent(location.hash || '');
  if (!h.startsWith('#pilot')) return;
  st.mode = 'pilot';
  const role = /^#pilot\/(owner|guardian|phone)$/.exec(h);
  if (role) pst.role = role[1];
  const m = /^#pilot\/code\/(ZKG1-([A-Z]+)-[A-Za-z0-9_-]+)$/.exec(h);
  if (m && ROUTE[m[2]]) {
    const [r, box] = ROUTE[m[2]];
    pst.role = r;
    if (m[2] === 'JOIN') {
      const d = load('draft') || { joins: [] };
      if (!d.joins.includes(m[1])) { const i = d.joins.findIndex((x) => !x); i >= 0 ? (d.joins[i] = m[1]) : d.joins.length < 5 && d.joins.push(m[1]); }
      save('draft', d);
      pst.note = `Guardian code added (${d.joins.filter(Boolean).length} of 5).`;
    } else {
      pst.prefill[box] = m[1];
      pst.note = 'Code filled in from the link. Check it, then press the button under it.';
    }
  }
  history.replaceState(null, '', BASE() + '#pilot');
}
const load = (k) => { try { const v = S.get(LS[k]); return v ? P.unpack(v) : null; } catch { return null; } };
const save = (k, v) => { try { S.set(LS[k], v ? P.pack(v) : null); return true; } catch { return false; } };
const pst = { role: null, out: {}, err: '', setup: null, prefill: {}, note: '', install: '' };
const nowSec = () => Math.floor(Date.now() / 1000);
const when = (t) => new Date(t * 1000).toLocaleString();
const codeBox = (label, code, id) => `<div class="codebox"><b>${esc(label)}</b><textarea class="code" readonly id="${id}">${esc(code)}</textarea>
  <div class="acts"><button class="go" data-share="${id}">Send as link</button><button data-qr="${id}">Show QR</button><button data-copy="${id}">Copy</button><small class="dim">Send it by text, WhatsApp, Signal or email; tapping the link opens the right screen. Or let the other phone scan the QR. It contains nothing secret.</small></div>
  <div class="qr" id="${id}-qr" hidden>${Q.qrSvg(code)}</div></div>`;
const pasteBox = (id, label, btn, act) => `<div class="codebox"><b>${esc(label)}</b><textarea class="code" id="${id}" placeholder="Paste the ZKG1-… code here, or scan it">${esc(pst.prefill[id] || '')}</textarea>
  <div class="acts"><button data-scan="${id}">Scan QR</button><button class="go" data-p="${act}">${esc(btn)}</button></div></div>`;
const errLine = () => (pst.err ? `<div class="err">${esc(pst.err)}</div>` : '');

function pilotView() {
  const head = `<div class="panel"><h2>Use real phones (pilot)</h2>
    <p>Run ZK-Guardian across real, separate phones, with no server. Every phone opens this same page and picks its role. Phones swap short codes by copy and paste.</p>
    <p class="dim">Want to help test it with real people? <a href="https://github.com/zkguardian/zk-guardian/issues/new?template=tester-signup.yml" target="_blank" rel="noopener">Sign up as a tester</a> (test networks only, a nickname is fine). · <a href="overview.html">Project overview</a></p>
    <div class="note">Pilot on test networks only. Test wallet, not audited, not financial advice. Each phone stores its part in this browser, encrypted with a key the page can use but never read out; clearing browser data deletes it.</div>
    <div class="roles">
      <button data-p="role-owner" ${pst.role === 'owner' ? 'class="go"' : ''}>I'm setting up<small>Create a wallet and invite 5 guardians</small></button>
      <button data-p="role-guardian" ${pst.role === 'guardian' ? 'class="go"' : ''}>I'm a guardian<small>Hold one sealed piece for someone</small></button>
      <button data-p="role-phone" ${pst.role === 'phone' ? 'class="go"' : ''}>I'm recovering<small>Lost everything? Get your wallet back</small></button>
    </div>
    <div class="acts"><button data-p="exit">Back to the demo</button>${installBtn()}</div>${pst.install ? `<div class="note">${pst.install}</div>` : ''}${pst.note ? `<div class="result">${esc(pst.note)}</div>` : ''}</div>`;
  const body = pst.role === 'owner' ? ownerView() : pst.role === 'guardian' ? guardianView() : pst.role === 'phone' ? phoneView() : '';
  return head + body;
}

function ownerView() {
  const rec = load('owner');
  if (pst.setup) {
    const s = pst.setup;
    return `<div class="panel"><h2>Done: send each guardian their invite</h2>
      <p><b>Your recovery passphrase.</b> Write it down now. It's the only thing you need if you lose every device, and it won't be shown again:</p>
      <div class="pp">${esc(s.identity.phrase)}</div>
      ${s.confirmed ? `<div class="result"><span class="ok">Confirmed.</span> You wrote the 6 words down correctly. Keep them on paper, apart from your phone, and never type them anywhere except ZK-Guardian. Nobody from ZK-Guardian will ever ask for them.</div>
      <div class="accts">${acctRows(s.wallet)}</div>
      ${s.invites.map((x, i) => codeBox(`Invite for ${x.guardian}`, x.code, 'inv' + i)).join('')}` : `<div class="codebox"><b>Check you wrote it down: type the 6 words from your paper</b>
        <div class="acts"><input id="ppcheck" class="mono" autocomplete="off" placeholder="the 6 words" style="flex:1;min-width:220px"><button class="go" data-p="owner-confirm">Check</button></div>
        <small class="dim">The invites appear once the words match. Forgetting these words is the most common way people lose a wallet like this.</small>${errLine()}</div>`}
      <div class="note">Each invite opens only on that guardian's phone. Your wallet secret has been wiped from this page; this phone keeps only the public addresses and your cancel key.</div>
      ${s.confirmed ? `<div class="acts"><button class="go" data-p="owner-finish">I've sent all 5 invites</button></div>` : ''}</div>`;
  }
  const draft = load('draft') || { joins: [] };
  return `<div class="panel"><h2>Set up a wallet with 5 guardians</h2>
    <p>You need 5 people you trust, each with their own phone. Nothing goes through a server: the app gives you links to send in your normal messaging app.</p>
    <ol><li><b>Invite them.</b> Send each person the guardian link. It opens this page on their phone, ready to make a guardian key.
      <div class="acts"><button class="go" data-sharelink="guardian">Send the guardian link</button></div></li>
    <li><b>Collect their join links.</b> Each guardian taps <b>Send as link</b> and sends it back. When you tap a join link on this phone, it lands in the next empty box below. Pasting or scanning works too.</li>
    <li><b>Create the wallet</b>, then send each guardian their invite link.</li></ol>
    <div class="note">Just trying it alone? The solo demo runs 5 pretend guardians on one screen. To test the real flow on one computer, open each guardian in a different browser or browser profile (each one keeps its own storage).<div class="acts"><button data-p="exit">Open the solo demo</button></div></div>
    <div class="acts"><input id="olabel" placeholder="Your first name (guardians see it)" value="${esc(rec?.ownerLabel || '')}">
    <label><input type="checkbox" id="odelay" checked> 72-hour safety delay</label></div>
    <details class="codebox"><summary><b>Family mode (optional): name an heir</b></summary>
      <p>If something happens to you, your heir can recover the wallet with their own 6 words and 3 of your guardians, but only after you've been silent for the period you choose. Missing a check-in never locks you out: it only lets the heir path open. Every heir release then waits 7 days, guardians are told to call you first, and your cancel code stops it.</p>
      <p class="dim">Your heir opens this page, taps <b>I'm recovering</b> and then <b>Become someone's heir</b>, writes down their own 6 words, and sends you their heir code. You never see their words.</p>
      <textarea class="code" id="heir" placeholder="Heir code (ZKG1-HEIR-…)">${esc(pst.prefill.heir || '')}</textarea><div class="acts"><button data-scan="heir">Scan QR</button>
      <select id="hwait"><option value="90">after 3 months of silence</option><option value="180" selected>after 6 months of silence</option><option value="365">after 12 months of silence</option><option value="730">after 24 months of silence</option></select></div>
      <p class="dim" style="font-size:13px">Pick an heir who is not one of your 5 guardians, so the heir path still needs 3 other people to agree.</p></details>
    ${[0, 1, 2, 3, 4].map((i) => `<textarea class="code" id="join${i}" data-draft="${i}" placeholder="Join code from guardian ${i + 1}" style="margin-top:8px">${esc(draft.joins[i] || '')}</textarea><div class="acts"><button data-scan="join${i}">Scan QR</button></div>`).join('')}
    <div class="acts"><button class="go" data-p="owner-create">Create the test wallet and invites</button></div>${errLine()}</div>
    ${rec ? (() => { const r = P.readiness(rec, nowSec()); return `<div class="panel"><h2>Recovery readiness: ${r.score} of ${r.total}</h2>
      <table class="cklist">${r.checks.concat(r.optional).map((c) => `<tr><td>${c.ok ? '<span class="ok">✓</span>' : '<span class="bad">✗</span>'}</td><td>${esc(c.label)}</td></tr>`).join('')}</table>
      <p class="${r.score === r.total ? 'dim' : ''}"><b>Next:</b> ${esc(r.next)}</p></div>`; })() : ''}
    ${rec ? `<div class="panel"><h2>Practice your 6 words</h2>
      <p>Check you still remember them. Nothing is sent and nothing is used up. Do it every few months.</p>
      ${(() => { const last = rec.lastPractice, due = last ? last + 365 * 86400 : 0, t = nowSec();
        return !last ? '<div class="alert"><b>Recovery drill:</b> you haven\'t practiced yet. Do one now; it takes a minute.</div>'
          : t >= due ? `<div class="alert"><b>Recovery drill due.</b> Your last check was ${esc(new Date(last * 1000).toLocaleDateString())}. Do your yearly drill now.</div>`
          : `<p class="dim">Last drill: ${esc(new Date(last * 1000).toLocaleDateString())}. Next yearly drill: ${esc(new Date(due * 1000).toLocaleDateString())}.</p>`; })()}
      <div class="acts"><input id="practice" class="mono" type="password" autocomplete="off" placeholder="your 6 words" style="flex:1;min-width:220px"><button class="go" data-p="owner-practice">Check my words</button></div>
      ${pst.out.practice ? `<div class="${pst.out.practice.ok ? 'result' : 'err'}">${pst.out.practice.ok ? '<span class="ok">Correct.</span> These words would recover your wallet.' : 'Those words do not match this wallet. Find your paper copy now, while your guardians and this phone still work.'}</div>` : ''}</div>
    <div class="panel"><h2>Are your guardians still there?</h2>
      <p>Guardians lose phones and drift apart over the years. Ask them to send you a check-in now and then. If fewer than 4 respond, set up a new wallet with new guardians while 3 still can help, and move your funds to it.</p>
      <table class="cklist">${rec.guardians.map((n, i) => { const ts = rec.lastSeen?.['guardian-' + (i + 1)]; return `<tr><td>${esc(n)}</td><td>${ts ? 'checked in ' + esc(new Date(ts * 1000).toLocaleDateString()) : '<span class="dim">no check-in yet</span>'}</td></tr>`; }).join('')}</table>
      ${pasteBox('alive', 'Paste or scan a check-in code', 'Record check-in', 'owner-alive')}</div>
    ${rec.heir ? `<div class="panel"><h2>Family mode: ${esc(rec.heir.label)} is your heir</h2>
      <p>The heir path opens only after ${Math.round(rec.heir.waitSec / 86400)} days with no sign of you. Send your guardians an "I'm still here" code now and then (once a year is enough with a long period): each one restarts the clock. Any recovery you do yourself also counts. Missing one never locks you out.</p>
      <div class="acts"><button class="go" data-p="owner-pulse">Make an "I'm still here" code</button><button data-p="owner-letter">Print a letter for ${esc(rec.heir.label)}</button></div>
      ${pst.out.pulse ? codeBox("I'm still here: send it to each guardian", pst.out.pulse, 'pulse') : ''}</div>` : ''}
    <div class="panel"><h2>Stop a recovery you didn't start</h2>
      <p>If a guardian tells you someone is recovering your wallet (${esc(rec.account)}) and it isn't you, ask them for the request number and make a cancel code.</p>
      <div class="acts"><input id="cid" placeholder="Request number from the guardian"><button data-p="owner-cancel">Make cancel code</button></div>
      ${pst.out.cancel ? codeBox('Cancel code: send it to that guardian', pst.out.cancel, 'cc') : ''}</div>` : ''}`;
}

// Browsers may delete a website's storage. Safari deletes it after 7 days of
// Safari use without visiting the site, unless the site is installed to the
// Home Screen. A guardian piece must outlive that, so ask for persistent storage
// and warn loudly until the app is installed.
async function askPersist() {
  try { if (navigator.storage?.persist && !(await navigator.storage.persisted())) await navigator.storage.persist(); } catch { /* not supported */ }
}
const storageWarning = () => {
  if (standalone()) return '';
  if (isIOS()) return `<div class="err"><b>Important on iPhone:</b> Safari deletes this page's data if you don't open it for about a week, and your guardian piece would be lost. Install the app now: tap Share, then <b>Add to Home Screen</b>, and open ZK-Guardian from there from now on.</div>`;
  return `<div class="note">Keep your guardian piece safe: install the app (button above) and don't clear this browser's data. Open it every few months so the owner knows you're still there.</div>`;
};

function guardianView() {
  const dev = load('guardian');
  if (!dev) {
    return `<div class="panel"><h2>Become a guardian</h2><p>You'll hold one sealed piece of someone's wallet. Alone it's useless; it only helps them, and only after they prove it's them.</p>
      <div class="acts"><input id="gname" placeholder="Your name (the owner sees it)"><button class="go" data-p="g-create">Create my guardian key</button></div>
      <h3>Already a guardian on another phone?</h3>
      <div class="acts"><input type="file" id="gfile" accept=".json,application/json"><input id="gcode" class="mono" autocomplete="off" placeholder="6-word backup code" style="flex:1;min-width:200px"><button data-p="g-restore">Restore my backup</button></div>${errLine()}</div>`;
  }
  const pend = P.pendingOf(dev);
  const t = nowSec();
  askPersist();
  return `<div class="panel"><h2>Guardian: ${esc(dev.name)}</h2>${storageWarning()}
    ${codeBox('Your join code: send it to the person setting up', P.joinCode(dev), 'jc')}
    <p class="dim">Your guardian key: <b class="mono">${esc(P.guardianKeyFp(dev).match(/.{4}/g).join(' '))}</b>. Every code you send is signed with it. If someone recovering ever asks, read it to them over a call.</p>
    ${pasteBox('inv', 'Got an invite? Paste it here', 'Accept invite', 'g-accept')}${errLine()}
    ${dev.enrollments.length ? `<h3>Pieces you hold</h3>` + (dev.enrollments.length > 1 ? `<div class="note"><b>You protect ${dev.enrollments.length} wallets:</b> ${P.walletsGuarded(dev).map((w) => esc(w.owner)).join(', ')}. That's great for them, and it means this one phone holds ${dev.enrollments.length} pieces. Keep your backup file current and open the app every few months. Never move a piece from one wallet to another; each owner has their own codes.</div>` : '') + dev.enrollments.map((e, i) => `<div class="codebox"><b>${esc(e.ownerLabel)}'s wallet</b>
      <small class="dim">${esc(e.account)} · ${e.delaySec ? '72-hour delay' : 'no delay'}${e.heir ? ` · heir: ${esc(e.heir.label)}, opens after ${Math.round(e.heir.waitSec / 86400)} days of silence (earliest ${esc(new Date(P.heirOpensAt(e) * 1000).toLocaleDateString())})` : ''}</small>
      <div class="acts"><button data-p="g-chal" data-i="${i}">${esc(e.ownerLabel)} lost everything: make a challenge code</button><button data-p="g-alive" data-i="${i}">Send ${esc(e.ownerLabel)} a check-in</button><button data-p="g-card" data-i="${i}">Print guardian card</button>${e.heir ? `<button data-p="g-hchal" data-i="${i}">${esc(e.heir.label)} needs it: heir challenge</button>` : ''}</div>
      ${pst.out['hchal' + i] ? codeBox(`Heir challenge for ${e.heir.label}. Valid 15 minutes. Call ${e.ownerLabel} first on a number you know.`, pst.out['hchal' + i], 'hch' + i) : ''}
      ${pst.out['alive' + i] ? codeBox(`Check-in for ${e.ownerLabel}: tells them you still hold your piece`, pst.out['alive' + i], 'al' + i) : ''}
      ${pst.out['chal' + i] ? codeBox('Challenge code: send it to their new phone. Valid 15 minutes.', pst.out['chal' + i], 'ch' + i) : ''}</div>`).join('')
      + pasteBox('proof', 'Their answer (proof) code', 'Check the answer', 'g-proof')
      + (dev.enrollments.some((e) => e.heir) ? pasteBox('pulse', `The owner's "I'm still here" code`, 'Record it', 'g-pulse') : '') : '<p class="dim">No pieces yet. Send your join code to the person setting up, then paste their invite above.</p>'}
    ${pst.out.share ? codeBox('Answer correct. Send this piece code to their new phone (it only opens there)', pst.out.share, 'sh') : ''}
    ${pend.length ? `<h3>Waiting out the safety delay</h3>` + pend.map((p) => `<div class="alert"><b>${esc(p.owner)}'s wallet: ${p.heir ? `HEIR recovery requested (${esc(p.heirLabel)})` : 'recovery requested'}</b> by device key <span class="mono">${esc(p.deviceFp)}</span>.
      Request number <span class="mono">${esc(p.id)}</span>. Can release ${t >= p.releaseAt ? '<span class="ok">now</span>' : 'at ' + esc(when(p.releaseAt))}.
      <small class="dim" style="display:block;margin-top:6px">Call ${esc(p.owner)} on a number you already know. If it isn't them, they can send you a cancel code.</small>
      <div class="acts"> <button data-p="g-release" data-i="${p.idx}" data-id="${esc(p.id)}" data-heir="${p.heir ? 1 : ''}" ${t >= p.releaseAt ? '' : 'disabled'}>Release the piece</button></div></div>`).join('')
      + pasteBox('cancel', "Owner's cancel code", 'Cancel that recovery', 'g-cancel') : ''}
    ${dev.enrollments.length ? `<h3>Back up your piece${dev.enrollments.length > 1 ? 's' : ''}</h3>
      ${(() => { const b = P.backupStatus(dev); return b.never ? `<div class="alert"><b>No backup yet.</b> If this phone is lost or wiped, ${b.total > 1 ? 'all ' + b.total + ' pieces' : 'your piece'} would be lost with it.</div>`
        : b.needed ? `<div class="alert"><b>Your backup is out of date.</b> It's missing ${b.missing} piece${b.missing > 1 ? 's' : ''} you accepted after ${esc(new Date(b.at * 1000).toLocaleDateString())}. Make a new backup file now.</div>`
        : `<p class="dim">Last backup ${esc(new Date(b.at * 1000).toLocaleDateString())}, covering all ${b.total} piece${b.total > 1 ? 's' : ''}.</p>`; })()}
      <p>Save an encrypted backup file (email it to yourself or put it in your cloud drive). If this phone is lost or its data is wiped, restore the file on any phone. It's locked with a 6-word backup code: write the code on paper and keep it apart from the file.</p>
      <div class="acts"><button data-p="g-backup">Make a backup file</button></div>
      ${pst.out.backup ? `<div class="result"><b>Your backup code</b> (write it down now; it won't be shown again):<div class="pp">${esc(pst.out.backup)}</div><small class="dim">The file was downloaded as zk-guardian-backup.json.</small></div>` : ''}` : ''}
    <div class="note">Your piece is stored in this browser on this phone. Clearing browser data deletes it, so keep a backup file.</div>
    <div class="acts"><button data-p="g-reset">Remove everything from this phone</button></div></div>`;
}

function phoneView() {
  const ph = load('phone');
  if (!ph) {
    return `<div class="panel"><h2>Recover your wallet</h2><p>You need your 6-word recovery passphrase and 3 of your 5 guardians. Ask each guardian to open this page, tap <b>I'm a guardian</b>, and send you a challenge code.</p>
      <div class="acts"><button class="go" data-p="p-start">Start recovery on this phone</button></div>
      <h3>Become someone's heir (family mode)</h3>
      <p class="dim">Make your own 6 heir words here, write them down, and send the heir code to the person whose wallet it is. They never see your words.</p>
      <div class="acts"><input id="hname" placeholder="Your name (they see it)"><button data-p="h-setup">Make my heir words</button></div>
      ${pst.out.heirSetup ? `<div class="result"><b>Your heir words</b> (write them down now; they won't be shown again, and nobody can recover them):<div class="pp">${esc(pst.out.heirSetup.phrase)}</div></div>${codeBox('Your heir code: send it to the owner', pst.out.heirSetup.code, 'hc')}` : ''}
      <h3>Just practicing?</h3>
      <p class="dim">Ask one guardian for a challenge code and check your 6 words, without starting a recovery. Nothing is released.</p>
      <textarea class="code" id="pchal" placeholder="Paste a guardian's challenge code, or scan it">${esc(pst.prefill.chal || '')}</textarea><div class="acts"><button data-scan="pchal">Scan QR</button></div>
      <div class="acts"><input id="ppr" class="mono" type="password" autocomplete="off" placeholder="your 6 words" style="flex:1;min-width:220px"><button data-p="p-practice">Check my words</button></div>
      ${pst.out.ppractice ? `<div class="${pst.out.ppractice.ok ? 'result' : 'err'}">${pst.out.ppractice.ok ? `<span class="ok">Correct.</span> These words match ${esc(pst.out.ppractice.owner)}'s wallet (checked against ${esc(pst.out.ppractice.guardian)}'s signed challenge).` : "Those words don't match this wallet."}</div>` : ''}${errLine()}</div>`;
  }
  const have = Object.keys(ph.shares).length;
  const w = pst.rebuilt;
  return `<div class="panel"><h2>Recovering${ph.account ? ': ' + esc(ph.account) : ''}</h2>
    <p class="dim">This phone's device key: <span class="mono">${esc(Z.fp(ph.kpPk))}</span>. Guardians see this key, so they can tell your request from anyone else's.</p>
    <div class="codebox"><b>1. Paste a guardian’s challenge code</b><textarea class="code" id="chal" placeholder="Paste the ZKG1-… code here, or scan it">${esc(pst.prefill.chal || '')}</textarea><div class="acts"><button data-scan="chal">Scan QR</button></div>
      <div class="acts"><input id="pph" class="mono" type="password" autocomplete="off" placeholder="Your 6-word recovery passphrase" style="flex:1;min-width:220px"></div>
      <div class="acts"><button class="go" data-p="p-chal">Make my answer</button></div>${errLine()}</div>
    ${pst.out.proof ? codeBox('2. Send this answer back to that guardian within 15 minutes', pst.out.proof, 'pr') : ''}
    ${pasteBox('share', '3. Paste the piece code the guardian sends back', 'Add this piece', 'p-share')}
    <p><b>${have} of 3 pieces</b>${have >= 3 ? '' : ' collected.'}</p>
    ${have >= 3 && !w ? `<div class="acts"><button class="go" data-p="p-rebuild">Rebuild the wallet</button></div>` : ''}
    ${w ? `<div class="result"><span class="ok">Recovered.</span> The rebuilt secret matches the wallet's fingerprint. Test signatures: ${w.sigs}.</div><div class="accts">${acctRows(w.wallet)}</div>` : ''}
    <div class="acts"><button data-p="p-reset">Wipe this recovery from this phone</button></div></div>`;
}

const val = (id) => ($(id)?.value || '').trim();
const PILOT = {
  'role-owner': () => { pst.role = 'owner'; },
  'role-guardian': () => { pst.role = 'guardian'; },
  'role-phone': () => { pst.role = 'phone'; },
  exit: () => { st.mode = 'demo'; },
  'owner-create': () => {
    const joinCodes = [0, 1, 2, 3, 4].map((i) => val('join' + i));
    if (joinCodes.some((c) => !c)) throw new Error('Paste all 5 join codes first.');
    if (P.joinIsFrom(load('guardian'), joinCodes)) throw new Error("One of these is this phone's own guardian code. Your guardians must be other people on their own phones: if you lose this phone, that piece would be lost with it.");
    pst.setup = P.ownerSetup({ joinCodes, ownerLabel: val('olabel') || 'Owner', delaySec: $('odelay')?.checked ? E.DELAY_SEC : 0,
      heirCode: val('heir') || null, heirWaitSec: (+($('hwait')?.value) || 180) * 86400 });
    save('draft', null);
    Z.S.memzero(pst.setup.wallet.entropy);
    save('owner', pst.setup.record);
  },
  'owner-finish': () => { pst.setup = null; },
  'owner-confirm': () => {
    const typed = Z.normalizePassphrase(val('ppcheck'));
    if (typed !== Z.normalizePassphrase(pst.setup.identity.phrase)) throw new Error("Those words don't match. Check your paper copy, word by word.");
    pst.setup.confirmed = true;
  },
  'owner-practice': () => { const rec = load('owner'); const ok = P.ownerPracticeCheck(rec, val('practice')); pst.out.practice = { ok }; if (ok) { rec.lastPractice = nowSec(); save('owner', rec); } $('practice').value = ''; },
  'owner-letter': () => { printDoc('Letter for your heir', heirLetter(load('owner'))); },
  'g-card': (b) => { const dev = load('guardian'); printDoc('Guardian card', guardianCard(dev, dev.enrollments[+b.dataset.i])); },
  'owner-alive': () => { const rec = load('owner'); const r = P.ownerCheckIn(rec, val('alive'), nowSec()); save('owner', rec); setStatus(`${r.name} checked in.`); },
  'g-alive': (b) => { pst.out['alive' + b.dataset.i] = P.aliveCode(load('guardian'), +b.dataset.i, nowSec()); },
  'g-backup': () => {
    const dev = load('guardian'); const { code, file } = P.exportGuardianBackup(dev, nowSec()); save('guardian', dev);
    const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([file], { type: 'application/json' })); a.download = 'zk-guardian-backup.json';
    document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    pst.out.backup = code;
  },
  'owner-pulse': () => { pst.out.pulse = P.ownerPulseCode(load('owner'), nowSec()); },
  'g-hchal': (b) => { const dev = load('guardian'); pst.out['hchal' + b.dataset.i] = P.guardianHeirChallenge(dev, +b.dataset.i, nowSec()); save('guardian', dev); },
  'g-pulse': () => { const dev = load('guardian'); const r = P.guardianPulse(dev, val('pulse'), nowSec()); save('guardian', dev); setStatus(`${r.owner} is still here. The heir clock restarted.`); },
  'h-setup': () => { pst.out.heirSetup = P.heirSetup(val('hname') || 'Heir'); },
  'p-practice': () => { pst.out.ppractice = P.practiceWithChallenge(val('pchal'), val('ppr')); },
  'owner-cancel': () => { const rec = load('owner'); if (!rec) throw new Error('No wallet set up on this phone.'); const id = val('cid'); if (!/^[0-9a-f]{16}$/.test(id)) throw new Error('The request number is 16 characters (0-9, a-f).'); pst.out.cancel = P.ownerCancelCode(rec, id); },
  'g-create': () => { save('guardian', P.newGuardianDevice(val('gname') || 'Guardian')); askPersist(); },
  'g-restore': () => {
    const f = $('gfile')?.files?.[0];
    if (!f) throw new Error('Choose your backup file first.');
    const code = val('gcode');
    f.text().then((txt) => {
      try { const dev = P.importGuardianBackup(txt, code); save('guardian', dev); askPersist(); pst.err = ''; setStatus(`Restored ${dev.name}'s guardian piece${dev.enrollments.length === 1 ? '' : 's'}.`); }
      catch (e) { pst.err = e.message; }
      render();
    });
  },
  'g-accept': () => { const dev = load('guardian'); const e = P.acceptInvite(dev, val('inv')); save('guardian', dev); setStatus(`You now hold a sealed piece of ${e.ownerLabel}'s wallet.`); },
  'g-chal': (b) => { const dev = load('guardian'); pst.out['chal' + b.dataset.i] = P.guardianChallenge(dev, +b.dataset.i, nowSec()); save('guardian', dev); },
  'g-proof': () => {
    const dev = load('guardian'); const r = P.guardianHandleProof(dev, val('proof'), nowSec()); save('guardian', dev);
    if (r.kind === 'error') throw new Error(`Not released: ${r.error}${r.detail ? ' (' + r.detail + ')' : ''}`);
    if (r.kind === 'share') pst.out.share = r.code; else setStatus('Answer correct. The safety delay has started.');
  },
  'g-release': (b) => { const dev = load('guardian'); const r = P.guardianRelease(dev, +b.dataset.i, b.dataset.id, nowSec(), !!b.dataset.heir); save('guardian', dev); if (r.kind === 'error') throw new Error(r.error === 'OwnerActive' ? 'Not released: the owner has been active, so the heir path closed.' : `Not released: ${r.error}`); pst.out.share = r.code; },
  'g-cancel': () => { const dev = load('guardian'); const ok = P.guardianCancel(dev, val('cancel')); save('guardian', dev); if (!ok) throw new Error('That cancel code is not valid for any waiting recovery.'); setStatus('Recovery cancelled.'); },
  'g-reset': () => { if (confirmReset()) save('guardian', null); },
  'p-start': () => save('phone', P.newPhone()),
  'p-chal': () => { const ph = load('phone'); const pw = val('pph'); if (!pw) throw new Error('Type your recovery passphrase.'); pst.out.proof = P.phoneProof(ph, val('chal'), pw, nowSec()); save('phone', ph); const c = P.decode(val('chal'), 'CHAL'); setStatus(`Challenge checked: signed by ${c.guardianName}'s guardian key and tied to your wallet.`); },
  'p-share': () => { const ph = load('phone'); const n = P.phoneAcceptShare(ph, val('share')); save('phone', ph); setStatus(`${n} of 3 pieces collected.`); },
  'p-rebuild': () => { const ph = load('phone'); const wallet = P.phoneRebuild(ph); const sigs = E.proveControl(wallet, 'zk-guardian pilot'); pst.rebuilt = { wallet, sigs: sigs.every((x) => x.ok) ? 'all verified' : 'FAILED' }; },
  'p-reset': () => { if (confirmReset()) { save('phone', null); pst.rebuilt = null; pst.out = {}; } },
};
const confirmReset = () => { pst.armed = !pst.armed; if (pst.armed) { setStatus('Tap the same button again to confirm.'); return false; } return true; };

// ---------------------------------------------------------------- printable cards (no secrets on them)
function printDoc(title, body) {
  const html = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${esc(title)}</title><style>
    body{font:15px/1.5 -apple-system,Segoe UI,Arial,sans-serif;color:#111;max-width:680px;margin:28px auto;padding:0 18px}
    h1{font-size:22px;margin:0 0 4px} h2{font-size:16px;margin:18px 0 6px} .box{border:2px solid #111;border-radius:10px;padding:14px 16px;margin:12px 0}
    .mono{font-family:ui-monospace,Menlo,Consolas,monospace} li{margin:5px 0} .small{font-size:12px;color:#444}
    @media print{button{display:none}}</style></head><body>${body}
    <p class="small">ZK-Guardian is an open-source prototype on test networks only, not audited. This page holds no secrets.</p>
    <button onclick="print()">Print</button></body></html>`;
  const f = document.createElement('iframe'); f.style.cssText = 'position:fixed;width:0;height:0;border:0;right:0;bottom:0';
  f.onload = () => { try { f.contentWindow.focus(); f.contentWindow.print(); } catch {} setTimeout(() => f.remove(), 60000); };
  f.srcdoc = html; document.body.appendChild(f);
  pst.out.printed = html; // kept so tests and the "show card" fallback can read it
}
function guardianCard(dev, e) {
  const fpk = P.guardianKeyFp(dev).match(/.{4}/g).join(' ');
  return `<h1>Guardian card: ${esc(e.ownerLabel)}'s wallet</h1><p>Held by <b>${esc(dev.name)}</b> on this phone's ZK-Guardian app.</p>
  <div class="box"><b>Your guardian key:</b> <span class="mono">${esc(fpk)}</span><br><b>Wallet id:</b> <span class="mono">${esc(e.account)}</span></div>
  <h2>If ${esc(e.ownerLabel)} loses their phone</h2><ol>
  <li>Call ${esc(e.ownerLabel)} on a number you <b>already know</b>. Never trust a new number, email or message alone.</li>
  <li>Open ZK-Guardian, tap <b>${esc(e.ownerLabel)} lost everything</b>, and send the challenge code to their new phone.</li>
  <li>${e.delaySec ? 'The app waits 72 hours before releasing anything, so ' + esc(e.ownerLabel) + "'s other devices can stop a fake request." : 'Release only after you are sure it is really them.'}</li></ol>
  <h2>Never</h2><ul><li>Never send codes to someone who contacts you first and claims to be ${esc(e.ownerLabel)}.</li><li>Never share your backup code or this phone's app data.</li></ul>
  <h2>Keep it working</h2><ul><li>Keep the app on this phone and don't clear its browser data. Keep your encrypted backup file and its 6-word code apart.</li>
  <li>Send ${esc(e.ownerLabel)} a check-in a couple of times a year.</li>${e.heir ? `<li>Family mode: ${esc(e.heir.label)} can ask for help only after a long silence from ${esc(e.ownerLabel)}. Call ${esc(e.ownerLabel)} first, always.</li>` : ''}</ul>`;
}
function heirLetter(rec) {
  const days = Math.round(rec.heir.waitSec / 86400);
  return `<h1>For ${esc(rec.heir.label)}: if something happens to ${esc(rec.ownerLabel)}</h1>
  <p>${esc(rec.ownerLabel)}'s bitcoin backup is protected by ZK-Guardian. Nobody, not even these guardians, can take it alone. You were named as the heir.</p>
  <div class="box"><b>Wallet id:</b> <span class="mono">${esc(rec.account)}</span><br><b>Guardians:</b> ${rec.guardians.map(esc).join(', ')}<br><b>Your path opens after:</b> ${days} days with no sign of ${esc(rec.ownerLabel)}, then a 7-day wait.</div>
  <h2>What you'll need</h2><ul><li>The <b>6 heir words</b> you saved when you made your heir code. They are not on this letter; keep them somewhere separate and safe.</li><li>A phone with the ZK-Guardian app.</li><li>Help from at least 3 of the guardians listed above.</li></ul>
  <h2>Steps</h2><ol><li>Contact the guardians and tell them what happened.</li><li>Each guardian makes an <b>heir challenge</b> in their app and sends it to you.</li><li>Answer each one in your app with your 6 heir words, and send the answers back.</li><li>After the 7-day wait, 3 guardians release their pieces and your app rebuilds the wallet.</li></ol>
  <p class="small">If ${esc(rec.ownerLabel)} is actually fine, any check-in from them closes this path automatically. That is by design.</p>`;
}

// ---------------------------------------------------------------- About, v2 preview, contact
const ab = { out: null, busy: false };
const V2_WORDS = 'orbit velvet harbor pencil meadow tiger';
function aboutView() {
  const o = ab.out;
  return `<section class="panel"><h2>How ZK-Guardian works</h2>
  <ol class="howto">
    <li><b>Pick 5 guardians.</b> Friends or family, each on their own phone. No company and no server in the middle.</li>
    <li><b>Split the backup.</b> Your wallet backup is cut into 5 sealed pieces. Any 3 can rebuild it; 1 or 2 learn nothing.</li>
    <li><b>Keep 6 secret words.</b> They prove it's you. Guardians release a piece only after a zero-knowledge proof made from them.</li>
    <li><b>Lose your phone?</b> Get 3 guardians to help on a new phone. A 72-hour window lets your other devices say "that's not me".</li>
    <li><b>Family mode.</b> Name an heir who can recover after a long silence from you, plus a 7-day wait you can cancel.</li>
  </ol>
  <div class="row"><button class="go" id="pilotbtn">Try it on real phones</button><button data-a="about-back">Back to the step-by-step demo</button></div></section>

  <section class="panel"><h2>Guardian families</h2>
  <p>Picture a family where everyone protects someone. Parents guard each other's wallets, grown children guard their parents', and every wallet names an heir. Kids grow up knowing how recovery works, the way they know where the spare house key is. Nobody's savings depend on one piece of paper.</p>
  <ul class="howto">
    <li><b>One person can guard several wallets.</b> The app lists them all and warns when their backup file is missing a newer piece.</li>
    <li><b>Nobody holds two pieces of the same wallet,</b> and your own phone can't guard your own wallet. The app refuses both.</li>
    <li><b>Mix in one or two people from outside your household.</b> Then no single household, and no single argument, can open a wallet on its own.</li>
    <li><b>Heirs shouldn't also be guardians</b> of the same wallet, so the heir path still needs 3 other people.</li>
    <li><b>Guardians should be adults you trust.</b> Kids can learn with the step-by-step demo above, which only uses pretend test money.</li>
    <li><b>Do a family drill once a year:</b> practice your words, send check-ins, and make sure everyone's backup is current.</li>
  </ul></section>

  <section class="panel"><h2>Preview: recovery v2 <span class="dim" style="font-size:14px">(draft, simulated guardians)</span></h2>
  <p>In v2, guardians never hold pieces of your wallet. Each holds a piece of a key that only works together with your 6 words. Fewer than 3 guardians can't even test guesses, and 3 guardians working together still need your words. This preview runs the real v2 math in your browser with 5 pretend guardians.</p>
  <label class="dim" for="v2pw">Your 6 words for this test</label>
  <input id="v2pw" class="code" style="width:100%;padding:10px;margin:6px 0 10px" value="${esc(ab.pw ?? V2_WORDS)}" autocomplete="off">
  <div class="row">
    <button class="go" data-a="v2-run" ${ab.busy ? 'disabled' : ''}>Set up and recover</button>
    <button data-a="v2-wrong" ${ab.busy ? 'disabled' : ''}>Try wrong words</button>
    <button data-a="v2-liar" ${ab.busy ? 'disabled' : ''}>One guardian lies</button>
    <button data-a="v2-two" ${ab.busy ? 'disabled' : ''}>Only 2 guardians</button>
    <button data-a="v2-guess" ${ab.busy ? 'disabled' : ''}>Someone keeps guessing</button>
  </div>
  ${ab.busy ? '<p class="dim">Working…</p>' : ''}
  ${o ? `<div class="result">${o.lines.map((l) => `<div>${l}</div>`).join('')}</div>` : ''}
  <p class="dim" style="font-size:13px">Draft under expert review (docs/DESIGN_TOPRF.md). The real-phone pilot still uses v1 until reviewers sign off. Test only, not audited.</p></section>

  <section class="panel"><h2>Questions, testing or partnerships</h2>
  <p>We read everything. Pick what fits:</p>
  <div class="row">
    <a class="btn go" href="mailto:rotterpenny@gmail.com?subject=ZK-Guardian%20inquiry">Email us</a>
    <a class="btn" href="https://github.com/zkguardian/zk-guardian/issues/new?template=tester-signup.yml" target="_blank" rel="noopener">Volunteer as a tester</a>
    <a class="btn" href="https://github.com/zkguardian/zk-guardian/blob/main/REVIEW.md" target="_blank" rel="noopener">Reviewer guide</a>
    <a class="btn" href="https://github.com/zkguardian/zk-guardian/security/advisories/new" target="_blank" rel="noopener">Report a security issue privately</a>
    <a class="btn" href="overview.html">Project overview</a>
  </div>
  <p class="dim" style="font-size:13px">Prototype on test networks only. Not audited. Not financial advice. Never type a real seed phrase into a prototype.</p></section>`;
}
function v2Guess() {
  const lines = []; const st = {}; const t0 = 1_800_000_000; let answered = 0, refused = 0;
  const g = { i: 1, k: Z.S.crypto_core_ristretto255_scalar_random() }; const Ki = Z.S.crypto_scalarmult_ristretto255_base(g.k);
  const B = Z.S.crypto_core_ristretto255_random(), ctx = Z.S.randombytes_buf(32);
  for (let m = 0; m < 24 * 60; m++) { const r = V2.evaluateLimited(g, Ki, B, ctx, st, 'acct-preview', t0 + m * 60); r.refused ? refused++ : answered++; }
  lines.push('… A thief asks guardian 1 once a minute for 24 hours (1,440 tries).');
  lines.push(`✓ Guardian 1 answered only ${answered} times and refused ${refused}. Waits double after the first 3: 1 h, 2 h, 4 h…`);
  lines.push(`✓ Your phones would get ${answered} alerts, one per answer, so you can hit "that's not me" right away.`);
  lines.push('✓ Even those few answers can\'t be checked without 3 guardians, so a lone guardian or thief can\'t test guesses at all.');
  ab.out = { lines };
}
function v2Run(kind) {
  if (kind === 'guess') return v2Guess();
  const pw = ($('v2pw')?.value || V2_WORDS); ab.pw = pw;
  const lines = []; const t0 = performance.now();
  const salt = Z.S.randombytes_buf(16);
  const harden = (p) => V2.hardenPassphrase(p, salt, 2, 16 * 1024 * 1024); // light settings for the preview
  const pwP = harden(pw);
  const entropy = Z.S.randombytes_buf(32);
  const { pub, guardians } = V2.setup({ pwPrime: pwP, entropy, account: 'acct-preview', epoch: 1 });
  lines.push('✓ Set up: 5 guardians each got one key piece. Nobody holds a piece of the wallet itself.');
  const tryPw = kind === 'wrong' ? harden(pw + ' extra') : pwP;
  if (kind === 'wrong') lines.push('… Recovering with the wrong words.');
  const { r, B } = V2.blind(tryPw);
  // Each guardian derives its own context from the session key, a fresh nonce and its own number (fix 2.2).
  const sessionPk = Z.S.randombytes_buf(32), nonce = Z.S.randombytes_buf(32);
  const ctx = (i) => V2.evalContext({ account: 'acct-preview', epoch: 1, i, sessionPk, nonce });
  const ids = kind === 'two' ? [1, 2] : kind === 'liar' ? [1, 2, 3, 4] : [1, 3, 5];
  const evals = ids.map((i) => V2.evaluate(guardians[i - 1], pub.K[i - 1], B, ctx(i)));
  lines.push(`✓ Guardians ${ids.join(', ')} answered a blinded request (they can't see your words).`);
  if (kind === 'liar') { evals[0].Z = Z.S.crypto_core_ristretto255_random(); lines.push('⚠ Guardian 1 sent a fake answer.'); }
  let res;
  try { res = V2.finish({ pub, pwPrime: tryPw, r, B, ctx, evals }); }
  catch (e) { lines.push(`<span class="bad">✗ Refused: ${esc(e.message)}.</span> 1 or 2 guardians can never open anything.`); }
  if (kind === 'liar' && res !== undefined) lines.push('✓ The fake answer failed its proof check and was skipped.');
  if (res === null) lines.push('<span class="bad">✗ Wrong words: the guardians answered, but the wallet stays locked.</span> No guardian learns whether a guess was right.');
  else if (res) lines.push(Z.S.memcmp(res, entropy) ? '<span class="ok">✓ Recovered: the rebuilt wallet backup matches exactly.</span>' : '<span class="bad">✗ Mismatch</span>');
  lines.push(`<span class="dim">Took ${Math.round(performance.now() - t0)} ms in your browser.</span>`);
  ab.out = { lines };
}

document.addEventListener('click', async (ev) => {
  const b = ev.target.closest('button'); if (!b || b.disabled) return;
  if (b.id === 'pilotbtn') { st.mode = 'pilot'; render(); window.scrollTo(0, 0); return; }
  if (b.id === 'bigtext') { const on = document.body.classList.toggle('big'); try { localStorage.setItem('zkg-big', on ? '1' : ''); } catch {} b.textContent = on ? 'Normal text' : 'Larger text'; return; }
  if (b.id === 'aboutbtn') { st.mode = 'about'; render(); window.scrollTo(0, 0); return; }
  if (b.dataset.a === 'about-back') { st.mode = 'demo'; render(); window.scrollTo(0, 0); return; }
  if (b.dataset.a && b.dataset.a.startsWith('v2-')) { const kind = b.dataset.a.slice(3); ab.pw = $('v2pw')?.value; ab.busy = true; render(); setTimeout(() => { try { v2Run(kind); } catch (e) { ab.out = { lines: ['Error: ' + esc(e.message)] }; } ab.busy = false; render(); }, 30); return; }
  if (b.dataset.qr) { const q = $(b.dataset.qr + '-qr'); q.hidden = !q.hidden; b.textContent = q.hidden ? 'Show QR' : 'Hide QR'; return; }
  if (b.dataset.install) {
    if (installEvt) { installEvt.prompt(); const r = await installEvt.userChoice.catch(() => null); installEvt = null; pst.install = r?.outcome === 'accepted' ? 'Installed. Open ZK-Guardian from your home screen.' : ''; }
    else pst.install = 'On iPhone: tap the Share button in Safari, then <b>Add to Home Screen</b>. ZK-Guardian then opens like an app, works offline, and keeps its data on this phone.';
    render(); return;
  }
  if (b.dataset.share) { const code = $(b.dataset.share).value; const m = await shareLink(linkFor(code), 'ZK-Guardian code (test pilot, not real money). Tap to open it:'); if (m) setStatus(m); return; }
  if (b.dataset.sharelink === 'guardian') { const m = await shareLink(GUARDIAN_LINK(), "I'm testing ZK-Guardian, a Bitcoin wallet recovery prototype (test networks only, not real money). Would you be one of my 5 guardians? Open this link, make your guardian key, then tap Send as link to send me your join code."); if (m) setStatus(m); return; }
  if (b.dataset.scan) { const t = $(b.dataset.scan); Q.scan((code) => { t.value = code; t.dispatchEvent(new Event('input', { bubbles: true })); setStatus('Code scanned. Check it, then press the button below it.'); }, (m) => { pst.err = m; render(); }); return; }
  if (b.dataset.copy) { const t = $(b.dataset.copy); try { await navigator.clipboard.writeText(t.value); b.textContent = 'Copied'; } catch { t.select(); document.execCommand('copy'); b.textContent = 'Copied'; } return; }
  const fn = PILOT[b.dataset.p]; if (!fn) return;
  if (!S.isReady() && !b.dataset.p.startsWith('role-')) { pst.err = 'Still unlocking this phone\'s storage. Try again in a second.'; render(); return; }
  pst.err = ''; pst.note = '';
  if (!b.dataset.p.endsWith('reset')) pst.armed = false;
  try { fn(b); if (!b.dataset.p.startsWith('role-')) pst.prefill = {}; } catch (e) { pst.err = e.message; }
  render();
});

document.addEventListener('input', (ev) => {
  if (ev.target.id === 'phrase') st.typed = ev.target.value;
  if (ev.target.dataset?.draft != null && S.isReady()) { const d = load('draft') || { joins: [] }; d.joins[+ev.target.dataset.draft] = ev.target.value.trim(); save('draft', d); }
});
window.addEventListener('hashchange', () => { if (location.hash === '#about') { st.mode = 'about'; render(); return; } if (S.isReady() && location.hash.startsWith('#pilot/')) { openFromHash(); render(); } });

document.addEventListener('click', (ev) => {
  const b = ev.target.closest('button'); if (!b || b.disabled) return;
  const d = b.dataset;
  if (d.s) return go(d.s);
  if (d.go) return go(d.go);
  if (d.off) return act(() => A.toggle(+d.off));
  if (d.ask) return act(() => A.ask(+d.ask));
  if (b.id === 'fillphrase') { st.typed = st.identity.phrase; render(); return; }
  if (d.atk) return act(() => A.attack(d.atk));
  switch (b.id) {
    case 'create': return act(A.create);
    case 'reveal': $('words').classList.toggle('show'); return;
    case 'enroll': return act(A.enroll);
    case 'lose': return act(A.lose);
    case 'itsme': log('Owner: "That\'s me"', 'no cancel sent'); return;
    case 'ff': return act(A.fastforward);
    case 'rebuild': return act(A.rebuild);
    case 'prove': return act(A.prove);
    case 'runall': return act(() => E.ATTACKS.forEach((a) => A.attack(a.id)));
    case 'reset': fresh(); return render();
    case 'auto': return autoplay();
  }
});

async function autoplay() {
  if (st.busy) return;
  fresh(); render();
  st.busy = true; $('auto').disabled = true;
  const stepTo = async (s, fn, ms = 1100) => { st.step = s; st.busy = false; try { fn && fn(); } finally { st.busy = true; } render(); await sleep(ms); };
  try {
    await stepTo('create', null, 500);
    await stepTo('create', A.create, 1400);
    await stepTo('guardians', null, 600);
    await stepTo('guardians', A.enroll, 1600);
    await stepTo('lose', A.lose, 1300);
    await stepTo('lose', () => A.toggle(0), 600);
    await stepTo('lose', () => A.toggle(3), 900);
    await stepTo('recover', null, 500);
    await stepTo('recover', () => { st.typed = st.identity.phrase; }, 1100);
    for (const i of [1, 2, 4]) await stepTo('recover', () => A.ask(i), 900);
    await stepTo('recover', () => log('Owner: "That\'s me"', 'no cancel sent'), 900);
    await stepTo('recover', A.fastforward, 1200);
    await stepTo('recover', A.rebuild, 1300);
    await stepTo('recover', A.prove, 1500);
    await stepTo('attacks', null, 400);
    for (const a of E.ATTACKS) await stepTo('attacks', () => A.attack(a.id), 450);
    await stepTo('attacks', null, 1200);
    await stepTo('real', null, 0);
  } finally { st.busy = false; $('auto').disabled = false; render(); }
}

// ------------------------------------------------------------ boot
$('mark').src = 'data:image/svg+xml;base64,' + MARK;
Z.ready().then(async () => { fresh(); if (location.hash.startsWith('#pilot')) st.mode = 'pilot'; else if (location.hash === '#about') st.mode = 'about'; render(); document.body.dataset.store = await S.init(Object.values(LS)); openFromHash(); if (st.mode === 'pilot') render(); }).catch((e) => { $('view').textContent = 'Could not start the crypto library: ' + e.message; });
