// app.js - ZK-Guardian live demo UI. All cryptography comes from core.js/chains.js
// via engine.js; this file only drives the flow and draws it.
import * as Z from './core.js';
import * as E from './engine.js';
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
function render() { nav(); drawRing(); $('view').innerHTML = VIEWS[st.step](); }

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
document.addEventListener('input', (ev) => { if (ev.target.id === 'phrase') st.typed = ev.target.value; });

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
Z.ready().then(() => { fresh(); render(); }).catch((e) => { $('view').textContent = 'Could not start the crypto library: ' + e.message; });
