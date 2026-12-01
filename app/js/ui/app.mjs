// GUY PRO application shell: onboarding, lock screen, navigation, auto-lock.
import { Vault, VaultError, MIN_MASTER_LENGTH } from '../core/vault.mjs';
import { IdbStore } from '../core/store.mjs';
import * as A from '../core/analysis.mjs';
import { h, clear, icon, logo, toast, modal, closeAllModals, topModal, secretInput, field, strengthBar, confirmBox } from './dom.mjs';
import * as platform from './platform.mjs';
import { views } from './views.mjs';

export const VERSION = '0.1.0';

if (globalThis.zxcvbn) A.setEstimator(globalThis.zxcvbn);

const root = document.getElementById('app');

export const state = {
  vault: new Vault(new IdbStore(), { device: platform.deviceName }),
  view: 'dashboard',
  params: {},
  query: '',
  lastActivity: Date.now(),
  analysis: null,
};

// ---------- theme ----------
function readTheme() { try { return localStorage.getItem('guypro.theme') || 'dark'; } catch { return 'dark'; } }
export function setTheme(t) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem('guypro.theme', t); } catch { /* ignore */ }
}
setTheme(readTheme());

// ---------- helpers shared with views ----------
export function analysis() {
  if (!state.analysis) {
    const v = state.vault;
    state.analysis = A.analyze(v.list(), { masterScore: state.masterScore ?? 4, breachChecked: v.info.breachChecked });
  }
  return state.analysis;
}
export function invalidate() { state.analysis = null; }

export function go(view, params = {}) {
  state.view = view;
  state.params = params;
  closeAllModals();
  renderShell();
  const main = document.querySelector('.main');
  if (main) main.scrollTop = 0;
}

export function rerender() { renderShell(); }

export async function copySecret(text, what = 'Password', itemId = null) {
  if (!text) return;
  try {
    const sec = state.vault.settings.clipboardSec;
    await platform.copy(text, sec);
    toast(sec ? `${what} copied. Clipboard clears in ${sec} s.` : `${what} copied.`, 'ok');
    if (itemId) { await state.vault.touch(itemId); invalidate(); }
  } catch (e) {
    toast('Could not copy: ' + e.message, 'error');
  }
}

export function friendly(e) {
  if (e instanceof VaultError) return e.message;
  if (e && e.name === 'OperationError') return 'Decryption failed. The data may be damaged.';
  return (e && e.message) || String(e);
}

// ---------- boot ----------
async function boot() {
  try {
    await state.vault.loadMeta();
  } catch (e) {
    renderFatal(friendly(e));
    return;
  }
  if (await state.vault.exists()) renderLock();
  else renderWelcome();
}

function renderFatal(msg) {
  clear(root).append(h('div.auth', {}, h('div.auth-card', {}, logo(56), h('h1', {}, 'GUY PRO'), h('p.error', {}, msg))));
}

function authFrame(...content) {
  return h('div.auth', {},
    h('div.auth-glow'),
    h('div.auth-card', {},
      h('div.brand-big', {}, logo(64), h('div', {}, h('h1', {}, 'GUY PRO'), h('p.tagline', {}, 'One Master Password. Complete Digital Protection.'))),
      ...content),
    h('p.auth-foot', {}, 'Your Passwords. Your Privacy. Your Control.'));
}

function meterFor(input, extraInputs = () => []) {
  const bar = strengthBar(0);
  const label = h('span.meter-label', {}, ' ');
  const tip = h('span.hint', {}, '');
  const update = () => {
    const pw = input.value;
    const s = A.strength(pw, extraInputs());
    bar.dataset.score = pw ? String(s.score) : '-1';
    label.textContent = pw ? `${s.label}${s.crack ? ' · time to crack offline: ' + s.crack : ''}` : ' ';
    tip.textContent = pw ? (s.warning || s.suggestions[0] || '') : '';
    return s;
  };
  input.addEventListener('input', update);
  update();
  return { el: h('div.meter-wrap', {}, bar, label, tip), update };
}

// ---------- onboarding ----------
function renderWelcome() {
  const pw = secretInput({ placeholder: 'Create your master password', autocomplete: 'new-password', 'aria-label': 'Master password' });
  const pw2 = secretInput({ placeholder: 'Type it again', autocomplete: 'new-password', 'aria-label': 'Confirm master password' });
  const meter = meterFor(pw.input);
  const ack = h('input', { type: 'checkbox', id: 'ack' });
  const err = h('p.error', { role: 'alert' });
  const btn = h('button.btn.primary.block', { type: 'submit' }, icon('shieldCheck'), 'Create my vault');

  const form = h('form.stack', { onsubmit: async (e) => {
    e.preventDefault();
    err.textContent = '';
    const p = pw.input.value;
    const s = meter.update();
    if ([...p].length < MIN_MASTER_LENGTH) return void (err.textContent = `Use at least ${MIN_MASTER_LENGTH} characters.`);
    if (s.score < 3) return void (err.textContent = 'This master password is too easy to guess. Try a passphrase of 4 or more random words.');
    if (p !== pw2.input.value) return void (err.textContent = 'The two passwords are different.');
    if (!ack.checked) return void (err.textContent = 'Please confirm you understand that a forgotten master password cannot be recovered by anyone.');
    btn.disabled = true; btn.lastChild.textContent = 'Creating your encrypted vault…';
    await nextFrame();
    try {
      const recovery = await state.vault.create(p);
      state.masterScore = s.score;
      pw.input.value = ''; pw2.input.value = '';
      renderRecoveryKit(recovery, true);
    } catch (e2) {
      err.textContent = friendly(e2);
      btn.disabled = false; btn.lastChild.textContent = 'Create my vault';
    }
  } },
  h('h2', {}, 'Create your master password'),
  h('p.muted', {}, 'It is the only key to your vault. GUY PRO never stores it and never sends it anywhere, so nobody, including us, can read your passwords.'),
  pw, meter.el, pw2,
  h('label.check', { for: 'ack' }, ack, h('span', {}, 'I understand that if I forget my master password and lose my recovery key, my vault cannot be opened by anyone.')),
  err, btn);
  clear(root).append(authFrame(form));
}

export function renderRecoveryKit(key, firstRun = false) {
  const kitText = [
    'GUY PRO - Emergency Kit', '',
    'Recovery key:', key, '',
    'Use this key only if you forget your master password:',
    'open GUY PRO, choose "Forgot master password?" and enter this key.', '',
    'Keep this kit somewhere safe and offline (printed in a drawer or safe).',
    'Anyone with this key and access to your device could open your vault.',
    'GUY PRO cannot recover your vault without your master password or this key.', '',
    'Created: ' + new Date().toLocaleString(),
  ].join('\n');
  const done = h('input', { type: 'checkbox', id: 'kitdone' });
  const cont = h('button.btn.primary.block', { type: 'button', disabled: true, onclick: () => { startApp(); } }, 'Continue to my vault');
  done.addEventListener('change', () => { cont.disabled = !done.checked; });
  const body = h('div.stack', {},
    h('h2', {}, firstRun ? 'Save your recovery key' : 'Your new recovery key'),
    h('p.muted', {}, 'This is the only way back in if you forget your master password. It is shown once and is not stored anywhere in readable form.'),
    h('div.recovery-key', { 'aria-label': 'Recovery key' }, key),
    h('div.row.wrap', {},
      h('button.btn', { type: 'button', onclick: () => platform.copy(key, 60).then(() => toast('Recovery key copied. Clipboard clears in 60 s.', 'ok')) }, icon('copy'), 'Copy'),
      h('button.btn', { type: 'button', onclick: async () => { const r = await platform.saveFile('GUY-PRO-Emergency-Kit.txt', kitText, { mime: 'text/plain', sensitive: true }); if (r && r.saved) toast('Saved to ' + r.where, 'ok'); } }, icon('download'), 'Save Emergency Kit'),
      h('button.btn', { type: 'button', onclick: () => printKit(kitText) }, icon('note'), 'Print')),
    h('label.check', { for: 'kitdone' }, done, h('span', {}, 'I have stored my recovery key somewhere safe.')));
  if (firstRun) { body.append(cont); clear(root).append(authFrame(body)); return; }
  modal({ title: 'Recovery key', body, dismissable: false, actions: [{ label: 'Done', kind: 'primary', onClick: () => { if (!done.checked) { toast('Tick the box once the key is stored safely.', 'error'); return false; } } }] });
}

function printKit(text) {
  const w = window.open('', '_blank', 'noopener=no,width=600,height=700');
  if (!w) { toast('Printing is not available here. Use Save Emergency Kit instead.', 'error'); return; }
  const pre = w.document.createElement('pre');
  pre.textContent = text;
  pre.style.font = '16px/1.6 monospace';
  w.document.body.append(pre);
  w.print();
  setTimeout(() => w.close(), 500);
}

// ---------- lock screen ----------
export async function renderLock(reason = '') {
  closeAllModals();
  const st = await state.vault.lockState();
  const pw = secretInput({ placeholder: 'Master password', autocomplete: 'current-password', 'aria-label': 'Master password' });
  const err = h('p.error', { role: 'alert' });
  const info = h('p.muted.center', {}, reason);
  const btn = h('button.btn.primary.block', { type: 'submit' }, icon('unlock'), 'Unlock Vault');
  let timer = null;
  const showWait = (until) => {
    clearInterval(timer);
    const tick = () => {
      const left = Math.ceil((until - Date.now()) / 1000);
      if (left <= 0) { clearInterval(timer); btn.disabled = false; err.textContent = ''; return; }
      btn.disabled = true;
      err.textContent = `Too many wrong attempts. Try again in ${left >= 60 ? Math.ceil(left / 60) + ' min' : left + ' s'}.`;
    };
    tick(); timer = setInterval(tick, 1000);
  };
  if (st.until > Date.now()) showWait(st.until);

  const form = h('form.stack', { onsubmit: async (e) => {
    e.preventDefault();
    if (!pw.input.value) return;
    err.textContent = '';
    btn.disabled = true; btn.lastChild.textContent = 'Unlocking…';
    await nextFrame();
    try {
      const pwv = pw.input.value;
      const r = await state.vault.unlock(pwv);
      state.masterScore = A.strength(pwv).score;
      pw.input.value = '';
      clearInterval(timer);
      startApp();
      if (r.failedSinceLast) toast(`${r.failedSinceLast} failed unlock attempt${r.failedSinceLast > 1 ? 's' : ''} since your last visit. See Security Centre.`, 'error', 6000);
    } catch (e2) {
      btn.disabled = false; btn.lastChild.textContent = 'Unlock Vault';
      pw.input.select();
      if (e2.code === 'throttled' || (e2.code === 'wrong' && e2.until)) showWait(e2.until);
      else err.textContent = friendly(e2) + (e2.fails ? ` (${e2.fails} attempt${e2.fails > 1 ? 's' : ''})` : '');
    }
  } },
  h('h2.center', {}, 'Welcome back'),
  info, pw, err, btn,
  h('button.link.center', { type: 'button', onclick: () => renderRecover() }, 'Forgot master password?'));
  clear(root).append(authFrame(form));
  setTimeout(() => pw.input.focus(), 30);
}

function renderRecover() {
  const key = h('input', { placeholder: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'characters', 'aria-label': 'Recovery key' });
  const pw = secretInput({ placeholder: 'New master password', autocomplete: 'new-password' });
  const pw2 = secretInput({ placeholder: 'Type it again', autocomplete: 'new-password' });
  const meter = meterFor(pw.input);
  const err = h('p.error', { role: 'alert' });
  const btn = h('button.btn.primary.block', { type: 'submit' }, 'Reset master password');
  const form = h('form.stack', { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    const s = meter.update();
    if (s.score < 3 || [...pw.input.value].length < MIN_MASTER_LENGTH) return void (err.textContent = 'Choose a stronger master password.');
    if (pw.input.value !== pw2.input.value) return void (err.textContent = 'The two passwords are different.');
    btn.disabled = true; await nextFrame();
    try {
      const newKey = await state.vault.recover(key.value, pw.input.value);
      state.masterScore = s.score;
      renderRecoveryKit(newKey, true);
      toast('Master password reset. Your old recovery key no longer works.', 'ok', 5000);
    } catch (e2) { err.textContent = friendly(e2); btn.disabled = false; }
  } },
  h('h2', {}, 'Recover your vault'),
  h('p.muted', {}, 'Enter the recovery key from your Emergency Kit and choose a new master password. GUY PRO cannot reset it for you: zero-knowledge means only you hold the keys.'),
  field('Recovery key', key), field('New master password', pw), meter.el, pw2, err, btn,
  h('button.link.center', { type: 'button', onclick: () => renderLock() }, 'Back to unlock'));
  clear(root).append(authFrame(form));
}

export function lockNow(reason = 'Vault locked.') {
  if (!state.vault.unlocked) return;
  platform.clearClipboard();
  state.vault.lock();
  state.analysis = null;
  state.query = '';
  A.clearCache();
  renderLock(reason);
}

// ---------- app shell ----------
const NAV = [
  ['dashboard', 'Dashboard', 'grid'],
  ['vault', 'My Vault', 'vault'],
  ['generator', 'Password Generator', 'wand'],
  ['security', 'Security Centre', 'radar'],
  ['categories', 'Categories', 'folder'],
  ['notes', 'Secure Notes', 'note'],
  ['settings', 'Settings', 'gear'],
];
const BOTTOM = ['dashboard', 'vault', 'generator', 'security'];

function startApp() {
  state.view = 'dashboard';
  state.lastActivity = Date.now();
  invalidate();
  platform.setScreenProtection(state.vault.settings.hideFromScreenshots);
  renderShell();
}

function renderShell() {
  if (!state.vault.unlocked) return;
  const navBtn = ([id, label, ic], compact = false) => h('button.nav-item' + (state.view === id ? '.active' : ''), {
    type: 'button', onclick: () => go(id), 'aria-current': state.view === id ? 'page' : null, title: label,
  }, icon(ic, compact ? 22 : 20), h('span', {}, compact ? label.replace('Password ', '').replace(' Centre', '').replace('My ', '') : label));

  const side = h('aside.sidebar', {},
    h('div.brand', {}, logo(36), h('div', {}, h('strong', {}, 'GUY PRO'), h('small', {}, 'Password Manager'))),
    h('nav', { 'aria-label': 'Main' }, NAV.map((n) => navBtn(n))),
    h('div.side-foot', {},
      h('button.nav-item', { type: 'button', onclick: () => lockNow('You logged out. Your vault is locked.') }, icon('logout'), h('span', {}, 'Logout')),
      h('p.side-note', {}, icon('shieldCheck', 16), 'AES-256 · Argon2id · zero-knowledge')));

  const search = h('input.search-input', { type: 'search', placeholder: 'Search your vault…', value: state.query, 'aria-label': 'Search vault',
    oninput: (e) => { state.query = e.target.value; if (state.view !== 'vault') { state.view = 'vault'; state.params = {}; renderShell(); const s = document.querySelector('.search-input'); s.focus(); s.setSelectionRange(s.value.length, s.value.length); } else views.vault.refresh?.(); } });
  const top = h('header.topbar', {},
    h('div.top-brand', {}, logo(28), h('strong', {}, 'GUY PRO')),
    h('div.search', {}, icon('search', 18), search),
    h('button.btn.primary.add-btn', { type: 'button', onclick: () => views.vault.edit(null) }, icon('plus'), h('span', {}, 'Add')),
    h('button.icon-btn.lock-btn', { type: 'button', title: 'Lock now', 'aria-label': 'Lock now', onclick: () => lockNow() }, icon('lock')));

  const main = h('main.main', { id: 'main' });
  const bottom = h('nav.bottom-nav', { 'aria-label': 'Main' },
    NAV.filter((n) => BOTTOM.includes(n[0])).map((n) => navBtn(n, true)),
    h('button.nav-item' + (BOTTOM.includes(state.view) ? '' : '.active'), { type: 'button', onclick: openMore }, icon('menu', 22), h('span', {}, 'More')));

  clear(root).append(h('div.shell', {}, side, h('div.content', {}, top, main), bottom));
  const v = views[state.view] || views.dashboard;
  try { v.render(main, state.params); } catch (e) { console.error(e); main.append(h('p.error', {}, friendly(e))); }
}

function openMore() {
  const m = modal({ title: 'More', body: h('div.more-list', {},
    NAV.filter((n) => !BOTTOM.includes(n[0])).map(([id, label, ic]) => h('button.more-item', { type: 'button', onclick: () => { m.close(); go(id); } }, icon(ic), h('span', {}, label), icon('chevron', 16))),
    h('button.more-item.danger', { type: 'button', onclick: () => { m.close(); lockNow('You logged out. Your vault is locked.'); } }, icon('logout'), h('span', {}, 'Logout'))) });
  m.wrap.classList.add('sheet');
}

// ---------- auto-lock ----------
function activity() { state.lastActivity = Date.now(); }
for (const ev of ['pointerdown', 'keydown', 'wheel', 'touchstart', 'mousemove']) window.addEventListener(ev, activity, { passive: true });

let heartbeatAt = 0;
setInterval(() => {
  const v = state.vault;
  if (!v.unlocked) return;
  const mins = v.settings.autoLockMin || 5;
  if (Date.now() - state.lastActivity > mins * 60_000) lockNow(`Locked after ${mins} minute${mins > 1 ? 's' : ''} without activity.`);
  else if (Date.now() - heartbeatAt > 60_000) { heartbeatAt = Date.now(); v.heartbeat().catch(() => {}); }
}, 5000);

document.addEventListener('visibilitychange', () => {
  if (document.hidden && state.vault.unlocked && state.vault.settings.lockOnHide) lockNow('Locked when the app was hidden.');
});
platform.onSystemLock((why) => {
  if (!state.vault.unlocked) return;
  if (why === 'background' && !state.vault.settings.lockOnHide) return;
  lockNow(why === 'suspend' ? 'Locked because the computer went to sleep.' : why === 'screen' ? 'Locked because the screen was locked.' : 'Vault locked.');
});
platform.onBackButton(() => {
  const m = topModal();
  if (m) return m.close();
  if (state.vault.unlocked && state.view !== 'dashboard') return go('dashboard');
  platform.exitApp();
});

// Keyboard shortcuts (desktop)
window.addEventListener('keydown', (e) => {
  if (!state.vault.unlocked) return;
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') { e.preventDefault(); lockNow(); }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') { const s = document.querySelector('.search-input'); if (s) { e.preventDefault(); s.focus(); } }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'n' && !topModal()) { e.preventDefault(); views.vault.edit(null); }
});

export function nextFrame() { return new Promise((r) => requestAnimationFrame(() => setTimeout(r, 30))); }

export { confirmBox };

if ('serviceWorker' in navigator && platform.kind === 'web' && location.protocol.startsWith('http')) {
  navigator.serviceWorker.register('sw.js').catch(() => {});
}

boot();
