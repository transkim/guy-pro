// GUY PRO screens.
import { h, clear, icon, toast, modal, field, secretInput, strengthBar, scoreRing, fmtDate, fmtDateTime, ago, confirmBox } from './dom.mjs';
import { state, go, rerender, analysis, invalidate, copySecret, friendly, lockNow, setTheme, renderRecoveryKit, nextFrame, renderLock, VERSION } from './app.mjs';
import * as A from '../core/analysis.mjs';
import * as G from '../core/generator.mjs';
import * as I from '../core/importers.mjs';
import * as HIBP from '../core/hibp.mjs';
import { Vault, MIN_MASTER_LENGTH } from '../core/vault.mjs';
import * as platform from './platform.mjs';

const V = () => state.vault;

// ---------- shared bits ----------
const PALETTE = ['#2f7bff', '#7b5cff', '#00b3a4', '#ff7a45', '#e0457b', '#3fb950', '#d29922', '#58a6ff', '#a371f7', '#f778ba'];
function avatar(item, size = 40) {
  let hsh = 0;
  for (const c of item.title || '?') hsh = (hsh * 31 + c.charCodeAt(0)) >>> 0;
  const el = h('div.avatar', { style: { width: size + 'px', height: size + 'px', background: PALETTE[hsh % PALETTE.length] } });
  if (item.type === 'note') el.append(icon(NOTE_TYPES[item.noteType]?.icon || 'note', size * 0.5));
  else el.append((item.title || '?').trim().charAt(0).toUpperCase() || '?');
  return el;
}

function catName(id) { const c = V().categories().find((x) => x.id === id); return c ? c.name : 'Other'; }
function catIcon(id) { const c = V().categories().find((x) => x.id === id); return c ? c.icon : 'folder'; }

function pageHead(title, sub, ...actions) {
  return h('div.page-head', {}, h('div', {}, h('h1', {}, title), sub ? h('p.muted', {}, sub) : null), actions.length ? h('div.row.wrap', {}, actions) : null);
}

function emptyState(ic, title, text, action) {
  return h('div.empty', {}, icon(ic, 40), h('h3', {}, title), h('p.muted', {}, text), action || null);
}

function issueBadges(item, an) {
  const out = [];
  if (item.type !== 'login' || !item.password) return out;
  if (an.compromised.some((i) => i.id === item.id)) out.push(h('span.badge.bad', {}, 'Compromised'));
  if (an.weak.some((i) => i.id === item.id)) out.push(h('span.badge.warn', {}, 'Weak'));
  if (an.reusedIds.has(item.id)) out.push(h('span.badge.warn', {}, 'Reused'));
  if (an.old.some((i) => i.id === item.id)) out.push(h('span.badge.info', {}, 'Old'));
  return out;
}

function itemRow(item, an, { compact = false } = {}) {
  const row = h('div.item-row', { tabindex: '0', role: 'button', onclick: () => views.vault.show(item.id), onkeydown: (e) => { if (e.key === 'Enter') views.vault.show(item.id); } },
    avatar(item),
    h('div.item-main', {},
      h('div.item-title', {}, item.title, item.favorite ? icon('star', 14) : null),
      h('div.item-sub', {}, item.type === 'note' ? (NOTE_TYPES[item.noteType]?.label || 'Secure note') : (item.username || hostOf(item.url) || catName(item.category)))),
    compact ? null : h('div.item-badges', {}, issueBadges(item, an)),
    item.type === 'login' ? h('div.item-actions', {},
      item.username ? h('button.icon-btn', { type: 'button', title: 'Copy username', 'aria-label': 'Copy username', onclick: (e) => { e.stopPropagation(); copySecret(item.username, 'Username', item.id); } }, icon('users', 18)) : null,
      item.password ? h('button.icon-btn', { type: 'button', title: 'Copy password', 'aria-label': 'Copy password', onclick: (e) => { e.stopPropagation(); copySecret(item.password, 'Password', item.id); } }, icon('copy', 18)) : null) : null);
  return row;
}

function hostOf(url) {
  if (!url) return '';
  try { return new URL(/^[a-z]+:\/\//i.test(url) ? url : 'https://' + url).hostname.replace(/^www\./, ''); } catch { return url; }
}

function safeHttpUrl(url) {
  if (!url) return null;
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(url) ? url : 'https://' + url);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : null;
  } catch { return null; }
}

function secretValue(value, what, itemId) {
  const span = h('span.secret-text.masked', {}, '••••••••••••');
  let shown = false;
  const eye = h('button.icon-btn', { type: 'button', 'aria-label': 'Show ' + what, title: 'Show', onclick: () => {
    shown = !shown;
    span.textContent = shown ? value : '••••••••••••';
    span.classList.toggle('masked', !shown);
    eye.replaceChildren(icon(shown ? 'eyeOff' : 'eye', 18));
    if (shown && itemId) V().touch(itemId).then(invalidate);
  } }, icon('eye', 18));
  return h('div.value-row', {}, span, eye, h('button.icon-btn', { type: 'button', 'aria-label': 'Copy ' + what, title: 'Copy', onclick: () => copySecret(value, what, itemId) }, icon('copy', 18)));
}

function plainValue(value, what, itemId, { link = false } = {}) {
  const href = link ? safeHttpUrl(value) : null;
  return h('div.value-row', {},
    h('span.value-text', {}, value || '—'),
    href ? h('button.icon-btn', { type: 'button', title: 'Open website', 'aria-label': 'Open website', onclick: () => platform.openUrl(href) }, icon('link', 18)) : null,
    value ? h('button.icon-btn', { type: 'button', 'aria-label': 'Copy ' + what, title: 'Copy', onclick: () => copySecret(value, what, itemId) }, icon('copy', 18)) : null);
}

export const NOTE_TYPES = {
  wifi: { label: 'Wi-Fi', icon: 'wifi', fields: [['network', 'Network name (SSID)'], ['password', 'Wi-Fi password', true], ['security', 'Security (e.g. WPA2, WPA3)']] },
  license: { label: 'Software license', icon: 'key', fields: [['product', 'Product'], ['key', 'License key', true], ['email', 'Registered to (email)'], ['expires', 'Expires']] },
  recovery: { label: 'Recovery codes', icon: 'shieldCheck', fields: [['service', 'Service'], ['codes', 'Recovery codes', true, true]] },
  business: { label: 'Private business note', icon: 'briefcase', fields: [] },
  security: { label: 'Security information', icon: 'shield', fields: [] },
  general: { label: 'Note', icon: 'note', fields: [] },
};

// ---------- Dashboard ----------
const dashboard = {
  render(main) {
    const v = V(), an = analysis();
    const items = v.list();
    const logins = items.filter((i) => i.type === 'login');
    const recentAdded = [...items].sort((a, b) => b.created - a.created).slice(0, 5);
    const recentUsed = items.filter((i) => i.lastUsed).sort((a, b) => b.lastUsed - a.lastUsed).slice(0, 5);
    const compText = v.info.breachChecked ? String(an.compromised.length) : '—';
    const tile = (label, value, ic, kind, onClick, sub) => h('button.tile' + (kind ? '.' + kind : ''), { type: 'button', onclick: onClick }, h('div.tile-icon', {}, icon(ic, 22)), h('div.tile-value', {}, value), h('div.tile-label', {}, label), sub ? h('div.tile-sub', {}, sub) : null);

    const bigSearch = h('div.hero-search', {}, icon('search', 22), h('input', { type: 'search', placeholder: 'Search passwords, sites, usernames, notes…', 'aria-label': 'Search vault', oninput: (e) => { state.query = e.target.value; go('vault'); const s = document.querySelector('.search-input'); if (s) { s.focus(); s.setSelectionRange(s.value.length, s.value.length); } } }));

    main.append(
      h('section.hero', {},
        h('div.hero-text', {}, h('p.eyebrow', {}, greeting()), h('h1', {}, 'Your digital protection'), h('p.muted', {}, 'Everything in your vault is encrypted on this device with AES-256 before it is saved.'), bigSearch),
        h('div.hero-score', { onclick: () => go('security'), role: 'button', tabindex: '0' }, scoreRing(an.score), h('p.muted.center', {}, scoreWord(an.score)))),
      h('section.tiles', {},
        tile('Saved passwords', String(logins.length), 'key', '', () => go('vault', { filter: 'logins' })),
        tile('Secure accounts', String(an.secure.length), 'shieldCheck', 'ok', () => go('vault', { filter: 'secure' })),
        tile('Weak passwords', String(an.weak.length), 'alert', an.weak.length ? 'warn' : '', () => go('vault', { filter: 'weak' })),
        tile('Reused passwords', String(an.reusedIds.size), 'repeat', an.reusedIds.size ? 'warn' : '', () => go('vault', { filter: 'reused' })),
        tile('Compromised', compText, 'bug', an.compromised.length ? 'bad' : '', () => (v.info.breachChecked ? go('vault', { filter: 'compromised' }) : go('security')), v.info.breachChecked ? 'Checked ' + ago(v.info.breachChecked) : 'Not checked yet')),
      h('section.grid-2', {},
        h('div.card', {}, h('div.card-head', {}, h('h3', {}, 'Recently added'), h('button.link', { type: 'button', onclick: () => go('vault', { sort: 'created' }) }, 'See all')),
          recentAdded.length ? h('div.list', {}, recentAdded.map((i) => itemRow(i, an, { compact: true }))) : emptyState('plus', 'Nothing saved yet', 'Add your first password or import from another password manager.', h('div.row.wrap.center', {}, h('button.btn.primary', { type: 'button', onclick: () => views.vault.edit(null) }, icon('plus'), 'Add password'), h('button.btn', { type: 'button', onclick: () => go('settings', { section: 'backup' }) }, icon('upload'), 'Import')))),
        h('div.card', {}, h('div.card-head', {}, h('h3', {}, 'Recently accessed'), h('button.link', { type: 'button', onclick: () => go('vault', { sort: 'used' }) }, 'See all')),
          recentUsed.length ? h('div.list', {}, recentUsed.map((i) => itemRow(i, an, { compact: true }))) : h('p.muted.pad', {}, 'Accounts you open or copy from show up here.'))),
      h('section.card', {}, h('div.card-head', {}, h('h3', {}, 'Recommendations'), h('button.link', { type: 'button', onclick: () => go('security') }, 'Security Centre')),
        h('div.list', {}, an.recommendations.slice(0, 4).map(recRow))),
      h('section.quick', {},
        h('button.quick-btn', { type: 'button', onclick: () => views.vault.edit(null) }, icon('plus'), 'Add password'),
        h('button.quick-btn', { type: 'button', onclick: () => go('generator') }, icon('wand'), 'Generate password'),
        h('button.quick-btn', { type: 'button', onclick: () => views.notes.edit(null) }, icon('note'), 'New secure note'),
        h('button.quick-btn', { type: 'button', onclick: () => go('settings', { section: 'backup' }) }, icon('download'), 'Encrypted backup')));
  },
};

function greeting() {
  const hr = new Date().getHours();
  return hr < 12 ? 'Good morning' : hr < 18 ? 'Good afternoon' : 'Good evening';
}
function scoreWord(s) { return s >= 90 ? 'Excellent' : s >= 75 ? 'Good' : s >= 55 ? 'Needs attention' : 'At risk'; }

function recRow(r) {
  const target = { weak: ['vault', { filter: 'weak' }], reused: ['vault', { filter: 'reused' }], compromised: ['vault', { filter: 'compromised' }], old: ['vault', { filter: 'old' }], settings: ['settings', { section: 'master' }], breach: ['security', {}], vault: ['vault', {}] }[r.go];
  return h('div.rec.' + r.level, { role: target ? 'button' : null, tabindex: target ? '0' : null, onclick: target ? () => go(...target) : null },
    icon(r.level === 'ok' ? 'check' : r.level === 'high' ? 'alert' : 'info', 18), h('span', {}, r.text), target ? icon('chevron', 16) : null);
}

// ---------- Vault ----------
const FILTERS = [
  ['all', 'All items'], ['logins', 'Passwords'], ['favorites', 'Favourites'], ['weak', 'Weak'], ['reused', 'Reused'], ['compromised', 'Compromised'], ['old', 'Old'], ['secure', 'Secure'],
];

const vault = {
  render(main, params = {}) {
    this.params = { filter: params.filter || 'all', category: params.category || '', sort: params.sort || 'name' };
    const p = this.params;
    const catSel = h('select', { 'aria-label': 'Category', onchange: (e) => { p.category = e.target.value; this.refresh(); } },
      h('option', { value: '' }, 'All categories'), V().categories().map((c) => h('option', { value: c.id, selected: c.id === p.category ? true : null }, c.name)));
    const sortSel = h('select', { 'aria-label': 'Sort', onchange: (e) => { p.sort = e.target.value; this.refresh(); } },
      [['name', 'Name A–Z'], ['modified', 'Last modified'], ['created', 'Date added'], ['used', 'Recently used']].map(([k, l]) => h('option', { value: k, selected: k === p.sort ? true : null }, l)));
    this.chips = h('div.chips', { role: 'tablist' }, FILTERS.map(([k, l]) => h('button.chip' + (k === p.filter ? '.active' : ''), { type: 'button', role: 'tab', onclick: () => { p.filter = k; this.refresh(); } }, l)));
    this.listEl = h('div.list.big');
    this.countEl = h('span.muted');
    const msearch = h('div.search.mobile-search', {}, icon('search', 18), h('input', { type: 'search', placeholder: 'Search your vault…', value: state.query, 'aria-label': 'Search vault', oninput: (e) => { state.query = e.target.value; this.refresh(); } }));
    main.append(
      pageHead('My Vault', null, h('button.btn.primary', { type: 'button', onclick: () => this.edit(null) }, icon('plus'), 'Add password')),
      msearch,
      h('div.toolbar', {}, this.chips, h('div.row', {}, catSel, sortSel)),
      h('div.card.flush', {}, h('div.card-head', {}, this.countEl), this.listEl));
    this.refresh();
  },

  refresh() {
    if (!this.listEl || !document.body.contains(this.listEl)) return;
    const p = this.params, an = analysis();
    [...this.chips.children].forEach((c, i) => c.classList.toggle('active', FILTERS[i][0] === p.filter));
    const q = state.query.trim().toLowerCase();
    let items = V().list();
    const ids = (arr) => new Set(arr.map((i) => i.id));
    const sets = { weak: ids(an.weak), compromised: ids(an.compromised), old: ids(an.old), secure: ids(an.secure) };
    items = items.filter((i) => {
      if (p.filter === 'logins' && i.type !== 'login') return false;
      if (p.filter === 'favorites' && !i.favorite) return false;
      if (p.filter === 'reused' && !an.reusedIds.has(i.id)) return false;
      if (sets[p.filter] && !sets[p.filter].has(i.id)) return false;
      if (p.category && i.category !== p.category) return false;
      if (q) {
        const hay = [i.title, i.url, i.username, i.notes, catName(i.category), i.fields && Object.values(i.fields).filter((x, idx) => !NOTE_TYPES[i.noteType]?.fields[idx]?.[2]).join(' ')].join(' ').toLowerCase();
        if (!q.split(/\s+/).every((w) => hay.includes(w))) return false;
      }
      return true;
    });
    const cmp = { name: (a, b) => a.title.localeCompare(b.title), modified: (a, b) => b.modified - a.modified, created: (a, b) => b.created - a.created, used: (a, b) => (b.lastUsed || 0) - (a.lastUsed || 0) }[p.sort];
    items.sort(cmp);
    this.countEl.textContent = `${items.length} item${items.length === 1 ? '' : 's'}${q ? ` matching "${state.query.trim()}"` : ''}`;
    clear(this.listEl);
    if (!items.length) {
      this.listEl.append(V().list().length
        ? emptyState('search', 'No matches', 'Try another search or filter.')
        : emptyState('vault', 'Your vault is empty', 'Add a password, generate one, or import from your browser or another password manager.', h('div.row.wrap.center', {}, h('button.btn.primary', { type: 'button', onclick: () => this.edit(null) }, icon('plus'), 'Add password'), h('button.btn', { type: 'button', onclick: () => go('settings', { section: 'backup' }) }, icon('upload'), 'Import'))));
      return;
    }
    if (p.filter === 'reused') {
      for (const g of an.reusedGroups) {
        const grp = g.filter((i) => items.includes(i));
        if (!grp.length) continue;
        this.listEl.append(h('div.group-head', {}, icon('repeat', 16), `Same password used by ${g.length} accounts`));
        grp.forEach((i) => this.listEl.append(itemRow(i, an)));
      }
      return;
    }
    for (const i of items) this.listEl.append(itemRow(i, an));
  },

  show(id) {
    const v = V(), it = v.get(id);
    if (!it) return;
    if (it.type === 'note') return views.notes.show(id);
    const an = analysis();
    const s = it.password ? A.strength(it.password, [it.username, it.title]) : null;
    const age = A.ageDays(it);
    const breach = it.breach && it.breach.pw === it.passwordChanged ? it.breach : null;
    const body = h('div.detail', {},
      h('div.detail-head', {}, avatar(it, 56), h('div', {}, h('h2', {}, it.title), h('p.muted', {}, icon(catIcon(it.category), 14), ' ', catName(it.category))), h('div.item-badges', {}, issueBadges(it, an))),
      h('div.kv', {},
        h('div.k', {}, 'Website'), plainValue(it.url, 'Website', it.id, { link: true }),
        h('div.k', {}, 'Username'), plainValue(it.username, 'Username', it.id),
        h('div.k', {}, 'Password'), it.password ? secretValue(it.password, 'Password', it.id) : h('span.muted', {}, 'No password saved'),
        s ? h('div.k', {}, 'Strength') : null, s ? h('div.strength-line', {}, strengthBar(s.score), h('span', {}, s.label + (s.crack ? ' · ' + s.crack + ' to crack offline' : ''))) : null,
        it.password ? h('div.k', {}, 'Breach check') : null,
        it.password ? h('div', {}, breach ? (breach.count ? h('span.badge.bad', {}, `Found in ${breach.count.toLocaleString()} breaches`) : h('span.badge.ok', {}, 'Not found in known breaches')) : h('button.btn.small', { type: 'button', onclick: async (e) => { e.currentTarget.disabled = true; await checkOne(it.id); m.close(); this.show(id); } }, 'Check now')) : null,
        h('div.k', {}, 'Notes'), it.notes ? h('div.notes-text', {}, it.notes) : h('span.muted', {}, '—'),
        h('div.k', {}, 'Created'), h('span', {}, fmtDateTime(it.created)),
        h('div.k', {}, 'Last modified'), h('span', {}, fmtDateTime(it.modified)),
        h('div.k', {}, 'Password age'), h('span', { class: age >= A.OLD_DAYS ? 'warn-text' : '' }, age + ' day' + (age === 1 ? '' : 's')),
        h('div.k', {}, 'Last used'), h('span', {}, ago(it.lastUsed))),
      it.history && it.history.length ? h('details.history', {}, h('summary', {}, `Password history (${it.history.length})`),
        it.history.map((hh) => h('div.history-row', {}, h('span.muted', {}, 'until ' + fmtDate(hh.until)), secretValue(hh.password, 'Old password')))) : null);
    const m = modal({ title: 'Login', body, wide: true, actions: [
      { label: 'Delete', kind: 'danger-ghost', onClick: async () => { if (await confirmBox('Delete this login?', `"${it.title}" will be removed from your vault on this device.`, { ok: 'Delete', danger: true })) { await v.deleteItem(id); invalidate(); toast('Deleted', 'ok'); rerender(); } else return false; } },
      { label: it.favorite ? 'Unfavourite' : 'Favourite', kind: 'ghost', onClick: async () => { await v.saveItem({ ...it, favorite: !it.favorite }); invalidate(); rerender(); } },
      { label: 'Edit', kind: 'primary', onClick: () => { setTimeout(() => this.edit(id), 220); } },
    ] });
    v.touch(id).then(invalidate);
  },

  edit(id, preset = {}) {
    const v = V();
    const it = id ? v.get(id) : { type: 'login', category: 'other', ...preset };
    const title = h('input', { value: it.title || '', placeholder: 'e.g. Gmail', maxlength: '200', required: true });
    const url = h('input', { value: it.url || '', placeholder: 'https://', type: 'url', inputmode: 'url', autocapitalize: 'off', spellcheck: 'false' });
    const user = h('input', { value: it.username || '', placeholder: 'name@example.com', autocapitalize: 'off', spellcheck: 'false', autocomplete: 'off' });
    const pw = secretInput({ value: it.password || '', placeholder: 'Password' });
    const meter = h('div.strength-line');
    const upd = () => { const s = A.strength(pw.input.value, [user.value, title.value]); clear(meter).append(strengthBar(pw.input.value ? s.score : -1), h('span', {}, pw.input.value ? s.label : '')); };
    pw.input.addEventListener('input', upd); upd();
    const gen = h('button.btn.small', { type: 'button', onclick: () => { pw.input.value = G.generatePassword(v.settings.generator); pw.input.type = 'text'; upd(); } }, icon('wand', 16), 'Generate');
    const cat = categorySelect(it.category);
    const notes = h('textarea', { rows: '3', placeholder: 'Optional notes (encrypted)' }, it.notes || '');
    const fav = h('input', { type: 'checkbox', checked: !!it.favorite });
    const err = h('p.error');
    const body = h('form.stack', { onsubmit: (e) => e.preventDefault() },
      field('Website or app name', title), field('Website URL', url), field('Username or email', user),
      h('label.field', {}, h('span.label', {}, 'Password'), h('div.row', {}, pw, gen), meter),
      field('Category', cat.el), field('Notes', notes),
      h('label.check', {}, fav, h('span', {}, 'Favourite')), err);
    if (!id) title.addEventListener('blur', () => { if (!url.value && /\.[a-z]{2,}$/i.test(title.value.trim())) url.value = 'https://' + title.value.trim().toLowerCase(); });
    modal({ title: id ? 'Edit login' : 'Add login', body, wide: true, actions: [
      { label: 'Cancel', kind: 'ghost' },
      { label: 'Save', kind: 'primary', onClick: async () => {
        try {
          const catId = await cat.value();
          const saved = await v.saveItem({ ...it, id: id || undefined, type: 'login', title: title.value, url: url.value.trim(), username: user.value.trim(), password: pw.input.value, category: catId, notes: notes.value, favorite: fav.checked });
          invalidate(); toast(id ? 'Saved' : 'Added to your vault', 'ok'); rerender();
          return saved && true;
        } catch (e) { err.textContent = friendly(e); return false; }
      } },
    ] });
  },
};

function categorySelect(current) {
  const sel = h('select', {}, V().categories().map((c) => h('option', { value: c.id, selected: c.id === current ? true : null }, c.name)), h('option', { value: '__new' }, '+ New category…'));
  const newName = h('input', { placeholder: 'New category name', class: 'hidden', maxlength: '60' });
  sel.addEventListener('change', () => { newName.classList.toggle('hidden', sel.value !== '__new'); if (sel.value === '__new') newName.focus(); });
  return {
    el: h('div.stack.tight', {}, sel, newName),
    async value() {
      if (sel.value !== '__new') return sel.value;
      const c = await V().addCategory(newName.value);
      return c.id;
    },
  };
}

async function checkOne(id) {
  const it = V().get(id);
  try {
    const n = await HIBP.pwnedCount(it.password);
    await V().setBreach(id, n);
    await V().updateInfo({ breachChecked: V().info.breachChecked || Date.now() });
    invalidate();
    toast(n ? `This password appeared in ${n.toLocaleString()} breaches. Change it.` : 'Not found in known breaches.', n ? 'error' : 'ok', 5000);
  } catch (e) { toast('Breach check failed: ' + friendly(e), 'error'); }
}

// ---------- Generator ----------
const generator = {
  render(main) {
    const v = V();
    const o = { ...v.settings.generator };
    const out = h('div.gen-output', { 'aria-live': 'polite' });
    const meta = h('div.gen-meta');
    const regen = () => {
      let pw;
      try { pw = o.mode === 'passphrase' ? G.generatePassphrase(o) : G.generatePassword(o); }
      catch (e) { out.textContent = ''; meta.textContent = e.message; return; }
      out.textContent = pw;
      colorize(out, pw);
      const s = A.strength(pw);
      const bits = o.mode === 'passphrase' ? G.passphraseEntropyBits(o) : G.passwordEntropyBits(o);
      clear(meta).append(strengthBar(s.score), h('span', {}, `${s.label} · about ${bits} bits of entropy${s.crack ? ' · ' + s.crack + ' to crack offline' : ''}`));
      this.current = pw;
    };
    const save = async () => { await v.updateSettings({ generator: { ...o } }); };
    const toggle = (key, label) => {
      const c = h('input', { type: 'checkbox', checked: !!o[key], onchange: (e) => { o[key] = e.target.checked; regen(); save(); } });
      return h('label.switch', {}, c, h('span.slider'), h('span', {}, label));
    };
    const lenVal = h('strong', {}, String(o.length));
    const len = h('input', { type: 'range', min: String(G.MIN_LENGTH), max: String(G.MAX_LENGTH), value: String(o.length), 'aria-label': 'Length', oninput: (e) => { o.length = +e.target.value; lenVal.textContent = e.target.value; regen(); }, onchange: save });
    const wVal = h('strong', {}, String(o.words));
    const words = h('input', { type: 'range', min: '3', max: '12', value: String(o.words), 'aria-label': 'Words', oninput: (e) => { o.words = +e.target.value; wVal.textContent = e.target.value; regen(); }, onchange: save });
    const sepSel = h('select', { onchange: (e) => { o.separator = e.target.value; regen(); save(); } }, [['-', 'Hyphen  -'], ['.', 'Dot  .'], ['_', 'Underscore  _'], [' ', 'Space'], ['', 'None']].map(([k, l]) => h('option', { value: k, selected: k === o.separator ? true : null }, l)));

    const pwOpts = h('div.stack', {}, h('div.range-row', {}, h('span', {}, 'Length'), len, lenVal),
      h('div.toggles', {}, toggle('upper', 'Uppercase (A–Z)'), toggle('lower', 'Lowercase (a–z)'), toggle('digits', 'Numbers (0–9)'), toggle('symbols', 'Special characters (!@#…)'), toggle('noAmbiguous', 'Exclude look-alikes (I l 1 O 0)')));
    const ppOpts = h('div.stack', {}, h('div.range-row', {}, h('span', {}, 'Words'), words, wVal), field('Separator', sepSel),
      h('div.toggles', {}, toggle('capitalize', 'Capitalise words'), toggle('addNumber', 'Add a number')));
    const tabs = h('div.seg', {}, [['password', 'Password'], ['passphrase', 'Passphrase']].map(([k, l]) => h('button' + (o.mode === k ? '.active' : ''), { type: 'button', onclick: (e) => { o.mode = k; [...tabs.children].forEach((b) => b.classList.toggle('active', b === e.currentTarget)); pwOpts.classList.toggle('hidden', k !== 'password'); ppOpts.classList.toggle('hidden', k !== 'passphrase'); regen(); save(); } }, l)));
    pwOpts.classList.toggle('hidden', o.mode !== 'password');
    ppOpts.classList.toggle('hidden', o.mode !== 'passphrase');

    main.append(pageHead('Password Generator', 'Random passwords and passphrases made on this device with a cryptographic random number generator.'),
      h('div.card.gen-card', {}, out, meta,
        h('div.row.wrap', {},
          h('button.btn.primary', { type: 'button', onclick: () => copySecret(this.current, 'Password') }, icon('copy'), 'Copy'),
          h('button.btn', { type: 'button', onclick: regen }, icon('refresh'), 'Generate again'),
          h('button.btn', { type: 'button', onclick: () => views.vault.edit(null, { password: this.current }) }, icon('vault'), 'Save to vault'))),
      h('div.card', {}, tabs, pwOpts, ppOpts));
    regen();
  },
};

function colorize(el, pw) {
  clear(el);
  for (const ch of pw) el.append(h('span' + (/[0-9]/.test(ch) ? '.c-digit' : /[A-Za-z]/.test(ch) ? '' : '.c-sym'), {}, ch));
}

// ---------- Security Centre ----------
const security = {
  render(main) {
    const v = V(), an = analysis();
    const meta = v.meta;
    const st = meta.failed || [];
    const ms = state.masterScore ?? 4;
    const lastUnlockPrev = v.docs.sessions[1] ? v.docs.sessions[1].started : 0;
    const recentFails = st.filter((f) => f.t > Date.now() - 30 * 86_400_000);
    const metric = (label, value, ic, kind, go2) => h('button.metric' + (kind ? '.' + kind : ''), { type: 'button', onclick: go2 }, icon(ic, 20), h('div', {}, h('strong', {}, value), h('span', {}, label)));

    const progress = h('div.progress.hidden', {}, h('div.bar'));
    const breachBtn = h('button.btn.primary', { type: 'button', onclick: () => runBreachCheck(progress, breachBtn) }, icon('bug'), v.info.breachChecked ? 'Check again' : 'Check for breaches');

    main.append(
      pageHead('Security Centre', 'A health check of everything in your vault.'),
      h('section.sec-top', {},
        h('div.card.center-col', {}, scoreRing(an.score, 160), h('h3', {}, scoreWord(an.score)), h('p.muted.center', {}, `${an.secure.length} of ${an.withPassword} passwords are strong, unique and not known to be breached.`)),
        h('div.card', {}, h('h3', {}, 'Password health'),
          h('div.metrics', {},
            metric('Weak', String(an.weak.length), 'alert', an.weak.length ? 'warn' : 'ok', () => go('vault', { filter: 'weak' })),
            metric('Reused', String(an.reusedIds.size), 'repeat', an.reusedIds.size ? 'warn' : 'ok', () => go('vault', { filter: 'reused' })),
            metric('Compromised', v.info.breachChecked ? String(an.compromised.length) : '—', 'bug', an.compromised.length ? 'bad' : 'ok', () => go('vault', { filter: 'compromised' })),
            metric(`Older than ${A.OLD_DAYS} days`, String(an.old.length), 'clock', an.old.length ? 'info' : 'ok', () => go('vault', { filter: 'old' }))),
          h('div.master-line', {}, h('span', {}, 'Master password strength'), strengthBar(ms), h('strong', {}, A.LABELS[ms]),
            h('button.link', { type: 'button', onclick: () => go('settings', { section: 'master' }) }, 'Change')))),
      h('section.card', {}, h('div.card-head', {}, h('h3', {}, 'Recommendations')), h('div.list', {}, an.recommendations.map(recRow))),
      h('section.card', {}, h('div.card-head', {}, h('h3', {}, 'Breach check')),
        h('p.muted', {}, 'GUY PRO checks your passwords against more than a billion leaked passwords from Have I Been Pwned. Only the first 5 characters of each password\'s SHA-1 hash are sent, so neither the password nor the account it belongs to ever leaves your device. You decide when it runs.'),
        h('div.row.wrap', {}, breachBtn, h('span.muted', {}, v.info.breachChecked ? 'Last checked ' + ago(v.info.breachChecked) + (an.unchecked.length ? ` · ${an.unchecked.length} changed since` : '') : 'Never checked')),
        progress),
      h('section.card', {}, h('div.card-head', {}, h('h3', {}, 'Password age')), ageChart(v.list().filter((i) => i.type === 'login' && i.password))),
      h('section.grid-2', {},
        h('div.card', {}, h('div.card-head', {}, h('h3', {}, 'Failed unlock attempts'), h('span.muted', {}, 'last 30 days')),
          recentFails.length ? h('div.list', {}, [...recentFails].reverse().slice(0, 10).map((f) => h('div.log-row', {}, icon('alert', 16), h('span', {}, 'Wrong master password'), h('span.muted', {}, fmtDateTime(f.t))))) : h('p.muted.pad', {}, 'No failed attempts. After 5 wrong tries GUY PRO makes you wait, and the wait doubles with each further wrong try.'),
          lastUnlockPrev ? h('p.muted.small', {}, 'Previous unlock: ' + fmtDateTime(lastUnlockPrev)) : null),
        h('div.card', {}, h('div.card-head', {}, h('h3', {}, 'Sessions on this device'), h('button.btn.small', { type: 'button', onclick: () => lockNow('You ended this session.') }, icon('lock', 16), 'End session')),
          h('div.list', {}, v.docs.sessions.slice(0, 8).map((s) => h('div.log-row', {}, icon(/Android|phone/i.test(s.device) ? 'phone' : 'device', 16),
            h('span', {}, s.device, s.id === v.session ? h('span.badge.ok', {}, 'Current') : null),
            h('span.muted', {}, s.id === v.session ? 'Started ' + ago(s.started) : `${fmtDateTime(s.started)} · ${Math.max(1, Math.round(((s.ended || s.lastSeen) - s.started) / 60000))} min`)))),
          h('p.muted.small', {}, 'This vault lives on this device only. Sessions on other devices will appear here once sync is added.'))),
      h('section.card', {}, h('div.card-head', {}, h('h3', {}, 'Activity log'), h('span.muted', {}, 'encrypted, never contains passwords')),
        h('div.list', {}, v.docs.events.slice(0, 15).map((e) => h('div.log-row', {}, icon('activity', 16), h('span', {}, eventLabel(e.type), e.detail ? h('span.muted', {}, ' · ' + e.detail) : null), h('span.muted', {}, fmtDateTime(e.t)))))));
  },
};

const EVENT_LABELS = {
  'vault.created': 'Vault created', unlock: 'Vault unlocked', 'item.created': 'Item added', 'item.updated': 'Item changed', 'item.deleted': 'Item deleted',
  'settings.changed': 'Settings changed', 'master.changed': 'Master password changed', 'master.recovered': 'Master password reset with recovery key',
  'recovery.rotated': 'New recovery key created', 'backup.exported': 'Encrypted backup exported', 'items.imported': 'Items imported', 'export.csv': 'Unencrypted CSV exported', 'breach.checked': 'Breach check run',
};
function eventLabel(t) { return EVENT_LABELS[t] || t; }

function ageChart(items) {
  const buckets = [['< 3 months', 0, 90], ['3–6 months', 90, 180], ['6–12 months', 180, 365], ['> 1 year', 365, Infinity]];
  const counts = buckets.map(([, a, b]) => items.filter((i) => { const d = A.ageDays(i); return d >= a && d < b; }).length);
  const max = Math.max(1, ...counts);
  return h('div.bars', {}, buckets.map(([l], i) => h('div.bar-row', {}, h('span', {}, l), h('div.bar-track', {}, h('div.bar-fill' + (i >= 2 ? '.warn' : ''), { style: { width: (counts[i] / max) * 100 + '%' } })), h('strong', {}, String(counts[i])))));
}

async function runBreachCheck(progress, btn) {
  const v = V();
  const items = v.list().filter((i) => i.type === 'login' && i.password);
  if (!items.length) return toast('No passwords to check yet.', 'info');
  btn.disabled = true;
  progress.classList.remove('hidden');
  const bar = progress.firstChild;
  try {
    const res = await HIBP.checkAll(items, { onProgress: (d, t) => { bar.style.width = (d / t) * 100 + '%'; } });
    for (const [id, n] of res) await v.setBreach(id, n);
    await v.updateInfo({ breachChecked: Date.now() });
    await v.logEvent('breach.checked', `${res.size} passwords`);
    invalidate();
    const bad = [...res.values()].filter((n) => n > 0).length;
    toast(bad ? `${bad} password${bad > 1 ? 's were' : ' was'} found in known breaches.` : 'None of your passwords were found in known breaches.', bad ? 'error' : 'ok', 6000);
    rerender();
  } catch (e) {
    toast('Breach check failed: ' + friendly(e) + '. Check your internet connection.', 'error', 6000);
    btn.disabled = false;
    progress.classList.add('hidden');
  }
}

// ---------- Categories ----------
const categories = {
  render(main) {
    const v = V();
    const items = v.list();
    const grid = h('div.cat-grid', {}, v.categories().map((c) => {
      const n = items.filter((i) => i.category === c.id).length;
      return h('div.cat-card', { role: 'button', tabindex: '0', onclick: () => go('vault', { category: c.id }) },
        h('div.cat-icon', {}, icon(c.icon, 24)), h('strong', {}, c.name), h('span.muted', {}, `${n} item${n === 1 ? '' : 's'}`),
        c.custom ? h('div.cat-tools', {},
          h('button.icon-btn', { type: 'button', 'aria-label': 'Rename', title: 'Rename', onclick: (e) => { e.stopPropagation(); renameCat(c); } }, icon('edit', 16)),
          h('button.icon-btn', { type: 'button', 'aria-label': 'Delete', title: 'Delete', onclick: async (e) => { e.stopPropagation(); if (await confirmBox('Delete category?', `Items in "${c.name}" move to Other.`, { ok: 'Delete', danger: true })) { await v.removeCategory(c.id); invalidate(); rerender(); } } }, icon('trash', 16))) : null);
    }));
    main.append(pageHead('Categories', 'Ten built-in categories plus your own.', h('button.btn.primary', { type: 'button', onclick: addCat }, icon('plus'), 'New category')), grid);
  },
};

function addCat() {
  const name = h('input', { placeholder: 'e.g. Family, Crypto wallets', maxlength: '60' });
  const err = h('p.error');
  modal({ title: 'New category', body: h('div.stack', {}, field('Name', name), err), actions: [{ label: 'Cancel', kind: 'ghost' }, { label: 'Create', kind: 'primary', onClick: async () => { try { await V().addCategory(name.value); rerender(); } catch (e) { err.textContent = friendly(e); return false; } } }] });
}
function renameCat(c) {
  const name = h('input', { value: c.name, maxlength: '60' });
  modal({ title: 'Rename category', body: field('Name', name), actions: [{ label: 'Cancel', kind: 'ghost' }, { label: 'Save', kind: 'primary', onClick: async () => { await V().renameCategory(c.id, name.value); rerender(); } }] });
}

// ---------- Secure notes ----------
const notes = {
  render(main) {
    const v = V(), an = analysis();
    const list = v.list().filter((i) => i.type === 'note').sort((a, b) => b.modified - a.modified);
    main.append(pageHead('Secure Notes', 'Wi-Fi passwords, license keys, recovery codes and private notes, encrypted like everything else.',
      h('button.btn.primary', { type: 'button', onclick: () => this.edit(null) }, icon('plus'), 'New note')),
    h('div.note-types', {}, Object.entries(NOTE_TYPES).map(([k, t]) => h('button.note-type', { type: 'button', onclick: () => this.edit(null, k) }, icon(t.icon, 22), h('span', {}, t.label)))),
    h('div.card.flush', {}, list.length ? h('div.list.big', {}, list.map((i) => itemRow(i, an))) : emptyState('note', 'No secure notes yet', 'Pick a type above to add your first one.')));
  },

  show(id) {
    const v = V(), it = v.get(id);
    const t = NOTE_TYPES[it.noteType] || NOTE_TYPES.general;
    const notesBox = h('div.notes-text.blurred', { title: 'Click to reveal', onclick: () => notesBox.classList.remove('blurred') }, it.notes || '—');
    const body = h('div.detail', {},
      h('div.detail-head', {}, avatar(it, 56), h('div', {}, h('h2', {}, it.title), h('p.muted', {}, t.label + ' · ' + catName(it.category)))),
      h('div.kv', {},
        t.fields.map(([k, label, secret]) => [h('div.k', {}, label), secret && it.fields?.[k] ? secretValue(it.fields[k], label, id) : plainValue(it.fields?.[k] || '', label, id)]),
        h('div.k', {}, 'Note'), it.notes ? h('div', {}, notesBox, h('button.btn.small', { type: 'button', onclick: () => copySecret(it.notes, 'Note', id) }, icon('copy', 16), 'Copy')) : h('span.muted', {}, '—'),
        h('div.k', {}, 'Created'), h('span', {}, fmtDateTime(it.created)),
        h('div.k', {}, 'Last modified'), h('span', {}, fmtDateTime(it.modified))));
    modal({ title: 'Secure note', body, wide: true, actions: [
      { label: 'Delete', kind: 'danger-ghost', onClick: async () => { if (await confirmBox('Delete this note?', `"${it.title}" will be removed.`, { ok: 'Delete', danger: true })) { await v.deleteItem(id); invalidate(); rerender(); } else return false; } },
      { label: 'Edit', kind: 'primary', onClick: () => { setTimeout(() => this.edit(id), 220); } },
    ] });
    v.touch(id).then(invalidate);
  },

  edit(id, typeKey = 'general') {
    const v = V();
    const it = id ? v.get(id) : { type: 'note', noteType: typeKey, category: typeKey === 'license' ? 'licenses' : 'other', fields: {} };
    let type = it.noteType || 'general';
    const title = h('input', { value: it.title || '', placeholder: 'Title', maxlength: '200' });
    const typeSel = h('select', { onchange: (e) => { type = e.target.value; drawFields(); } }, Object.entries(NOTE_TYPES).map(([k, t]) => h('option', { value: k, selected: k === type ? true : null }, t.label)));
    const fieldsBox = h('div.stack');
    const inputs = {};
    const drawFields = () => {
      clear(fieldsBox);
      for (const [k, label, secret, multi] of NOTE_TYPES[type].fields) {
        const val = (it.fields && it.fields[k]) || inputs[k]?.value || '';
        let input;
        if (multi) input = h('textarea', { rows: '4', spellcheck: 'false' }, val);
        else if (secret) { const s = secretInput({ value: val }); input = s.input; fieldsBox.append(field(label, s)); inputs[k] = input; continue; }
        else input = h('input', { value: val, spellcheck: 'false' });
        inputs[k] = input;
        fieldsBox.append(field(label, input));
      }
    };
    drawFields();
    const cat = categorySelect(it.category);
    const body = h('textarea', { rows: '6', placeholder: 'Your note (encrypted)' }, it.notes || '');
    const err = h('p.error');
    modal({ title: id ? 'Edit secure note' : 'New secure note', wide: true, body: h('form.stack', { onsubmit: (e) => e.preventDefault() }, field('Type', typeSel), field('Title', title), fieldsBox, field('Note', body), field('Category', cat.el), err), actions: [
      { label: 'Cancel', kind: 'ghost' },
      { label: 'Save', kind: 'primary', onClick: async () => {
        try {
          const fields = {};
          for (const [k] of NOTE_TYPES[type].fields) fields[k] = inputs[k] ? inputs[k].value : '';
          await v.saveItem({ ...it, id: id || undefined, type: 'note', noteType: type, title: title.value || NOTE_TYPES[type].label, fields, notes: body.value, category: await cat.value() });
          invalidate(); toast('Note saved', 'ok'); rerender();
        } catch (e) { err.textContent = friendly(e); return false; }
      } },
    ] });
  },
};

// ---------- Settings ----------
const settings = {
  render(main, params = {}) {
    const v = V(), s = v.settings;
    const sel = (key, opts, fmt) => h('select', { onchange: async (e) => { await v.updateSettings({ [key]: +e.target.value }); toast('Saved', 'ok'); } }, opts.map((o) => h('option', { value: String(o), selected: o === s[key] ? true : null }, fmt(o))));
    const sw = (key, label, onChange) => h('label.switch', {}, h('input', { type: 'checkbox', checked: !!s[key], onchange: async (e) => { await v.updateSettings({ [key]: e.target.checked }); if (onChange) onChange(e.target.checked); toast('Saved', 'ok'); } }), h('span.slider'), h('span', {}, label));
    const theme = document.documentElement.dataset.theme;
    const row = (title, desc, control) => h('div.set-row', {}, h('div', {}, h('strong', {}, title), desc ? h('p.muted', {}, desc) : null), h('div.set-control', {}, control));
    const section = (id, title, ...rows) => h('section.card.settings' + (params.section === id ? '.focus' : ''), { id: 'set-' + id }, h('h3', {}, title), ...rows);

    main.append(pageHead('Settings', null),
      section('look', 'Appearance',
        row('Theme', 'Dark navy or light.', h('div.seg', {}, [['dark', 'Dark', 'moon'], ['light', 'Light', 'sun']].map(([k, l, ic]) => h('button' + (theme === k ? '.active' : ''), { type: 'button', onclick: () => { setTheme(k); rerender(); } }, icon(ic, 16), l))))),
      section('lock', 'Vault lock',
        row('Auto-lock after inactivity', 'The vault locks and forgets its keys when you are away.', sel('autoLockMin', [1, 2, 5, 10, 15, 30, 60, 240], (m) => (m < 60 ? m + ' min' : m / 60 + ' h'))),
        row('Lock when the app is hidden', 'Lock as soon as you switch to another app or minimise.', sw('lockOnHide', '')),
        row('Clear clipboard', 'Copied passwords are wiped from the clipboard after this time.', sel('clipboardSec', [10, 20, 30, 60, 120, 0], (x) => (x ? x + ' s' : 'Never'))),
        platform.kind !== 'web' ? row('Block screenshots', 'Hide the vault from screenshots, screen recording and the app switcher.', sw('hideFromScreenshots', '', (on) => platform.setScreenProtection(on))) : null,
        row('Biometric unlock', 'Fingerprint and Windows Hello unlock are planned for the next version. Today the master password is always required.', h('span.badge.info', {}, 'Coming soon'))),
      section('master', 'Master password & recovery',
        row('Change master password', 'Your vault key is re-encrypted with a key derived from the new password. Your items stay as they are.', h('button.btn', { type: 'button', onclick: changeMaster }, icon('key', 16), 'Change')),
        row('Recovery key', `Created ${fmtDate(v.meta.recoveryCreated)}. Make a new one if you lost the old kit or think someone saw it.`, h('button.btn', { type: 'button', onclick: newRecovery }, icon('refresh', 16), 'New recovery key')),
        row('Key derivation', `Argon2id, ${v.meta.master.kdf.memKiB / 1024} MiB memory, ${v.meta.master.kdf.ops} passes, unique 128-bit salt. Vault encryption: AES-256-GCM.`, h('span.badge.ok', {}, 'Active'))),
      section('2fa', 'Two-factor authentication & sessions',
        row('Two-factor authentication', 'Your vault is stored only on this device and is protected by encryption, not by a login server, so there is no account to add a second factor to yet. 2FA will protect the GUY PRO sync account when cloud sync is added.', h('span.badge.info', {}, 'With sync')),
        row('Sessions', 'See when and where your vault was unlocked.', h('button.btn', { type: 'button', onclick: () => go('security') }, 'Open Security Centre'))),
      section('backup', 'Backup, import & export',
        row('Encrypted backup', 'Recommended. A .guypro file encrypted with AES-256 and a backup password. Use it to move to a new device.', h('button.btn.primary', { type: 'button', onclick: exportBackup }, icon('download', 16), 'Create backup')),
        row('Restore or import', 'GUY PRO backup, or CSV / JSON from Chrome, Edge, Firefox, Bitwarden, LastPass, 1Password, KeePass or Dashlane.', h('button.btn', { type: 'button', onclick: importFlow }, icon('upload', 16), 'Choose file')),
        row('Export unencrypted CSV', 'Anyone who gets this file can read every password. Only use it to move to another password manager.', h('button.btn.danger-ghost', { type: 'button', onclick: exportCsv }, icon('alert', 16), 'Export CSV'))),
      section('danger', 'Account',
        row('Delete vault', 'Erase the vault and everything in it from this device. This cannot be undone.', h('button.btn.danger', { type: 'button', onclick: deleteVault }, icon('trash', 16), 'Delete vault'))),
      section('about', 'About',
        row('GUY PRO ' + VERSION, 'Your Passwords. Your Privacy. Your Control.', h('span.muted', {}, platform.kind === 'windows' ? 'Windows' : platform.kind === 'android' ? 'Android' : 'Web app')),
        h('div.notice', {}, icon('info', 18), h('span', {}, 'This version has automated security tests but has not yet had an independent security audit. Do not store real, important credentials until that audit is done.'))));
    if (params.section) setTimeout(() => document.getElementById('set-' + params.section)?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 60);
  },
};

function changeMaster() {
  const cur = secretInput({ autocomplete: 'current-password' });
  const nw = secretInput({ autocomplete: 'new-password' });
  const nw2 = secretInput({ autocomplete: 'new-password' });
  const bar = h('div.strength-line');
  nw.input.addEventListener('input', () => { const s = A.strength(nw.input.value); clear(bar).append(strengthBar(nw.input.value ? s.score : -1), h('span', {}, nw.input.value ? s.label : '')); });
  const err = h('p.error');
  modal({ title: 'Change master password', body: h('form.stack', { onsubmit: (e) => e.preventDefault() }, field('Current master password', cur), field('New master password', nw), bar, field('Type the new one again', nw2), err), actions: [
    { label: 'Cancel', kind: 'ghost' },
    { label: 'Change', kind: 'primary', onClick: async () => {
      err.textContent = '';
      const s = A.strength(nw.input.value);
      if ([...nw.input.value].length < MIN_MASTER_LENGTH || s.score < 3) { err.textContent = 'Choose a stronger master password (a passphrase of 4+ random words works well).'; return false; }
      if (nw.input.value !== nw2.input.value) { err.textContent = 'The new passwords are different.'; return false; }
      await nextFrame();
      try { await V().changeMaster(cur.input.value, nw.input.value); state.masterScore = s.score; invalidate(); toast('Master password changed', 'ok'); rerender(); }
      catch (e) { err.textContent = friendly(e); return false; }
    } },
  ] });
}

function askMaster(title, text, okLabel, fn, { danger = false, extra = null } = {}) {
  const pw = secretInput({ autocomplete: 'current-password', placeholder: 'Master password' });
  const err = h('p.error');
  modal({ title, body: h('form.stack', { onsubmit: (e) => e.preventDefault() }, h('p.muted', {}, text), extra, field('Master password', pw), err), actions: [
    { label: 'Cancel', kind: 'ghost' },
    { label: okLabel, kind: danger ? 'danger' : 'primary', onClick: async () => {
      err.textContent = '';
      await nextFrame();
      try {
        const ok = await V().verifyMaster(pw.input.value);
        if (!ok) { err.textContent = 'Wrong master password.'; return false; }
        const r = await fn(pw.input.value);
        return r;
      } catch (e) { err.textContent = friendly(e); return false; }
    } },
  ] });
}

function newRecovery() {
  askMaster('New recovery key', 'Your current recovery key will stop working.', 'Create', async (pw) => {
    const key = await V().rotateRecoveryKey(pw);
    setTimeout(() => renderRecoveryKit(key, false), 250);
  });
}

function exportBackup() {
  const useMaster = h('input', { type: 'checkbox' });
  const bp = secretInput({ autocomplete: 'new-password', placeholder: 'Backup password' });
  const bp2 = secretInput({ autocomplete: 'new-password', placeholder: 'Type it again' });
  const pwBox = h('div.stack', {}, bp, bp2);
  useMaster.addEventListener('change', () => pwBox.classList.toggle('hidden', useMaster.checked));
  const mp = secretInput({ autocomplete: 'current-password', placeholder: 'Master password' });
  const err = h('p.error');
  modal({ title: 'Encrypted backup', body: h('form.stack', { onsubmit: (e) => e.preventDefault() },
    h('p.muted', {}, 'The backup file is encrypted with AES-256-GCM using a key derived (Argon2id) from the backup password. Without that password the file is useless, so keep it with your Emergency Kit.'),
    field('Confirm with your master password', mp),
    h('label.check', {}, useMaster, h('span', {}, 'Use my master password as the backup password')),
    pwBox, err), actions: [
    { label: 'Cancel', kind: 'ghost' },
    { label: 'Create backup', kind: 'primary', onClick: async () => {
      err.textContent = '';
      await nextFrame();
      try {
        if (!(await V().verifyMaster(mp.input.value))) { err.textContent = 'Wrong master password.'; return false; }
        const pass = useMaster.checked ? mp.input.value : bp.input.value;
        if (!useMaster.checked) {
          if (bp.input.value !== bp2.input.value) { err.textContent = 'The backup passwords are different.'; return false; }
          if (A.strength(pass).score < 3 || [...pass].length < MIN_MASTER_LENGTH) { err.textContent = 'Choose a stronger backup password.'; return false; }
        }
        const text = await V().exportBackup(pass);
        const name = `GUY-PRO-backup-${new Date().toISOString().slice(0, 10)}.guypro`;
        const r = await platform.saveFile(name, text, { mime: 'application/json' });
        if (r && r.saved) toast('Backup saved to ' + r.where, 'ok', 5000);
      } catch (e) { err.textContent = friendly(e); return false; }
    } },
  ] });
}

function importFlow() {
  const input = h('input', { type: 'file', accept: '.csv,.json,.guypro,text/csv,application/json', class: 'hidden' });
  document.body.append(input);
  input.addEventListener('change', async () => {
    const file = input.files[0];
    input.remove();
    if (!file) return;
    if (file.size > 20 * 1048576) return toast('That file is too large.', 'error');
    let text = await file.text();
    try {
      const isBackup = /\.guypro$/i.test(file.name) || text.trim().startsWith('{') && text.includes('"guypro-backup"');
      if (isBackup) return restoreBackup(text);
      const r = I.importAny(text, file.name);
      text = null;
      if (!r.items.length) return toast('No items found in that file.', 'error');
      const logins = r.items.filter((i) => i.type === 'login').length;
      modal({ title: 'Import ' + r.items.length + ' items', body: h('div.stack', {},
        h('p', {}, `Format detected: ${r.format}. ${logins} logins and ${r.items.length - logins} notes will be encrypted and added to your vault. Exact duplicates are skipped.`),
        h('div.notice.warn', {}, icon('alert', 18), h('span', {}, `"${file.name}" is not encrypted. After importing, delete it (and empty the Recycle Bin / Trash) so nobody can read it.`))),
      actions: [{ label: 'Cancel', kind: 'ghost' }, { label: 'Import', kind: 'primary', onClick: async () => {
        const res = await V().importItems(r.items, []);
        r.items.length = 0;
        invalidate(); rerender();
        toast(`${res.added} items imported${res.skipped ? `, ${res.skipped} duplicates skipped` : ''}. Now delete the original file.`, 'ok', 7000);
      } }] });
    } catch (e) { toast('Import failed: ' + friendly(e), 'error', 6000); }
  });
  input.click();
}

function restoreBackup(text) {
  const pw = secretInput({ placeholder: 'Backup password' });
  const err = h('p.error');
  modal({ title: 'Restore backup', body: h('form.stack', { onsubmit: (e) => e.preventDefault() }, h('p.muted', {}, 'Items from the backup are added to this vault. Items you already have are skipped.'), field('Backup password', pw), err), actions: [
    { label: 'Cancel', kind: 'ghost' },
    { label: 'Restore', kind: 'primary', onClick: async () => {
      err.textContent = '';
      await nextFrame();
      try {
        const data = await Vault.readBackup(text, pw.input.value);
        const res = await V().importItems(data.items, data.categories || []);
        invalidate(); rerender();
        toast(`Restored ${res.added} items${res.skipped ? ` (${res.skipped} already here)` : ''}.`, 'ok', 5000);
      } catch (e) { err.textContent = friendly(e); return false; }
    } },
  ] });
}

function exportCsv() {
  const ack = h('input', { type: 'checkbox' });
  askMaster('Export unencrypted CSV',
    'The CSV file will contain every username, password and note in plain text. Anyone who opens it can read them. Prefer an encrypted backup unless you are moving to another password manager. Delete the file as soon as you are done.',
    'Export CSV', async () => {
      if (!ack.checked) { toast('Tick the box to confirm you understand the risk.', 'error'); return false; }
      const v = V();
      const csv = I.toCsv(I.exportCsvRows(v.list(), v.categories()));
      await v.logEvent('export.csv', `${v.list().length} items`);
      const r = await platform.saveFile(`GUY-PRO-export-${new Date().toISOString().slice(0, 10)}.csv`, csv, { mime: 'text/csv', sensitive: true });
      if (r && r.saved) toast('Exported. Delete the file once you have imported it elsewhere.', 'ok', 7000);
    }, { danger: true, extra: h('label.check', {}, ack, h('span', {}, 'I understand this file is not encrypted.')) });
}

function deleteVault() {
  const typed = h('input', { placeholder: 'DELETE' });
  askMaster('Delete vault', 'Everything in GUY PRO on this device will be erased. Make an encrypted backup first if you may need it again.', 'Delete forever', async (pw) => {
    if (typed.value.trim() !== 'DELETE') { toast('Type DELETE to confirm.', 'error'); return false; }
    await V().destroy(pw);
    location.reload();
  }, { danger: true, extra: field('Type DELETE to confirm', typed) });
}

export const views = { dashboard, vault, generator, security, categories, notes, settings };
