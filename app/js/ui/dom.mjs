// Tiny DOM helpers. User data only ever goes in through textContent / attributes, never innerHTML.

export function h(tag, props = {}, ...children) {
  const [name, ...classes] = tag.split('.');
  const el = document.createElement(name || 'div');
  if (classes.length) el.className = classes.join(' ');
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className += (el.className ? ' ' : '') + v;
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === 'html') throw new Error('html prop is not allowed');
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  append(el, children);
  return el;
}

export function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function clear(el) { while (el.firstChild) el.firstChild.remove(); return el; }

// ---------- icons (constant SVG markup, 24x24 line style) ----------
const P = {
  shield: '<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z"/>',
  shieldCheck: '<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>',
  lock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>',
  unlock: '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 017.5-2"/>',
  grid: '<rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/>',
  vault: '<rect x="3" y="4" width="18" height="16" rx="2.5"/><circle cx="12" cy="12" r="3.5"/><path d="M12 8.5V7M12 17v-1.5M15.5 12H17M7 12h1.5"/>',
  wand: '<path d="M4 20L15 9"/><path d="M14 4l1 2 2 1-2 1-1 2-1-2-2-1 2-1zM19 11l.7 1.3L21 13l-1.3.7L19 15l-.7-1.3L17 13l1.3-.7z"/>',
  radar: '<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z"/><path d="M12 8v4l3 2"/>',
  folder: '<path d="M3 7a2 2 0 012-2h4l2 2h8a2 2 0 012 2v8a2 2 0 01-2 2H5a2 2 0 01-2-2z"/>',
  note: '<path d="M6 3h9l4 4v14H6z"/><path d="M15 3v4h4M9 12h7M9 16h7"/>',
  gear: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 00.3 1.8l.1.1a2 2 0 11-2.8 2.8l-.1-.1a1.7 1.7 0 00-1.8-.3 1.7 1.7 0 00-1 1.5V21a2 2 0 11-4 0v-.1a1.7 1.7 0 00-1.1-1.5 1.7 1.7 0 00-1.8.3l-.1.1a2 2 0 11-2.8-2.8l.1-.1a1.7 1.7 0 00.3-1.8 1.7 1.7 0 00-1.5-1H3a2 2 0 110-4h.1a1.7 1.7 0 001.5-1.1 1.7 1.7 0 00-.3-1.8l-.1-.1a2 2 0 112.8-2.8l.1.1a1.7 1.7 0 001.8.3H9a1.7 1.7 0 001-1.5V3a2 2 0 114 0v.1a1.7 1.7 0 001 1.5 1.7 1.7 0 001.8-.3l.1-.1a2 2 0 112.8 2.8l-.1.1a1.7 1.7 0 00-.3 1.8V9a1.7 1.7 0 001.5 1H21a2 2 0 110 4h-.1a1.7 1.7 0 00-1.5 1z"/>',
  logout: '<path d="M15 4h3a2 2 0 012 2v12a2 2 0 01-2 2h-3"/><path d="M10 17l-5-5 5-5M5 12h11"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  eye: '<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeOff: '<path d="M3 3l18 18"/><path d="M10.6 5.1A10 10 0 0112 5c6.4 0 10 7 10 7a17 17 0 01-3.2 4M6.6 6.6C3.8 8.4 2 12 2 12s3.6 7 10 7a9.6 9.6 0 005.4-1.6"/><path d="M9.9 9.9a3 3 0 004.2 4.2"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 012-2h8"/>',
  refresh: '<path d="M20 11a8 8 0 00-14.8-3.5M4 4v4h4"/><path d="M4 13a8 8 0 0014.8 3.5M20 20v-4h-4"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M14 6l4 4"/>',
  trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
  star: '<path d="M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8L3.5 9.7l5.9-.9z"/>',
  link: '<path d="M10 14a4 4 0 005.7 0l3-3a4 4 0 00-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 00-5.7 0l-3 3a4 4 0 005.7 5.7l1-1"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  alert: '<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18v.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.01"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  repeat: '<path d="M17 2l3 3-3 3"/><path d="M4 11V9a4 4 0 014-4h12M7 22l-3-3 3-3"/><path d="M20 13v2a4 4 0 01-4 4H4"/>',
  bug: '<path d="M12 21a6 6 0 006-6V11a6 6 0 00-12 0v4a6 6 0 006 6zM12 11v10M4 13h2M18 13h2M5 7l2 2M19 7l-2 2M9 4l1.5 2M15 4l-1.5 2"/>',
  device: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/>',
  download: '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
  upload: '<path d="M12 20V9M7 14l5-5 5 5M5 4h14"/>',
  menu: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  more: '<circle cx="5" cy="12" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="19" cy="12" r="1.6"/>',
  chevron: '<path d="M9 6l6 6-6 6"/>',
  back: '<path d="M15 6l-6 6 6 6"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  moon: '<path d="M20 14.5A8 8 0 019.5 4 8 8 0 1020 14.5z"/>',
  key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M15 8l2 2"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0113 0M16 4.5a3.5 3.5 0 010 7M18 14a6 6 0 013.5 6"/>',
  bank: '<path d="M3 10l9-6 9 6M5 10v8M9.5 10v8M14.5 10v8M19 10v8M3 20h18"/>',
  mail: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3.5 6.5L12 13l8.5-6.5"/>',
  briefcase: '<rect x="3" y="7" width="18" height="13" rx="2"/><path d="M9 7V5a2 2 0 012-2h2a2 2 0 012 2v2M3 13h18"/>',
  cap: '<path d="M2 9l10-5 10 5-10 5z"/><path d="M6 11v5c3 2.5 9 2.5 12 0v-5M22 9v6"/>',
  id: '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2.2"/><path d="M5.8 16a3.4 3.4 0 016.4 0M14 10h4M14 14h3"/>',
  cart: '<path d="M3 4h2l2.4 11h10.2L20 8H6.2"/><circle cx="9" cy="19" r="1.4"/><circle cx="17" cy="19" r="1.4"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3z"/>',
  tag: '<path d="M3 12V4h8l10 10-8 8z"/><circle cx="7.5" cy="8.5" r="1.3"/>',
  wifi: '<path d="M2 9a15 15 0 0120 0M5.5 12.5a10 10 0 0113 0M9 16a5 5 0 016 0"/><circle cx="12" cy="19" r="1"/>',
  fingerprint: '<path d="M6.5 18A9 9 0 016 9a6 6 0 0112 0v2M12 12v3a7 7 0 01-2.5 5.5M9 9.5a3 3 0 016 0v2.5a11 11 0 01-1 4.5M18 14.5c-.2 1.7-.6 3.2-1.3 4.5"/>',
  activity: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
};

export function icon(name, size = 20) {
  const span = document.createElement('span');
  span.className = 'ic';
  span.setAttribute('aria-hidden', 'true');
  // Safe: markup comes only from the constant table above.
  span.innerHTML = `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${P[name] || P.info}</svg>`;
  return span;
}

export function logo(size = 44) {
  const span = document.createElement('span');
  span.className = 'logo';
  span.innerHTML = `<svg viewBox="0 0 64 64" width="${size}" height="${size}"><defs><linearGradient id="lg${size}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#4da3ff"/><stop offset="1" stop-color="#1f4fff"/></linearGradient></defs><path d="M32 4l24 9v17c0 14-10.2 25.6-24 30C18.2 55.6 8 44 8 30V13z" fill="url(#lg${size})"/><path d="M32 11l18 6.8V30c0 10.6-7.4 19.6-18 23-10.6-3.4-18-12.4-18-23V17.8z" fill="#0b1638" opacity=".9"/><circle cx="32" cy="28" r="6" fill="#4da3ff"/><path d="M29.5 32h5l1.5 12h-8z" fill="#4da3ff"/></svg>`;
  return span;
}

// ---------- toasts ----------
let toastHost;
export function toast(msg, kind = 'info', ms = 2600) {
  if (!toastHost) { toastHost = h('div.toasts', { role: 'status', 'aria-live': 'polite' }); document.body.append(toastHost); }
  const t = h('div.toast.' + kind, {}, icon(kind === 'error' ? 'alert' : kind === 'ok' ? 'check' : 'info', 18), h('span', {}, msg));
  toastHost.append(t);
  requestAnimationFrame(() => t.classList.add('in'));
  setTimeout(() => { t.classList.remove('in'); setTimeout(() => t.remove(), 300); }, ms);
}

// ---------- modals ----------
const stack = [];
export function modal({ title, body, actions = [], wide = false, onClose, dismissable = true }) {
  const box = h('div.modal' + (wide ? '.wide' : ''), { role: 'dialog', 'aria-modal': 'true', 'aria-label': title || 'Dialog' });
  const close = () => {
    const i = stack.indexOf(api);
    if (i >= 0) stack.splice(i, 1);
    wrap.classList.remove('in');
    setTimeout(() => wrap.remove(), 200);
    if (onClose) onClose();
  };
  const head = h('div.modal-head', {}, h('h2', {}, title || ''), dismissable ? h('button.icon-btn', { type: 'button', 'aria-label': 'Close', onclick: close }, icon('x')) : null);
  const foot = actions.length ? h('div.modal-foot', {}, actions.map((a) => h('button.btn' + (a.kind ? '.' + a.kind : ''), {
    type: 'button', onclick: async (e) => {
      if (a.onClick) {
        const btn = e.currentTarget; btn.disabled = true;
        try { const r = await a.onClick(api); if (r !== false) close(); } finally { btn.disabled = false; }
      } else close();
    },
  }, a.label))) : null;
  box.append(head, h('div.modal-body', {}, body), foot || '');
  const wrap = h('div.modal-wrap', { onmousedown: (e) => { if (dismissable && e.target === wrap) close(); } }, box);
  document.body.append(wrap);
  requestAnimationFrame(() => wrap.classList.add('in'));
  const api = { close, el: box, wrap };
  stack.push(api);
  const first = box.querySelector('input, select, textarea');
  if (first) setTimeout(() => first.focus(), 50);
  return api;
}

export function closeAllModals() { while (stack.length) stack[stack.length - 1].close(); }
export function topModal() { return stack[stack.length - 1]; }

export function confirmBox(title, text, { ok = 'Confirm', danger = false } = {}) {
  return new Promise((resolve) => {
    let done = false;
    modal({
      title, body: h('p.muted', {}, text),
      actions: [{ label: 'Cancel', kind: 'ghost' }, { label: ok, kind: danger ? 'danger' : 'primary', onClick: () => { done = true; resolve(true); } }],
      onClose: () => { if (!done) resolve(false); },
    });
  });
}

export function field(label, input, hint) {
  return h('label.field', {}, h('span.label', {}, label), input, hint ? h('span.hint', {}, hint) : null);
}

/** Password input with show/hide toggle. Hidden by default. */
export function secretInput(props = {}) {
  const input = h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', autocapitalize: 'off', ...props });
  const btn = h('button.icon-btn.inset', { type: 'button', 'aria-label': 'Show password', onclick: () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    btn.replaceChildren(icon(show ? 'eyeOff' : 'eye'));
  } }, icon('eye'));
  const wrap = h('div.secret', {}, input, btn);
  wrap.input = input;
  return wrap;
}

export function fmtDate(t) {
  if (!t) return '—';
  return new Date(t).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}
export function fmtDateTime(t) {
  if (!t) return '—';
  return new Date(t).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
export function ago(t, now = Date.now()) {
  if (!t) return 'never';
  const s = Math.round((now - t) / 1000);
  if (s < 60) return 'just now';
  const m = Math.round(s / 60); if (m < 60) return m + ' min ago';
  const hr = Math.round(m / 60); if (hr < 24) return hr + ' h ago';
  const d = Math.round(hr / 24); if (d < 31) return d + ' day' + (d === 1 ? '' : 's') + ' ago';
  const mo = Math.round(d / 30.4); if (mo < 12) return mo + ' month' + (mo === 1 ? '' : 's') + ' ago';
  const y = Math.round(d / 365); return y + ' year' + (y === 1 ? '' : 's') + ' ago';
}

export function strengthBar(score) {
  const el = h('div.meter', { 'data-score': String(score) });
  for (let i = 0; i < 4; i++) el.append(h('span'));
  return el;
}

export function scoreRing(score, size = 140) {
  const r = 52, c = 2 * Math.PI * r;
  const color = score >= 80 ? 'var(--ok)' : score >= 55 ? 'var(--warn)' : 'var(--bad)';
  const el = h('div.ring', { style: { width: size + 'px', height: size + 'px' } });
  // Numeric values only; no user data in this markup.
  el.innerHTML = `<svg viewBox="0 0 120 120" width="${size}" height="${size}"><circle cx="60" cy="60" r="${r}" class="ring-bg"/><circle cx="60" cy="60" r="${r}" class="ring-fg"/></svg>`;
  const fg = el.querySelector('.ring-fg');
  // CSSOM (not inline style markup) so a strict Content-Security-Policy still allows it.
  Object.assign(fg.style, { stroke: color, strokeDasharray: String(c), strokeDashoffset: String(c) });
  requestAnimationFrame(() => requestAnimationFrame(() => { fg.style.strokeDashoffset = String(c * (1 - Math.max(0, Math.min(100, Number(score) || 0)) / 100)); }));
  el.append(h('div.ring-label', {}, h('strong', {}, String(Math.round(score))), h('span', {}, 'Security score')));
  return el;
}
