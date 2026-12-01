// Import from CSV exports of common password managers and browsers, and Bitwarden's unencrypted JSON.
// Parsing happens in memory; nothing is written to disk in plaintext.

/** RFC 4180 CSV parser (quoted fields, escaped quotes, CRLF, newlines inside quotes). */
export function parseCsv(text) {
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  const rows = [];
  let row = [], field = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; } else q = false;
      } else field += c;
    } else if (c === '"' && field === '') q = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); field = '';
      if (row.length > 1 || row[0] !== '') rows.push(row);
      row = [];
    } else field += c;
  }
  if (field !== '' || row.length) { row.push(field); if (row.length > 1 || row[0] !== '') rows.push(row); }
  return rows;
}

export function toCsv(rows) {
  const esc = (v) => {
    let s = v == null ? '' : String(v);
    // Neutralise spreadsheet formula injection when the file is opened in Excel.
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  return rows.map((r) => r.map(esc).join(',')).join('\r\n') + '\r\n';
}

// Header aliases (lower-case) for each field.
const ALIASES = {
  title: ['name', 'title', 'account', 'item name', 'entry', 'site name'],
  url: ['url', 'login_uri', 'website', 'web site', 'login url', 'uri', 'urls', 'origin_url', 'hostname'],
  username: ['username', 'login_username', 'login name', 'user name', 'login', 'email', 'user', 'username2'],
  password: ['password', 'login_password', 'pass'],
  notes: ['notes', 'note', 'extra', 'comments', 'comment', 'description'],
  category: ['folder', 'grouping', 'category', 'group', 'collections', 'tags', 'type_category'],
  totp: ['totp', 'login_totp', 'otpsecret', 'otpauth', 'one-time password'],
  type: ['type'],
};

export function detectFormat(header) {
  const h = header.map((x) => x.trim().toLowerCase());
  if (h.includes('login_uri') && h.includes('login_password')) return 'Bitwarden';
  if (h.includes('httprealm') && h.includes('formactionorigin')) return 'Firefox';
  if (h.includes('grouping') && h.includes('extra')) return 'LastPass';
  if (h.includes('login name') && h.includes('web site')) return 'KeePass';
  if (h.includes('otpsecret') && h.includes('username2')) return 'Dashlane';
  if (h[0] === 'title' && h.includes('url') && h.includes('otpauth')) return '1Password';
  if (h.join(',') === 'name,url,username,password,note' || h.join(',') === 'name,url,username,password') return 'Chrome / Edge';
  if (h.includes('guypro_category')) return 'GUY PRO';
  return 'CSV';
}

function hostOf(url) {
  try { return new URL(/^[a-z]+:\/\//i.test(url) ? url : 'https://' + url).hostname.replace(/^www\./, ''); } catch { return ''; }
}

export function importCsv(text) {
  const rows = parseCsv(text);
  if (rows.length < 2) throw new Error('The file has no rows to import');
  const header = rows[0].map((x) => x.trim().toLowerCase());
  const format = detectFormat(rows[0]);
  const col = {};
  for (const [field, names] of Object.entries(ALIASES)) {
    const idx = names.map((n) => header.indexOf(n)).find((i) => i >= 0);
    if (idx !== undefined) col[field] = idx;
  }
  if (header.includes('guypro_category')) col.category = header.indexOf('guypro_category');
  if (col.password === undefined && col.notes === undefined) throw new Error('Could not find a password column in this file');
  const items = [];
  for (const r of rows.slice(1)) {
    const v = (f) => (col[f] !== undefined ? (r[col[f]] || '').trim() : '');
    const un = (x) => (format === 'GUY PRO' && /^'[=+\-@\t\r]/.test(x) ? x.slice(1) : x);
    const url = un(v('url')), username = un(v('username')), password = un(r[col.password] ?? '');
    let notes = un(v('notes'));
    const typeVal = v('type').toLowerCase();
    const isNote = (format === 'Bitwarden' && typeVal === 'note') || (format === 'LastPass' && url === 'http://sn') || typeVal === 'note';
    if (v('totp')) notes = (notes ? notes + '\n' : '') + 'One-time code secret: ' + v('totp');
    const title = un(v('title')) || hostOf(url) || username;
    if (!title && !password && !notes) continue;
    if (isNote) items.push({ type: 'note', title: title || 'Imported note', noteType: 'general', notes, category: v('category') });
    else items.push({ type: 'login', title: title || 'Imported login', url: url === 'http://sn' ? '' : url, username, password, notes, category: v('category') });
  }
  return { format, items };
}

export function importBitwardenJson(text) {
  const j = JSON.parse(text);
  if (j.encrypted) throw new Error('This Bitwarden file is encrypted. Export it as unencrypted JSON or CSV to import it.');
  if (!Array.isArray(j.items)) throw new Error('This is not a Bitwarden JSON export');
  const folders = Object.fromEntries((j.folders || []).map((f) => [f.id, f.name]));
  const items = [];
  for (const it of j.items) {
    const category = folders[it.folderId] || '';
    if (it.type === 1 && it.login) {
      let notes = it.notes || '';
      if (it.login.totp) notes = (notes ? notes + '\n' : '') + 'One-time code secret: ' + it.login.totp;
      items.push({ type: 'login', title: it.name, url: (it.login.uris && it.login.uris[0] && it.login.uris[0].uri) || '', username: it.login.username || '', password: it.login.password || '', notes, category });
    } else if (it.type === 2) {
      items.push({ type: 'note', noteType: 'general', title: it.name, notes: it.notes || '', category });
    }
  }
  return { format: 'Bitwarden JSON', items };
}

export function importAny(text, filename = '') {
  const t = text.trim();
  if (/\.json$/i.test(filename) || t.startsWith('{')) {
    const j = JSON.parse(t);
    if (j.format === 'guypro-backup') return { format: 'GUY PRO backup', backup: true };
    return importBitwardenJson(t);
  }
  return importCsv(text);
}

export function exportCsvRows(items, categories) {
  const name = Object.fromEntries(categories.map((c) => [c.id, c.name]));
  const rows = [['type', 'name', 'url', 'username', 'password', 'notes', 'guypro_category', 'created', 'modified']];
  for (const i of items) {
    rows.push([i.type, i.title, i.url || '', i.username || '', i.password || '', noteText(i), name[i.category] || '', new Date(i.created).toISOString(), new Date(i.modified).toISOString()]);
  }
  return rows;
}

function noteText(i) {
  if (i.type !== 'note' || !i.fields) return i.notes || '';
  const extra = Object.entries(i.fields).filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`).join('\n');
  return [extra, i.notes].filter(Boolean).join('\n');
}
