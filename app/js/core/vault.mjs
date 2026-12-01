// The encrypted vault. Holds the decrypted working set in memory only while unlocked.
import * as C from './crypto.mjs';

export const FORMAT = 'guypro-vault';
export const VERSION = 1;
export const MIN_MASTER_LENGTH = 10;

export class VaultError extends Error {
  constructor(code, message, extra = {}) { super(message); this.code = code; Object.assign(this, extra); }
}

export const DEFAULT_CATEGORIES = Object.freeze([
  { id: 'social', name: 'Social Media', icon: 'users' },
  { id: 'banking', name: 'Banking & Finance', icon: 'bank' },
  { id: 'email', name: 'Email Accounts', icon: 'mail' },
  { id: 'business', name: 'Business Accounts', icon: 'briefcase' },
  { id: 'education', name: 'Education', icon: 'cap' },
  { id: 'work', name: 'Work & Professional', icon: 'id' },
  { id: 'shopping', name: 'Shopping', icon: 'cart' },
  { id: 'hosting', name: 'Hosting & Domains', icon: 'globe' },
  { id: 'licenses', name: 'Software Licenses', icon: 'key' },
  { id: 'other', name: 'Other', icon: 'folder' },
]);

export const DEFAULT_SETTINGS = Object.freeze({
  autoLockMin: 5,
  clipboardSec: 30,
  lockOnHide: false,
  hideFromScreenshots: true,
  generator: { mode: 'password', length: 20, upper: true, lower: true, digits: true, symbols: true, noAmbiguous: true, words: 5, separator: '-', capitalize: true, addNumber: true },
});

// Unlock throttling: free attempts, then an exponential wait (capped).
export const FREE_ATTEMPTS = 5;
export function lockoutMs(consecutiveFails) {
  if (consecutiveFails < FREE_ATTEMPTS) return 0;
  return Math.min(30_000 * 2 ** (consecutiveFails - FREE_ATTEMPTS), 15 * 60_000);
}

const aadDek = (vid, slot) => `guypro:v${VERSION}:${vid}:dek:${slot}`;
const aadRec = (vid, key) => `guypro:v${VERSION}:${vid}:rec:${key}`;

export function newId() {
  return [...C.randomBytes(16)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export class Vault {
  constructor(store, opts = {}) {
    this.store = store;
    this.now = opts.now || (() => Date.now());
    this.kdf = opts.kdf || C.KDF_DEFAULT;
    this.device = opts.device || 'This device';
    this._key = null; // non-extractable CryptoKey (DEK)
    this.meta = null;
    this.items = new Map();
    this.docs = {};
    this.session = null;
  }

  get unlocked() { return !!this._key; }

  async exists() { return !!(await this.store.get('meta', 'vault')); }

  async loadMeta() {
    const m = await this.store.get('meta', 'vault');
    if (m && (m.format !== FORMAT || m.version !== VERSION)) throw new VaultError('format', 'This vault was made by a newer version of GUY PRO');
    this.meta = m || null;
    return this.meta;
  }

  /** Lockout state, readable before unlocking. */
  async lockState() {
    const m = await this.loadMeta();
    if (!m) return { until: 0, fails: 0, recent: [] };
    return { until: m.lockUntil || 0, fails: m.consecutiveFails || 0, recent: m.failed || [] };
  }

  static checkMasterPassword(pw) {
    if (typeof pw !== 'string' || [...pw].length < MIN_MASTER_LENGTH) {
      throw new VaultError('weak', `Use at least ${MIN_MASTER_LENGTH} characters for your master password`);
    }
  }

  async _wrapWithMaster(dekRaw, password, vid) {
    const salt = C.randomBytes(C.SALT_BYTES);
    const kek = await C.deriveMasterKey(password, salt, this.kdf);
    return { kdf: { ...this.kdf, salt: C.toB64(salt) }, box: await C.seal(kek, dekRaw, aadDek(vid, 'master')) };
  }

  async _wrapWithRecovery(dekRaw, vid) {
    const rk = C.randomBytes(C.RECOVERY_BYTES);
    const salt = C.randomBytes(C.SALT_BYTES);
    const kek = await C.deriveRecoveryKey(rk, salt);
    const slot = { salt: C.toB64(salt), box: await C.seal(kek, dekRaw, aadDek(vid, 'recovery')) };
    const text = C.encodeRecoveryKey(rk);
    C.wipe(rk);
    return { slot, text };
  }

  /** First-run registration. Returns the recovery key, which is shown once and never stored. */
  async create(password) {
    if (await this.exists()) throw new VaultError('exists', 'A vault already exists on this device');
    Vault.checkMasterPassword(password);
    const vid = newId();
    const dek = C.randomBytes(C.KEY_BYTES);
    try {
      const master = await this._wrapWithMaster(dek, password, vid);
      const recovery = await this._wrapWithRecovery(dek, vid);
      const t = this.now();
      this.meta = {
        format: FORMAT, version: VERSION, vaultId: vid, created: t,
        master, recovery: recovery.slot, recoveryCreated: t,
        consecutiveFails: 0, lockUntil: 0, failed: [], masterChanged: t,
      };
      await this.store.put('meta', 'vault', this.meta);
      this._key = await C.importAesKey(dek, { keepRaw: true });
      this.items = new Map();
      this.docs = { settings: structuredClone(DEFAULT_SETTINGS), categories: [], events: [], sessions: [], info: { breachChecked: 0 } };
      for (const name of Object.keys(this.docs)) await this._writeDoc(name);
      await this._startSession();
      await this.logEvent('vault.created');
      return recovery.text;
    } finally {
      C.wipe(dek);
    }
  }

  async _recordFailure() {
    const m = this.meta;
    m.consecutiveFails = (m.consecutiveFails || 0) + 1;
    m.failed = [...(m.failed || []), { t: this.now() }].slice(-50);
    const wait = lockoutMs(m.consecutiveFails);
    m.lockUntil = wait ? this.now() + wait : 0;
    await this.store.put('meta', 'vault', m);
    return m;
  }

  async _checkThrottle() {
    const m = this.meta;
    if (m.lockUntil && this.now() < m.lockUntil) {
      throw new VaultError('throttled', 'Too many wrong attempts. Wait before trying again.', { until: m.lockUntil });
    }
  }

  /** Decrypts the DEK with the master password. Returns raw bytes (caller wipes) or throws. */
  async _openDekWithMaster(password) {
    const m = this.meta;
    C.checkKdfParams(m.master.kdf);
    const kek = await C.deriveMasterKey(password, C.fromB64(m.master.kdf.salt), m.master.kdf);
    try {
      return await C.open(kek, m.master.box, aadDek(m.vaultId, 'master'));
    } catch {
      return null;
    }
  }

  async unlock(password) {
    if (!(await this.loadMeta())) throw new VaultError('missing', 'No vault on this device');
    await this._checkThrottle();
    const dek = await this._openDekWithMaster(password);
    if (!dek) {
      const m = await this._recordFailure();
      throw new VaultError('wrong', 'Wrong master password', { fails: m.consecutiveFails, until: m.lockUntil });
    }
    const failsBefore = this.meta.failed.filter((f) => f.t > (this.meta.lastUnlock || 0)).length;
    try {
      await this._load(dek);
    } finally {
      C.wipe(dek);
    }
    this.meta.consecutiveFails = 0;
    this.meta.lockUntil = 0;
    this.meta.lastUnlock = this.now();
    await this.store.put('meta', 'vault', this.meta);
    await this._startSession();
    await this.logEvent('unlock', failsBefore ? `${failsBefore} failed attempt(s) before this unlock` : '');
    return { failedSinceLast: failsBefore };
  }

  /** Re-authentication for sensitive actions (export, delete). Counts toward throttling. */
  async verifyMaster(password) {
    await this.loadMeta();
    await this._checkThrottle();
    const dek = await this._openDekWithMaster(password);
    if (!dek) { await this._recordFailure(); return false; }
    C.wipe(dek);
    return true;
  }

  async _load(dekRaw) {
    const key = await C.importAesKey(dekRaw, { keepRaw: true });
    const vid = this.meta.vaultId;
    const items = new Map();
    const docs = {};
    for (const [k, box] of await this.store.all('records')) {
      const obj = await C.openJson(key, box, aadRec(vid, k)); // throws on tampering
      if (k.startsWith('item:')) items.set(obj.id, obj);
      else if (k.startsWith('doc:')) docs[k.slice(4)] = obj;
    }
    docs.settings = { ...structuredClone(DEFAULT_SETTINGS), ...(docs.settings || {}) };
    docs.settings.generator = { ...DEFAULT_SETTINGS.generator, ...(docs.settings.generator || {}) };
    docs.categories ||= []; docs.events ||= []; docs.sessions ||= []; docs.info ||= { breachChecked: 0 };
    this._key = key; this.items = items; this.docs = docs;
  }

  lock() {
    if (this.session && this._key) {
      const s = this.docs.sessions.find((x) => x.id === this.session);
      if (s) { s.ended = this.now(); this._writeDoc('sessions').catch(() => {}); }
    }
    this._key = null;
    this.items = new Map();
    this.docs = {};
    this.session = null;
  }

  _need() { if (!this._key) throw new VaultError('locked', 'The vault is locked'); }

  async _writeRecord(k, obj) {
    this._need();
    await this.store.put('records', k, await C.sealJson(this._key, obj, aadRec(this.meta.vaultId, k)));
  }
  async _writeDoc(name) { await this._writeRecord('doc:' + name, this.docs[name]); }

  // ---------- items ----------
  list() { this._need(); return [...this.items.values()]; }
  get(id) { this._need(); return this.items.get(id); }

  async saveItem(input) {
    this._need();
    const t = this.now();
    const prev = input.id ? this.items.get(input.id) : null;
    const item = { ...(prev || {}), ...input };
    if (!item.id) item.id = newId();
    if (!item.type) item.type = 'login';
    if (!item.title || !String(item.title).trim()) throw new VaultError('invalid', 'Give it a name');
    item.title = String(item.title).trim().slice(0, 200);
    item.created = prev ? prev.created : (input.created || t);
    item.modified = t;
    if (item.type === 'login') {
      item.password = item.password || '';
      if (!prev) item.passwordChanged = input.passwordChanged || t;
      else if (prev.password !== item.password) {
        item.passwordChanged = t;
        item.history = [{ password: prev.password, until: t }, ...(prev.history || [])].slice(0, 10);
        delete item.breach; // must be re-checked
      }
    }
    this.items.set(item.id, item);
    await this._writeRecord('item:' + item.id, item);
    await this.logEvent(prev ? 'item.updated' : 'item.created', item.title);
    return item;
  }

  async touch(id) {
    const it = this.items.get(id);
    if (!it) return;
    it.lastUsed = this.now();
    await this._writeRecord('item:' + id, it);
  }

  async setBreach(id, count) {
    const it = this.items.get(id);
    if (!it) return;
    it.breach = { count, checked: this.now(), pw: it.passwordChanged };
    await this._writeRecord('item:' + id, it);
  }

  async deleteItem(id) {
    this._need();
    const it = this.items.get(id);
    this.items.delete(id);
    await this.store.delete('records', 'item:' + id);
    await this.logEvent('item.deleted', it ? it.title : '');
  }

  // ---------- docs ----------
  get settings() { this._need(); return this.docs.settings; }
  async updateSettings(patch) {
    this._need();
    this.docs.settings = { ...this.docs.settings, ...patch };
    await this._writeDoc('settings');
    await this.logEvent('settings.changed', Object.keys(patch).join(', '));
  }
  get info() { this._need(); return this.docs.info; }
  async updateInfo(patch) { this.docs.info = { ...this.docs.info, ...patch }; await this._writeDoc('info'); }

  categories() { this._need(); return [...DEFAULT_CATEGORIES, ...this.docs.categories.map((c) => ({ ...c, custom: true }))]; }
  async addCategory(name) {
    this._need();
    name = String(name || '').trim().slice(0, 60);
    if (!name) throw new VaultError('invalid', 'Give the category a name');
    if (this.categories().some((c) => c.name.toLowerCase() === name.toLowerCase())) throw new VaultError('invalid', 'That category already exists');
    const c = { id: 'c_' + newId().slice(0, 12), name, icon: 'tag' };
    this.docs.categories.push(c);
    await this._writeDoc('categories');
    return c;
  }
  async renameCategory(id, name) {
    const c = this.docs.categories.find((x) => x.id === id);
    if (!c) throw new VaultError('invalid', 'Only your own categories can be renamed');
    c.name = String(name).trim().slice(0, 60) || c.name;
    await this._writeDoc('categories');
  }
  async removeCategory(id) {
    const c = this.docs.categories.find((x) => x.id === id);
    if (!c) throw new VaultError('invalid', 'Built-in categories cannot be removed');
    this.docs.categories = this.docs.categories.filter((x) => x.id !== id);
    await this._writeDoc('categories');
    for (const it of this.items.values()) if (it.category === id) await this.saveItem({ ...it, category: 'other' });
  }

  // ---------- audit log & sessions (never contain secrets) ----------
  async logEvent(type, detail = '') {
    if (!this._key) return;
    this.docs.events = [{ t: this.now(), type, detail: String(detail).slice(0, 120) }, ...this.docs.events].slice(0, 300);
    await this._writeDoc('events');
  }

  async _startSession() {
    const id = newId().slice(0, 16);
    this.session = id;
    const t = this.now();
    this.docs.sessions = [{ id, device: this.device, started: t, lastSeen: t }, ...this.docs.sessions].slice(0, 50);
    for (const s of this.docs.sessions) if (s.id !== id && !s.ended) s.ended = s.lastSeen; // app was closed without locking
    await this._writeDoc('sessions');
  }

  async heartbeat() {
    if (!this._key) return;
    const s = this.docs.sessions.find((x) => x.id === this.session);
    if (s) { s.lastSeen = this.now(); await this._writeDoc('sessions'); }
  }

  // ---------- master password & recovery ----------
  async changeMaster(current, next) {
    this._need();
    Vault.checkMasterPassword(next);
    if (current === next) throw new VaultError('invalid', 'The new master password must be different');
    await this._checkThrottle();
    const dek = await this._openDekWithMaster(current);
    if (!dek) { await this._recordFailure(); throw new VaultError('wrong', 'Current master password is wrong'); }
    try {
      // Same vault key, re-wrapped under a key derived from the new password with a fresh salt.
      this.meta.master = await this._wrapWithMaster(dek, next, this.meta.vaultId);
      this.meta.masterChanged = this.now();
      await this.store.put('meta', 'vault', this.meta);
    } finally { C.wipe(dek); }
    await this.logEvent('master.changed');
  }

  /** Creates a new recovery key (the old one stops working). */
  async rotateRecoveryKey(password) {
    this._need();
    const dek = await this._openDekWithMaster(password);
    if (!dek) { await this._recordFailure(); throw new VaultError('wrong', 'Master password is wrong'); }
    try {
      const r = await this._wrapWithRecovery(dek, this.meta.vaultId);
      this.meta.recovery = r.slot;
      this.meta.recoveryCreated = this.now();
      await this.store.put('meta', 'vault', this.meta);
      await this.logEvent('recovery.rotated');
      return r.text;
    } finally { C.wipe(dek); }
  }

  /** Forgotten master password: the recovery key opens the vault and sets a new password. Returns a NEW recovery key. */
  async recover(recoveryText, newPassword) {
    if (!(await this.loadMeta())) throw new VaultError('missing', 'No vault on this device');
    await this._checkThrottle();
    Vault.checkMasterPassword(newPassword);
    let rk;
    try { rk = C.decodeRecoveryKey(recoveryText); } catch (e) { throw new VaultError('invalid', e.message); }
    const m = this.meta;
    const kek = await C.deriveRecoveryKey(rk, C.fromB64(m.recovery.salt));
    C.wipe(rk);
    let dek;
    try { dek = await C.open(kek, m.recovery.box, aadDek(m.vaultId, 'recovery')); } catch {
      await this._recordFailure();
      throw new VaultError('wrong', 'That recovery key does not match this vault');
    }
    try {
      m.master = await this._wrapWithMaster(dek, newPassword, m.vaultId);
      const r = await this._wrapWithRecovery(dek, m.vaultId);
      m.recovery = r.slot; m.recoveryCreated = this.now(); m.masterChanged = this.now();
      m.consecutiveFails = 0; m.lockUntil = 0; m.lastUnlock = this.now();
      await this.store.put('meta', 'vault', m);
      await this._load(dek);
      await this._startSession();
      await this.logEvent('master.recovered');
      return r.text;
    } finally { C.wipe(dek); }
  }

  // ---------- backup ----------
  /** Encrypted backup file contents (JSON text). The backup has its own Argon2id salt. */
  async exportBackup(backupPassword) {
    this._need();
    Vault.checkMasterPassword(backupPassword);
    const salt = C.randomBytes(C.SALT_BYTES);
    const key = await C.deriveMasterKey(backupPassword, salt, this.kdf);
    const payload = { items: this.list(), categories: this.docs.categories, exported: this.now() };
    const box = await C.sealJson(key, payload, 'guypro:backup:v1');
    await this.logEvent('backup.exported');
    return JSON.stringify({ format: 'guypro-backup', version: 1, created: this.now(), kdf: { ...this.kdf, salt: C.toB64(salt) }, box }, null, 1);
  }

  static async readBackup(text, password) {
    let f;
    try { f = JSON.parse(text); } catch { throw new VaultError('invalid', 'This is not a GUY PRO backup file'); }
    if (f.format !== 'guypro-backup' || f.version !== 1) throw new VaultError('invalid', 'This is not a GUY PRO backup file');
    C.checkKdfParams(f.kdf);
    const key = await C.deriveMasterKey(password, C.fromB64(f.kdf.salt), f.kdf);
    try { return await C.openJson(key, f.box, 'guypro:backup:v1'); } catch {
      throw new VaultError('wrong', 'Wrong backup password, or the file was changed');
    }
  }

  /** Adds items from an import or backup. mode 'merge' skips exact duplicates. */
  async importItems(list, categories = []) {
    this._need();
    const catMap = {};
    for (const c of categories) {
      const existing = this.categories().find((x) => x.name.toLowerCase() === String(c.name).toLowerCase());
      catMap[c.id] = existing ? existing.id : (await this.addCategory(c.name)).id;
    }
    const sig = (i) => [i.type, i.title, i.url, i.username, i.password, i.notes].join('\u0000');
    const have = new Set(this.list().map(sig));
    let added = 0, skipped = 0;
    const t = this.now();
    const entries = [];
    for (const raw of list) {
      const it = { ...raw };
      delete it.id;
      if (it.category && catMap[it.category]) it.category = catMap[it.category];
      if (!this.categories().some((c) => c.id === it.category)) it.category = it.category && guessCategoryId(this.categories(), it.category) || 'other';
      if (!it.title) it.title = it.url || it.username || 'Imported item';
      if (have.has(sig(it))) { skipped++; continue; }
      it.id = newId(); it.type ||= 'login';
      it.created ||= t; it.modified = t; it.passwordChanged ||= it.created;
      this.items.set(it.id, it);
      have.add(sig(it));
      entries.push(['item:' + it.id, await C.sealJson(this._key, it, aadRec(this.meta.vaultId, 'item:' + it.id))]);
      added++;
    }
    await this.store.putMany('records', entries);
    await this.logEvent('items.imported', `${added} added, ${skipped} duplicates skipped`);
    return { added, skipped };
  }

  /** Wipes the vault from this device after re-checking the master password. */
  async destroy(password) {
    if (!(await this.verifyMaster(password))) throw new VaultError('wrong', 'Master password is wrong');
    await this.store.clear();
    this.lock();
    this.meta = null;
  }
}

function guessCategoryId(cats, name) {
  const n = String(name).toLowerCase();
  const hit = cats.find((c) => c.name.toLowerCase() === n || c.id === n);
  return hit ? hit.id : null;
}
