// Storage layer. Only ciphertext and non-secret metadata ever reach it.
// Two stores: "meta" (the vault header: KDF salt/params, wrapped keys, failed-unlock counters)
// and "records" (one AES-GCM box per item / document).

export class MemoryStore {
  constructor() { this.data = { meta: new Map(), records: new Map() }; }
  async get(store, key) { const v = this.data[store].get(key); return v === undefined ? undefined : structuredClone(v); }
  async put(store, key, value) { this.data[store].set(key, structuredClone(value)); }
  async delete(store, key) { this.data[store].delete(key); }
  async keys(store) { return [...this.data[store].keys()]; }
  async all(store) { return [...this.data[store].entries()].map(([k, v]) => [k, structuredClone(v)]); }
  /** Atomically writes many records (used for re-encryption). */
  async putMany(store, entries) { for (const [k, v] of entries) this.data[store].set(k, structuredClone(v)); }
  async clear() { this.data.meta.clear(); this.data.records.clear(); }
  /** Raw dump, used by tests to prove nothing readable is stored. */
  dump() { return JSON.stringify({ meta: [...this.data.meta], records: [...this.data.records] }); }
}

export class IdbStore {
  constructor(name = 'guypro-vault') { this.name = name; this.dbp = null; }
  db() {
    if (!this.dbp) {
      this.dbp = new Promise((resolve, reject) => {
        const req = indexedDB.open(this.name, 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains('meta')) db.createObjectStore('meta');
          if (!db.objectStoreNames.contains('records')) db.createObjectStore('records');
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
    }
    return this.dbp;
  }
  async tx(store, mode, fn) {
    const db = await this.db();
    return new Promise((resolve, reject) => {
      const t = db.transaction(store, mode);
      const os = t.objectStore(store);
      let result;
      Promise.resolve(fn(os)).then((r) => { result = r; });
      t.oncomplete = () => resolve(result);
      t.onerror = () => reject(t.error);
      t.onabort = () => reject(t.error || new Error('Transaction aborted'));
    });
  }
  static req(r) { return new Promise((res, rej) => { r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); }
  async get(store, key) { return this.tx(store, 'readonly', (os) => IdbStore.req(os.get(key))); }
  async put(store, key, value) { return this.tx(store, 'readwrite', (os) => { os.put(value, key); }); }
  async delete(store, key) { return this.tx(store, 'readwrite', (os) => { os.delete(key); }); }
  async keys(store) { return this.tx(store, 'readonly', (os) => IdbStore.req(os.getAllKeys())); }
  async all(store) {
    return this.tx(store, 'readonly', async (os) => {
      const [k, v] = await Promise.all([IdbStore.req(os.getAllKeys()), IdbStore.req(os.getAll())]);
      return k.map((key, i) => [key, v[i]]);
    });
  }
  async putMany(store, entries) {
    // One transaction: either every record is rewritten or none is.
    return this.tx(store, 'readwrite', (os) => { for (const [k, v] of entries) os.put(v, k); });
  }
  async clear() {
    const db = await this.db();
    await new Promise((resolve, reject) => {
      const t = db.transaction(['meta', 'records'], 'readwrite');
      t.objectStore('meta').clear(); t.objectStore('records').clear();
      t.oncomplete = resolve; t.onerror = () => reject(t.error);
    });
  }
}
