import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Vault, lockoutMs, FREE_ATTEMPTS } from '../app/js/core/vault.mjs';
import { MemoryStore } from '../app/js/core/store.mjs';
import * as C from '../app/js/core/crypto.mjs';

const FAST = { alg: 'argon2id13', ...C.KDF_MIN };
const MASTER = 'Blue-Falcon-Orbit-42!';
const SECRET = 'S3cr3t-Bank-P@ss-xyz';

function setup(now = { t: 1_700_000_000_000 }) {
  const store = new MemoryStore();
  const mk = () => new Vault(store, { kdf: FAST, now: () => now.t });
  return { store, mk, now };
}

async function withItems() {
  const s = setup();
  const v = s.mk();
  const recovery = await v.create(MASTER);
  await v.saveItem({ type: 'login', title: 'My Bank', url: 'https://bank.example', username: 'gayira@example.com', password: SECRET, category: 'banking', notes: 'PIN hint: birthday-secret-note' });
  await v.saveItem({ type: 'note', title: 'Home Wi-Fi', noteType: 'wifi', fields: { network: 'HomeNet', password: 'wifi-pass-zzz' } });
  return { ...s, v, recovery };
}

test('registration requires a real master password', async () => {
  const { mk } = setup();
  await assert.rejects(mk().create('short'), (e) => e.code === 'weak');
  await assert.rejects(mk().create(''), (e) => e.code === 'weak');
});

test('only one vault per store, no default password, no backdoor', async () => {
  const { v, mk } = await withItems();
  await assert.rejects(mk().create('Another-Master-99'), (e) => e.code === 'exists');
  v.lock();
  for (const guess of ['', 'admin', 'password', 'guypro', 'GUY PRO', 'default']) {
    const w = mk();
    await assert.rejects(w.unlock(guess || 'x'));
  }
});

test('zero knowledge: nothing readable is stored (master password, items, notes, usernames, keys)', async () => {
  const { store, v } = await withItems();
  const dump = store.dump();
  for (const needle of [MASTER, SECRET, 'My Bank', 'bank.example', 'gayira', 'birthday-secret-note', 'Home Wi-Fi', 'HomeNet', 'wifi-pass-zzz', 'Banking']) {
    assert.ok(!dump.includes(needle), `found plaintext "${needle}" in storage`);
  }
  // The meta record only holds KDF params, salts and wrapped keys.
  const meta = await store.get('meta', 'vault');
  assert.deepEqual(Object.keys(meta.master).sort(), ['box', 'kdf']);
  assert.equal(meta.master.kdf.alg, 'argon2id13');
  assert.equal(C.fromB64(meta.master.kdf.salt).length, 16);
  // Record keys don't leak item names either.
  for (const k of await store.keys('records')) assert.match(k, /^(item:[0-9a-f]{32}|doc:[a-z]+)$/);
  v.lock();
});

test('each vault gets a unique salt', async () => {
  const a = setup(); const b = setup();
  await a.mk().create(MASTER); await b.mk().create(MASTER);
  const ma = await a.store.get('meta', 'vault'); const mb = await b.store.get('meta', 'vault');
  assert.notEqual(ma.master.kdf.salt, mb.master.kdf.salt);
  assert.notEqual(ma.master.box.ct, mb.master.box.ct);
});

test('unlock with the right password restores everything; wrong password fails', async () => {
  const { v, mk } = await withItems();
  v.lock();
  assert.equal(v.unlocked, false);
  assert.throws(() => v.list(), (e) => e.code === 'locked');
  const w = mk();
  await assert.rejects(w.unlock(MASTER + 'x'), (e) => e.code === 'wrong');
  const r = await w.unlock(MASTER);
  assert.equal(r.failedSinceLast, 1);
  const bank = w.list().find((i) => i.title === 'My Bank');
  assert.equal(bank.password, SECRET);
  assert.equal(w.list().find((i) => i.type === 'note').fields.password, 'wifi-pass-zzz');
});

test('brute force: attempts are throttled after the free ones, and the counter resets on success', async () => {
  const { v, mk, now } = await withItems();
  v.lock();
  const w = mk();
  for (let i = 1; i < FREE_ATTEMPTS; i++) await assert.rejects(w.unlock('nope-nope-nope'), (e) => e.code === 'wrong' && !e.until);
  await assert.rejects(w.unlock('nope-nope-nope'), (e) => e.code === 'wrong' && e.until > now.t);
  // Even the correct password is refused while throttled.
  await assert.rejects(w.unlock(MASTER), (e) => e.code === 'throttled');
  now.t += lockoutMs(FREE_ATTEMPTS) + 1;
  await w.unlock(MASTER);
  const st = await w.lockState();
  assert.equal(st.fails, 0);
  assert.equal(st.until, 0);
  assert.equal(st.recent.length, FREE_ATTEMPTS);
  assert.ok(w.docs.events.some((e) => e.type === 'unlock' && /5 failed/.test(e.detail)));
});

test('throttle grows exponentially and is capped', () => {
  assert.equal(lockoutMs(FREE_ATTEMPTS - 1), 0);
  assert.ok(lockoutMs(FREE_ATTEMPTS + 1) > lockoutMs(FREE_ATTEMPTS));
  assert.equal(lockoutMs(100), 15 * 60_000);
});

test('tampering with a stored record is detected on unlock', async () => {
  const { store, v, mk } = await withItems();
  v.lock();
  const [k, box] = (await store.all('records')).find(([key]) => key.startsWith('item:'));
  const ct = C.fromB64(box.ct); ct[0] ^= 0xff;
  await store.put('records', k, { ...box, ct: C.toB64(ct) });
  await assert.rejects(mk().unlock(MASTER));
});

test('records cannot be swapped between ids (AAD binding)', async () => {
  const { store, v, mk } = await withItems();
  v.lock();
  const items = (await store.all('records')).filter(([key]) => key.startsWith('item:'));
  await store.put('records', items[0][0], items[1][1]);
  await assert.rejects(mk().unlock(MASTER));
});

test('changing the master password re-wraps the same vault key with a new salt', async () => {
  const { store, v, mk } = await withItems();
  const before = await store.get('meta', 'vault');
  const recordsBefore = store.dump();
  await assert.rejects(v.changeMaster('wrong-current-pw', 'New-Master-Pass-77'), (e) => e.code === 'wrong');
  await assert.rejects(v.changeMaster(MASTER, 'short'), (e) => e.code === 'weak');
  await v.changeMaster(MASTER, 'New-Master-Pass-77');
  const after = await store.get('meta', 'vault');
  assert.notEqual(before.master.kdf.salt, after.master.kdf.salt);
  v.lock();
  await assert.rejects(mk().unlock(MASTER), (e) => e.code === 'wrong');
  const w = mk();
  await w.unlock('New-Master-Pass-77');
  assert.equal(w.list().find((i) => i.title === 'My Bank').password, SECRET);
  // Records were not re-encrypted (only the key wrap changed) so nothing was lost mid-way.
  assert.ok(recordsBefore.includes(JSON.stringify((await store.all('records'))[0][1].ct)));
});

test('recovery key resets a forgotten master password and is then replaced', async () => {
  const { v, mk, recovery } = await withItems();
  v.lock();
  const w = mk();
  await assert.rejects(w.recover('0000-0000-0000-0000-0000-0000-0000-0000', 'Brand-New-Master-1'), (e) => e.code === 'wrong');
  const newRecovery = await w.recover(recovery, 'Brand-New-Master-1');
  assert.notEqual(newRecovery, recovery);
  assert.equal(w.list().find((i) => i.title === 'My Bank').password, SECRET);
  w.lock();
  await assert.rejects(mk().recover(recovery, 'Another-Master-22'), (e) => e.code === 'wrong'); // old key is dead
  await mk().unlock('Brand-New-Master-1');
});

test('encrypted backup restores on a new device; wrong password or edits fail', async () => {
  const { v } = await withItems();
  await v.addCategory('Family');
  const fam = v.categories().find((c) => c.name === 'Family');
  await v.saveItem({ type: 'login', title: 'Kids school', password: 'Sch00l-Portal!', category: fam.id });
  const file = await v.exportBackup('Backup-Pass-2026');
  for (const needle of [SECRET, 'My Bank', 'Kids school', 'Family']) assert.ok(!file.includes(needle));
  await assert.rejects(Vault.readBackup(file, 'Wrong-Backup-Pass'), (e) => e.code === 'wrong');
  const j = JSON.parse(file); const ct = C.fromB64(j.box.ct); ct[5] ^= 1; j.box.ct = C.toB64(ct);
  await assert.rejects(Vault.readBackup(JSON.stringify(j), 'Backup-Pass-2026'), (e) => e.code === 'wrong');
  const data = await Vault.readBackup(file, 'Backup-Pass-2026');

  const fresh = setup();
  const nv = fresh.mk();
  await nv.create('Phone-Master-Pass-9');
  const r = await nv.importItems(data.items, data.categories);
  assert.equal(r.added, 3);
  assert.equal(nv.list().find((i) => i.title === 'My Bank').password, SECRET);
  const kid = nv.list().find((i) => i.title === 'Kids school');
  assert.equal(nv.categories().find((c) => c.id === kid.category).name, 'Family');
  const again = await nv.importItems(data.items, data.categories);
  assert.equal(again.added, 0);
  assert.equal(again.skipped, 3);
});

test('sensitive actions need the master password', async () => {
  const { v, store } = await withItems();
  assert.equal(await v.verifyMaster('wrong-wrong-wrong'), false);
  assert.equal(await v.verifyMaster(MASTER), true);
  await assert.rejects(v.destroy('wrong-wrong-wrong'), (e) => e.code === 'wrong');
  assert.ok(await v.exists());
  await v.destroy(MASTER);
  assert.equal(await v.exists(), false);
  assert.equal((await store.keys('records')).length, 0);
});

test('audit log and sessions never contain secrets', async () => {
  const { v } = await withItems();
  await v.changeMaster(MASTER, 'Changed-Master-123');
  await v.exportBackup('Backup-Pass-2026');
  const text = JSON.stringify([v.docs.events, v.docs.sessions]);
  for (const needle of [MASTER, 'Changed-Master-123', 'Backup-Pass-2026', SECRET, 'wifi-pass-zzz']) assert.ok(!text.includes(needle));
  assert.ok(v.docs.sessions.length >= 1);
});

test('password history is kept and the breach result is cleared when a password changes', async () => {
  const { v, now } = await withItems();
  const bank = v.list().find((i) => i.title === 'My Bank');
  await v.setBreach(bank.id, 12);
  now.t += 1000;
  const upd = await v.saveItem({ ...v.get(bank.id), password: 'Fresh-New-Pass-#1' });
  assert.equal(upd.history[0].password, SECRET);
  assert.equal(upd.breach, undefined);
  assert.equal(upd.passwordChanged, now.t);
});

test('custom categories: add, reject duplicates, remove moves items to Other', async () => {
  const { v } = await withItems();
  const c = await v.addCategory('Crypto wallets');
  await assert.rejects(v.addCategory('crypto WALLETS'));
  await assert.rejects(v.addCategory('Social Media'));
  await assert.rejects(v.removeCategory('banking'));
  const it = await v.saveItem({ type: 'login', title: 'Ledger', password: 'x-y-z-1-2-3-4', category: c.id });
  await v.removeCategory(c.id);
  assert.equal(v.get(it.id).category, 'other');
});

test('locking drops all decrypted data and the key', async () => {
  const { v } = await withItems();
  v.lock();
  assert.equal(v._key, null);
  assert.equal(v.items.size, 0);
  assert.deepEqual(v.docs, {});
  await assert.rejects(v.saveItem({ title: 'x' }), (e) => e.code === 'locked');
});

test('a vault from a newer format version is refused instead of misread', async () => {
  const { store, v, mk } = await withItems();
  v.lock();
  const m = await store.get('meta', 'vault');
  await store.put('meta', 'vault', { ...m, version: 99 });
  await assert.rejects(mk().unlock(MASTER), (e) => e.code === 'format');
});

test('KDF downgrade in the stored header is refused', async () => {
  const { store, v, mk } = await withItems();
  v.lock();
  const m = await store.get('meta', 'vault');
  m.master.kdf.memKiB = 8; m.master.kdf.ops = 1;
  await store.put('meta', 'vault', m);
  await assert.rejects(mk().unlock(MASTER), /Unsafe/);
});
