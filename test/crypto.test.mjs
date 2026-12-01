import { test } from 'node:test';
import assert from 'node:assert/strict';
import { argon2id } from 'hash-wasm';
import * as C from '../app/js/core/crypto.mjs';

test('Argon2id matches an independent implementation (hash-wasm)', async () => {
  const salt = Uint8Array.from({ length: 16 }, (_, i) => i * 7);
  const kdf = { alg: 'argon2id13', ops: 3, memKiB: 64 * 1024 };
  const ours = await C.deriveMasterKeyBytes('correct horse battery staple', salt, kdf);
  const ref = await argon2id({ password: 'correct horse battery staple', salt, parallelism: 1, iterations: 3, memorySize: 64 * 1024, hashLength: 32, outputType: 'hex' });
  assert.equal(Buffer.from(ours).toString('hex'), ref);
});

test('Argon2id: different salt gives a different key; password is NFKC-normalised', async () => {
  const kdf = { alg: 'argon2id13', ...C.KDF_MIN };
  const a = await C.deriveMasterKeyBytes('pässwörd-123', new Uint8Array(16), kdf);
  const b = await C.deriveMasterKeyBytes('pässwörd-123', new Uint8Array(16).fill(1), kdf);
  const c = await C.deriveMasterKeyBytes('pässwörd-123', new Uint8Array(16), kdf); // decomposed form
  assert.notDeepEqual(a, b);
  assert.deepEqual(a, c);
});

test('KDF parameters below the safe minimum are refused (downgrade protection)', async () => {
  await assert.rejects(C.deriveMasterKeyBytes('x'.repeat(12), new Uint8Array(16), { alg: 'argon2id13', ops: 1, memKiB: 1024 }), /Unsafe/);
  await assert.rejects(C.deriveMasterKeyBytes('x'.repeat(12), new Uint8Array(16), { alg: 'pbkdf2', ops: 3, memKiB: 65536 }), /Unsupported/);
  await assert.rejects(C.deriveMasterKeyBytes('x'.repeat(12), new Uint8Array(8), C.KDF_DEFAULT), /salt/);
});

test('AES-256-GCM round trip, fresh IV each time', async () => {
  const key = await C.importAesKey(C.randomBytes(32));
  const a = await C.sealJson(key, { secret: 'hunter2' }, 'ctx');
  const b = await C.sealJson(key, { secret: 'hunter2' }, 'ctx');
  assert.notEqual(a.iv, b.iv);
  assert.notEqual(a.ct, b.ct);
  assert.deepEqual(await C.openJson(key, a, 'ctx'), { secret: 'hunter2' });
});

test('AES-GCM rejects tampered ciphertext, wrong AAD and wrong key', async () => {
  const key = await C.importAesKey(C.randomBytes(32));
  const other = await C.importAesKey(C.randomBytes(32));
  const box = await C.sealJson(key, { a: 1 }, 'record-1');
  const ct = C.fromB64(box.ct); ct[3] ^= 1;
  await assert.rejects(C.open(key, { ...box, ct: C.toB64(ct) }, 'record-1'));
  await assert.rejects(C.open(key, box, 'record-2'));
  await assert.rejects(C.open(other, box, 'record-1'));
  await assert.rejects(C.open(key, { ...box, v: 2 }, 'record-1'), /version/);
});

test('imported keys are non-extractable and source bytes are wiped', async () => {
  const raw = C.randomBytes(32);
  const key = await C.importAesKey(raw);
  assert.equal(key.extractable, false);
  assert.ok(raw.every((b) => b === 0));
  await assert.rejects(globalThis.crypto.subtle.exportKey('raw', key));
});

test('recovery key encodes 160 bits and survives formatting mistakes', () => {
  const bytes = C.randomBytes(C.RECOVERY_BYTES);
  const text = C.encodeRecoveryKey(bytes);
  assert.match(text, /^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.deepEqual(C.decodeRecoveryKey(text), bytes);
  assert.deepEqual(C.decodeRecoveryKey(' ' + text.toLowerCase().replace(/-/g, ' ') + ' '), bytes);
  assert.throws(() => C.decodeRecoveryKey('ABCD'), /32 characters/);
  assert.throws(() => C.decodeRecoveryKey('U'.repeat(32)), /invalid character/);
});

test('randomBytes returns distinct values', () => {
  const seen = new Set();
  for (let i = 0; i < 1000; i++) seen.add(C.toB64(C.randomBytes(16)));
  assert.equal(seen.size, 1000);
});
