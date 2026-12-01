// GUY PRO cryptography layer.
//
// No homemade primitives. Everything here is a thin wrapper around:
//   * Argon2id (libsodium crypto_pwhash, ALG_ARGON2ID13) for password-based key derivation
//   * AES-256-GCM (WebCrypto SubtleCrypto) for authenticated encryption
//   * HKDF-SHA-256 (WebCrypto) to turn the high-entropy recovery key into a wrapping key
//   * crypto.getRandomValues for all randomness
//
// Key hierarchy (see docs/SECURITY.md):
//   master password --Argon2id(salt)--> master key (KEK) --AES-GCM wraps--> vault key (DEK)
//   recovery key    --HKDF(salt)------> recovery KEK    --AES-GCM wraps--> the same DEK
//   DEK --AES-GCM--> every vault record (AAD binds the ciphertext to vault id + record id)

import sodiumModule from '../vendor/libsodium-wrappers.mjs';

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

let sodium = null;
export async function ready() {
  if (!sodium) {
    await sodiumModule.ready;
    sodium = sodiumModule;
  }
  return sodium;
}

// Argon2id defaults. 64 MiB / 3 passes is above the OWASP minimum (19 MiB / 2 passes)
// and takes roughly 0.3 s on a laptop and about 1 s on a mid-range phone.
export const KDF_DEFAULT = Object.freeze({ alg: 'argon2id13', ops: 3, memKiB: 64 * 1024 });
export const KDF_MIN = Object.freeze({ ops: 2, memKiB: 19 * 1024 });

export const SALT_BYTES = 16;
export const KEY_BYTES = 32;
export const IV_BYTES = 12;

export function randomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function wipe(bytes) {
  if (bytes && bytes.fill) bytes.fill(0);
}

// ---------- encoding ----------
export function toB64(bytes) {
  let s = '';
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
  return btoa(s);
}
export function fromB64(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
export const utf8 = (s) => enc.encode(s);
export const fromUtf8 = (b) => dec.decode(b);

export function normalizePassword(pw) {
  if (typeof pw !== 'string' || pw.length === 0) throw new Error('Password is empty');
  return pw.normalize('NFKC');
}

// ---------- key derivation ----------
export function checkKdfParams(kdf) {
  if (!kdf || kdf.alg !== 'argon2id13') throw new Error('Unsupported key derivation algorithm');
  if (!Number.isInteger(kdf.ops) || kdf.ops < KDF_MIN.ops || kdf.ops > 20) throw new Error('Unsafe Argon2id passes');
  if (!Number.isInteger(kdf.memKiB) || kdf.memKiB < KDF_MIN.memKiB || kdf.memKiB > 1024 * 1024) throw new Error('Unsafe Argon2id memory');
  return kdf;
}

/** Argon2id(password, salt) -> 32 raw bytes. Caller must wipe() the result. */
export async function deriveMasterKeyBytes(password, saltBytes, kdf = KDF_DEFAULT) {
  checkKdfParams(kdf);
  if (!(saltBytes instanceof Uint8Array) || saltBytes.length !== SALT_BYTES) throw new Error('Bad salt');
  const s = await ready();
  const pwBytes = utf8(normalizePassword(password));
  try {
    return s.crypto_pwhash(KEY_BYTES, pwBytes, saltBytes, kdf.ops, kdf.memKiB * 1024, s.crypto_pwhash_ALG_ARGON2ID13);
  } finally {
    wipe(pwBytes);
  }
}

/** Import 32 raw bytes as a non-extractable AES-256-GCM key, then wipe the bytes. */
export async function importAesKey(raw, { keepRaw = false } = {}) {
  if (!(raw instanceof Uint8Array) || raw.length !== KEY_BYTES) throw new Error('Bad key length');
  const key = await subtle.importKey('raw', raw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  if (!keepRaw) wipe(raw);
  return key;
}

export async function deriveMasterKey(password, saltBytes, kdf = KDF_DEFAULT) {
  return importAesKey(await deriveMasterKeyBytes(password, saltBytes, kdf));
}

/** HKDF-SHA-256 for the 128-bit recovery key (already high entropy, so no slow KDF needed). */
export async function deriveRecoveryKey(recoveryBytes, saltBytes) {
  const base = await subtle.importKey('raw', recoveryBytes, 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: saltBytes, info: utf8('GUY PRO recovery key v1') },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

// ---------- AES-256-GCM ----------
/** Encrypts bytes. AAD binds the ciphertext to its context so records can't be swapped. */
export async function seal(key, plainBytes, aad) {
  const iv = randomBytes(IV_BYTES);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: utf8(aad), tagLength: 128 }, key, plainBytes);
  return { v: 1, iv: toB64(iv), ct: toB64(new Uint8Array(ct)) };
}

/** Throws if the key is wrong or the data/AAD was changed. */
export async function open(key, box, aad) {
  if (!box || box.v !== 1) throw new Error('Unknown ciphertext version');
  const iv = fromB64(box.iv);
  if (iv.length !== IV_BYTES) throw new Error('Bad IV');
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: utf8(aad), tagLength: 128 }, key, fromB64(box.ct));
  return new Uint8Array(pt);
}

export async function sealJson(key, obj, aad) {
  const bytes = utf8(JSON.stringify(obj));
  try { return await seal(key, bytes, aad); } finally { wipe(bytes); }
}
export async function openJson(key, box, aad) {
  const bytes = await open(key, box, aad);
  try { return JSON.parse(fromUtf8(bytes)); } finally { wipe(bytes); }
}

// ---------- recovery key format ----------
// 20 random bytes = 160 bits, shown as 32 Crockford base32 characters in groups of 4.
const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
export const RECOVERY_BYTES = 20;

export function encodeRecoveryKey(bytes) {
  let bits = 0, value = 0, out = '';
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out.match(/.{1,4}/g).join('-');
}

export function decodeRecoveryKey(text) {
  const clean = String(text).toUpperCase().replace(/[\s-]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (clean.length !== 32) throw new Error('A recovery key has 32 characters');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error('The recovery key has an invalid character');
    value = (value << 5) | idx; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out.slice(0, RECOVERY_BYTES));
}

// ---------- hashing helpers ----------
export async function sha1Hex(text) {
  const h = new Uint8Array(await subtle.digest('SHA-1', utf8(text)));
  return [...h].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}
