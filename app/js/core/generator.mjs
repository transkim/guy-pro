// Password and passphrase generator. Uses crypto.getRandomValues with rejection sampling (no modulo bias).
import WORDS from '../vendor/eff-wordlist.mjs';

export const SETS = {
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lower: 'abcdefghijklmnopqrstuvwxyz',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.<>/?~',
};
export const AMBIGUOUS = 'Il1O0o|`\'"';
export const MIN_LENGTH = 8;
export const MAX_LENGTH = 64;

export function randomInt(max) {
  if (!Number.isInteger(max) || max <= 0 || max > 2 ** 32) throw new Error('bad range');
  const limit = Math.floor(2 ** 32 / max) * max;
  const buf = new Uint32Array(1);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

function shuffle(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

export function charsets(opts) {
  const strip = (s) => (opts.noAmbiguous ? [...s].filter((c) => !AMBIGUOUS.includes(c)).join('') : s);
  return Object.keys(SETS).filter((k) => opts[k]).map((k) => strip(SETS[k]));
}

export function generatePassword(opts = {}) {
  const o = { length: 20, upper: true, lower: true, digits: true, symbols: true, noAmbiguous: false, ...opts };
  const length = Math.max(MIN_LENGTH, Math.min(MAX_LENGTH, Math.round(o.length)));
  const sets = charsets(o);
  if (!sets.length) throw new Error('Pick at least one type of character');
  const all = sets.join('');
  // One character from every chosen set, the rest from the union, then shuffle.
  const out = sets.map((s) => s[randomInt(s.length)]);
  while (out.length < length) out.push(all[randomInt(all.length)]);
  return shuffle(out).join('');
}

export function passwordEntropyBits(opts) {
  const n = charsets(opts).join('').length;
  return n ? Math.round(Math.max(MIN_LENGTH, Math.min(MAX_LENGTH, opts.length)) * Math.log2(n)) : 0;
}

export function generatePassphrase(opts = {}) {
  const o = { words: 5, separator: '-', capitalize: true, addNumber: true, ...opts };
  const count = Math.max(3, Math.min(12, Math.round(o.words)));
  const words = [];
  for (let i = 0; i < count; i++) {
    let w = WORDS[randomInt(WORDS.length)];
    if (o.capitalize) w = w[0].toUpperCase() + w.slice(1);
    words.push(w);
  }
  if (o.addNumber) {
    const i = randomInt(count);
    words[i] = words[i] + randomInt(10);
  }
  return words.join(o.separator ?? '-');
}

export function passphraseEntropyBits(opts) {
  const count = Math.max(3, Math.min(12, Math.round(opts.words)));
  return Math.round(count * Math.log2(WORDS.length) + (opts.addNumber ? Math.log2(10 * count) : 0));
}

export const WORD_COUNT = WORDS.length;
