// Privacy-preserving breach check (Have I Been Pwned "Pwned Passwords" k-anonymity range API).
// Only the first 5 hex characters of the password's SHA-1 leave the device. The full hash,
// the password and the account it belongs to never do. Responses are padded so their size
// doesn't reveal the prefix either.
import { sha1Hex } from './crypto.mjs';

export const RANGE_URL = 'https://api.pwnedpasswords.com/range/';

export function parseRange(body, suffix) {
  for (const line of body.split('\n')) {
    const [suf, count] = line.trim().split(':');
    if (suf && suf.toUpperCase() === suffix) return parseInt(count, 10) || 0;
  }
  return 0;
}

/** Returns how many times the password appears in known breaches (0 = not found). */
export async function pwnedCount(password, fetchFn = globalThis.fetch) {
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5);
  const res = await fetchFn(RANGE_URL + prefix, { headers: { 'Add-Padding': 'true' }, cache: 'no-store', referrerPolicy: 'no-referrer', credentials: 'omit' });
  if (!res.ok) throw new Error(`Breach check service answered ${res.status}`);
  return parseRange(await res.text(), hash.slice(5));
}

/** Checks many passwords, one request per distinct password. onProgress(done, total). */
export async function checkAll(items, { fetchFn = globalThis.fetch, onProgress = () => {}, delayMs = 120 } = {}) {
  const byPw = new Map();
  for (const it of items) if (it.password) {
    if (!byPw.has(it.password)) byPw.set(it.password, []);
    byPw.get(it.password).push(it);
  }
  const results = new Map();
  let done = 0;
  for (const [pw, group] of byPw) {
    const n = await pwnedCount(pw, fetchFn);
    for (const it of group) results.set(it.id, n);
    onProgress(++done, byPw.size);
    if (delayMs) await new Promise((r) => setTimeout(r, delayMs));
  }
  return results;
}
