// Security analysis of the decrypted working set (runs in memory only).

let estimator = null;
/** Plug in zxcvbn (or a compatible function returning {score, crack_times_display, feedback}). */
export function setEstimator(fn) { estimator = fn; }

export const LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];
export const OLD_DAYS = 180;

function fallbackScore(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 30;
  const bits = pw.length * Math.log2(pool || 1);
  return bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
}

const cache = new Map();
export function strength(pw, userInputs = []) {
  if (!pw) return { score: 0, label: 'Empty', crack: '', warning: '', suggestions: [] };
  const ck = pw + '\u0000' + userInputs.join('\u0000');
  if (cache.has(ck)) return cache.get(ck);
  let r;
  if (estimator) {
    const z = estimator(pw.slice(0, 100), userInputs.filter(Boolean).slice(0, 10));
    r = {
      score: z.score, label: LABELS[z.score],
      crack: z.crack_times_display ? z.crack_times_display.offline_slow_hashing_1e4_per_second : '',
      warning: (z.feedback && z.feedback.warning) || '',
      suggestions: (z.feedback && z.feedback.suggestions) || [],
    };
  } else {
    const s = fallbackScore(pw);
    r = { score: s, label: LABELS[s], crack: '', warning: '', suggestions: [] };
  }
  if (cache.size > 2000) cache.clear();
  cache.set(ck, r);
  return r;
}

export function clearCache() { cache.clear(); }

export function isWeak(item) {
  return !!item.password && strength(item.password, [item.username, item.title]).score < 3;
}

export function ageDays(item, now = Date.now()) {
  return Math.floor((now - (item.passwordChanged || item.created || now)) / 86_400_000);
}

export function analyze(items, { now = Date.now(), masterScore = 4, breachChecked = 0 } = {}) {
  const logins = items.filter((i) => i.type === 'login');
  const notes = items.filter((i) => i.type === 'note');
  const withPw = logins.filter((i) => i.password);

  const groups = new Map();
  for (const it of withPw) {
    if (!groups.has(it.password)) groups.set(it.password, []);
    groups.get(it.password).push(it);
  }
  const reusedGroups = [...groups.values()].filter((g) => g.length > 1);
  const reusedIds = new Set(reusedGroups.flat().map((i) => i.id));

  const weak = withPw.filter(isWeak);
  const weakIds = new Set(weak.map((i) => i.id));
  const compromised = withPw.filter((i) => i.breach && i.breach.count > 0 && i.breach.pw === i.passwordChanged);
  const compIds = new Set(compromised.map((i) => i.id));
  const old = withPw.filter((i) => ageDays(i, now) >= OLD_DAYS);
  const oldIds = new Set(old.map((i) => i.id));
  const empty = logins.filter((i) => !i.password);
  const unchecked = withPw.filter((i) => !i.breach || i.breach.pw !== i.passwordChanged);

  const secure = withPw.filter((i) => !weakIds.has(i.id) && !reusedIds.has(i.id) && !compIds.has(i.id));

  // Score: average item health, scaled by the master password's strength.
  let score;
  if (!withPw.length) score = Math.round(60 + 10 * masterScore);
  else {
    let sum = 0;
    for (const i of withPw) {
      let s = 1;
      if (compIds.has(i.id)) s -= 0.7;
      if (weakIds.has(i.id)) s -= 0.45;
      if (reusedIds.has(i.id)) s -= 0.35;
      if (oldIds.has(i.id)) s -= 0.1;
      sum += Math.max(0, s);
    }
    score = Math.round((sum / withPw.length) * (0.75 + 0.0625 * masterScore) * 100);
  }

  const recs = [];
  if (masterScore < 3) recs.push({ level: 'high', text: 'Your master password is weak. Change it to a long passphrase in Settings.', go: 'settings' });
  if (compromised.length) recs.push({ level: 'high', text: `${compromised.length} password${s(compromised.length)} appeared in known data breaches. Change ${compromised.length === 1 ? 'it' : 'them'} now.`, go: 'compromised' });
  if (reusedGroups.length) recs.push({ level: 'high', text: `${reusedIds.size} accounts share ${reusedGroups.length} password${s(reusedGroups.length)}. Give each account its own password.`, go: 'reused' });
  if (weak.length) recs.push({ level: 'medium', text: `${weak.length} weak password${s(weak.length)}. Replace ${weak.length === 1 ? 'it' : 'them'} with generated passwords.`, go: 'weak' });
  if (old.length) recs.push({ level: 'low', text: `${old.length} password${s(old.length)} older than ${OLD_DAYS} days. Consider rotating important ones.`, go: 'old' });
  if (empty.length) recs.push({ level: 'low', text: `${empty.length} login${s(empty.length)} without a password saved.`, go: 'vault' });
  if (withPw.length && (!breachChecked || unchecked.length)) recs.push({ level: 'medium', text: unchecked.length === withPw.length ? 'Run a breach check to find compromised passwords.' : `${unchecked.length} password${s(unchecked.length)} not yet checked against known breaches.`, go: 'breach' });
  if (!recs.length) recs.push({ level: 'ok', text: 'Everything looks good. Keep using unique generated passwords.' });

  return {
    total: items.length, logins: logins.length, notes: notes.length, withPassword: withPw.length,
    weak, reusedGroups, reusedIds, compromised, old, empty, unchecked, secure,
    score: Math.max(0, Math.min(100, score)), recommendations: recs,
  };
}

const s = (n) => (n === 1 ? '' : 's');
