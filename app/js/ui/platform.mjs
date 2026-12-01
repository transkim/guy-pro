// Platform adapter: Electron (Windows), Capacitor (Android) or a plain browser (PWA).

const native = globalThis.guyproNative || null; // Electron preload bridge
const cap = globalThis.Capacitor && globalThis.Capacitor.isNativePlatform && globalThis.Capacitor.isNativePlatform() ? globalThis.Capacitor : null;

export const kind = native ? 'windows' : cap ? 'android' : 'web';
export const deviceName = native ? 'Windows PC' : cap ? 'Android phone' : (/Android/i.test(navigator.userAgent) ? 'Android browser' : /iPhone|iPad/i.test(navigator.userAgent) ? 'iPhone / iPad browser' : 'Web browser');

const plugin = (name) => (cap && cap.Plugins ? cap.Plugins[name] : null);

let clipTimer = null;
let lastCopied = null;

/** Copy text and clear it again after `clearSec` seconds (if it is still what we copied). */
export async function copy(text, clearSec = 30) {
  if (native) await native.copy(text);
  else await navigator.clipboard.writeText(text);
  lastCopied = text;
  clearTimeout(clipTimer);
  if (clearSec > 0) clipTimer = setTimeout(() => clearClipboard(), clearSec * 1000);
}

export async function clearClipboard() {
  if (lastCopied == null) return;
  const mine = lastCopied;
  lastCopied = null;
  try {
    if (native) { await native.clearIfEquals(mine); return; }
    let current = null;
    try { current = await navigator.clipboard.readText(); } catch { /* reading may not be allowed */ }
    if (current === null || current === mine) await navigator.clipboard.writeText('');
  } catch { /* best effort */ }
}

function toBytes(data) { return typeof data === 'string' ? new TextEncoder().encode(data) : data; }

function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

/**
 * Save a file chosen by the user. Writes straight from memory to the destination:
 * no temporary copies. On Android a plaintext export goes through the share sheet
 * from the app's private cache and is deleted as soon as the share finishes.
 */
export async function saveFile(name, data, { mime = 'application/octet-stream', sensitive = false } = {}) {
  const bytes = toBytes(data);
  try {
    if (native) return await native.saveFile(name, bytes);
    if (cap) {
      const fs = plugin('Filesystem'), share = plugin('Share');
      if (!fs) throw new Error('File access is not available');
      if (sensitive && share) {
        const w = await fs.writeFile({ path: name, data: b64(bytes), directory: 'CACHE' });
        try { await share.share({ title: name, url: w.uri, dialogTitle: 'Save ' + name }); }
        finally { await fs.deleteFile({ path: name, directory: 'CACHE' }).catch(() => {}); }
        return { saved: true, where: 'the place you picked' };
      }
      try {
        const path = 'GUY PRO/' + name;
        await fs.writeFile({ path, data: b64(bytes), directory: 'DOCUMENTS', recursive: true });
        return { saved: true, where: 'Documents/GUY PRO/' + name };
      } catch (err) {
        if (!share) throw err;
        // Some Android versions don't let apps write to Documents: hand the file to the share sheet instead.
        const w = await fs.writeFile({ path: name, data: b64(bytes), directory: 'CACHE' });
        try { await share.share({ title: name, url: w.uri, dialogTitle: 'Save ' + name }); }
        finally { await fs.deleteFile({ path: name, directory: 'CACHE' }).catch(() => {}); }
        return { saved: true, where: 'the place you picked' };
      }
    }
    const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
    const a = document.createElement('a');
    a.href = url; a.download = name; a.rel = 'noopener';
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    return { saved: true, where: 'your Downloads folder' };
  } finally {
    if (sensitive && bytes !== data) bytes.fill(0);
  }
}

export function openUrl(url) {
  if (!/^https?:\/\//i.test(url)) url = 'https://' + url;
  if (!/^https?:\/\//i.test(url)) return;
  if (native) return native.openExternal(url);
  const b = plugin('Browser');
  if (b) return b.open({ url });
  window.open(url, '_blank', 'noopener,noreferrer');
}

export function setScreenProtection(on) {
  if (native) native.setContentProtection(!!on);
  const p = plugin('GuyProSecure');
  if (p) p.setSecure({ secure: !!on }).catch(() => {});
}

export function onSystemLock(fn) {
  if (native) native.onLockRequest(fn);
  const app = plugin('App');
  if (app) app.addListener('pause', () => fn('background'));
}

export function onBackButton(fn) {
  const app = plugin('App');
  if (app) app.addListener('backButton', fn);
}

export function exitApp() { const app = plugin('App'); if (app) app.exitApp(); }
