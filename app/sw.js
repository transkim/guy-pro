// Offline app shell for the web (PWA) version. Caches only the app's own static files;
// vault data lives in IndexedDB and is never touched by the service worker.
const CACHE = 'guypro-0.1.0';
const FILES = ['./', 'index.html', 'manifest.webmanifest', 'css/app.css', 'img/icon-192.png', 'img/icon-512.png',
  'js/main.mjs', 'js/ui/app.mjs', 'js/ui/views.mjs', 'js/ui/dom.mjs', 'js/ui/platform.mjs',
  'js/core/crypto.mjs', 'js/core/vault.mjs', 'js/core/store.mjs', 'js/core/analysis.mjs', 'js/core/generator.mjs', 'js/core/importers.mjs', 'js/core/hibp.mjs',
  'js/vendor/libsodium-wrappers.mjs', 'js/vendor/libsodium-sumo.mjs', 'js/vendor/zxcvbn.js', 'js/vendor/eff-wordlist.mjs'];
self.addEventListener('install', (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES)).then(() => self.skipWaiting())));
self.addEventListener('activate', (e) => e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return; // breach checks etc. go straight to the network
  e.respondWith(caches.match(e.request).then((r) => r || fetch(e.request)));
});
