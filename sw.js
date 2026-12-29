/* Reverie — offline support
 *
 * Lets the app open, and memories be added, with no signal. Always tries the
 * network first, so a new version shows up on the next load; the saved copy is
 * only used offline. Other apps on the same github.io origin share this cache
 * storage, so only caches named "reverie-" are ever touched.
 */
const CACHE = 'reverie-v1.1.1';
const FONTS = ['https://fonts.googleapis.com', 'https://fonts.gstatic.com'];
const SHELL = ['./', 'css/styles.css?v=1.1.1', 'js/auth.js?v=1.1.1', 'js/people.js?v=1.1.1', 'js/app.js?v=1.1.1', 'manifest.webmanifest', 'icons/icon-192.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k.startsWith('reverie-') && k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const url  = new URL(e.request.url);
  const mine = url.href.startsWith(self.registration.scope);
  // The Worker and Google sign-in are never intercepted.
  if (e.request.method !== 'GET' || !(mine || FONTS.includes(url.origin))) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    try {
      const res = await fetch(e.request);
      if (res.ok) cache.put(e.request, res.clone());
      return res;
    } catch (err) {
      const hit = await cache.match(e.request) || (e.request.mode === 'navigate' && await cache.match('./'));
      if (hit) return hit;
      throw err;
    }
  })());
});
