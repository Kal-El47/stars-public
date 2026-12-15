// STARS Terminal — Service Worker
// Cache-first for static assets (the shell), network-only for /api/* (live data
// must always be fresh). Bump CACHE_VERSION when the shell changes.
//
// v1.4.0 note: the terminal has invite-only named accounts. '/' and '/index.html'
// are deliberately NOT in the install list any more — they are cached on
// first navigation instead, and a response that lands on /login is never
// cached as the shell (otherwise a logged-out tablet could cache the login
// page as its home screen). /sw.js itself must stay publicly fetchable so
// an old worker can update while logged out.

const CACHE_VERSION = 'stars-shell-v133';
const SHELL_ASSETS = [
  '/manifest.json',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/icon-maskable-512.png',
  '/icons/apple-touch-icon.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_VERSION)
      .then((cache) => cache.addAll(SHELL_ASSETS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((k) => k !== CACHE_VERSION).map((k) => caches.delete(k))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);

  // API calls: always network, never cached (live station + PC data).
  if (url.pathname.startsWith('/api/')) {
    event.respondWith(fetch(event.request));
    return;
  }

  // Google Fonts: network-first with cache fallback (offline still renders).
  if (url.origin === 'https://fonts.googleapis.com' ||
      url.origin === 'https://fonts.gstatic.com') {
    event.respondWith(
      fetch(event.request)
        .then((resp) => {
          const copy = resp.clone();
          caches.open(CACHE_VERSION).then((cache) => cache.put(event.request, copy));
          return resp;
        })
        .catch(() => caches.match(event.request))
    );
    return;
  }

  // Everything else (same-origin shell): network-first so deploys land
  // immediately, cache fallback for offline.
  // A response that lands on /login is never cached — it is the gate, not
  // the shell (a logged-out request for '/' redirects there).
  event.respondWith(
    caches.match(event.request).then((cached) => {
      const network = fetch(event.request).then((resp) => {
        const landedOnLogin = resp && resp.url && new URL(resp.url).pathname === '/login';
        if (resp && resp.status === 200 && !landedOnLogin && event.request.method === 'GET') {
          const copy = resp.clone();
          caches.open(CACHE_VERSION).then((cache) => cache.put(event.request, copy));
        }
        return resp;
      }).catch(() => cached);
      return network.catch(() => cached);
    })
  );
});
