// STARS Terminal — Service Worker
// Cache-first fallback for an allowlist of shell assets, network-only for
// /api/* (live data must always be fresh). Bump CACHE_VERSION when the
// shell changes.
//
// v1.4.0 note: the terminal has invite-only named accounts. '/' and '/index.html'
// are deliberately NOT in the install list any more — they are cached on
// first navigation instead, and a response that lands on /login is never
// cached as the shell (otherwise a logged-out tablet could cache the login
// page as its home screen). /sw.js itself must stay publicly fetchable so
// an old worker can update while logged out.
//
// Dec 15, 2026 security review: only allowlisted same-origin paths are
// ever read from or written to Cache Storage. Authenticated responses —
// avatar pictures (/api/avatar/*), quarters pictures
// (/api/quarters/:id/image), and every other /api/* response — are
// network-only and never cached. Anything same-origin outside the
// allowlist is left to the browser's default network handling, so a
// future authenticated route cannot silently become cacheable. Cache
// keys are normalized to the bare pathname, so a query string (e.g. an
// invite token on /login?invite=…) can never land in Cache Storage.
// Sign-out purges every cache (see the message handler below and the
// logout flow in index.html).

const CACHE_VERSION = 'stars-shell-v142';
const SHELL_ASSETS = [
  '/manifest.json',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/icon-maskable-512.png',
  '/icons/apple-touch-icon.png'
];
// The only same-origin paths this worker will cache or serve from cache:
// the shell pages, the login page, and their static assets. Everything
// else same-origin goes straight to the network, uncached.
const CACHEABLE_PATHS = new Set([
  '/',
  '/index.html',
  '/login',
  '/manifest.json',
  '/emblems.js',
  '/emblems/objects.webp',
  '/emblems/one-liners.webp',
  '/emblems/places.webp',
  '/emblems/weapons.webp',
  '/icons/icon-192.png',
  '/icons/icon-512.png',
  '/icons/icon-maskable-512.png',
  '/icons/apple-touch-icon.png'
]);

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

// Sign-out purge: index.html deletes Cache Storage itself and also posts
// this message, so caches are cleared even if one path is unavailable.
self.addEventListener('message', (event) => {
  if (event.data && event.data.type === 'stars-purge-caches') {
    event.waitUntil(
      caches.keys()
        .then((keys) => Promise.all(keys.map((k) => caches.delete(k))))
        .catch(() => {})
    );
  }
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);

  // API calls: always network, never cached (live station + PC data,
  // and the authenticated avatar/quarters images under /api/).
  if (url.origin === self.location.origin && url.pathname.startsWith('/api/')) {
    event.respondWith(fetch(event.request));
    return;
  }

  // Only GETs are ever cached.
  if (event.request.method !== 'GET') return;

  // Google Fonts: network-first with cache fallback (offline still renders).
  if (url.origin === 'https://fonts.googleapis.com' ||
      url.origin === 'https://fonts.gstatic.com') {
    event.respondWith(
      fetch(event.request)
        .then((resp) => {
          if (resp && resp.status === 200) {
            const copy = resp.clone();
            caches.open(CACHE_VERSION).then((cache) => cache.put(event.request, copy));
          }
          return resp;
        })
        .catch(() => caches.match(event.request))
    );
    return;
  }

  // Same-origin but not allowlisted: default network handling, and the
  // response is never read from or written to Cache Storage.
  if (url.origin !== self.location.origin || !CACHEABLE_PATHS.has(url.pathname)) {
    return;
  }

  // Allowlisted shell asset: network-first so deploys land immediately,
  // cache fallback for offline. A response is cached only when it
  // actually landed on the requested path — a logged-out request for
  // '/' or '/index.html' redirects to /login, and the login page must
  // never be cached as the shell. Keys are the bare pathname so query
  // strings never enter Cache Storage.
  const cacheKey = url.pathname;
  event.respondWith(
    caches.match(cacheKey).then((cached) => {
      const network = fetch(event.request).then((resp) => {
        const landedPath = resp && resp.url ? new URL(resp.url).pathname : '';
        if (resp && resp.status === 200 && landedPath === url.pathname) {
          const copy = resp.clone();
          caches.open(CACHE_VERSION).then((cache) => cache.put(cacheKey, copy));
        }
        return resp;
      });
      return network.catch(() => {
        if (cached) return cached;
        // Offline navigation to '/' or '/index.html' may use whichever
        // spelling of the shell was cached.
        if (cacheKey === '/' || cacheKey === '/index.html') {
          return caches.match(cacheKey === '/' ? '/index.html' : '/');
        }
        return cached;
      });
    })
  );
});
