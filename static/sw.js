
// Strategy:
//   - Navigations (HTML pages): network-first, fall back to cache when offline.
//     This guarantees users always get fresh pages after a deploy (never a stale shell).
//     A page the server marks no-store or private is never written to the cache: those
//     carry the signed-in account, its settings and the user's own analysis results,
//     which must not outlive sign-out or the delete routes on a shared device. The app
//     sends every HTML page no-store (fresh CSRF tokens), so in practice navigations
//     are network-only and the cache fallback serves only storable responses.
//   - Same-origin static assets (CSS/JS/fonts/images): stale-while-revalidate.
//     Fast paint from cache, with a background refresh so the next load is current.
//   - Everything else (cross-origin, non-GET): passed straight to the network.
//
// Bump CACHE_NAME whenever the precache list or caching logic changes; the activate
// handler purges any cache whose name doesn't match.
const CACHE_NAME = 'nexustrace-v13';
const PRECACHE_URLS = [
    '/static/css/tailwind.css',
    '/static/css/styles.css',
    '/static/css/app.css',
    '/static/css/console.css',
    '/static/js/shell.js',
    '/static/js/mobile.js',
    '/static/js/ui.js',
    '/static/fonts/inter-latin-400-normal.woff2',
    '/static/fonts/inter-latin-600-normal.woff2',
    '/static/fonts/inter-latin-700-normal.woff2',
    '/static/favicon_io/favicon.ico',
    '/static/favicon_io/apple-touch-icon.png',
];

self.addEventListener('install', event => {
    self.skipWaiting();
    event.waitUntil(
        caches.open(CACHE_NAME).then(cache => cache.addAll(PRECACHE_URLS))
    );
});

self.addEventListener('activate', event => {
    event.waitUntil(
        caches.keys()
            .then(names => Promise.all(
                names.filter(name => name !== CACHE_NAME).map(name => caches.delete(name))
            ))
            .then(() => self.clients.claim())
    );
});

// The Cache API ignores Cache-Control, so the worker has to honour it itself.
function isStorable(response) {
    if (!response.ok) return false;
    const control = (response.headers.get('Cache-Control') || '').toLowerCase();
    return !/\b(no-store|private)\b/.test(control);
}

self.addEventListener('fetch', event => {
    const { request } = event;

    if (request.method !== 'GET') return;

    const url = new URL(request.url);

    if (request.mode === 'navigate') {
        event.respondWith(
            fetch(request)
                .then(response => {
                    if (isStorable(response)) {
                        const copy = response.clone();
                        caches.open(CACHE_NAME).then(cache => cache.put(request, copy));
                    }
                    return response;
                })
                .catch(() => caches.match(request))
        );
        return;
    }

    if (url.origin === self.location.origin && url.pathname.startsWith('/static/')) {
        event.respondWith(
            caches.match(request).then(cached => {
                const network = fetch(request)
                    .then(response => {
                        // Clone now: by the time caches.open() resolves the page has
                        // read the body, and clone() on a used response throws.
                        if (response.ok) {
                            const copy = response.clone();
                            caches.open(CACHE_NAME).then(cache => cache.put(request, copy));
                        }
                        return response;
                    })
                    .catch(() => cached);
                return cached || network;
            })
        );
    }
    // Anything else: default browser handling (no respondWith).
});
