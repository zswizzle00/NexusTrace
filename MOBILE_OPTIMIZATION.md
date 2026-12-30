# NexusTrace Mobile Support

What the app does today to work on phones and tablets, and where it lives. Every page
extends `templates/base.html`, so all of this applies site-wide.

## Head tags and install

- Viewport: `width=device-width, initial-scale=1.0, maximum-scale=5.0, user-scalable=yes,
  viewport-fit=cover`, so pinch zoom stays available.
- `mobile-web-app-capable`, the Apple web-app tags (black-translucent status bar, title
  "NexusTrace") and `theme-color` `#0E141B`.
- Web manifest at `static/favicon_io/site.webmanifest` (standalone display, portrait,
  192 and 512 px Android icons) and `browserconfig.xml` for Windows tiles.
- One 180 px `apple-touch-icon.png`, referenced at every legacy Apple size.

## Layout

- The console layout (`static/css/console.css`, loaded last) sets one container edge for
  header, content and footer. The side gutter drops from 24 px to 16 px below 640 px, and
  the header search wraps onto its own row on narrow screens.
- Breakpoints are written per component as `max-width` queries, mostly at 420, 480, 520,
  640, 760, 768, 900 and 1024 px, with a few `min-width: 1024px` rules for wide screens.
  `static/css/app.css` and `static/css/styles.css` hold the older page and card styles.
- `.touch-target` (in `styles.css`) gives a 44 px minimum size.
- `styles.css` honours `prefers-reduced-motion` by cutting animations and transitions to
  near zero.

## Scripts

`static/js/shell.js` runs the header: the Tools and account menus are `<details>`
elements, so they open without script; the script closes them on an outside click, on
Escape, or when another opens, makes `/` focus the header search, and publishes the
header height for full-height pages such as CyberChef.

`static/js/mobile.js`:

- Blocks a second tap within 300 ms from zooming.
- Shrinks `.btn`, `.feature-card` and `.card` slightly while touched, and vibrates for
  50 ms on `.btn-primary` and `.feature-card` clicks where the browser supports it.
- Sets inputs to 16 px on focus at 768 px and below, so iOS does not zoom.
- Disables a form's submit button and marks it `loading` while the full-page POST runs,
  re-enables it after 90 seconds, and resets it when Back restores the page from the
  back-forward cache.
- Lazy-loads every image and hides any that fail.
- Adds `mobile` (768 px and below), `tablet` (769 to 1024 px) or `desktop` to `<body>`.
- Registers the service worker.
- Exposes `window.mobileUtils` (`isMobile`, `isTouchDevice`, `getPixelRatio`,
  `formatFileSize`); no template calls it at present.

`static/js/ui.js` adds a copy button to raw-data blocks, with a fallback for plain-HTTP
LAN access where the Clipboard API is unavailable.

## Service worker

`static/sw.js` is served from `/sw.js` so its scope is the whole origin.

- Page navigations are network-first and fall back to the cache when offline, so a
  deploy never serves a stale page.
- Same-origin `/static/` files are stale-while-revalidate.
- Everything else, and every non-GET request, goes straight to the network.
- It precaches the Tailwind, `styles.css` and `app.css` stylesheets, `mobile.js`, the
  Inter fonts and two icons. Bump `CACHE_NAME` (currently `nexustrace-v12`) whenever
  the precache list or caching logic changes; activation deletes every other cache.

## Testing

There is no automated mobile test. Before merging a layout change, check it in the
browser's device mode at 375 px and 768 px wide, in portrait and landscape, and confirm
the header search, the menus and a form submission still work.
