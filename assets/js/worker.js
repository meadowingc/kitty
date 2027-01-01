// The server prefixes this script with the release-specific cache name.
importScripts('/assets/js/sync.js');
const assets = [
  'kitty.svg', 'icons.svg', 'reading.svg', 'workspace-day.svg', 'workspace-night.svg', 'fonts/DepartureMono-Regular.woff2',
  'kitty.webmanifest', 'kitty-192.png', 'kitty-512.png', 'css/main.css', 'css/studio.css', 'css/workspace.css',
  'js/overtype.min.js', 'js/formatting.js', 'js/editor.js', 'js/highlight.js', 'js/wiki.js',
  'js/widgets.js', 'js/hedgewitch.js', 'js/moon.js', 'js/vignette.js', 'css/widget.css', 'css/hedgewitch.css',
  'js/workspace.js', 'js/library.js', 'js/sync.js'
].map(name => '/assets/' + name);

self.addEventListener('install', event => {
  event.waitUntil(caches.open(build).then(cache =>
    cache.addAll(assets.map(path => new Request(path, {cache: 'reload'})))).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    for (const key of await caches.keys()) {
      if (key.startsWith('kitty-assets-') && key !== build) await caches.delete(key);
    }
    await self.clients.claim();
  })());
});

let photos;
async function activeSite() {
  const shell = await caches.match('/dashboard/offline', {cacheName: 'kitty-device'});
  return shell?.headers.get('X-Kitty-Site');
}

async function media(request, id) {
  const site = await activeSite();
  if (!site) return fetch(request);
  if (photos?.site !== site) photos = {site, store: writingStore(site)};
  const {store} = photos;
  const file = await store.photo(id).catch(() => null);
  if (file) return new Response(file, {headers: {'Content-Type': 'image/webp', 'Cache-Control': 'private, no-store'}});
  const response = await fetch(request);
  if (response.ok && response.headers.get('X-Kitty-Site') === site && response.headers.get('Content-Type') === 'image/webp') {
    const blob = await response.clone().blob();
    await navigator.locks.request('kitty-sync-' + site, async () => {
      if (await activeSite() === site) await store.cachePhoto(id, blob);
    }).catch(() => {});
  }
  return response;
}

// Never cache normal dashboard responses, redirects or write requests.
self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== location.origin) return;
  if (assets.includes(url.pathname)) {
    event.respondWith(caches.match(url.pathname, {cacheName: build}).then(hit => hit || fetch(request)));
    return;
  }
  const photo = /^\/dashboard\/media\/([0-9a-f-]{36})\.webp$/.exec(url.pathname);
  if (photo && ['image', 'document'].includes(request.destination)) {
    event.respondWith(media(request, photo[1]));
    return;
  }
  if (request.mode !== 'navigate' || !url.pathname.startsWith('/dashboard') || request.destination !== 'document') return;
  const edit = /^\/dashboard\/entry\/(?:new|[0-9a-f-]{36})$/.test(url.pathname);
  event.respondWith((async () => {
    const shell = await caches.match(edit ? '/dashboard/offline/editor' : '/dashboard/offline', {cacheName: 'kitty-device'});
    if (!shell) return fetch(request);
    try {
      const response = await fetch(request, {signal: AbortSignal.timeout(4500)});
      if (response.status >= 500 || (edit && response.status === 404)) return shell;
      return response;
    } catch {
      return shell;
    }
  })());
});
