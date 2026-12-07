// The old offline MXPass app at this address is gone (it moved to the Markmix Digital website).
// Browsers that still have its offline copy get this replacement: it clears the old caches, removes
// itself and reloads the open tabs, so they show the "moved" page.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    for (const k of await caches.keys()) await caches.delete(k);
    await self.registration.unregister();
    for (const c of await self.clients.matchAll({ type: 'window' })) c.navigate(c.url).catch(() => {});
  })());
});
