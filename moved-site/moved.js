// MXPass moved to https://markmix-digital.vercel.app/tools/mxpass (its only home).
// If this browser has vaults saved "on this device" by the old MXPass at this address, offer them as
// .kdbx downloads first (they're only readable from this address). Otherwise go straight there.
(function () {
  var target = document.getElementById('go').href;
  var go = function () { location.replace(target + location.search + location.hash); };

  // Stop the old offline app from serving itself: remove its service worker and caches.
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.getRegistrations().then(function (rs) { rs.forEach(function (r) { r.unregister(); }); }).catch(function () {});
  }
  if (window.caches) caches.keys().then(function (ks) { ks.forEach(function (k) { caches.delete(k); }); }).catch(function () {});

  function savedVaults() {
    return new Promise(function (resolve) {
      if (!('indexedDB' in window)) return resolve([]);
      var req = indexedDB.open('mxpass-device');
      req.onupgradeneeded = function () { req.transaction && req.transaction.abort(); resolve([]); }; // never used: don't create it
      req.onerror = function () { resolve([]); };
      req.onsuccess = function () {
        var db = req.result;
        if (!db.objectStoreNames.contains('files')) { db.close(); return resolve([]); }
        var r = db.transaction('files', 'readonly').objectStore('files').getAll();
        r.onsuccess = function () {
          db.close();
          resolve((r.result || []).filter(function (x) { return x && x.data && String(x.id || '').indexOf('dev:') === 0; })
            .map(function (x) { return { name: String(x.name || 'vault').replace(/\.kdbx$/i, '') + '.kdbx', data: x.data }; }));
        };
        r.onerror = function () { db.close(); resolve([]); };
      };
    });
  }

  savedVaults().then(function (vaults) {
    if (!vaults.length) return go();
    var c = document.querySelector('.checking'); if (c) c.remove();
    var wrap = document.querySelector('.vaults'), list = wrap.querySelector('ul');
    vaults.forEach(function (v) {
      var li = document.createElement('li'), a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([v.data], { type: 'application/octet-stream' }));
      a.download = v.name; a.className = 'btn'; a.textContent = 'Download ' + v.name;
      li.appendChild(a); list.appendChild(li);
    });
    wrap.hidden = false;
  }, go);
})();
