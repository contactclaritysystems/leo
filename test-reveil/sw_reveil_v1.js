// Service worker du TEST de réveil local — limité au dossier test-reveil/ (ne touche jamais à la page de Léo).
// Garde la page et vosk.js sur l'iPad pour que le test marche en mode avion. Le modèle est gardé par la page elle-même.
const CACHE = 'leo-reveil-page-v1';
const FILES = ['./test_reveil_local_v1.html', './vosk.js', './sw_reveil_v1.js'];
self.addEventListener('install', (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(FILES)).then(() => self.skipWaiting())); });
self.addEventListener('activate', (e) => { e.waitUntil(self.clients.claim()); });
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (u.origin !== location.origin || !u.pathname.includes('/test-reveil/')) return;   // tout le reste : pas touché
  // réseau d'abord (pour avoir les mises à jour), sinon la copie gardée (mode avion)
  e.respondWith(fetch(e.request).then((r) => { if (r.ok) { const c = r.clone(); caches.open(CACHE).then((k) => k.put(e.request, c)); } return r; })
    .catch(() => caches.match(e.request, { ignoreSearch: true })));
});
