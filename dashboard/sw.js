// ATTACK مدينتي — service worker للوحة (نطاقه فولدر dashboard بس).
// الصفحة دايماً بتتجاب من النت الأول عشان أي تحديث يوصل فوراً، والنسخة المحفوظة للطوارئ لما النت يقطع.
// البيانات نفسها مش بتتحفظ هنا: بتيجي من Apps Script جوه الـ iframe.
const CACHE = "attack-madinaty-v1";
const SHELL = ["./", "index.html", "manifest.json", "../icon-192.png", "../icon-512.png", "../icon-maskable-512.png"];

self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", e => {
  e.waitUntil(
    caches.keys()
      .then(ks => Promise.all(ks.filter(k => k.startsWith("attack-madinaty-") && k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", e => {
  const req = e.request;
  const u = new URL(req.url);
  if (req.method !== "GET" || u.origin !== location.origin) return;   // Apps Script وجوجل: من غير أي تدخل
  e.respondWith(
    fetch(req)
      .then(r => {
        if (r.ok && !u.search) { const copy = r.clone(); caches.open(CACHE).then(c => c.put(req, copy)); }
        return r;
      })
      .catch(() =>
        caches.match(req, { ignoreSearch: true }).then(r => r ||
          (req.mode === "navigate" ? caches.match("index.html") : Response.error()))
      )
  );
});
