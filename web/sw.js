// Service worker of the status page: it exists for alerts only. It shows a notification for every
// push message (the relay's JSON: title, body, tag, url) and opens the page on a tap. It has no
// fetch handler: the page loads exactly as it does without it.

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("push", (e) => {
  let m = {};
  try {
    m = e.data ? e.data.json() : {};
  } catch {
    m = { body: e.data ? e.data.text() : "" };
  }
  const options = {
    body: typeof m.body === "string" ? m.body : "",
    icon: "/icon-192.png",
    badge: "/icon-192.png",
    data: { url: typeof m.url === "string" && m.url ? m.url : "/" },
  };
  // The same tag replaces the earlier notification and still alerts again.
  if (typeof m.tag === "string" && m.tag) {
    options.tag = m.tag;
    options.renotify = true;
  }
  // Every push must show something: a silent one costs the permission on iOS.
  e.waitUntil(self.registration.showNotification(typeof m.title === "string" && m.title ? m.title : "Alert", options));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  // Only a page of this origin is ever opened: whatever the message says is resolved against the
  // origin and dropped for the start page when it points anywhere else.
  let url = `${self.location.origin}/`;
  try {
    const wanted = new URL((e.notification.data && e.notification.data.url) || "/", self.location.origin);
    if (wanted.origin === self.location.origin) url = wanted.href;
  } catch {
    // Not a URL: the start page.
  }
  e.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((open) => {
      for (const c of open) {
        if (c.url === url && "focus" in c) return c.focus();
      }
      return self.clients.openWindow(url);
    }),
  );
});
