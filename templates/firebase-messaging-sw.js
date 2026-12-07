/* Notification clicks are handled before Firebase Messaging installs its own listeners. */
self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const path = event.notification.data && event.notification.data.url;
  const target = typeof path === "string" && path.startsWith("/") && !path.startsWith("//")
    ? new URL(path, self.location.origin)
    : new URL("/dashboard", self.location.origin);
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((windows) => {
      for (const client of windows) {
        if (new URL(client.url).origin === self.location.origin) {
          return client.navigate(target.href).then(() => client.focus());
        }
      }
      return self.clients.openWindow(target.href);
    })
  );
});

importScripts(
  "https://www.gstatic.com/firebasejs/13.0.0/firebase-app-compat.js",
  "https://www.gstatic.com/firebasejs/13.0.0/firebase-messaging-compat.js"
);

firebase.initializeApp({{ firebase_config|tojson }});
const messaging = firebase.messaging();

messaging.onBackgroundMessage((payload) => {
  const data = payload.data || {};
  const path = typeof data.url === "string" && data.url.startsWith("/") && !data.url.startsWith("//")
    ? data.url : "/dashboard";
  return self.registration.showNotification(data.title || "Session Armor", {
    body: data.body || "A security event occurred.",
    icon: "/static/images/logo-512.png",
    badge: "/static/images/favicon-32.png",
    tag: data.event_id ? `session-armor-${data.event_id}` : undefined,
    data: { url: path },
  });
});
