// NoOops service worker: shows approval notifications and opens the approval screen.
// It caches nothing and never touches page requests.
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

const APPROVAL_ID = /^apr_[A-Za-z0-9_-]{1,64}$/;
const ALLOWED_APPROVE_PATH = /^\/approve\/apr_[A-Za-z0-9_-]{1,64}$/;
const ALLOWED_APPROVE_CODE_URL = /^\/approve\?code=[A-Z0-9]{4}-[A-Z0-9]{4}$/;

self.addEventListener("push", (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch (_) {
    data = {};
  }
  const id = typeof data.approval_id === "string" && APPROVAL_ID.test(data.approval_id) ? data.approval_id : null;
  const title = typeof data.title === "string" ? data.title.slice(0, 80) : "Approval needed";
  const body = typeof data.body === "string" ? data.body.slice(0, 200) : "Open NoOops to review.";
  const rawUrl = typeof data.url === "string" && ALLOWED_APPROVE_CODE_URL.test(data.url) ? data.url : null;
  const tag = id
    ? id
    : typeof data.tag === "string" && /^[a-z0-9_-]{1,40}$/i.test(data.tag)
      ? data.tag
      : data.approval_id === "decoy"
        ? "nooops-decoy"
        : data.approval_id === "test"
          ? "nooops-test"
          : "nooops-approval";
  // Every push must show a notification (Safari withdraws permission otherwise).
  event.waitUntil(
    self.registration.showNotification(title, {
      body,
      tag,
      renotify: true,
      icon: "/android-chrome-192x192.png",
      badge: "/favicon-96x96.png",
      data: { url: rawUrl || (id ? "/approve/" + id : "/phone") },
    }),
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const fallbackUrl = self.location.origin + "/phone";
  const rawPath = event.notification.data && typeof event.notification.data.url === "string" ? event.notification.data.url : "/phone";
  let url = fallbackUrl;
  try {
    const parsed = new URL(rawPath, self.location.origin);
    const rel = parsed.pathname + parsed.search;
    if (
      parsed.origin === self.location.origin &&
      (parsed.pathname === "/phone" ||
        parsed.pathname === "/app" ||
        ALLOWED_APPROVE_PATH.test(parsed.pathname) ||
        ALLOWED_APPROVE_CODE_URL.test(rel))
    ) {
      url = parsed.origin + rel;
    }
  } catch (_) {
    url = fallbackUrl;
  }
  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((windows) => {
      for (const client of windows) {
        if ("navigate" in client && "focus" in client) {
          let clientPath = "";
          try {
            const parsedClient = new URL(client.url);
            if (parsedClient.origin === self.location.origin) {
              clientPath = parsedClient.pathname;
            }
          } catch (_) {
            clientPath = "";
          }
          if (
            clientPath === "/approve" ||
            clientPath.startsWith("/approve/") ||
            clientPath === "/phone" ||
            clientPath.startsWith("/phone/")
          ) {
            return client.navigate(url).then((c) => (c || client).focus()).catch(() => self.clients.openWindow(url));
          }
        }
      }
      return self.clients.openWindow(url);
    }),
  );
});
