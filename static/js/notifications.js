import { initializeApp } from "https://www.gstatic.com/firebasejs/13.0.0/firebase-app.js";
import {
  getMessaging,
  isSupported,
  onMessage,
  onRegistered,
  onUnregistered,
  register,
} from "https://www.gstatic.com/firebasejs/13.0.0/firebase-messaging.js";

const button = document.getElementById("sa-enable-notifications");
const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
const configMeta = document.querySelector('meta[name="sa-firebase-config"]');
const vapidMeta = document.querySelector('meta[name="sa-firebase-vapid"]');
let registration;
let messaging;
let callbacksReady = false;
let userInitiated = false;

async function updateInstallation(fid, method = "POST") {
  const response = await fetch("/api/notifications/installation", {
    method,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-CSRF-Token": csrf,
    },
    body: JSON.stringify({ fid }),
  });
  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(data.message || `Notification registration failed (${response.status}).`);
  }
}

function showForegroundNotification(data) {
  const url = typeof data.url === "string" && data.url.startsWith("/") && !data.url.startsWith("//")
    ? data.url : "/dashboard";
  registration.showNotification(data.title || "Session Armor", {
    body: data.body || "A security event occurred.",
    icon: "/static/images/logo-512.png",
    badge: "/static/images/favicon-32.png",
    tag: data.event_id ? `session-armor-${data.event_id}` : undefined,
    data: { url },
  });
}

async function prepareMessaging() {
  if (!("serviceWorker" in navigator) || !(await isSupported())) {
    throw new Error("This browser does not support Firebase Web Push.");
  }
  registration = await navigator.serviceWorker.register("/firebase-messaging-sw.js");
  if (!messaging) {
    messaging = getMessaging(initializeApp(JSON.parse(configMeta.content)));
  }
  if (!callbacksReady) {
    callbacksReady = true;
    onRegistered(messaging, async (fid) => {
      try {
        await updateInstallation(fid);
        if (button) button.innerHTML = '<i class="bi bi-bell-fill me-2"></i>Security notifications enabled';
        if (userInitiated) window.SA.toast("Security notifications are enabled for this browser.", "success");
      } catch (error) {
        console.error("Could not register notification device:", error);
        window.SA.toast(error.message || "Could not register this notification device.", "error");
      } finally {
        userInitiated = false;
      }
    });
    onUnregistered(messaging, (fid) => {
      updateInstallation(fid, "DELETE").catch((error) => {
        console.error("Could not remove notification device:", error);
        window.SA.toast(error.message || "Could not remove this notification device.", "error");
      });
    });
    onMessage(messaging, (payload) => showForegroundNotification(payload.data || {}));
  }
  await register(messaging, {
    vapidKey: vapidMeta.content,
    serviceWorkerRegistration: registration,
  });
}

if (button && configMeta && vapidMeta) {
  button.addEventListener("click", async () => {
    if (!("Notification" in window)) {
      window.SA.toast("This browser does not support notifications.", "error");
      return;
    }
    let permission = Notification.permission;
    if (permission === "default") permission = await Notification.requestPermission();
    if (permission !== "granted") {
      userInitiated = false;
      window.SA.toast("Notification permission was not granted.", "error");
      return;
    }
    userInitiated = true;
    button.disabled = true;
    try {
      await prepareMessaging();
    } catch (error) {
      userInitiated = false;
      console.error("Firebase notification setup failed:", error);
      window.SA.toast(error.message || "Could not enable security notifications.", "error");
    } finally {
      button.disabled = false;
    }
  });

  if ("Notification" in window && Notification.permission === "granted") {
    prepareMessaging().catch((error) => console.error("Could not refresh notification registration:", error));
  }
}
