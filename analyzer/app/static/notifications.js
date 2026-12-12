"use strict";

(async function () {
  const settings = document.getElementById("push-settings");
  const key = settings.dataset.publicKey;
  const status = document.getElementById("push-status");
  const enable = document.getElementById("push-enable");
  const disable = document.getElementById("push-disable");
  if (!("serviceWorker" in navigator && "PushManager" in window && "Notification" in window)) {
    if (key) status.textContent = "Trình duyệt hiện tại không hỗ trợ Web Push cho địa chỉ này.";
    return;
  }

  async function send(action, body) {
    const res = await fetch(`/api/notifications/${action}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      throw new Error(typeof data.detail === "string" ? data.detail : `HTTP ${res.status}`);
    }
  }

  async function savedSubscription() {
    const registration = await navigator.serviceWorker.getRegistration();
    return registration?.pushManager.getSubscription();
  }

  try {
    const subscribed = await savedSubscription();
    if (key) status.textContent = subscribed ? "Đã đăng ký Web Push trên trình duyệt này." : "Chưa đăng ký Web Push.";
    enable.hidden = !key;
    disable.hidden = !subscribed;
  } catch (_) {
    status.textContent = "Không kiểm tra được trạng thái Web Push.";
  }

  enable.addEventListener("click", async () => {
    enable.disabled = true;
    disable.disabled = true;
    settings.setAttribute("aria-busy", "true");
    try {
      if (await Notification.requestPermission() !== "granted") {
        status.textContent = "Trình duyệt chưa cấp quyền hiển thị thông báo.";
        return;
      }
      await navigator.serviceWorker.register("/notification-worker.js");
      const registration = await navigator.serviceWorker.ready;
      let subscription = await registration.pushManager.getSubscription();
      const bytes = Uint8Array.from(atob(key.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
      const previousKey = new Uint8Array(subscription?.options.applicationServerKey ?? 0);
      if (subscription && (previousKey.length !== bytes.length ||
          !bytes.every((value, index) => previousKey[index] === value))) {
        await send("unsubscribe", { endpoint: subscription.endpoint });
        await subscription.unsubscribe();
        subscription = null;
      }
      subscription ??= await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: bytes });
      await send("subscribe", subscription.toJSON());
      status.textContent = "Đã bật Web Push trên trình duyệt này.";
      disable.hidden = false;
    } catch (err) {
      status.textContent = `Không bật được Web Push. ${err.message}`;
    } finally {
      enable.disabled = false;
      disable.disabled = false;
      settings.removeAttribute("aria-busy");
    }
  });

  disable.addEventListener("click", async () => {
    enable.disabled = true;
    disable.disabled = true;
    settings.setAttribute("aria-busy", "true");
    try {
      const subscription = await savedSubscription();
      if (subscription) {
        await send("unsubscribe", { endpoint: subscription.endpoint });
        await subscription.unsubscribe();
      }
      status.textContent = "Đã tắt Web Push trên trình duyệt này.";
      disable.hidden = true;
    } catch (err) {
      status.textContent = `Không tắt được Web Push. ${err.message}`;
    } finally {
      enable.disabled = false;
      disable.disabled = false;
      settings.removeAttribute("aria-busy");
    }
  });
})();
